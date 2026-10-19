// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package tcg_tpm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/corim/comid"
	"github.com/veraison/ear"
	"github.com/veraison/services/vts/appraisal"
)

const testNodeID = "og-cm8100-0001"

// goldenPCRs is a plausible CM8100 quote set: measured-boot PCRs plus the
// disk-key sentinel in 15.
func goldenPCRs() []PCR {
	return []PCR{
		{Index: 0, Value: bytesPattern(0xA0)},
		{Index: 1, Value: bytesPattern(0xB1)},
		{Index: 4, Value: bytesPattern(0xC4)},
		{Index: 15, Value: bytesPattern(0xDF)},
	}
}

func bytesPattern(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
}

// compositeDigest reproduces what the TPM signs: Hash(v[i0]||v[i1]||...) over
// the selected PCRs, in selection order.
func compositeDigest(pcrs []PCR, order []int) []byte {
	m := map[int][]byte{}
	for _, p := range pcrs {
		m[p.Index] = p.Value
	}
	h := sha256.New()
	for _, idx := range order {
		h.Write(m[idx])
	}
	return h.Sum(nil)
}

// makeBundle forges a correctly-signed quote over the given PCRs and nonce and
// wraps it in a CBOR evidence bundle.
func makeBundle(t *testing.T, key *ecdsa.PrivateKey, nonce []byte, pcrs []PCR) []byte {
	t.Helper()

	order := []int{0, 1, 4, 15}
	attest := tpm2.AttestationData{
		Magic:           0xff544347,
		Type:            tpm2.TagAttestQuote,
		ExtraData:       nonce,
		FirmwareVersion: 0x25110200,
		AttestedQuoteInfo: &tpm2.QuoteInfo{
			PCRSelection: tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: order},
			PCRDigest:    compositeDigest(pcrs, order),
		},
	}
	attestBytes, err := attest.Encode()
	require.NoError(t, err)

	digest := sha256.Sum256(attestBytes)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	require.NoError(t, err)
	sig := tpm2.Signature{Alg: tpm2.AlgECDSA, ECC: &tpm2.SignatureECC{HashAlg: tpm2.AlgSHA256, R: r, S: s}}
	sigBytes, err := sig.Encode()
	require.NoError(t, err)

	b := Bundle{
		SchemaVersion: SchemaVersion,
		AgentVersion:  "test",
		NodeID:        testNodeID,
		Quote:         attestBytes,
		Signature:     sigBytes,
		PCRs:          pcrs,
	}
	wire, err := cbor.Marshal(&b)
	require.NoError(t, err)
	return wire
}

// trustAnchor wraps the AK public key, with the platform class the reference
// lookup is keyed by.
func trustAnchor(t *testing.T, pub *ecdsa.PublicKey) []*comid.KeyTriple {
	t.Helper()

	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	key, err := comid.NewPKIXBase64Key(string(pemBytes))
	require.NoError(t, err)

	classID, err := comid.NewBytesClassID([]byte("opengear-cm8100"))
	require.NoError(t, err)
	instance, err := comid.NewBytesInstance([]byte(testNodeID))
	require.NoError(t, err)

	return []*comid.KeyTriple{{
		Environment: comid.Environment{
			Class:    &comid.Class{ClassID: classID},
			Instance: instance,
		},
		VerifKeys: comid.CryptoKeys{key},
	}}
}

// referenceValues provisions golden PCR digests, one measurement per register.
func referenceValues(pcrs []PCR) []*comid.ValueTriple {
	var ms []comid.Measurement
	for _, p := range pcrs {
		name := itoa(p.Index)
		digests := comid.Digests{*comid.NewDigestStringAlg("sha-256", p.Value)}
		n := name
		ms = append(ms, comid.Measurement{Val: comid.Mval{Name: &n, Digests: &digests}})
	}
	return []*comid.ValueTriple{{Measurements: comid.Measurements{Values: ms}}}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [4]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[pos:])
}

func newNonce() []byte {
	n := make([]byte, 32)
	_, _ = rand.Read(n)
	return n
}

// --- integrity gates -------------------------------------------------------

func TestValidateEvidenceIntegrity_Accepts(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	nonce := newNonce()

	ev := &appraisal.Evidence{Data: makeBundle(t, key, nonce, goldenPCRs()), Nonce: nonce}
	err = NewImplementation().ValidateEvidenceIntegrity(ev, trustAnchor(t, &key.PublicKey), nil)
	require.NoError(t, err)
}

func TestValidateEvidenceIntegrity_RejectsStaleNonce(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	bound := newNonce()
	session := newNonce()
	ev := &appraisal.Evidence{Data: makeBundle(t, key, bound, goldenPCRs()), Nonce: session}

	err = NewImplementation().ValidateEvidenceIntegrity(ev, trustAnchor(t, &key.PublicKey), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "freshness")
}

func TestValidateEvidenceIntegrity_RejectsWrongKey(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	nonce := newNonce()

	ev := &appraisal.Evidence{Data: makeBundle(t, key, nonce, goldenPCRs()), Nonce: nonce}
	err := NewImplementation().ValidateEvidenceIntegrity(ev, trustAnchor(t, &other.PublicKey), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "did not verify")
}

// TestValidateEvidenceIntegrity_AcceptsAmongMultipleAnchors covers re-enrollment:
// the node holds several AK anchors and the quote is signed by only one of them.
func TestValidateEvidenceIntegrity_AcceptsAmongMultipleAnchors(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	stale1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	stale2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	nonce := newNonce()

	// Two stale anchors flank the live one; order should not matter.
	anchors := append(trustAnchor(t, &stale1.PublicKey), trustAnchor(t, &key.PublicKey)...)
	anchors = append(anchors, trustAnchor(t, &stale2.PublicKey)...)

	ev := &appraisal.Evidence{Data: makeBundle(t, key, nonce, goldenPCRs()), Nonce: nonce}
	err := NewImplementation().ValidateEvidenceIntegrity(ev, anchors, nil)
	require.NoError(t, err)
}

// TestValidateEvidenceIntegrity_RejectsWhenNoAnchorMatches: several anchors, none of
// which signed the quote, must still fail closed.
func TestValidateEvidenceIntegrity_RejectsWhenNoAnchorMatches(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	nonce := newNonce()

	anchors := append(trustAnchor(t, &other1.PublicKey), trustAnchor(t, &other2.PublicKey)...)

	ev := &appraisal.Evidence{Data: makeBundle(t, key, nonce, goldenPCRs()), Nonce: nonce}
	err := NewImplementation().ValidateEvidenceIntegrity(ev, anchors, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no provisioned AK verifies")
}

// TestValidateEvidenceIntegrity_RejectsForgedPCRValues is the check that makes
// per-register appraisal safe: a genuine, fresh quote whose carried PCR values
// have been swapped must fail the binding to the signed composite digest.
func TestValidateEvidenceIntegrity_RejectsForgedPCRValues(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	nonce := newNonce()

	wire := makeBundle(t, key, nonce, goldenPCRs())
	b, err := DecodeBundle(wire)
	require.NoError(t, err)
	// Flip a byte in PCR 4's value after signing; the quote is untouched.
	b.PCRs[2].Value[0] ^= 0xFF
	tampered, err := cbor.Marshal(b)
	require.NoError(t, err)

	ev := &appraisal.Evidence{Data: tampered, Nonce: nonce}
	err = NewImplementation().ValidateEvidenceIntegrity(ev, trustAnchor(t, &key.PublicKey), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "PCR binding")
}

// --- claims + appraisal ----------------------------------------------------

func TestExtractClaims_SurfacesPCRsAndNonce(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	nonce := newNonce()
	ev := &appraisal.Evidence{Data: makeBundle(t, key, nonce, goldenPCRs()), Nonce: nonce}

	claims, err := NewImplementation().ExtractClaims(ev, nil)
	require.NoError(t, err)

	assert.Equal(t, testNodeID, claims["node-id"])
	pcrs, ok := claims["pcrs"].(map[string]any)
	require.True(t, ok)
	assert.Len(t, pcrs, 4)
	assert.Contains(t, pcrs, "15")
}

func TestAppraiseClaims_AllGoldenAffirms(t *testing.T) {
	impl := NewImplementation()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	nonce := newNonce()
	pcrs := goldenPCRs()
	ev := &appraisal.Evidence{Data: makeBundle(t, key, nonce, pcrs), Nonce: nonce}

	claims, err := impl.ExtractClaims(ev, nil)
	require.NoError(t, err)

	result, err := impl.AppraiseClaims(claims, referenceValues(pcrs))
	require.NoError(t, err)

	appr := result.Submods[Descriptor.Name]
	assert.Equal(t, ear.ApprovedRuntimeClaim, appr.TrustVector.Executables)
	assert.Equal(t, ear.TrustworthyInstanceClaim, appr.TrustVector.InstanceIdentity)
	assert.Equal(t, ear.TrustTierAffirming, *appr.Status)
}

func TestAppraiseClaims_DriftWarns(t *testing.T) {
	impl := NewImplementation()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	nonce := newNonce()
	pcrs := goldenPCRs()
	ev := &appraisal.Evidence{Data: makeBundle(t, key, nonce, pcrs), Nonce: nonce}

	claims, err := impl.ExtractClaims(ev, nil)
	require.NoError(t, err)

	// Provision a golden set where PCR 4 differs: a quote that verified against
	// a different firmware than was provisioned.
	golden := referenceValues(pcrs)
	(*golden[0].Measurements.Values[2].Val.Digests)[0].Value[0] ^= 0xFF

	result, err := impl.AppraiseClaims(claims, golden)
	require.NoError(t, err)

	appr := result.Submods[Descriptor.Name]
	assert.Equal(t, ear.UnsafeRuntimeClaim, appr.TrustVector.Executables)
	assert.Equal(t, ear.TrustTierWarning, *appr.Status)
}

func TestAppraiseClaims_NoReferenceValuesIsUnrecognized(t *testing.T) {
	impl := NewImplementation()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	nonce := newNonce()
	ev := &appraisal.Evidence{Data: makeBundle(t, key, nonce, goldenPCRs()), Nonce: nonce}

	claims, err := impl.ExtractClaims(ev, nil)
	require.NoError(t, err)

	result, err := impl.AppraiseClaims(claims, nil)
	require.NoError(t, err)

	appr := result.Submods[Descriptor.Name]
	assert.Equal(t, ear.UnrecognizedRuntimeClaim, appr.TrustVector.Executables)
}

// --- lookup keys -----------------------------------------------------------

func TestGetTrustAnchorIDs_KeysByNodeInstance(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	nonce := newNonce()
	ev := &appraisal.Evidence{Data: makeBundle(t, key, nonce, goldenPCRs()), Nonce: nonce}

	envs, err := NewImplementation().GetTrustAnchorIDs(ev)
	require.NoError(t, err)
	require.Len(t, envs, 1)
	require.NotNil(t, envs[0].Instance)
}

func TestGetReferenceValueIDs_KeysByClass(t *testing.T) {
	ta := trustAnchor(t, &mustKey(t).PublicKey)
	envs, err := NewImplementation().GetReferenceValueIDs(ta, nil)
	require.NoError(t, err)
	require.Len(t, envs, 1)
	require.NotNil(t, envs[0].Class)
	require.Nil(t, envs[0].Instance)
}

// TestGetReferenceValueIDs_MultipleAnchorsDedupeClass: several same-class anchors
// (re-enrollment) collapse to a single class environment.
func TestGetReferenceValueIDs_MultipleAnchorsDedupeClass(t *testing.T) {
	ta := append(trustAnchor(t, &mustKey(t).PublicKey), trustAnchor(t, &mustKey(t).PublicKey)...)
	envs, err := NewImplementation().GetReferenceValueIDs(ta, nil)
	require.NoError(t, err)
	require.Len(t, envs, 1)
	require.NotNil(t, envs[0].Class)
}

func mustKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return k
}
