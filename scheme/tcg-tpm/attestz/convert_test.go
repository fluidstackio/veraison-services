// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package attestz

import (
	"crypto"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/veraison/services/scheme/tcg-tpm/attestz/pb"
)

var order = []int{0, 1, 2, 3, 4, 5, 6, 7}

func TestBundleFromAttestResponse_RoundTripsAndPreverifies(t *testing.T) {
	key := p384(t)
	nonce := newNonce(t)
	pcrs := pcrBank(order...)
	attest, sig := signedQuote(t, key, nonce, pcrs, order)
	resp := attestResponse(attest, sig, pcrs, "unused")

	b, err := BundleFromAttestResponse(resp, "wdl2-leaf1a")
	require.NoError(t, err)
	require.Equal(t, "wdl2-leaf1a", b.NodeID)
	require.Equal(t, AgentVersion, b.AgentVersion)
	require.Equal(t, attest, b.Quote, "TPM2B size prefix must be stripped")
	require.Equal(t, sig, b.Signature)
	require.Equal(t, order, b.SortedIndices())
	for i := range b.PCRs {
		require.Equal(t, order[i], b.PCRs[i].Index, "PCRs sorted by index")
	}

	require.NoError(t, Preverify(b, &key.PublicKey, nonce, order, crypto.SHA384))
	// Order-insensitive on the requested set.
	require.NoError(t, Preverify(b, &key.PublicKey, nonce, []int{7, 6, 5, 4, 3, 2, 1, 0}, crypto.SHA384))

	wire, err := b.Encode()
	require.NoError(t, err)
	require.NotEmpty(t, wire)
}

func TestPreverify_FailsClosed(t *testing.T) {
	key := p384(t)
	nonce := newNonce(t)
	pcrs := pcrBank(order...)
	attest, sig := signedQuote(t, key, nonce, pcrs, order)

	fresh := func() *pb.AttestResponse { return attestResponse(attest, sig, pcrs, "unused") }
	mk := func(r *pb.AttestResponse) interface{ Validate() error } {
		b, err := BundleFromAttestResponse(r, "n")
		require.NoError(t, err)
		return b
	}

	t.Run("wrong nonce", func(t *testing.T) {
		b, _ := BundleFromAttestResponse(fresh(), "n")
		err := Preverify(b, &key.PublicKey, newNonce(t), order, crypto.SHA384)
		require.ErrorContains(t, err, "freshness")
	})
	t.Run("wrong key", func(t *testing.T) {
		b, _ := BundleFromAttestResponse(fresh(), "n")
		other := p384(t)
		err := Preverify(b, &other.PublicKey, nonce, order, crypto.SHA384)
		require.ErrorContains(t, err, "signature")
	})
	t.Run("tampered PCR value", func(t *testing.T) {
		r := fresh()
		r.PcrValues[4][0] ^= 0xff
		b, _ := BundleFromAttestResponse(r, "n")
		err := Preverify(b, &key.PublicKey, nonce, order, crypto.SHA384)
		require.ErrorContains(t, err, "PCR binding")
	})
	t.Run("wrong requested set", func(t *testing.T) {
		b, _ := BundleFromAttestResponse(fresh(), "n")
		err := Preverify(b, &key.PublicKey, nonce, []int{0, 1, 2, 3}, crypto.SHA384)
		require.ErrorContains(t, err, "selects PCRs")
	})
	t.Run("wrong alg", func(t *testing.T) {
		b, _ := BundleFromAttestResponse(fresh(), "n")
		err := Preverify(b, &key.PublicKey, nonce, order, crypto.SHA256)
		require.ErrorContains(t, err, "bank")
	})
	t.Run("nil key", func(t *testing.T) {
		b, _ := BundleFromAttestResponse(fresh(), "n")
		require.Error(t, Preverify(b, nil, nonce, order, crypto.SHA384))
	})
	_ = mk
}

func TestQuoteFromTPM2B(t *testing.T) {
	key := p384(t)
	attest, _ := signedQuote(t, key, newNonce(t), pcrBank(order...), order)

	got, err := QuoteFromTPM2B(tpm2b(attest))
	require.NoError(t, err)
	require.Equal(t, attest, got)

	got, err = QuoteFromTPM2B(attest)
	require.NoError(t, err)
	require.Equal(t, attest, got, "bare TPMS_ATTEST accepted as-is")

	_, err = QuoteFromTPM2B([]byte{0x00, 0x01, 0x02})
	require.Error(t, err)
	_, err = QuoteFromTPM2B(nil)
	require.Error(t, err)
}

func TestAttestationCertPEM(t *testing.T) {
	structured := &pb.AttestResponse{AttestationCert: &pb.AttestResponse_AttestationCert{
		Value: &pb.AttestResponse_AttestationCert_OiakCert{OiakCert: "NEW"}}, OiakCert: "OLD"}
	got, err := AttestationCertPEM(structured)
	require.NoError(t, err)
	require.Equal(t, "NEW", got, "structured field wins")

	deprecated := &pb.AttestResponse{OiakCert: "OLD"}
	got, err = AttestationCertPEM(deprecated)
	require.NoError(t, err)
	require.Equal(t, "OLD", got, "falls back to the deprecated field")

	aik := &pb.AttestResponse{AttestationCert: &pb.AttestResponse_AttestationCert{
		Value: &pb.AttestResponse_AttestationCert_AikCert{AikCert: "TPM12"}}}
	_, err = AttestationCertPEM(aik)
	require.ErrorContains(t, err, "TPM 1.2")

	_, err = AttestationCertPEM(&pb.AttestResponse{})
	require.Error(t, err)
	_, err = AttestationCertPEM(nil)
	require.Error(t, err)
}

func TestBundleFromAttestResponse_RejectsEATAndGarbage(t *testing.T) {
	key := p384(t)
	pcrs := pcrBank(order...)
	attest, sig := signedQuote(t, key, newNonce(t), pcrs, order)

	eat := attestResponse(attest, sig, pcrs, "x")
	eat.Format = pb.AttestResponse_ATTESTATION_FORMAT_EAT_JWT
	_, err := BundleFromAttestResponse(eat, "n")
	require.ErrorContains(t, err, "EAT not supported")

	noPCRs := attestResponse(attest, sig, nil, "x")
	_, err = BundleFromAttestResponse(noPCRs, "n")
	require.Error(t, err, "bundle validation: pcrs required")

	_, err = BundleFromAttestResponse(attestResponse(attest, sig, pcrs, "x"), "")
	require.Error(t, err, "bundle validation: node_id required")

	_, err = BundleFromAttestResponse(nil, "n")
	require.Error(t, err)
}

func TestHashMappings(t *testing.T) {
	for _, h := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		a, err := AlgoFor(h)
		require.NoError(t, err)
		back, err := HashFor(a)
		require.NoError(t, err)
		require.Equal(t, h, back)
	}
	_, err := HashFor(pb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA1)
	require.ErrorContains(t, err, "refused")
	_, err = HashFor(pb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_UNSPECIFIED)
	require.Error(t, err)
	_, err = AlgoFor(crypto.SHA1)
	require.Error(t, err)

	for in, want := range map[string]crypto.Hash{"sha256": crypto.SHA256, "SHA-384": crypto.SHA384, " sha512 ": crypto.SHA512} {
		got, err := ParseHash(in)
		require.NoError(t, err, in)
		require.Equal(t, want, got)
	}
	_, err = ParseHash("md5")
	require.Error(t, err)
}
