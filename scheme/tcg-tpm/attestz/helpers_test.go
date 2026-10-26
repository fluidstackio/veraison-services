// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package attestz

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"testing"
	"time"

	tpm2 "github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/require"

	"github.com/veraison/services/scheme/tcg-tpm/attestz/certutil"
	"github.com/veraison/services/scheme/tcg-tpm/attestz/pb"
	"github.com/veraison/services/scheme/tcg-tpm/bundle"
)

const testSerial = "JPE24400123"

func p384(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	return k
}

func newNonce(t *testing.T) []byte {
	t.Helper()
	n := make([]byte, 32)
	_, err := rand.Read(n)
	require.NoError(t, err)
	return n
}

// pcrBank is a deterministic SHA-384 bank for the given indices.
func pcrBank(indices ...int) []bundle.PCR {
	var out []bundle.PCR
	for _, i := range indices {
		v := make([]byte, 48)
		for j := range v {
			v[j] = byte(0xA0 + i)
		}
		out = append(out, bundle.PCR{Index: i, Value: v})
	}
	return out
}

func composite384(pcrs []bundle.PCR, order []int) []byte {
	m := map[int][]byte{}
	for _, p := range pcrs {
		m[p.Index] = p.Value
	}
	h := sha512.New384()
	for _, i := range order {
		h.Write(m[i])
	}
	return h.Sum(nil)
}

// signedQuote forges a TPMS_ATTEST quote over pcrs (SHA-384 bank, selection in
// the given order) bound to nonce and signed with key. Returns the bare
// TPMS_ATTEST and the TPMT_SIGNATURE.
func signedQuote(t *testing.T, key *ecdsa.PrivateKey, nonce []byte, pcrs []bundle.PCR, order []int) (attest, sig []byte) {
	t.Helper()
	ad := tpm2.AttestationData{
		Magic:           0xff544347,
		Type:            tpm2.TagAttestQuote,
		ExtraData:       nonce,
		FirmwareVersion: 0x04360200,
		AttestedQuoteInfo: &tpm2.QuoteInfo{
			PCRSelection: tpm2.PCRSelection{Hash: tpm2.AlgSHA384, PCRs: order},
			PCRDigest:    composite384(pcrs, order),
		},
	}
	attest, err := ad.Encode()
	require.NoError(t, err)
	digest := sha512.Sum384(attest)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	require.NoError(t, err)
	sg := tpm2.Signature{Alg: tpm2.AlgECDSA, ECC: &tpm2.SignatureECC{HashAlg: tpm2.AlgSHA384, R: r, S: s}}
	sig, err = sg.Encode()
	require.NoError(t, err)
	return attest, sig
}

func tpm2b(b []byte) []byte {
	out := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(out, uint16(len(b)))
	copy(out[2:], b)
	return out
}

// attestResponse wraps a quote the way a switch would return it.
func attestResponse(attest, sig []byte, pcrs []bundle.PCR, oiakPEM string) *pb.AttestResponse {
	vals := map[int32][]byte{}
	for _, p := range pcrs {
		vals[int32(p.Index)] = append([]byte(nil), p.Value...) // copy: tests mutate
	}
	return &pb.AttestResponse{
		ControlCardId:   &pb.ControlCardVendorId{ControlCardSerial: testSerial},
		PcrValues:       vals,
		Quoted:          tpm2b(attest),
		QuoteSignature:  sig,
		AttestationCert: &pb.AttestResponse_AttestationCert{Value: &pb.AttestResponse_AttestationCert_OiakCert{OiakCert: oiakPEM}},
		Format:          pb.AttestResponse_ATTESTATION_FORMAT_TPM_RAW,
	}
}

// labVendor is a stand-in for a switch vendor's device CA with one switch's
// IAK and IDevID issued under it.
type labVendor struct {
	ca     *x509Cert
	iakKey *ecdsa.PrivateKey
	devKey *ecdsa.PrivateKey
	iak    *x509Cert
	idevid *x509Cert
}

func newLabVendor(t *testing.T, serial string) *labVendor {
	t.Helper()
	ca, caKey, err := certutil.NewCA("lab vendor device CA", time.Hour)
	require.NoError(t, err)
	v := &labVendor{ca: &x509Cert{ca, caKey}, iakKey: p384(t), devKey: p384(t)}
	iak, err := certutil.IssueLeaf(ca, caKey, &v.iakKey.PublicKey, certutil.Template{
		Subject: certutil.SubjectWithSerial("IAK", serial), Role: certutil.RoleAttestation, Validity: time.Hour,
	})
	require.NoError(t, err)
	idevid, err := certutil.IssueLeaf(ca, caKey, &v.devKey.PublicKey, certutil.Template{
		Subject: certutil.SubjectWithSerial("IDevID", serial), Role: certutil.RoleDevID, Validity: time.Hour,
		DNSNames: []string{"switch.lab"},
	})
	require.NoError(t, err)
	v.iak, v.idevid = &x509Cert{iak, nil}, &x509Cert{idevid, nil}
	return v
}

func newOwner(t *testing.T) *OwnerCA {
	t.Helper()
	ca, key, err := certutil.NewCA("fluidstack switch-owner CA", time.Hour)
	require.NoError(t, err)
	o, err := NewOwnerCA(ca, key)
	require.NoError(t, err)
	return o
}

var _ crypto.Hash = crypto.SHA384
