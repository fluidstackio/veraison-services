// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package device

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha512"
	"testing"

	tpm2 "github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/require"
)

func TestSoftSigner_DeterministicAndGenuineQuote(t *testing.T) {
	a, err := NewSoftSigner([]byte("seed-A"))
	require.NoError(t, err)
	b, err := NewSoftSigner([]byte("seed-A"))
	require.NoError(t, err)
	require.True(t, a.IAKPublic().(*ecdsa.PublicKey).Equal(b.IAKPublic()), "same seed, same IAK")

	nonce := []byte("0123456789abcdef0123456789abcdef")
	q, err := a.Quote(context.Background(), nonce, crypto.SHA384, []int{0, 7, 4})
	require.NoError(t, err)
	order := []int{0, 4, 7} // a TPM hashes the selection in ascending index order

	att, err := tpm2.DecodeAttestationData(q.Attest)
	require.NoError(t, err)
	require.Equal(t, tpm2.TagAttestQuote, att.Type)
	require.Equal(t, nonce, []byte(att.ExtraData))
	require.Equal(t, tpm2.AlgSHA384, att.AttestedQuoteInfo.PCRSelection.Hash)
	require.Equal(t, order, att.AttestedQuoteInfo.PCRSelection.PCRs)

	h := sha512.New384()
	for _, i := range order {
		require.Len(t, q.PCRs[i], 48)
		h.Write(q.PCRs[i])
	}
	require.Equal(t, h.Sum(nil), []byte(att.AttestedQuoteInfo.PCRDigest))

	sig, err := tpm2.DecodeSignature(bytes.NewBuffer(q.Signature))
	require.NoError(t, err)
	require.Equal(t, tpm2.AlgSHA384, sig.ECC.HashAlg)
	d := sha512.Sum384(q.Attest)
	require.True(t, ecdsa.Verify(a.IAKPublic().(*ecdsa.PublicKey), d[:], sig.ECC.R, sig.ECC.S))
}

func TestSoftSigner_ExtendAndReset(t *testing.T) {
	s, err := NewSoftSigner([]byte("seed-B"))
	require.NoError(t, err)
	before, _ := s.PCRs(crypto.SHA384, []int{7})
	require.NoError(t, s.Extend(7, crypto.SHA384, []byte("rogue firmware")))
	after, _ := s.PCRs(crypto.SHA384, []int{7})
	require.NotEqual(t, before[7], after[7])

	// The other bank is untouched.
	s256a, _ := NewSoftSigner([]byte("seed-B"))
	ref, _ := s256a.PCRs(crypto.SHA256, []int{7})
	cur, _ := s.PCRs(crypto.SHA256, []int{7})
	require.Equal(t, ref[7], cur[7])

	s.Reset()
	restored, _ := s.PCRs(crypto.SHA384, []int{7})
	require.Equal(t, before[7], restored[7])

	require.Error(t, s.Extend(24, crypto.SHA384, nil))
	_, err = s.Quote(context.Background(), nil, crypto.SHA384, []int{0})
	require.Error(t, err, "nonce required")
}

func TestParsePCRRead(t *testing.T) {
	out := "sha384:\n  0 : 0x" + hexOf(0x11, 48) + "\n  7 : 0x" + hexOf(0x77, 48) + "\n"
	v, err := ParsePCRRead(out, []int{7, 0})
	require.NoError(t, err)
	require.Equal(t, bytes.Repeat([]byte{0x77}, 48), v[7])
	_, err = ParsePCRRead(out, []int{3})
	require.Error(t, err)
}

func hexOf(b byte, n int) string {
	const digits = "0123456789abcdef"
	s := make([]byte, 2*n)
	for i := 0; i < n; i++ {
		s[2*i], s[2*i+1] = digits[b>>4], digits[b&0xf]
	}
	return string(s)
}
