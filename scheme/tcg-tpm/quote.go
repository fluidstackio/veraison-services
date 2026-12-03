// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package tcg_tpm

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"encoding/hex"
	"fmt"

	// Registered so crypto.Hash.New() works for the quote's hash algorithm.
	_ "crypto/sha1"
	_ "crypto/sha256"
	_ "crypto/sha512"

	tpm2 "github.com/google/go-tpm/tpm2"
)

// Quote is a decoded TPM quote: the signed TPMS_ATTEST, its signature, and the
// raw attestation bytes the signature covers.
type Quote struct {
	// Raw is TPMS_ATTEST exactly as signed -- the digest input for signature
	// verification.
	Raw []byte
	// Attest is the decoded TPMS_ATTEST.
	Attest *tpm2.AttestationData
	// Signature is the decoded TPMT_SIGNATURE.
	Signature *tpm2.Signature
}

// DecodeQuote decodes a tpm2_quote message/signature pair (quote.msg +
// quote.sig).
func DecodeQuote(msg, sig []byte) (*Quote, error) {
	attest, err := tpm2.DecodeAttestationData(msg)
	if err != nil {
		return nil, fmt.Errorf("decoding TPMS_ATTEST: %w", err)
	}
	if attest.Type != tpm2.TagAttestQuote {
		return nil, fmt.Errorf("wrong TPMS_ATTEST type: want quote (%#x), got %#x",
			tpm2.TagAttestQuote, attest.Type)
	}
	if attest.AttestedQuoteInfo == nil {
		return nil, fmt.Errorf("TPMS_ATTEST carries no quote info")
	}

	signature, err := tpm2.DecodeSignature(bytes.NewBuffer(sig))
	if err != nil {
		return nil, fmt.Errorf("decoding TPMT_SIGNATURE: %w", err)
	}

	return &Quote{Raw: msg, Attest: attest, Signature: signature}, nil
}

// VerifySignature checks the quote signature against the AK public key.
//
// The AK on the CM8100 is ECC P-256 (ES256); only ECDSA signatures are
// supported, and anything else is a schema error rather than a verification
// failure.
func (q *Quote) VerifySignature(key *ecdsa.PublicKey) error {
	if q.Signature.ECC == nil {
		return fmt.Errorf("signature is not ECDSA; the AK is expected to be an ECC key")
	}

	h, err := hashAlgFor(q.Signature.ECC.HashAlg)
	if err != nil {
		return fmt.Errorf("signature hash: %w", err)
	}
	hasher := h.New()
	hasher.Write(q.Raw)
	digest := hasher.Sum(nil)

	if !ecdsa.Verify(key, digest, q.Signature.ECC.R, q.Signature.ECC.S) {
		return fmt.Errorf("quote signature did not verify against the trust anchor")
	}
	return nil
}

// VerifyNonce enforces freshness: the session nonce Veraison issued must be the
// quote's qualifying data (TPMS_ATTEST.ExtraData), and nothing else.
//
// This is the whole point of the challenge-response flow and the exact failure
// mode called out in "A Challenge-Nonce Freshness Gap in Project Veraison's TPM
// Reference Schemes": a scheme that does not bind the verifier's nonce into what
// it checks will accept a replayed quote. Fail closed -- an empty session nonce
// is a configuration error, not a licence to skip the check.
func (q *Quote) VerifyNonce(sessionNonce []byte) error {
	if len(sessionNonce) == 0 {
		return fmt.Errorf("no session nonce to bind the quote to")
	}
	if !bytes.Equal([]byte(q.Attest.ExtraData), sessionNonce) {
		return fmt.Errorf(
			"freshness: quote nonce (%s) does not match session nonce (%s)",
			hex.EncodeToString(q.Attest.ExtraData),
			hex.EncodeToString(sessionNonce),
		)
	}
	return nil
}

// CheckBinding re-derives the quote's signed PCRDigest from the supplied raw PCR
// values and confirms it matches.
//
// This is what makes per-register appraisal trustworthy. The signature only
// covers TPMS_ATTEST, which commits to a *composite* digest over the selected
// PCRs, not to the individual values. Without this step a caller could sign a
// genuine quote and then submit any PCR values it liked. The composite digest is
// Hash( value[i0] || value[i1] || ... ) over the selected indices in the order
// the quote lists them.
func (q *Quote) CheckBinding(pcrs map[int][]byte) error {
	sel := q.Attest.AttestedQuoteInfo.PCRSelection

	h, err := hashAlgFor(sel.Hash)
	if err != nil {
		return fmt.Errorf("PCR bank hash: %w", err)
	}
	hasher := h.New()

	for _, idx := range sel.PCRs {
		val, ok := pcrs[idx]
		if !ok {
			return fmt.Errorf(
				"quote selects PCR %d but the bundle carries no value for it", idx)
		}
		hasher.Write(val)
	}
	got := hasher.Sum(nil)

	want := []byte(q.Attest.AttestedQuoteInfo.PCRDigest)
	if !bytes.Equal(got, want) {
		return fmt.Errorf(
			"PCR binding: recomputed composite digest (%s) does not match the "+
				"signed quote digest (%s) -- submitted PCR values are not the ones quoted",
			hex.EncodeToString(got), hex.EncodeToString(want))
	}
	return nil
}

// SelectedPCRs returns the PCR indices the quote committed to, in quote order.
func (q *Quote) SelectedPCRs() []int {
	return q.Attest.AttestedQuoteInfo.PCRSelection.PCRs
}

// HashAlg returns the TPM algorithm id of the quoted PCR bank.
func (q *Quote) HashAlg() tpm2.Algorithm {
	return q.Attest.AttestedQuoteInfo.PCRSelection.Hash
}

// hashAlgFor maps a TPM algorithm id to a registered crypto.Hash.
func hashAlgFor(a tpm2.Algorithm) (crypto.Hash, error) {
	switch a {
	case tpm2.AlgSHA1:
		return crypto.SHA1, nil
	case tpm2.AlgSHA256:
		return crypto.SHA256, nil
	case tpm2.AlgSHA384:
		return crypto.SHA384, nil
	case tpm2.AlgSHA512:
		return crypto.SHA512, nil
	default:
		return 0, fmt.Errorf("unsupported TPM hash algorithm %#x", a)
	}
}
