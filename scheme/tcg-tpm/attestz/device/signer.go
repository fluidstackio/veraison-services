// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package device is a switch-side reference implementation of the OpenConfig
// attestz services (TpmEnrollzService, TpmAttestzService): the role an Arista
// EOS 4.36+ supervisor plays natively. It exists so the verifier-side bridge can
// be exercised end to end without a switch (SoftSigner), and so a Linux box
// with a TPM that lacks native attestz can serve the same API (Tpm2ToolsSigner).
package device

import (
	"context"
	"crypto"
	"fmt"

	"github.com/veraison/services/scheme/tcg-tpm/attestz/pb"
)

// Quote is one TPM2_Quote result.
type Quote struct {
	Attest    []byte         // TPMS_ATTEST (no size prefix)
	Signature []byte         // TPMT_SIGNATURE
	PCRs      map[int][]byte // the quoted PCR values, in the requested bank
}

// Signer is the attestation key behind the attestz services.
type Signer interface {
	// Quote produces a TPM quote over pcrs in bank alg with nonce as qualifying data.
	Quote(ctx context.Context, nonce []byte, alg crypto.Hash, pcrs []int) (*Quote, error)
	// IAKPublic is the public half of the attestation key that signs quotes.
	IAKPublic() crypto.PublicKey
}

// HashFor maps the attestz hash enum to a Go hash. SHA-1 is refused: the spec's
// floor is SHA-384, and a SHA-1 bank is not worth appraising.
func HashFor(a pb.Tpm20HashAlgo) (crypto.Hash, error) {
	switch a {
	case pb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_UNSPECIFIED, pb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA384:
		return crypto.SHA384, nil
	case pb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA256:
		return crypto.SHA256, nil
	case pb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA512:
		return crypto.SHA512, nil
	case pb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA1:
		return 0, fmt.Errorf("SHA-1 bank refused")
	default:
		return 0, fmt.Errorf("unknown hash algorithm %v", a)
	}
}

// AlgoFor is the inverse of HashFor.
func AlgoFor(h crypto.Hash) (pb.Tpm20HashAlgo, error) {
	switch h {
	case crypto.SHA256:
		return pb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA256, nil
	case crypto.SHA384:
		return pb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA384, nil
	case crypto.SHA512:
		return pb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA512, nil
	default:
		return pb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_UNSPECIFIED, fmt.Errorf("unsupported hash %v", h)
	}
}

// BankName is the tpm2-tools name of a hash bank.
func BankName(h crypto.Hash) (string, error) {
	switch h {
	case crypto.SHA256:
		return "sha256", nil
	case crypto.SHA384:
		return "sha384", nil
	case crypto.SHA512:
		return "sha512", nil
	default:
		return "", fmt.Errorf("unsupported hash %v", h)
	}
}

// ParseBank is the inverse of BankName.
func ParseBank(name string) (crypto.Hash, error) {
	switch name {
	case "sha256":
		return crypto.SHA256, nil
	case "sha384":
		return crypto.SHA384, nil
	case "sha512":
		return crypto.SHA512, nil
	default:
		return 0, fmt.Errorf("unsupported bank %q (sha256, sha384, sha512)", name)
	}
}
