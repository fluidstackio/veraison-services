// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package attestz

import (
	"crypto"
	"fmt"
	"strings"

	tpm2 "github.com/google/go-tpm/tpm2"
	"github.com/veraison/services/scheme/tcg-tpm/attestz/pb"
)

// HashFor maps the attestz hash enum to a Go hash. SHA-1 is refused outright:
// the attestz profile requires SHA-384 at minimum and a SHA-1 bank is not
// something a verifier should accept from a switch in 2026.
func HashFor(a pb.Tpm20HashAlgo) (crypto.Hash, error) {
	switch a {
	case pb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA256:
		return crypto.SHA256, nil
	case pb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA384:
		return crypto.SHA384, nil
	case pb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA512:
		return crypto.SHA512, nil
	case pb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA1:
		return 0, fmt.Errorf("hash algorithm SHA1 refused: the attestz profile requires SHA-384 or stronger")
	case pb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_UNSPECIFIED:
		return 0, fmt.Errorf("hash algorithm unspecified")
	default:
		return 0, fmt.Errorf("unknown attestz hash algorithm %d", a)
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
		return pb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_UNSPECIFIED,
			fmt.Errorf("hash %v has no attestz encoding (use sha256, sha384 or sha512)", h)
	}
}

// ParseHash reads an operator-supplied bank name.
func ParseHash(s string) (crypto.Hash, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "sha256", "sha-256":
		return crypto.SHA256, nil
	case "sha384", "sha-384":
		return crypto.SHA384, nil
	case "sha512", "sha-512":
		return crypto.SHA512, nil
	default:
		return 0, fmt.Errorf("unknown hash bank %q (want sha256, sha384 or sha512)", s)
	}
}

// tpmHash maps a TPM algorithm id (as carried in the quote's PCR selection) to
// a Go hash, mirroring the scheme's unexported helper.
func tpmHash(a tpm2.Algorithm) (crypto.Hash, error) {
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
