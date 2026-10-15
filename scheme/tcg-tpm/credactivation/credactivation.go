// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package credactivation builds and checks TPM credential-activation challenges.
//
// Credential activation is the enrollment step that proves an attestation key (AK)
// resides on the same TPM as a given endorsement key (EK). The collector -- the
// "make" side, implemented here -- generates a random secret and wraps it to the
// device's EK public key and the AK's TPM name. Only that physical TPM can recover
// the secret, and only if the AK really lives on it. The device runs
// tpm2_activatecredential and returns the recovered secret; Verify confirms it.
//
// This is the one place the EK is used, and it needs no TPM on this side: it is
// pure crypto over the EK public key, so the collector never touches TPM hardware.
// The blobs are TPM2B-wrapped exactly as tpm2_makecredential would write them, so
// the device side is stock tpm2_activatecredential with no custom tooling.
package credactivation

import (
	"crypto"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"fmt"

	"github.com/google/go-tpm/tpm2"
	tpmcredact "github.com/google/go-tpm/tpm2/credactivation"
)

// DefaultSecretLen is the challenge secret length. 32 bytes is the recommended
// default and fits within a TPM digest.
const DefaultSecretLen = 32

// ekSymBlockSize is the symmetric seed size for a standard RSA EK: AES-128, i.e.
// 16 bytes, per the TCG 2.0 EK Credential Profile.
const ekSymBlockSize = 16

// Challenge is the make-side output: the secret the collector expects back, and
// the two TPM blobs the device feeds to tpm2_activatecredential.
type Challenge struct {
	// Secret is the value the device must recover. The collector holds it and
	// compares it against what the device returns; it is never sent in the clear.
	Secret []byte
	// CredBlob is the TPM2B_ID_OBJECT for tpm2_activatecredential --credentialblob.
	CredBlob []byte
	// SecretBlob is the TPM2B_ENCRYPTED_SECRET for tpm2_activatecredential --secret.
	SecretBlob []byte
}

// Make builds a credential-activation challenge binding the AK -- identified by its
// raw TPM name (alg||digest, the form tpm2-tools writes to ak.name) -- to the EK
// public key. A secretLen of zero uses DefaultSecretLen.
//
// The EK must be RSA: the TCG EK profile and go-tpm's generator both require it, so
// an ECC EK is rejected with a clear error rather than a cryptic type assertion.
func Make(ekPub crypto.PublicKey, akName []byte, secretLen int) (*Challenge, error) {
	if ekPub == nil {
		return nil, fmt.Errorf("EK public key is required")
	}
	if secretLen <= 0 {
		secretLen = DefaultSecretLen
	}
	hv, err := akNameToHashValue(akName)
	if err != nil {
		return nil, err
	}
	secret := make([]byte, secretLen)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("generating challenge secret: %w", err)
	}
	credBlob, secretBlob, err := tpmcredact.Generate(hv, ekPub, ekSymBlockSize, secret)
	if err != nil {
		return nil, fmt.Errorf("generating credential activation challenge: %w", err)
	}
	return &Challenge{Secret: secret, CredBlob: credBlob, SecretBlob: secretBlob}, nil
}

// Verify reports whether the device recovered the expected secret, in constant
// time. A match proves the AK is on the same TPM as the EK -- the liveness check
// that makes the issued credential safe to treat as disposable.
func (c *Challenge) Verify(recovered []byte) bool {
	if c == nil || len(c.Secret) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare(c.Secret, recovered) == 1
}

// akNameToHashValue parses a raw TPM Name (a 2-byte algorithm id followed by the
// digest, the form tpm2-tools writes to ak.name) into the hash value go-tpm's
// credential-activation generator expects.
func akNameToHashValue(akName []byte) (*tpm2.HashValue, error) {
	if len(akName) < 3 {
		return nil, fmt.Errorf("ak name is too short (%d bytes)", len(akName))
	}
	alg := tpm2.Algorithm(binary.BigEndian.Uint16(akName[:2]))
	h, err := alg.Hash()
	if err != nil {
		return nil, fmt.Errorf("ak name has an unknown hash algorithm 0x%04x: %w", uint16(alg), err)
	}
	digest := akName[2:]
	if len(digest) != h.Size() {
		return nil, fmt.Errorf("ak name digest is %d bytes, want %d for %v", len(digest), h.Size(), alg)
	}
	return &tpm2.HashValue{Alg: alg, Value: digest}, nil
}
