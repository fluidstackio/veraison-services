// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package credactivation

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"testing"
)

// algSHA256 is TPM_ALG_SHA256 on the wire.
const algSHA256 = 0x000b

// akNameSHA256 builds a raw TPM name (alg||digest) for a 32-byte sha-256 digest,
// the shape tpm2-tools writes to ak.name.
func akNameSHA256(t *testing.T) []byte {
	t.Helper()
	name := make([]byte, 2+32)
	binary.BigEndian.PutUint16(name[:2], algSHA256)
	if _, err := rand.Read(name[2:]); err != nil {
		t.Fatalf("digest: %v", err)
	}
	return name
}

func TestMake_ProducesBlobsAndVerifies(t *testing.T) {
	ek, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("EK: %v", err)
	}
	ch, err := Make(&ek.PublicKey, akNameSHA256(t), 0)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	if len(ch.Secret) != DefaultSecretLen {
		t.Fatalf("secret len = %d, want %d", len(ch.Secret), DefaultSecretLen)
	}
	if len(ch.CredBlob) == 0 || len(ch.SecretBlob) == 0 {
		t.Fatalf("empty blobs: cred=%d secret=%d", len(ch.CredBlob), len(ch.SecretBlob))
	}

	if !ch.Verify(ch.Secret) {
		t.Fatalf("Verify rejected the correct secret")
	}
	wrong := append([]byte(nil), ch.Secret...)
	wrong[0] ^= 0xff
	if ch.Verify(wrong) {
		t.Fatalf("Verify accepted a wrong secret")
	}
	if ch.Verify(nil) {
		t.Fatalf("Verify accepted an empty secret")
	}
}

func TestMake_RejectsECCEK(t *testing.T) {
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("EK: %v", err)
	}
	if _, err := Make(&ek.PublicKey, akNameSHA256(t), 0); err == nil {
		t.Fatalf("expected an error for an ECC EK (credential activation needs RSA)")
	}
}

func TestAKNameToHashValue(t *testing.T) {
	ek, _ := rsa.GenerateKey(rand.Reader, 2048)

	// too short
	if _, err := Make(&ek.PublicKey, []byte{0x00}, 0); err == nil {
		t.Fatalf("expected an error for a truncated ak name")
	}
	// unknown algorithm
	bad := make([]byte, 2+32)
	binary.BigEndian.PutUint16(bad[:2], 0xffff)
	if _, err := Make(&ek.PublicKey, bad, 0); err == nil {
		t.Fatalf("expected an error for an unknown hash algorithm")
	}
	// digest length that does not match the algorithm
	short := make([]byte, 2+16)
	binary.BigEndian.PutUint16(short[:2], algSHA256)
	if _, err := Make(&ek.PublicKey, short, 0); err == nil {
		t.Fatalf("expected an error for a sha-256 name with a 16-byte digest")
	}
}
