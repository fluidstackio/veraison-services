// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package sitesign

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

// writeKey writes a fresh Ed25519 key in the contract's file format (PKCS#8 PEM)
// and, if kid is non-empty, its .kid sidecar.
func writeKey(t *testing.T, dir, kid string) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "collector.key")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if kid != "" {
		if err := os.WriteFile(path+".kid", []byte(kid+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// TestSignIsBytesExact is the contract's one property: the signature covers the
// exact body bytes, so the same bytes verify and any single changed byte does not.
func TestSignIsBytesExact(t *testing.T) {
	s, err := Load(writeKey(t, t.TempDir(), "wdl2-collector-20261022"), "")
	if err != nil {
		t.Fatal(err)
	}
	if s.KeyID != "wdl2-collector-20261022" {
		t.Fatalf("kid from sidecar = %q", s.KeyID)
	}
	body := []byte(`{"schema":1,"site":"wdl2","events":[{"ts":"2026-10-22T00:49:02Z","node_id":"og-1","result":"ok"}]}`)
	sig := s.Sign(body)
	pub := s.PublicKeyBase64()

	if err := Verify(pub, body, sig); err != nil {
		t.Fatalf("the signed bytes do not verify: %v", err)
	}
	// Flip one bit in one byte and the same signature must fail.
	for _, i := range []int{0, len(body) / 2, len(body) - 1} {
		tampered := append([]byte(nil), body...)
		tampered[i] ^= 0x01
		if err := Verify(pub, tampered, sig); err == nil {
			t.Fatalf("byte %d flipped and the signature still verified", i)
		}
	}
	// Re-serialising with different whitespace is a different byte string too:
	// the point of signing bytes rather than objects.
	spaced := []byte(`{"schema": 1,"site":"wdl2","events":[{"ts":"2026-10-22T00:49:02Z","node_id":"og-1","result":"ok"}]}`)
	if err := Verify(pub, spaced, sig); err == nil {
		t.Fatal("a re-serialised body verified against the original signature")
	}
	// And a signature from another key fails.
	other, _ := Load(writeKey(t, t.TempDir(), "x"), "")
	if err := Verify(pub, body, other.Sign(body)); err == nil {
		t.Fatal("another key's signature verified")
	}
}

func TestLoadRefusesWrongMaterial(t *testing.T) {
	dir := t.TempDir()
	path := writeKey(t, dir, "")
	if _, err := Load(path, ""); err == nil {
		t.Fatal("no kid flag and no sidecar was accepted")
	}
	if s, err := Load(path, "from-flag"); err != nil || s.KeyID != "from-flag" {
		t.Fatalf("explicit kid: %v %+v", err, s)
	}
	if _, err := Load("", ""); err == nil {
		t.Fatal("empty path accepted")
	}
	ec := filepath.Join(dir, "ec.key")
	os.WriteFile(ec, []byte("-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n"), 0o600)
	if _, err := Load(ec, "k"); err == nil {
		t.Fatal("a non-PKCS#8 block was accepted")
	}
}
