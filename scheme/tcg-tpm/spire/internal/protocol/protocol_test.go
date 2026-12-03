// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"testing"
)

func TestSignVerify(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rs, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	nonce := []byte("0123456789abcdef")

	for name, key := range map[string]crypto.Signer{"ecdsa": ec, "rsa": rs, "ed25519": ed} {
		t.Run(name, func(t *testing.T) {
			sig, err := Sign(key, "id-1", nonce)
			if err != nil {
				t.Fatal(err)
			}
			if err := Verify(key.Public(), "id-1", nonce, sig); err != nil {
				t.Fatalf("own signature: %v", err)
			}
			if Verify(key.Public(), "id-2", nonce, sig) == nil {
				t.Fatal("verified for another attest_id")
			}
			if Verify(key.Public(), "id-1", []byte("another nonce!!!"), sig) == nil {
				t.Fatal("verified for another nonce")
			}
			if Verify(other.Public(), "id-1", nonce, sig) == nil {
				t.Fatal("verified under another key")
			}
		})
	}
}

func TestDecodeStrict(t *testing.T) {
	var c Challenge
	for _, in := range []string{
		`{"attest_id":"a","nonce_b64":"b","extra":1}`,
		`{"attest_id":"a"} {}`,
		`not json`,
	} {
		if Decode([]byte(in), &c) == nil {
			t.Fatalf("accepted %s", in)
		}
	}
	if err := Decode([]byte(`{"attest_id":"a","nonce_b64":"b"}`), &c); err != nil || c.AttestID != "a" {
		t.Fatalf("%v %+v", err, c)
	}
}
