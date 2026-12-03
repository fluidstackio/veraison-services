// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package source

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/binary"
	"strings"
	"testing"
)

// makeV3 builds an old-format v3 RSA/SHA-512 signature packet over data, as
// gpg does for a key without v4 preferences.
func makeV3(t *testing.T, key *rsa.PrivateKey, keyID uint64, data []byte, hashAlgo byte) []byte {
	t.Helper()
	created := uint32(1782074190)
	h := sha512.New()
	h.Write(data)
	trailer := []byte{0x00, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(trailer[1:], created)
	h.Write(trailer)
	digest := h.Sum(nil)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA512, digest)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte{3, 5, 0x00}
	body = binary.BigEndian.AppendUint32(body, created)
	body = binary.BigEndian.AppendUint64(body, keyID)
	body = append(body, 1, hashAlgo, digest[0], digest[1])
	body = binary.BigEndian.AppendUint16(body, uint16(len(sig)*8))
	body = append(body, sig...)
	pkt := []byte{0x89}
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(len(body)))
	return append(pkt, body...)
}

func TestV3SignatureVerify(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	data := []byte("<SoftwareComponent hash=\"abc\"/>")
	pkt := makeV3(t, key, 0x1285491434D8786F, data, 10)
	s, err := parseV3Signature(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.verify(&key.PublicKey, 0x1285491434D8786F, data); err != nil {
		t.Fatal(err)
	}
	if err := s.verify(&key.PublicKey, 0x1285491434D8786F, append(data, 'x')); err == nil {
		t.Fatal("modified data verified")
	}
	if err := s.verify(&key.PublicKey, 0x1111, data); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("wrong key id: %v", err)
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	if err := s.verify(&other.PublicKey, 0x1285491434D8786F, data); err == nil {
		t.Fatal("verified under a different key")
	}
	// SHA-1 v3 signatures are refused even if they would verify.
	weak := makeV3(t, key, 0x1285491434D8786F, data, 2)
	w, _ := parseV3Signature(weak)
	if err := w.verify(&key.PublicKey, 0x1285491434D8786F, data); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("SHA-1 v3 accepted: %v", err)
	}
	// A v4 packet is not ours.
	v4 := append([]byte{0x89, 0x00, 0x14, 4}, make([]byte, 19)...)
	if _, err := parseV3Signature(v4); err == nil || !strings.Contains(err.Error(), "not v3") {
		t.Fatalf("v4 accepted as v3: %v", err)
	}
}
