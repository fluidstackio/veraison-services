// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package credactivation

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

// akArea encodes an ECC P-256 TPMT_PUBLIC for key with the given attributes and
// returns it with its TPM name (alg||sha256).
func akArea(t testing.TB, key *ecdsa.PublicKey, attrs tpm2.KeyProp) (public, name []byte) {
	t.Helper()
	pub := tpm2.Public{
		Type: tpm2.AlgECC, NameAlg: tpm2.AlgSHA256, Attributes: attrs,
		ECCParameters: &tpm2.ECCParams{
			Sign:    &tpm2.SigScheme{Alg: tpm2.AlgECDSA, Hash: tpm2.AlgSHA256},
			CurveID: tpm2.CurveNISTP256,
			Point:   tpm2.ECPoint{XRaw: key.X.FillBytes(make([]byte, 32)), YRaw: key.Y.FillBytes(make([]byte, 32))},
		},
	}
	public, err := pub.Encode()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(public)
	return public, append(binary.BigEndian.AppendUint16(nil, uint16(tpm2.AlgSHA256)), sum[:]...)
}

func TestAKPublic(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	public, name := akArea(t, &k.PublicKey, tpm2.FlagSignerDefault)

	got, err := AKPublic(public, name)
	if err != nil {
		t.Fatalf("genuine AK: %v", err)
	}
	if !k.PublicKey.Equal(got) {
		t.Fatal("AKPublic returned a different key")
	}
	// TPM2B_PUBLIC, as tpm2_readpublic -f tss writes it, is accepted too.
	sized := binary.BigEndian.AppendUint16(nil, uint16(len(public)))
	if _, err := AKPublic(append(sized, public...), name); err != nil {
		t.Fatalf("TPM2B_PUBLIC: %v", err)
	}

	// The name of a different AK: activation would prove that one, not this.
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, otherName := akArea(t, &other.PublicKey, tpm2.FlagSignerDefault)
	if _, err := AKPublic(public, otherName); err == nil {
		t.Fatal("a public area was accepted under another object's name")
	}
	// Trailing bytes change the name the area hashes to.
	if _, err := AKPublic(append(bytes.Clone(public), 0), name); err == nil {
		t.Fatal("trailing data was accepted")
	}
	// A key that can leave the TPM, or that signs arbitrary digests, is no AK.
	for _, attrs := range []tpm2.KeyProp{
		tpm2.FlagSignerDefault &^ tpm2.FlagFixedTPM,
		tpm2.FlagSignerDefault &^ tpm2.FlagRestricted,
		tpm2.FlagSignerDefault &^ tpm2.FlagSensitiveDataOrigin,
		tpm2.FlagSignerDefault | tpm2.FlagDecrypt,
	} {
		p, n := akArea(t, &k.PublicKey, attrs)
		if _, err := AKPublic(p, n); err == nil {
			t.Errorf("attributes 0x%08x accepted", uint32(attrs))
		}
	}
}

// FuzzAKPublic: arbitrary public areas and names never panic, and anything
// accepted really is named by akName and carries the AK attributes.
func FuzzAKPublic(f *testing.F) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	public, name := akArea(f, &k.PublicKey, tpm2.FlagSignerDefault)
	f.Add(public, name)
	f.Add(public[:10], name)
	f.Add([]byte{0x00, 0x01, 0x00, 0x0b}, []byte{0x00, 0x0b})
	f.Fuzz(func(t *testing.T, public, akName []byte) {
		key, err := AKPublic(public, akName)
		if err != nil {
			return
		}
		if key == nil {
			t.Fatal("accepted without a key")
		}
		area := public
		if len(area) >= 2 && int(binary.BigEndian.Uint16(area)) == len(area)-2 {
			area = area[2:]
		}
		pub, err := tpm2.DecodePublic(area)
		if err != nil || pub.Attributes&akAttributes != akAttributes || pub.Attributes&tpm2.FlagDecrypt != 0 {
			t.Fatalf("accepted an area that is not an AK: %v 0x%08x", err, uint32(pub.Attributes))
		}
	})
}

// FuzzMake: arbitrary AK names never panic; a challenge is built only for a
// well-formed name and verifies against its own secret.
func FuzzMake(f *testing.F) {
	ek, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(binary.BigEndian.AppendUint16(nil, algSHA256), uint8(0))
	f.Add(append(binary.BigEndian.AppendUint16(nil, algSHA256), make([]byte, 32)...), uint8(16))
	f.Add([]byte{0xff, 0xff, 1, 2, 3}, uint8(32))
	f.Fuzz(func(t *testing.T, akName []byte, secretLen uint8) {
		ch, err := Make(&ek.PublicKey, akName, int(secretLen%64))
		if err != nil {
			return
		}
		if !ch.Verify(ch.Secret) || ch.Verify(nil) {
			t.Fatal("challenge does not verify its own secret, or verifies nothing")
		}
	})
}
