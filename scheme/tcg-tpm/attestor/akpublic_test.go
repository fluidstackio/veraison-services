// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

// akArea returns an AK's TPM public area and name, and its key.
func akArea(t *testing.T, attrs tpm2.KeyProp) (public, name []byte, key *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err = tpm2.Public{
		Type: tpm2.AlgECC, NameAlg: tpm2.AlgSHA256, Attributes: attrs,
		ECCParameters: &tpm2.ECCParams{
			Sign:    &tpm2.SigScheme{Alg: tpm2.AlgECDSA, Hash: tpm2.AlgSHA256},
			CurveID: tpm2.CurveNISTP256,
			Point:   tpm2.ECPoint{XRaw: k.X.FillBytes(make([]byte, 32)), YRaw: k.Y.FillBytes(make([]byte, 32))},
		},
	}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(public)
	return public, append(binary.BigEndian.AppendUint16(nil, uint16(tpm2.AlgSHA256)), sum[:]...), k
}

func TestAKPEM(t *testing.T) {
	public, name, key := akArea(t, tpm2.FlagSignerDefault)

	got, err := akPEM(public, name)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode([]byte(got))
	if blk == nil || blk.Type != "PUBLIC KEY" {
		t.Fatalf("not a PUBLIC KEY PEM: %q", got)
	}
	pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !key.PublicKey.Equal(pub) {
		t.Fatal("PEM is not the key in the public area")
	}

	_, otherName, _ := akArea(t, tpm2.FlagSignerDefault)
	if _, err := akPEM(public, otherName); err == nil {
		t.Fatal("a name of another AK was accepted")
	}
	unrestricted, unrestrictedName, _ := akArea(t, tpm2.FlagSignerDefault&^tpm2.FlagRestricted)
	if _, err := akPEM(unrestricted, unrestrictedName); err == nil {
		t.Fatal("an unrestricted signing key was accepted as an AK")
	}
}
