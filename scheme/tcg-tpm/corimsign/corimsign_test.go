// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package corimsign_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/veraison/corim/corim"

	"github.com/veraison/services/scheme/tcg-tpm/corimsign"
	"github.com/veraison/services/scheme/tcg-tpm/verifier"
)

type ca struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func mint(t *testing.T, parent *ca, cn string, isCA bool, pub crypto.PublicKey, key crypto.Signer) *ca {
	t.Helper()
	sn, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: sn, Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true, IsCA: isCA,
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	issuer, signer := tmpl, key
	if parent != nil {
		issuer, signer = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &ca{cert: c, key: key}
}

func ecKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func anchorCoRIM(t *testing.T) []byte {
	t.Helper()
	ak := ecKey(t, elliptic.P256())
	b, err := verifier.BuildAKAnchorCoRIM("node-1", "lab/swtpm", ak.Public(), false)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// verify checks a signed CoRIM the way Veraison's VTS does for
// require-signed-corim: the x5chain leaf chains to root, and the signature
// verifies under the leaf.
func verify(t *testing.T, signed []byte, root *x509.Certificate) *corim.SignedCorim {
	t.Helper()
	sc, err := corim.UnmarshalAndValidateSignedCorimFromCBOR(signed)
	if err != nil {
		t.Fatalf("parsing signed CoRIM: %v", err)
	}
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	for _, c := range sc.IntermediateCerts {
		inter.AddCert(c)
	}
	if _, err := sc.SigningCert.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		t.Fatalf("chain: %v", err)
	}
	if err := sc.Verify(sc.SigningCert.PublicKey); err != nil {
		t.Fatalf("signature: %v", err)
	}
	return sc
}

func TestSign_VerifiesAsVeraisonDoes(t *testing.T) {
	rootKey := ecKey(t, elliptic.P256())
	root := mint(t, nil, "CoRIM CA", true, rootKey.Public(), rootKey)
	unsigned := anchorCoRIM(t)

	for name, key := range map[string]crypto.Signer{
		"P-256":   ecKey(t, elliptic.P256()),
		"P-384":   ecKey(t, elliptic.P384()),
		"Ed25519": func() crypto.Signer { _, k, _ := ed25519.GenerateKey(rand.Reader); return k }(),
	} {
		t.Run(name, func(t *testing.T) {
			leaf := mint(t, root, "Lab CoRIM Signer", false, key.Public(), key)
			s, err := corimsign.New(key, []*x509.Certificate{leaf.cert})
			if err != nil {
				t.Fatal(err)
			}
			signed, err := s.Sign(unsigned)
			if err != nil {
				t.Fatal(err)
			}
			sc := verify(t, signed, root.cert)
			payload, _ := sc.UnsignedCorim.ToCBOR()
			if !bytes.Equal(payload, unsigned) {
				t.Fatal("the signed payload is not the unsigned CoRIM")
			}
			if sc.Meta.Signer.Name != "Lab CoRIM Signer" {
				t.Fatalf("signer name %q", sc.Meta.Signer.Name)
			}
		})
	}
}

func TestSign_Intermediates(t *testing.T) {
	rootKey, interKey, leafKey := ecKey(t, elliptic.P256()), ecKey(t, elliptic.P256()), ecKey(t, elliptic.P256())
	root := mint(t, nil, "root", true, rootKey.Public(), rootKey)
	inter := mint(t, root, "intermediate", true, interKey.Public(), interKey)
	leaf := mint(t, inter, "signer", false, leafKey.Public(), leafKey)

	dir := t.TempDir()
	der, _ := x509.MarshalPKCS8PrivateKey(leafKey)
	keyPath, certPath := filepath.Join(dir, "k.pem"), filepath.Join(dir, "c.pem")
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.cert.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: inter.cert.Raw})...)
	_ = os.WriteFile(certPath, chain, 0o644)

	s, err := corimsign.LoadFiles(keyPath, certPath)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := s.Sign(anchorCoRIM(t))
	if err != nil {
		t.Fatal(err)
	}
	if sc := verify(t, signed, root.cert); len(sc.IntermediateCerts) != 1 {
		t.Fatalf("intermediates %d", len(sc.IntermediateCerts))
	}
}

func TestLoadFiles_KeyForms(t *testing.T) {
	key := ecKey(t, elliptic.P256())
	leaf := mint(t, nil, "self", true, key.Public(), key)
	dir := t.TempDir()
	certPath := filepath.Join(dir, "c.pem")
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.cert.Raw}), 0o644)
	sec1, _ := x509.MarshalECPrivateKey(key)
	sec1Path := filepath.Join(dir, "sec1.pem")
	_ = os.WriteFile(sec1Path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1}), 0o600)
	if _, err := corimsign.LoadFiles(sec1Path, certPath); err != nil {
		t.Fatalf("SEC 1 key: %v", err)
	}

	other := ecKey(t, elliptic.P256())
	otherDER, _ := x509.MarshalECPrivateKey(other)
	otherPath := filepath.Join(dir, "other.pem")
	_ = os.WriteFile(otherPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: otherDER}), 0o600)
	if _, err := corimsign.LoadFiles(otherPath, certPath); err == nil || !strings.Contains(err.Error(), "not for the signing key") {
		t.Fatalf("a certificate for another key was accepted: %v", err)
	}
	if _, err := corimsign.LoadFiles(filepath.Join(dir, "none"), certPath); err == nil {
		t.Fatal("a missing key file was accepted")
	}
	if _, err := corimsign.LoadFiles(sec1Path, sec1Path); err == nil {
		t.Fatal("a key file was accepted as the certificate")
	}
}

func TestSign_RefusesNonCoRIM(t *testing.T) {
	key := ecKey(t, elliptic.P256())
	leaf := mint(t, nil, "self", true, key.Public(), key)
	s, _ := corimsign.New(key, []*x509.Certificate{leaf.cert})
	if _, err := s.Sign([]byte("not cbor")); err == nil {
		t.Fatal("signed garbage")
	}
}

func TestContentType(t *testing.T) {
	p := "tag:fluidstack.io,2026:veraison/tcg-tpm"
	if got := corimsign.ContentType(true, p); got != `application/rim+cose; profile="tag:fluidstack.io,2026:veraison/tcg-tpm"` {
		t.Fatal(got)
	}
	if got := corimsign.ContentType(false, p); got != `application/rim+cbor; profile="tag:fluidstack.io,2026:veraison/tcg-tpm"` {
		t.Fatal(got)
	}
}
