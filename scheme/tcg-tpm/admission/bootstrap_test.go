// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package admission

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

func testCA(t testing.TB) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bootstrap-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	return cert, key
}

func TestMintBootstrap_BoundCarriesEKAndIsCapped(t *testing.T) {
	ca, key := testCA(t)
	ek := strings.Repeat("ab", 32)
	bs, err := MintBootstrap(BootstrapParams{NodeID: "og-1", EKSHA256: ek, Validity: 48 * time.Hour, CACert: ca, CAKey: key})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := BootstrapEKSHA256(bs.Cert); got != ek {
		t.Fatalf("EK SAN: %q", got)
	}
	if n, _ := NodeIDFromCert(bs.Cert); n != "og-1" {
		t.Fatalf("node SAN: %q", n)
	}
	if len(bs.SHA256) != 64 || bs.SHA256 != CertSHA256(bs.Cert) {
		t.Fatal("fingerprint mismatch")
	}
	if _, err := MintBootstrap(BootstrapParams{NodeID: "og-1", EKSHA256: ek, Validity: 8 * 24 * time.Hour, CACert: ca, CAKey: key}); err == nil {
		t.Fatal("a bound credential longer than 7 days was minted")
	}
	// Unbound keeps the caller's validity and carries no EK SAN.
	ub, err := MintBootstrap(BootstrapParams{NodeID: "og-2", Validity: 30 * 24 * time.Hour, CACert: ca, CAKey: key})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := BootstrapEKSHA256(ub.Cert); err != nil || got != "" {
		t.Fatalf("unbound: %q %v", got, err)
	}
	if _, err := MintBootstrap(BootstrapParams{NodeID: "og-3", EKSHA256: "nothex", Validity: time.Hour, CACert: ca, CAKey: key}); err == nil {
		t.Fatal("bad EK hash accepted")
	}
}

func TestSPKISHA256(t *testing.T) {
	ca, _ := testCA(t)
	if p := SPKISHA256(ca); len(p) != 64 {
		t.Fatalf("pin %q", p)
	}
}
