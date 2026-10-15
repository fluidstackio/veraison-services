// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
)

// newBootstrapCA mints a self-signed CA to stand in for the bootstrap CA, plus a
// pool that trusts it.
func newBootstrapCA(t *testing.T) (*x509.Certificate, crypto.Signer, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fs-bootstrap-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatalf("CA cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return cert, key, pool
}

// TestMintBootstrapCert_ChainsAndCarriesNodeID is the core assertion: the minted
// cert chains to the bootstrap CA and NodeIDFromCert recovers the node-id.
func TestMintBootstrapCert_ChainsAndCarriesNodeID(t *testing.T) {
	caCert, caKey, pool := newBootstrapCA(t)

	_, _, cert, err := mintBootstrapCert(caCert, caKey, "og-cm8100-0042", time.Hour)
	if err != nil {
		t.Fatalf("mintBootstrapCert: %v", err)
	}

	if !admission.ChainsTo(cert, pool) {
		t.Fatalf("bootstrap cert does not chain to the bootstrap CA")
	}
	node, err := admission.NodeIDFromCert(cert)
	if err != nil {
		t.Fatalf("NodeIDFromCert: %v", err)
	}
	if node != "og-cm8100-0042" {
		t.Fatalf("node-id = %q, want og-cm8100-0042", node)
	}
}

// TestMintBootstrapCert_NotEKBound confirms the bootstrap cert carries no EK SAN
// and is client-auth only: it must not look like a per-device attestation cert.
func TestMintBootstrapCert_NotEKBound(t *testing.T) {
	caCert, caKey, _ := newBootstrapCA(t)

	_, _, cert, err := mintBootstrapCert(caCert, caKey, "og-cm8100-0001", time.Hour)
	if err != nil {
		t.Fatalf("mintBootstrapCert: %v", err)
	}

	if _, err := admission.EKSHA256FromCert(cert); err == nil {
		t.Fatalf("bootstrap cert must not carry an ek-sha256 SAN")
	}
	if len(cert.URIs) != 1 {
		t.Fatalf("want exactly one URI SAN (node-id), got %v", cert.URIs)
	}
	var clientAuth bool
	for _, eku := range cert.ExtKeyUsage {
		if eku == x509.ExtKeyUsageClientAuth {
			clientAuth = true
		}
	}
	if !clientAuth {
		t.Fatalf("bootstrap cert must have client-auth EKU")
	}
	if cert.IsCA {
		t.Fatalf("bootstrap cert must not be a CA")
	}
}

// TestMintBootstrapCert_Validations rejects missing inputs.
func TestMintBootstrapCert_Validations(t *testing.T) {
	caCert, caKey, _ := newBootstrapCA(t)
	if _, _, _, err := mintBootstrapCert(caCert, caKey, "", time.Hour); err == nil {
		t.Fatalf("expected an error for an empty node-id")
	}
	if _, _, _, err := mintBootstrapCert(nil, caKey, "og-1", time.Hour); err == nil {
		t.Fatalf("expected an error for a nil CA cert")
	}
}

// TestMintBootstrapCert_KeyMatchesCert makes sure the returned key pairs with the
// cert (a usable mTLS client credential).
func TestMintBootstrapCert_KeyMatchesCert(t *testing.T) {
	caCert, caKey, _ := newBootstrapCA(t)
	certPEM, keyPEM, _, err := mintBootstrapCert(caCert, caKey, "og-cm8100-0007", time.Hour)
	if err != nil {
		t.Fatalf("mintBootstrapCert: %v", err)
	}
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		t.Fatalf("empty PEM output")
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		t.Fatalf("cert and key do not form a usable pair: %v", err)
	}
}
