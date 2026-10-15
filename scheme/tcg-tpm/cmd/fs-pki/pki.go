// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"time"
)

// keypair is a minted certificate together with the key that signs or is bound
// to it, ready to be serialised to PEM.
type keypair struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

// serial draws a random 128-bit certificate serial number.
func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}

// genCA mints a self-signed CA: IsCA, CertSign/CRLSign key usage, ECDSA P-256.
// It is a lab root -- real CAs are generated offline and kept on an HSM.
func genCA(cn string, validity time.Duration) (*keypair, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating %s key: %w", cn, err)
	}
	sn, err := serial()
	if err != nil {
		return nil, fmt.Errorf("serial for %s: %w", cn, err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, fmt.Errorf("signing %s: %w", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", cn, err)
	}
	return &keypair{Cert: cert, Key: key}, nil
}

// genServerCert mints the collector's TLS server certificate, signed by ca and
// carrying the given IP/DNS SANs. Devices pin its SPKI (see spkiPin), so the
// leaf can rotate under the same pin as long as the key is reused -- but this is
// lab tooling and mints a fresh key each run.
func genServerCert(ca *keypair, cn string, ips []net.IP, dns []string, validity time.Duration) (*keypair, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating server key: %w", err)
	}
	sn, err := serial()
	if err != nil {
		return nil, fmt.Errorf("server serial: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(validity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  ips,
		DNSNames:     dns,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, key.Public(), ca.Key)
	if err != nil {
		return nil, fmt.Errorf("signing server cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parsing server cert: %w", err)
	}
	return &keypair{Cert: cert, Key: key}, nil
}

// spkiPin is the hex sha-256 over a certificate's DER SubjectPublicKeyInfo: the
// value a device pins for the collector's server identity. It matches what the
// attestor computes from the live handshake (RawSubjectPublicKeyInfo).
func spkiPin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// certPEM encodes a certificate as a PEM CERTIFICATE block.
func certPEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

// keyPEM encodes a key as a PKCS#8 PEM PRIVATE KEY block, matching the format the
// admission issuers and the collector loaders expect.
func keyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshalling key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}
