// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package certutil holds the small X.509 helpers the attestz bridge, the
// switch-side reference server and their tests share: minting a CA, issuing a
// leaf over an existing public key (the TPM-resident IAK / IDevID never leave
// the device, so every cert we issue is over a key we did not generate), and
// reading the control-card serial a cert is bound to.
//
// Serial binding follows the attestz convention: the device serial is the
// Subject serialNumber attribute (OID 2.5.4.5) of the IAK and IDevID certs,
// and an owner-issued oIAK / oIDevID copies the Subject of the vendor cert it
// replaces so the binding survives re-issuance.
package certutil

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"time"
)

// Role selects the key usage profile of an issued leaf.
type Role int

const (
	// RoleAttestation is an IAK / oIAK: a signing-only key that signs TPM
	// quotes. Not usable for TLS.
	RoleAttestation Role = iota
	// RoleDevID is an IDevID / oIDevID: the device's TLS identity (client and
	// server auth, since the switch serves gRPC and may also dial out).
	RoleDevID
)

// Template is what IssueLeaf needs beyond the CA and the subject key.
type Template struct {
	Subject  pkix.Name
	Role     Role
	Validity time.Duration
	// DNSNames / IPAddresses / URIs are copied into the SAN, if set.
	DNSNames []string
	URIs     []string
}

// NewCA mints a self-signed ECDSA P-384 CA. Lab use: stands in for a switch
// vendor's device CA, or is the switch-owner CA that signs oIAK / oIDevID.
func NewCA(commonName string, validity time.Duration) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generating CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(validity),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("self-signing CA: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

// IssueLeaf signs a leaf certificate over pub with the given CA. The subject
// key is never generated here: for an IAK or IDevID it lives in the device's
// TPM and only its public half is presented.
func IssueLeaf(ca *x509.Certificate, caKey crypto.Signer, pub crypto.PublicKey, t Template) (*x509.Certificate, error) {
	if ca == nil || caKey == nil || pub == nil {
		return nil, errors.New("certutil: CA cert, CA key and subject public key are all required")
	}
	if t.Validity <= 0 {
		return nil, errors.New("certutil: validity must be positive")
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               t.Subject,
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(t.Validity),
		BasicConstraintsValid: true,
		DNSNames:              t.DNSNames,
	}
	for _, u := range t.URIs {
		parsed, err := parseURI(u)
		if err != nil {
			return nil, err
		}
		tmpl.URIs = append(tmpl.URIs, parsed)
	}
	switch t.Role {
	case RoleAttestation:
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	case RoleDevID:
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
	default:
		return nil, fmt.Errorf("certutil: unknown role %d", t.Role)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, pub, caKey)
	if err != nil {
		return nil, fmt.Errorf("signing leaf: %w", err)
	}
	return x509.ParseCertificate(der)
}

// SubjectWithSerial builds the Subject attestz expects on an IAK / IDevID:
// CN = <commonName>, serialNumber = <control-card serial>.
func SubjectWithSerial(commonName, serial string) pkix.Name {
	return pkix.Name{CommonName: commonName, SerialNumber: serial}
}

// SerialOf returns the control-card serial bound into a cert's Subject.
func SerialOf(c *x509.Certificate) (string, error) {
	if c == nil {
		return "", errors.New("certutil: nil certificate")
	}
	if c.Subject.SerialNumber == "" {
		return "", fmt.Errorf("certutil: certificate %q carries no Subject serialNumber", c.Subject.CommonName)
	}
	return c.Subject.SerialNumber, nil
}

// VerifyChain checks leaf against roots (and optional intermediates) at time
// `at`, with no extended-key-usage constraint: an IAK is a signing-only key
// with no EKU, and Go's default of ServerAuth would wrongly reject it.
func VerifyChain(leaf *x509.Certificate, roots *x509.CertPool, intermediates []*x509.Certificate, at time.Time) error {
	if leaf == nil {
		return errors.New("certutil: nil leaf")
	}
	if roots == nil {
		return errors.New("certutil: no trust roots to verify against")
	}
	opts := x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: at,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	if len(intermediates) > 0 {
		opts.Intermediates = x509.NewCertPool()
		for _, c := range intermediates {
			opts.Intermediates.AddCert(c)
		}
	}
	if _, err := leaf.Verify(opts); err != nil {
		return fmt.Errorf("certutil: %q does not chain to the trusted roots: %w", leaf.Subject.CommonName, err)
	}
	return nil
}

// ECDSAPublicKey returns the cert's key as ECDSA, which is what a TPM 2.0
// quote signed by an IAK under the attestz profile (ECC P-384) must carry.
func ECDSAPublicKey(c *x509.Certificate) (*ecdsa.PublicKey, error) {
	if c == nil {
		return nil, errors.New("certutil: nil certificate")
	}
	pub, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("certutil: %q public key is %T, not ECDSA", c.Subject.CommonName, c.PublicKey)
	}
	return pub, nil
}

// SamePublicKey reports whether two public keys are identical, by comparing
// their PKIX encodings. Used to check an owner-issued cert is over the very key
// the device presented.
func SamePublicKey(a, b crypto.PublicKey) bool {
	da, errA := x509.MarshalPKIXPublicKey(a)
	db, errB := x509.MarshalPKIXPublicKey(b)
	return errA == nil && errB == nil && string(da) == string(db)
}

// --- PEM ----------------------------------------------------------------

// CertPEM encodes a certificate as PEM.
func CertPEM(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

// ParseCertPEM decodes the first CERTIFICATE block in s.
func ParseCertPEM(s string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(s))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("certutil: no CERTIFICATE PEM block")
	}
	return x509.ParseCertificate(block.Bytes)
}

// ParseCertsPEM decodes every CERTIFICATE block in s (a bundle).
func ParseCertsPEM(s []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := s
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("certutil: bundle contained no certificates")
	}
	return out, nil
}

// LoadPool reads a PEM bundle into a CertPool.
func LoadPool(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("%s contained no certificates", path)
	}
	return pool, nil
}

// LoadCert reads one PEM certificate from a file.
func LoadCert(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	return ParseCertPEM(string(data))
}

// LoadSigner reads a PEM private key (PKCS#8, EC or PKCS#1).
func LoadSigner(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s: no PEM block", path)
	}
	switch block.Type {
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		s, ok := k.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("%s: key does not sign", path)
		}
		return s, nil
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("%s: unsupported PEM type %q", path, block.Type)
	}
}

// KeyPEM encodes a private key as PKCS#8 PEM.
func KeyPEM(k crypto.Signer) (string, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generating certificate serial: %w", err)
	}
	return n, nil
}
