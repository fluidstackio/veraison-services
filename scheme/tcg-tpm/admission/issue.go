// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package admission

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"time"
)

// IssueParams describes a per-device client certificate to mint at enrollment.
type IssueParams struct {
	// NodeID is the device identity; it becomes the CN and the node-id SAN, and
	// must match the node_id the attestation evidence carries.
	NodeID string
	// EKPub is the device's TPM endorsement public key. Its fingerprint is bound
	// into the certificate and recorded in the pin.
	EKPub crypto.PublicKey
	// AKPub optionally records the AK fingerprint in the pin for cross-reference.
	AKPub crypto.PublicKey
	// CACert / CAKey sign the client certificate (the enrollment CA).
	CACert *x509.Certificate
	CAKey  crypto.Signer
	// Validity is the certificate lifetime; it should be short, because
	// re-attestation re-earns trust. Defaults to 90 days if zero.
	Validity time.Duration
}

// IssuedClient is a minted credential plus the pin the public side must record.
type IssuedClient struct {
	CertPEM []byte
	KeyPEM  []byte
	Cert    *x509.Certificate
	Entry   Entry
}

// IssueClientCert mints a per-device client certificate bound to the device's EK,
// signed by the enrollment CA, and returns the credential together with the pin
// entry for the registry.
//
// The private key is generated here and returned once; it belongs on the device
// and must never be held centrally -- the public side keeps only the cert and EK
// fingerprints. The certificate is client-auth only and carries the node-id and
// EK SANs the channel verifier checks.
func IssueClientCert(p IssueParams) (*IssuedClient, error) {
	if p.NodeID == "" {
		return nil, fmt.Errorf("node id is required")
	}
	if p.EKPub == nil {
		return nil, fmt.Errorf("EK public key is required")
	}
	if p.CACert == nil || p.CAKey == nil {
		return nil, fmt.Errorf("enrollment CA cert and key are required")
	}
	validity := p.Validity
	if validity == 0 {
		validity = 90 * 24 * time.Hour
	}

	ekSHA, err := EKSHA256(p.EKPub)
	if err != nil {
		return nil, err
	}
	sans, err := ClientSANs(p.NodeID, ekSHA)
	if err != nil {
		return nil, err
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating client key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generating serial: %w", err)
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: p.NodeID},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		URIs:                  sans,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.CACert, key.Public(), p.CAKey)
	if err != nil {
		return nil, fmt.Errorf("signing client certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parsing minted certificate: %w", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshalling client key: %w", err)
	}

	entry := Entry{
		NodeID:           p.NodeID,
		ClientCertSHA256: CertSHA256(cert),
		EKSHA256:         ekSHA,
		NotAfter:         cert.NotAfter.UTC().Format(time.RFC3339),
		EnrolledAt:       now.UTC().Format(time.RFC3339),
	}
	if p.AKPub != nil {
		if akSHA, err := EKSHA256(p.AKPub); err == nil {
			entry.AKSHA256 = akSHA
		}
	}

	return &IssuedClient{
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		Cert:    cert,
		Entry:   entry,
	}, nil
}
