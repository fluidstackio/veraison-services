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
	"net/url"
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
	// Platform is the device-reported platform / firmware class, recorded in the
	// pin. Informational.
	Platform string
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
//
// This is the lab / dev path. In the connect-back protocol the device generates
// its own key and sends a CSR; use SignClientCSR there, so the private key never
// leaves the device.
func IssueClientCert(p IssueParams) (*IssuedClient, error) {
	if p.EKPub == nil {
		return nil, fmt.Errorf("EK public key is required")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating client key: %w", err)
	}

	ekSHA, err := EKSHA256(p.EKPub)
	if err != nil {
		return nil, err
	}
	der, cert, entry, err := signClient(p.NodeID, key.Public(), "", ekSHA, akSHA256(p.AKPub), p.CACert, p.CAKey, p.Validity)
	if err != nil {
		return nil, err
	}
	entry.Platform = p.Platform

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshalling client key: %w", err)
	}

	return &IssuedClient{
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		Cert:    cert,
		Entry:   entry,
	}, nil
}

// CSRIssueParams describes signing a device-generated CSR into a per-device client
// certificate. It is the connect-back enrollment path: the device holds the key,
// so we receive only a CSR and never see the private key.
type CSRIssueParams struct {
	// NodeID is the device identity. It is authoritative and set by us; the CSR's
	// own subject and SANs are never trusted -- only its public key is taken.
	NodeID string
	// CSR is the device-generated certificate request. Its signature is verified
	// and its public key becomes the certificate's subject public key.
	CSR *x509.CertificateRequest
	// EKPub is the device's TPM endorsement public key, as proven at enrollment.
	EKPub crypto.PublicKey
	// AKPub optionally records the AK fingerprint in the pin.
	AKPub crypto.PublicKey
	// Platform is the device-reported platform / firmware class, recorded in the
	// pin. Informational.
	Platform string
	// CACert / CAKey sign the client certificate (the enrollment CA).
	CACert *x509.Certificate
	CAKey  crypto.Signer
	// Validity is the certificate lifetime; defaults to 90 days if zero. Keep it
	// short -- re-attestation re-earns trust and the credential is disposable.
	Validity time.Duration
}

// IssuedCert is a signed certificate plus its pin, with no private key: the device
// generated and kept the key, so there is nothing central to return or protect.
type IssuedCert struct {
	CertPEM []byte
	Cert    *x509.Certificate
	Entry   Entry
}

// SignClientCSR verifies a device-generated CSR and signs a per-device client
// certificate from it, bound to the device's EK and signed by the enrollment CA.
//
// The CSR's public key is used; its subject and any SANs it carries are ignored --
// we set the node-id and EK SANs ourselves, so a device cannot assert an identity
// it was not enrolled as. The private key never leaves the device.
func SignClientCSR(p CSRIssueParams) (*IssuedCert, error) {
	if p.CSR == nil {
		return nil, fmt.Errorf("CSR is required")
	}
	if err := p.CSR.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSR signature is invalid: %w", err)
	}
	if p.EKPub == nil {
		return nil, fmt.Errorf("EK public key is required")
	}

	ekSHA, err := EKSHA256(p.EKPub)
	if err != nil {
		return nil, err
	}
	der, cert, entry, err := signClient(p.NodeID, p.CSR.PublicKey, "", ekSHA, akSHA256(p.AKPub), p.CACert, p.CAKey, p.Validity)
	if err != nil {
		return nil, err
	}
	entry.Platform = p.Platform
	return &IssuedCert{
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		Cert:    cert,
		Entry:   entry,
	}, nil
}

// RenewParams renews a per-device client certificate from a fresh device CSR,
// reusing the EK binding established at enrollment. Routine renewal happens over
// the device's live mTLS channel and must not re-run credential activation, so we
// work from the EK fingerprint recorded in the pin rather than the EK public key
// (which the collector does not retain).
type RenewParams struct {
	// NodeID is the device identity, taken from its current (verified) channel cert.
	NodeID string
	// CSR is the device-generated request for the replacement credential.
	CSR *x509.CertificateRequest
	// EKSHA256 is the device's EK fingerprint from its pin; the new cert carries the
	// same EK binding, so the channel verifier keeps matching the enrolled EK.
	EKSHA256 string
	// AKSHA256 optionally carries the AK fingerprint through to the new pin.
	AKSHA256 string
	// Platform carries the device's platform / firmware class through to the new
	// pin (from the existing pin), so renewal does not drop it.
	Platform string
	// CACert / CAKey sign the client certificate (the enrollment CA).
	CACert *x509.Certificate
	CAKey  crypto.Signer
	// Validity is the certificate lifetime; defaults to 90 days if zero.
	Validity time.Duration
}

// RenewClientCSR signs a replacement per-device certificate for an already-enrolled
// device, carrying the same node-id and EK binding. It does not require the EK
// public key or credential activation: the device proved it holds the key by
// presenting the current credential on the mTLS channel this renewal arrives over.
func RenewClientCSR(p RenewParams) (*IssuedCert, error) {
	if p.CSR == nil {
		return nil, fmt.Errorf("CSR is required")
	}
	if err := p.CSR.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSR signature is invalid: %w", err)
	}
	der, cert, entry, err := signClient(p.NodeID, p.CSR.PublicKey, "", p.EKSHA256, p.AKSHA256, p.CACert, p.CAKey, p.Validity)
	if err != nil {
		return nil, err
	}
	entry.Platform = p.Platform
	return &IssuedCert{
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		Cert:    cert,
		Entry:   entry,
	}, nil
}

// HostIssueParams describes signing an SPDM host's CSR into a per-host client
// certificate: node-id and kind SANs, no EK. Used at host enrollment and renewal.
type HostIssueParams struct {
	// NodeID is the host identity, set by the collector; the CSR's own subject
	// and SANs are ignored.
	NodeID string
	CSR    *x509.CertificateRequest
	// CACert / CAKey sign the client certificate (the enrollment CA).
	CACert *x509.Certificate
	CAKey  crypto.Signer
	// Validity is the certificate lifetime; defaults to 90 days if zero.
	Validity time.Duration
}

// SignHostCSR verifies a host-generated CSR and signs a per-host client
// certificate from its public key, returning it with the host pin (kind
// KindSPDMHost, no EK).
func SignHostCSR(p HostIssueParams) (*IssuedCert, error) {
	if p.CSR == nil {
		return nil, fmt.Errorf("CSR is required")
	}
	if err := p.CSR.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSR signature is invalid: %w", err)
	}
	der, cert, entry, err := signClient(p.NodeID, p.CSR.PublicKey, KindSPDMHost, "", "", p.CACert, p.CAKey, p.Validity)
	if err != nil {
		return nil, err
	}
	return &IssuedCert{
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		Cert:    cert,
		Entry:   entry,
	}, nil
}

// akSHA256 returns the AK SPKI fingerprint, or "" if the key is nil or unusable.
func akSHA256(akPub crypto.PublicKey) string {
	if akPub == nil {
		return ""
	}
	if s, err := EKSHA256(akPub); err == nil {
		return s
	}
	return ""
}

// signClient is the shared issuance core: it builds the client-auth template bound
// to the node-id and EK fingerprint (or, for kind KindSPDMHost, the node-id and
// kind) for subjectPub, signs it with the enrollment CA, and derives the pin. It
// is keyed by the EK fingerprint (not the EK public key) so renewal, which only
// has the pinned fingerprint, shares the same path.
func signClient(nodeID string, subjectPub crypto.PublicKey, kind, ekSHA256, akSHA256 string, caCert *x509.Certificate, caKey crypto.Signer, validity time.Duration) ([]byte, *x509.Certificate, Entry, error) {
	if nodeID == "" {
		return nil, nil, Entry{}, fmt.Errorf("node id is required")
	}
	if subjectPub == nil {
		return nil, nil, Entry{}, fmt.Errorf("subject public key is required")
	}
	if caCert == nil || caKey == nil {
		return nil, nil, Entry{}, fmt.Errorf("enrollment CA cert and key are required")
	}
	switch {
	case validity == 0:
		validity = 90 * 24 * time.Hour
	case validity < 0:
		return nil, nil, Entry{}, fmt.Errorf("validity must be positive")
	}

	var sans []*url.URL
	var err error
	switch kind {
	case "":
		sans, err = ClientSANs(nodeID, ekSHA256)
	case KindSPDMHost:
		sans, err = HostSANs(nodeID)
	default:
		err = fmt.Errorf("unknown credential kind %q", kind)
	}
	if err != nil {
		return nil, nil, Entry{}, err
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, Entry{}, fmt.Errorf("generating serial: %w", err)
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: nodeID},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		URIs:                  sans,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, subjectPub, caKey)
	if err != nil {
		return nil, nil, Entry{}, fmt.Errorf("signing client certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, Entry{}, fmt.Errorf("parsing minted certificate: %w", err)
	}

	entry := Entry{
		NodeID:           nodeID,
		Kind:             kind,
		ClientCertSHA256: CertSHA256(cert),
		EKSHA256:         ekSHA256,
		AKSHA256:         akSHA256,
		NotAfter:         cert.NotAfter.UTC().Format(time.RFC3339),
		EnrolledAt:       now.UTC().Format(time.RFC3339),
	}
	return der, cert, entry, nil
}
