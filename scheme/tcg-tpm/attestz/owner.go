// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package attestz

import (
	"crypto"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/attestz/certutil"
)

// OwnerCA is the switch-owner CA: it re-issues the vendor's IAK and IDevID as
// oIAK and oIDevID over the same TPM-resident keys, so after enrollment the
// trust root for a switch is ours, not the vendor's.
type OwnerCA struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

// LoadOwnerCA reads the CA cert and key from PEM files.
func LoadOwnerCA(certPath, keyPath string) (*OwnerCA, error) {
	cert, err := certutil.LoadCert(certPath)
	if err != nil {
		return nil, fmt.Errorf("owner CA cert: %w", err)
	}
	key, err := certutil.LoadSigner(keyPath)
	if err != nil {
		return nil, fmt.Errorf("owner CA key: %w", err)
	}
	return NewOwnerCA(cert, key)
}

// NewOwnerCA checks that the key belongs to the cert and that the cert is a CA.
func NewOwnerCA(cert *x509.Certificate, key crypto.Signer) (*OwnerCA, error) {
	if cert == nil || key == nil {
		return nil, fmt.Errorf("owner CA needs both a certificate and a key")
	}
	if !cert.IsCA {
		return nil, fmt.Errorf("owner CA certificate %q is not a CA", cert.Subject.CommonName)
	}
	if !certutil.SamePublicKey(cert.PublicKey, key.Public()) {
		return nil, fmt.Errorf("owner CA key does not match certificate %q", cert.Subject.CommonName)
	}
	return &OwnerCA{Cert: cert, Key: key}, nil
}

// IssueOIAK issues an owner IAK cert over the vendor IAK's public key, copying
// its Subject so the serialNumber binding survives.
func (ca *OwnerCA) IssueOIAK(iak *x509.Certificate, validity time.Duration) (*x509.Certificate, error) {
	if iak == nil {
		return nil, fmt.Errorf("no IAK certificate to re-issue")
	}
	return certutil.IssueLeaf(ca.Cert, ca.Key, iak.PublicKey, certutil.Template{
		Subject:  iak.Subject,
		Role:     certutil.RoleAttestation,
		Validity: validity,
	})
}

// IssueOIDevID issues an owner IDevID over the vendor IDevID's public key,
// copying Subject and SAN so the switch keeps its TLS identity.
func (ca *OwnerCA) IssueOIDevID(idevid *x509.Certificate, validity time.Duration) (*x509.Certificate, error) {
	if idevid == nil {
		return nil, fmt.Errorf("no IDevID certificate to re-issue")
	}
	t := certutil.Template{
		Subject:  idevid.Subject,
		Role:     certutil.RoleDevID,
		Validity: validity,
		DNSNames: idevid.DNSNames,
	}
	for _, u := range idevid.URIs {
		t.URIs = append(t.URIs, u.String())
	}
	leaf, err := certutil.IssueLeaf(ca.Cert, ca.Key, idevid.PublicKey, t)
	if err != nil {
		return nil, err
	}
	if len(idevid.IPAddresses) == 0 {
		return leaf, nil
	}
	// certutil.Template has no IP SAN field; re-issue with IPs copied in.
	return issueWithIPs(ca, idevid, leaf, validity)
}

// Pool is a CertPool holding only the owner CA, for trusting oIDevID.
func (ca *OwnerCA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.Cert)
	return p
}
