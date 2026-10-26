// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package attestz

import (
	"crypto/rand"
	"crypto/x509"
	"time"
)

// issueWithIPs re-signs leaf's template with the IP SANs of the vendor IDevID
// added, since certutil.Template does not carry IP addresses.
func issueWithIPs(ca *OwnerCA, idevid, leaf *x509.Certificate, validity time.Duration) (*x509.Certificate, error) {
	tmpl := &x509.Certificate{
		SerialNumber:          leaf.SerialNumber,
		Subject:               leaf.Subject,
		NotBefore:             leaf.NotBefore,
		NotAfter:              leaf.NotBefore.Add(validity + 5*time.Minute),
		BasicConstraintsValid: true,
		KeyUsage:              leaf.KeyUsage,
		ExtKeyUsage:           leaf.ExtKeyUsage,
		DNSNames:              leaf.DNSNames,
		URIs:                  leaf.URIs,
		IPAddresses:           idevid.IPAddresses,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, idevid.PublicKey, ca.Key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}
