// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package attestz

import (
	"crypto"
	"crypto/x509"

	"github.com/veraison/services/scheme/tcg-tpm/attestz/certutil"
)

// x509Cert pairs a cert with its key (nil when the key lives "in the TPM").
type x509Cert struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func (c *x509Cert) PEM() string          { return certutil.CertPEM(c.cert) }
func (c *x509Cert) Pool() *x509.CertPool { p := x509.NewCertPool(); p.AddCert(c.cert); return p }
