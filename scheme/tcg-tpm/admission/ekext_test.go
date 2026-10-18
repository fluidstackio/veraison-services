// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package admission

import (
	"crypto/x509"
	"encoding/asn1"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAllowTPMEKCriticalExtensions(t *testing.T) {
	otherOID := asn1.ObjectIdentifier{2, 5, 29, 32} // certificate policies

	// The critical SAN is dropped so x509.Verify can proceed; any other unhandled
	// critical extension is kept, so verification still fails on a genuine surprise.
	cert := &x509.Certificate{
		UnhandledCriticalExtensions: []asn1.ObjectIdentifier{oidSubjectAltName, otherOID},
	}
	AllowTPMEKCriticalExtensions(cert)
	assert.Equal(t, []asn1.ObjectIdentifier{otherOID}, cert.UnhandledCriticalExtensions)

	// Idempotent and safe when there is nothing to drop.
	AllowTPMEKCriticalExtensions(cert)
	assert.Equal(t, []asn1.ObjectIdentifier{otherOID}, cert.UnhandledCriticalExtensions)

	// Safe on a cert with no unhandled extensions.
	clean := &x509.Certificate{}
	AllowTPMEKCriticalExtensions(clean)
	assert.Empty(t, clean.UnhandledCriticalExtensions)
}
