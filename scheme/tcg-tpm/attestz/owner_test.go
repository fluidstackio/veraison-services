// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package attestz

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/veraison/services/scheme/tcg-tpm/attestz/certutil"
)

func TestOwnerCA_ReissuesOverSameKeys(t *testing.T) {
	v := newLabVendor(t, testSerial)
	owner := newOwner(t)

	oiak, err := owner.IssueOIAK(v.iak.cert, 24*time.Hour)
	require.NoError(t, err)
	oidevid, err := owner.IssueOIDevID(v.idevid.cert, 24*time.Hour)
	require.NoError(t, err)

	require.True(t, certutil.SamePublicKey(oiak.PublicKey, &v.iakKey.PublicKey), "oIAK is over the IAK key")
	require.True(t, certutil.SamePublicKey(oidevid.PublicKey, &v.devKey.PublicKey), "oIDevID is over the IDevID key")

	for _, c := range []*x509.Certificate{oiak, oidevid} {
		s, err := certutil.SerialOf(c)
		require.NoError(t, err)
		require.Equal(t, testSerial, s, "serial binding survives re-issuance")

		require.NoError(t, certutil.VerifyChain(c, owner.Pool(), nil, time.Now()), "chains to the owner CA")
		require.Error(t, certutil.VerifyChain(c, v.ca.Pool(), nil, time.Now()), "does not chain to the vendor CA")
	}
	require.Equal(t, []string{"switch.lab"}, oidevid.DNSNames, "SAN copied")
	require.Contains(t, oidevid.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
	require.Empty(t, oiak.ExtKeyUsage, "attestation key has no EKU")
}

func TestNewOwnerCA_Checks(t *testing.T) {
	ca, key, err := certutil.NewCA("owner", time.Hour)
	require.NoError(t, err)
	_, otherKey, _ := certutil.NewCA("other", time.Hour)

	_, err = NewOwnerCA(ca, otherKey)
	require.ErrorContains(t, err, "does not match")

	v := newLabVendor(t, testSerial)
	_, err = NewOwnerCA(v.idevid.cert, key)
	require.ErrorContains(t, err, "not a CA")

	_, err = NewOwnerCA(nil, key)
	require.Error(t, err)

	o, err := NewOwnerCA(ca, key)
	require.NoError(t, err)
	_, err = o.IssueOIAK(nil, time.Hour)
	require.Error(t, err)
}

func TestLoadOwnerCA_FromFiles(t *testing.T) {
	ca, key, err := certutil.NewCA("owner", time.Hour)
	require.NoError(t, err)
	dir := t.TempDir()
	keyPEM, err := certutil.KeyPEM(key)
	require.NoError(t, err)
	require.NoError(t, writeFile(dir+"/ca.crt", certutil.CertPEM(ca)))
	require.NoError(t, writeFile(dir+"/ca.key", keyPEM))

	o, err := LoadOwnerCA(dir+"/ca.crt", dir+"/ca.key")
	require.NoError(t, err)
	require.Equal(t, ca.Raw, o.Cert.Raw)
}
