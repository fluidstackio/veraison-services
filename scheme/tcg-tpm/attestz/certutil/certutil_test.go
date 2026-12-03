// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package certutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestIssueLeaf_RoundTrip(t *testing.T) {
	ca, caKey, err := NewCA("lab vendor CA", time.Hour)
	require.NoError(t, err)

	iak, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	leaf, err := IssueLeaf(ca, caKey, &iak.PublicKey, Template{
		Subject: SubjectWithSerial("IAK", "JPE12345678"), Role: RoleAttestation, Validity: time.Hour,
	})
	require.NoError(t, err)

	serial, err := SerialOf(leaf)
	require.NoError(t, err)
	require.Equal(t, "JPE12345678", serial)

	pool := x509.NewCertPool()
	pool.AddCert(ca)
	require.NoError(t, VerifyChain(leaf, pool, nil, time.Now()))

	pub, err := ECDSAPublicKey(leaf)
	require.NoError(t, err)
	require.True(t, SamePublicKey(pub, &iak.PublicKey))

	back, err := ParseCertPEM(CertPEM(leaf))
	require.NoError(t, err)
	require.Equal(t, leaf.Raw, back.Raw)
}

func TestVerifyChain_RejectsOtherCA(t *testing.T) {
	ca, caKey, _ := NewCA("vendor", time.Hour)
	other, _, _ := NewCA("someone else", time.Hour)
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	leaf, err := IssueLeaf(ca, caKey, &k.PublicKey, Template{
		Subject: SubjectWithSerial("IDevID", "S1"), Role: RoleDevID, Validity: time.Hour,
	})
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(other)
	require.Error(t, VerifyChain(leaf, pool, nil, time.Now()))
}

func TestSerialOf_MissingIsAnError(t *testing.T) {
	ca, _, _ := NewCA("no serial", time.Hour)
	_, err := SerialOf(ca)
	require.Error(t, err)
}
