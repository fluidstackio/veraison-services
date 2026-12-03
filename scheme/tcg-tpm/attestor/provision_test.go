// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These exercise the argv the provisioner would hand tpm2-tools and the default
// flag wiring. The TPM itself is never invoked; the exec is one thin runCmd per
// step. Exact flag spellings are confirmed in the lab.

func TestProvisionFlagDefaults(t *testing.T) {
	cfg := parseProvisionConfig(nil)
	assert.Equal(t, "device:/dev/tpmrm0", cfg.tpm)
	assert.Equal(t, "rsa", cfg.ekAlg)
	// Handles line up with what enroll/attest consume (--ek-ctx, --ak-ctx).
	assert.Equal(t, "0x81010001", cfg.ekHandle)
	assert.Equal(t, "0x81010002", cfg.akHandle)
	assert.Equal(t, "0x01c00002", cfg.nvIndex)
	assert.False(t, cfg.fromSvc)
	// Output paths match the files enroll/quote read (--ek-cert, --ak-name).
	assert.Equal(t, "ek.crt", cfg.outEKCert)
	assert.Equal(t, "ak.pub", cfg.outAKPub)
	assert.Equal(t, "ak.name", cfg.outAKName)
}

func TestProvisionFlagOverrides(t *testing.T) {
	cfg := parseProvisionConfig([]string{
		"--tpm", "device:/dev/tpm0",
		"--ek-ctx", "0x81018000",
		"--ak-ctx", "0x81018001",
		"--ek-nv-index", "0x01c0000a",
		"--ek-cert-from-service",
		"--out-ek-cert", "/etc/ek.pem",
	})
	assert.Equal(t, "device:/dev/tpm0", cfg.tpm)
	assert.Equal(t, "0x81018000", cfg.ekHandle)
	assert.Equal(t, "0x81018001", cfg.akHandle)
	assert.Equal(t, "0x01c0000a", cfg.nvIndex)
	assert.True(t, cfg.fromSvc)
	assert.Equal(t, "/etc/ek.pem", cfg.outEKCert)
}

func TestCreateEKArgs(t *testing.T) {
	got := createEKArgs("device:/dev/tpmrm0", "rsa", "/w/ek.ctx", "/w/ek.pub")
	assert.Equal(t, []string{
		"-T", "device:/dev/tpmrm0", "-G", "rsa", "-c", "/w/ek.ctx", "-u", "/w/ek.pub",
	}, got)
}

func TestEvictControlArgs(t *testing.T) {
	got := evictControlArgs("device:/dev/tpmrm0", "/w/ek.ctx", "0x81010001")
	assert.Equal(t, []string{"-T", "device:/dev/tpmrm0", "-c", "/w/ek.ctx", "0x81010001"}, got)
}

func TestNVReadArgs(t *testing.T) {
	got := nvReadArgs("device:/dev/tpmrm0", "0x01c00002", "/w/ek.der")
	assert.Equal(t, []string{"-T", "device:/dev/tpmrm0", "-o", "/w/ek.der", "0x01c00002"}, got)
}

func TestGetEKCertArgs(t *testing.T) {
	got := getEKCertArgs("device:/dev/tpmrm0", "/w/ek.der")
	assert.Equal(t, []string{"-T", "device:/dev/tpmrm0", "-o", "/w/ek.der"}, got)
}

func TestCreateAKArgs(t *testing.T) {
	// No policy session: tpm2_createak satisfies the EK endorsement policy itself.
	got := createAKArgs("device:/dev/tpmrm0", "0x81010001", "/w/ak.ctx", "ak.pub", "ak.name")
	assert.Equal(t, []string{
		"-T", "device:/dev/tpmrm0",
		"-C", "0x81010001",
		"-c", "/w/ak.ctx",
		"-G", "ecc", "-g", "sha256", "-s", "ecdsa",
		"-u", "ak.pub", "-f", "pem", "-n", "ak.name",
	}, got)
	// The EK handle passed as the parent (-C) is the one evict persisted it at.
	assert.Contains(t, got, "0x81010001")
	// The endorsement auth must not be smuggled in as a session (rejected by 5.x).
	assert.NotContains(t, got, "-P")
}

func TestCertPEM(t *testing.T) {
	der := selfSignedDER(t)

	// DER in, PEM CERTIFICATE out.
	out, err := certPEM(der)
	require.NoError(t, err)
	block, _ := pem.Decode(out)
	require.NotNil(t, block)
	assert.Equal(t, "CERTIFICATE", block.Type)

	// PEM passes through unchanged.
	out2, err := certPEM(out)
	require.NoError(t, err)
	assert.Equal(t, out, out2)

	_, err = certPEM([]byte("not a cert"))
	assert.Error(t, err)
}

// Regression: any PEM block was passed through as the EK certificate unchecked,
// so a key or a corrupt cert reached the collector.
func TestCertPEM_RejectsNonCertificatePEM(t *testing.T) {
	_, err := certPEM(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}}))
	assert.ErrorContains(t, err, "not CERTIFICATE")
	_, err = certPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")}))
	assert.Error(t, err)
	two := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: selfSignedDER(t)})
	_, err = certPEM(append(two, two...))
	assert.ErrorContains(t, err, "more than one")
}

// Regression: a malformed or empty credential-activation blob was concatenated
// into the tpm2_activatecredential file unchecked.
func TestCredentialFile(t *testing.T) {
	cred := []byte{0, 3, 'a', 'b', 'c'}
	sec := []byte{0, 2, 'x', 'y'}
	f, err := credentialFile(cred, sec)
	require.NoError(t, err)
	assert.Equal(t, []byte{0xBA, 0xDC, 0xC0, 0xDE, 0, 0, 0, 1, 0, 3, 'a', 'b', 'c', 0, 2, 'x', 'y'}, f)

	for _, bad := range [][2][]byte{
		{nil, sec}, {cred, nil}, {{0, 0}, sec}, {{0, 9, 1}, sec}, {cred, append(sec, 0)},
	} {
		_, err := credentialFile(bad[0], bad[1])
		assert.Error(t, err, "%x %x accepted", bad[0], bad[1])
	}
}

func selfSignedDER(t testing.TB) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-ek"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return der
}
