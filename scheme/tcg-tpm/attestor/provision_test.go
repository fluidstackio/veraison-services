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

func TestSessionArgsMatchActivateCredential(t *testing.T) {
	// The AK's parent (EK) auth is the endorsement-hierarchy policy session, the
	// same construction ActivateCredential uses.
	assert.Equal(t,
		[]string{"-T", "device:/dev/tpmrm0", "--policy-session", "-S", "/w/s.ctx"},
		startAuthSessionArgs("device:/dev/tpmrm0", "/w/s.ctx"))
	assert.Equal(t,
		[]string{"-T", "device:/dev/tpmrm0", "-S", "/w/s.ctx", "-c", "e"},
		policySecretEArgs("device:/dev/tpmrm0", "/w/s.ctx"))
}

func TestCreateAKArgs(t *testing.T) {
	got := createAKArgs("device:/dev/tpmrm0", "0x81010001", "/w/ak.ctx", "ak.pub", "ak.name", "/w/s.ctx")
	assert.Equal(t, []string{
		"-T", "device:/dev/tpmrm0",
		"-C", "0x81010001",
		"-c", "/w/ak.ctx",
		"-G", "ecc", "-g", "sha256", "-s", "ecdsa",
		"-u", "ak.pub", "-f", "pem", "-n", "ak.name",
		"-P", "session:/w/s.ctx",
	}, got)
	// The EK handle passed as the parent (-C) is the one evict persisted it at.
	assert.Contains(t, got, "0x81010001")
}

func TestFlushContextArgs(t *testing.T) {
	assert.Equal(t, []string{"-T", "device:/dev/tpmrm0", "/w/s.ctx"},
		flushContextArgs("device:/dev/tpmrm0", "/w/s.ctx"))
}

func TestDERToCertPEM(t *testing.T) {
	der := selfSignedDER(t)

	// DER in, PEM CERTIFICATE out.
	out, err := derToCertPEM(der)
	require.NoError(t, err)
	block, _ := pem.Decode(out)
	require.NotNil(t, block)
	assert.Equal(t, "CERTIFICATE", block.Type)

	// Already-PEM passes through unchanged.
	out2, err := derToCertPEM(out)
	require.NoError(t, err)
	assert.Equal(t, out, out2)

	// Garbage that is neither PEM nor a valid cert is rejected.
	_, err = derToCertPEM([]byte("not a cert"))
	assert.Error(t, err)
}

func selfSignedDER(t *testing.T) []byte {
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
