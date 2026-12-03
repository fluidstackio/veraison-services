// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
)

// These run provision end to end against packaging/testdata/faketpm.sh, which
// stands in for each tpm2-tools command and keeps the TPM's persistent handles
// in a directory.

type fakeTPM struct {
	dir    string // FAKETPM_DIR
	bin    string // directory holding the fake tools
	ekDER  []byte
	ekID   admission.EKIdentity
	outDir string
}

var fakeTPMTools = []string{
	"tpm2_getcap", "tpm2_readpublic", "tpm2_createek", "tpm2_evictcontrol", "tpm2_nvread",
	"tpm2_getekcertificate", "tpm2_createak", "tpm2_flushcontext",
}

func newFakeTPM(t *testing.T) *fakeTPM {
	t.Helper()
	script, err := filepath.Abs("../packaging/testdata/faketpm.sh")
	require.NoError(t, err)
	body, err := os.ReadFile(script)
	require.NoError(t, err)
	f := &fakeTPM{dir: t.TempDir(), bin: t.TempDir(), outDir: t.TempDir()}
	for _, name := range fakeTPMTools {
		require.NoError(t, os.WriteFile(filepath.Join(f.bin, name), body, 0o755))
	}
	t.Setenv("FAKETPM_DIR", f.dir)

	ekKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	f.ekDER = certFor(t, &ekKey.PublicKey)
	cert, err := x509.ParseCertificate(f.ekDER)
	require.NoError(t, err)
	f.ekID, err = admission.NewEKIdentity(cert)
	require.NoError(t, err)
	f.write(t, "ekcert.der", f.ekDER)
	f.write(t, "ek.pem", pubPEM(t, &ekKey.PublicKey))

	public, name, akKey := akArea(t, tpm2.FlagSignerDefault)
	f.write(t, "ak.pem", pubPEM(t, &akKey.PublicKey))
	f.write(t, "ak.name", name)
	f.write(t, "ak.tss", public)

	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	f.write(t, "other.pem", pubPEM(t, &other.PublicKey))
	// An unrestricted key: readpublic succeeds but it is no AK.
	uPublic, uName, _ := akArea(t, tpm2.FlagSign|tpm2.FlagFixedTPM|tpm2.FlagFixedParent|tpm2.FlagSensitiveDataOrigin|tpm2.FlagUserWithAuth)
	f.write(t, "other.tss", uPublic)
	f.write(t, "other.name", uName)
	return f
}

func (f *fakeTPM) write(t *testing.T, name string, data []byte) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(f.dir, name)), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(f.dir, name), data, 0o644))
}

// persist puts an object of kind at handle, as a previous owner of the TPM would have.
func (f *fakeTPM) persist(t *testing.T, handle, kind string) {
	f.write(t, filepath.Join("persist", handle), []byte(kind+"\n"))
}

func (f *fakeTPM) log(t *testing.T) string {
	b, err := os.ReadFile(filepath.Join(f.dir, "log"))
	if os.IsNotExist(err) {
		return ""
	}
	require.NoError(t, err)
	return string(b)
}

func (f *fakeTPM) config(extra ...string) provisionConfig {
	args := []string{
		"--out-ek-cert", filepath.Join(f.outDir, "ek.crt"),
		"--out-ak-pub", filepath.Join(f.outDir, "ak.pub"),
		"--out-ak-name", filepath.Join(f.outDir, "ak.name"),
	}
	for _, tool := range fakeTPMTools {
		flagName := strings.TrimPrefix(tool, "tpm2_") + "-cmd"
		args = append(args, "--"+flagName, filepath.Join(f.bin, tool))
	}
	return parseProvisionConfig(append(args, extra...))
}

func certFor(t *testing.T, pub any) []byte {
	t.Helper()
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "ek"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, signer)
	require.NoError(t, err)
	return der
}

func pubPEM(t *testing.T, pub any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// bootstrapFor mints an onboarding credential bound to ek and writes its cert.
func bootstrapFor(t *testing.T, ek string) string {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bootstrap-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	bs, err := admission.MintBootstrap(admission.BootstrapParams{
		NodeID: "node-1", EKSHA256: ek, Validity: time.Hour, CACert: ca, CAKey: caKey,
	})
	require.NoError(t, err)
	p := filepath.Join(t.TempDir(), "bootstrap.crt")
	require.NoError(t, os.WriteFile(p, bs.CertPEM, 0o644))
	return p
}

func TestProvision_FreshTPM(t *testing.T) {
	f := newFakeTPM(t)
	require.NoError(t, provision(f.config()))

	log := f.log(t)
	assert.Contains(t, log, "tpm2_createek")
	assert.Contains(t, log, "tpm2_createak")
	assert.Equal(t, 2, strings.Count(log, "tpm2_evictcontrol"))
	ek, err := os.ReadFile(filepath.Join(f.outDir, "ek.crt"))
	require.NoError(t, err)
	got, err := ekSHA256(ek)
	require.NoError(t, err)
	assert.Equal(t, f.ekID.SPKI, got)
	assert.FileExists(t, filepath.Join(f.outDir, "ak.pub"))
	assert.FileExists(t, filepath.Join(f.outDir, "ak.name"))
}

// A TPM whose EK and AK are already persisted (a re-run, or Linux nodes where
// the EK sits at 0x81010001 before we arrive) is reused, not an error.
func TestProvision_ReusesPersistedEKAndAK(t *testing.T) {
	f := newFakeTPM(t)
	require.NoError(t, provision(f.config()))
	require.NoError(t, os.Remove(filepath.Join(f.outDir, "ak.pub")))
	require.NoError(t, os.Remove(filepath.Join(f.dir, "log")))

	require.NoError(t, provision(f.config()))
	log := f.log(t)
	assert.NotContains(t, log, "tpm2_createek")
	assert.NotContains(t, log, "tpm2_createak")
	assert.NotContains(t, log, "tpm2_evictcontrol")
	akPub, err := os.ReadFile(filepath.Join(f.outDir, "ak.pub"))
	require.NoError(t, err)
	want, err := os.ReadFile(filepath.Join(f.dir, "ak.pem"))
	require.NoError(t, err)
	assert.Equal(t, string(want), string(akPub), "the reused AK's PEM is written where createak would put it")
}

func TestProvision_ReusesEKOnlyAndCreatesAK(t *testing.T) {
	f := newFakeTPM(t)
	f.persist(t, "0x81010001", "ek")
	require.NoError(t, provision(f.config()))
	log := f.log(t)
	assert.NotContains(t, log, "tpm2_createek")
	assert.Contains(t, log, "tpm2_createak")
}

func TestProvision_RefusesForeignKeyAtEKHandle(t *testing.T) {
	f := newFakeTPM(t)
	f.persist(t, "0x81010001", "other")
	err := provision(f.config())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is not this TPM's EK")
	assert.Contains(t, err.Error(), "tpm2_evictcontrol -C o -c 0x81010001")
	assert.NotContains(t, f.log(t), "tpm2_createak")
}

func TestProvision_RefusesNonAKAtAKHandle(t *testing.T) {
	f := newFakeTPM(t)
	f.persist(t, "0x81010002", "other")
	err := provision(f.config())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not hold a usable AK")
}

// The created EK must be the certificate's key: an NV certificate for another
// template would otherwise only fail at the collector.
func TestProvision_RefusesCertificateForAnotherEK(t *testing.T) {
	f := newFakeTPM(t)
	f.write(t, "ek.pem", f.mustRead(t, "other.pem"))
	err := provision(f.config())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is not the key in the EK certificate")
}

func (f *fakeTPM) mustRead(t *testing.T, name string) []byte {
	b, err := os.ReadFile(filepath.Join(f.dir, name))
	require.NoError(t, err)
	return b
}

func TestProvision_BootstrapBindingMatches(t *testing.T) {
	for name, ek := range map[string]func(*fakeTPM) string{
		"cert hash (foundry ek_cert_hash)": func(f *fakeTPM) string { return f.ekID.Cert },
		"public key hash":                  func(f *fakeTPM) string { return f.ekID.SPKI },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeTPM(t)
			require.NoError(t, provision(f.config("--bootstrap-cert", bootstrapFor(t, ek(f)))))
		})
	}
}

// A bundle for another node stops before any persistent handle is written.
func TestProvision_BootstrapBindingMismatchChangesNothing(t *testing.T) {
	f := newFakeTPM(t)
	err := provision(f.config("--bootstrap-cert", bootstrapFor(t, strings.Repeat("ab", 32))))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "EK mismatch")
	assert.Contains(t, err.Error(), f.ekID.Cert)
	assert.Contains(t, err.Error(), "credential was not used")
	log := f.log(t)
	assert.NotContains(t, log, "tpm2_evictcontrol")
	assert.NotContains(t, log, "tpm2_createek")
	assert.NoFileExists(t, filepath.Join(f.outDir, "ek.crt"))
}

// Some vendors size the EK certificate NV index larger than the certificate
// and pad it; the padding is cut off rather than failing x509 parsing.
func TestProvision_PaddedNVCertificate(t *testing.T) {
	f := newFakeTPM(t)
	f.write(t, "ekcert.der", append(append([]byte{}, f.ekDER...), make([]byte, 300)...))
	require.NoError(t, provision(f.config()))
}

func TestTrimDER(t *testing.T) {
	der := selfSignedDER(t)
	assert.Equal(t, der, trimDER(append(append([]byte{}, der...), 0xff, 0xff)))
	assert.Equal(t, der, trimDER(der))
	for _, b := range [][]byte{nil, {0x30}, {0x31, 0}, {0x30, 0x85, 1, 2, 3, 4, 5}, {0x30, 0x82, 0xff, 0xff, 0}} {
		assert.Equal(t, b, trimDER(b))
	}
}

func TestParsePersistentHandles(t *testing.T) {
	got := parsePersistentHandles("- 0x81000001\n- 0x81010001\n  - 0X8101000A\nnot: 0x81010002\n")
	assert.True(t, got[0x81000001])
	assert.True(t, got[0x81010001])
	assert.True(t, got[0x8101000a])
	assert.False(t, got[0x81010002])
	assert.Equal(t, uint64(0x81010001), handleValue("0x81010001"))
	assert.Equal(t, uint64(0), handleValue("ek.ctx"))
	assert.Equal(t, uint64(0), handleValue("0x01c00002"))
}
