// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/veraison/services/scheme/tcg-tpm/attestz/certutil"
)

// collectorStub stands in for the collector's services listener: mTLS with an
// operator credential, POST /v1/onboard returning a bundle or a refusal.
type collectorStub struct {
	srv      *httptest.Server
	mu       sync.Mutex
	requests []onboardRequest
	refuse   int    // non-zero: answer with this status and the error below
	errMsg   string // body for a refusal
	bundle   []byte
	notAfter time.Time
	fp       string
}

func gzipBytes(t *testing.T, payload string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, err := gz.Write([]byte(payload))
	require.NoError(t, err)
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

// operatorCredential is a self-signed client cert, written to files, and the
// pool the stub trusts it from.
func operatorCredential(t *testing.T, dir string) (certPath, keyPath string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "services-operator"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	certPath = filepath.Join(dir, "operator.crt")
	keyPath = filepath.Join(dir, "operator.key")
	require.NoError(t, os.WriteFile(certPath, []byte(certutil.CertPEM(cert)), 0o644))
	keyPEM, err := certutil.KeyPEM(key)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(keyPath, []byte(keyPEM), 0o600))
	pool = x509.NewCertPool()
	pool.AddCert(cert)
	return certPath, keyPath, pool
}

func newCollectorStub(t *testing.T, clientPool *x509.CertPool) *collectorStub {
	t.Helper()
	c := &collectorStub{
		bundle:   gzipBytes(t, "og-bundle"),
		notAfter: time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second),
		fp:       hex.EncodeToString(bytes.Repeat([]byte{0xab}, 32)),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/onboard", func(w http.ResponseWriter, r *http.Request) {
		var req onboardRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		c.mu.Lock()
		c.requests = append(c.requests, req)
		refuse, msg := c.refuse, c.errMsg
		c.mu.Unlock()
		if refuse != 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(refuse)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
			return
		}
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", `attachment; filename="og-`+req.NodeID+`.tar.gz"`)
		w.Header().Set("X-Onboard-Fingerprint", c.fp)
		w.Header().Set("X-Onboard-Not-After", c.notAfter.Format(time.RFC3339))
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(c.bundle)
	})
	c.srv = httptest.NewUnstartedServer(mux)
	c.srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientPool, MinVersion: tls.VersionTLS13}
	c.srv.StartTLS()
	t.Cleanup(c.srv.Close)
	return c
}

// onboardFlags wires a packager at the stub: operator credential + the stub's
// cert as the onboard CA.
func onboardFlags(t *testing.T, p *packager, c *collectorStub, certPath, keyPath string) {
	t.Helper()
	ca := filepath.Join(t.TempDir(), "onboard-ca.crt")
	require.NoError(t, os.WriteFile(ca, []byte(certutil.CertPEM(c.srv.Certificate())), 0o644))
	p.f.onboardURL = c.srv.URL
	p.f.onboardCA = ca
	p.f.onboardClientCert = certPath
	p.f.onboardClientKey = keyPath
	p.f.onboardValidity = 36 * time.Hour
}

func TestOnboardClient_MintsBundle(t *testing.T) {
	certPath, keyPath, pool := operatorCredential(t, t.TempDir())
	c := newCollectorStub(t, pool)
	p := testPackager(t, transportAttestzNative)
	onboardFlags(t, p, c, certPath, keyPath)
	oc, err := newOnboardClient(p.f)
	require.NoError(t, err)

	ek := hex.EncodeToString(bytes.Repeat([]byte{0x11}, 32))
	b, err := oc.Mint(context.Background(), "og-cm8100-0001", ek, "opengear-cm8100", "arm64")
	require.NoError(t, err)
	require.Equal(t, c.bundle, b.Bytes)
	require.Equal(t, "og-og-cm8100-0001.tar.gz", b.Filename)
	require.Equal(t, c.fp, b.Fingerprint)
	require.NotNil(t, b.NotAfter)
	require.True(t, b.NotAfter.Equal(c.notAfter))

	require.Len(t, c.requests, 1)
	req := c.requests[0]
	require.Equal(t, onboardRequest{NodeID: "og-cm8100-0001", EKSHA256: ek, Platform: "opengear-cm8100",
		Arch: "arm64", Format: "tar", Validity: "36h0m0s"}, req)
}

func TestOnboardClient_RefusalIsNotTransient(t *testing.T) {
	certPath, keyPath, pool := operatorCredential(t, t.TempDir())
	c := newCollectorStub(t, pool)
	c.refuse, c.errMsg = http.StatusConflict, "ek_sha256 is not in the endorsed EK inventory"
	p := testPackager(t, transportAttestzNative)
	onboardFlags(t, p, c, certPath, keyPath)
	oc, err := newOnboardClient(p.f)
	require.NoError(t, err)
	_, err = oc.Mint(context.Background(), "n", hex.EncodeToString(make([]byte, 32)), "", "arm64")
	var refused *onboardRefused
	require.ErrorAs(t, err, &refused)
	require.Equal(t, http.StatusConflict, refused.Status)
	require.Contains(t, err.Error(), "endorsed EK inventory")
}

func TestOnboardClient_FlagsRequired(t *testing.T) {
	p := testPackager(t, transportAttestzNative)
	_, err := newOnboardClient(p.f)
	require.ErrorContains(t, err, "--onboard-url")
	require.ErrorContains(t, err, "--onboard-client-key")
}

func connectBackItem() workItem {
	return workItem{RequestID: "33333333-2222-3333-4444-555555555555", NodeID: "og-cm8100-0001",
		Kind: "opengear-cm8100", Transport: transportConnectBack, Serial: "OG12345", Class: "opengear-cm8100/CM8100/25.07",
		Arch: "arm64", Hash: "sha256", PCRs: []int{0, 1, 2, 3, 4, 5, 6, 7},
		EKSHA256: hex.EncodeToString(bytes.Repeat([]byte{0x22}, 32)), Platform: "opengear-cm8100",
		Site: "lab", RequestedAt: "2026-10-26T00:00:00Z"}
}

// A connect-back request is relayed to the collector and the bundle pushed
// back with the credential's expiry and fingerprint; no attestz token is minted.
func TestWorklist_ConnectBackRelaysCollectorBundle(t *testing.T) {
	certPath, keyPath, pool := operatorCredential(t, t.TempDir())
	c := newCollectorStub(t, pool)
	d := newDashStub(t, []workItem{connectBackItem()})
	p := testPackager(t, transportAttestzNative)
	onboardFlags(t, p, c, certPath, keyPath)
	p.f.once = true
	require.NoError(t, p.worklistLoop(context.Background(), d.client(t, "lab")))

	require.Len(t, d.posted, 1)
	res := d.posted[0]
	require.Equal(t, "built", res.Status)
	require.Equal(t, transportConnectBack, res.Transport)
	require.Equal(t, "arm64", res.Arch)
	require.Equal(t, "og-og-cm8100-0001.tar.gz", res.Filename)
	require.Equal(t, c.fp, res.Fingerprint)
	require.NotNil(t, res.CredentialExpiresAt)
	require.Equal(t, c.notAfter.Format(time.RFC3339), *res.CredentialExpiresAt)
	raw, err := base64.StdEncoding.DecodeString(res.PackageB64)
	require.NoError(t, err)
	require.Equal(t, c.bundle, raw)
	sum := sha256.Sum256(raw)
	require.Equal(t, hex.EncodeToString(sum[:]), res.SHA256)
	require.Empty(t, p.store.list(), "connect-back mints no attestz token")

	require.Len(t, c.requests, 1)
	require.Equal(t, connectBackItem().EKSHA256, c.requests[0].EKSHA256)
	require.Equal(t, "opengear-cm8100", c.requests[0].Platform)
	require.Equal(t, "arm64", c.requests[0].Arch)
}

func TestWorklist_ConnectBackRefusalIsFailed(t *testing.T) {
	certPath, keyPath, pool := operatorCredential(t, t.TempDir())
	c := newCollectorStub(t, pool)
	c.refuse, c.errMsg = http.StatusBadRequest, `no attestor build for arch "riscv64" on this collector`
	d := newDashStub(t, []workItem{connectBackItem()})
	p := testPackager(t, transportAttestzNative)
	onboardFlags(t, p, c, certPath, keyPath)
	p.f.once = true
	require.NoError(t, p.worklistLoop(context.Background(), d.client(t, "")))
	require.Len(t, d.posted, 1)
	require.Equal(t, "failed", d.posted[0].Status)
	require.Contains(t, d.posted[0].Error, "no attestor build")
	require.Empty(t, d.posted[0].PackageB64)
}

// The collector being down is not the device's fault: nothing is posted and
// the request stays open for the next poll. A missing EK, by contrast, is.
func TestWorklist_ConnectBackUnreachableIsRetried(t *testing.T) {
	certPath, keyPath, pool := operatorCredential(t, t.TempDir())
	c := newCollectorStub(t, pool)
	c.srv.Close() // nobody home
	noEK := connectBackItem()
	noEK.RequestID = "44444444-2222-3333-4444-555555555555"
	noEK.EKSHA256 = ""
	d := newDashStub(t, []workItem{connectBackItem(), noEK})
	p := testPackager(t, transportAttestzNative)
	onboardFlags(t, p, c, certPath, keyPath)
	p.f.once = true
	require.NoError(t, p.worklistLoop(context.Background(), d.client(t, "")))
	require.Len(t, d.posted, 1, "only the item that can never succeed is reported")
	require.Equal(t, noEK.RequestID, d.posted[0].RequestID)
	require.Equal(t, "failed", d.posted[0].Status)
	require.Contains(t, d.posted[0].Error, "ek_sha256")
}
