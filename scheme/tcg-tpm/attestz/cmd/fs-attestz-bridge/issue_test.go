// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/veraison/services/scheme/tcg-tpm/attestz/certutil"
	"github.com/veraison/services/scheme/tcg-tpm/attestz/device"
)

type issueRig struct {
	srv   *httptest.Server
	store *packageStore
	ca    *x509.Certificate
	iss   *issuer
}

func newIssueRig(t *testing.T) *issueRig {
	t.Helper()
	ca, key, err := certutil.NewCA("bridge self-vendor CA", time.Hour)
	require.NoError(t, err)
	store, err := newPackageStore(filepath.Join(t.TempDir(), "packages.json"))
	require.NoError(t, err)
	iss, err := newIssuer(store, ca, key, nil)
	require.NoError(t, err)
	srv := httptest.NewTLSServer(iss.handler())
	t.Cleanup(srv.Close)
	return &issueRig{srv: srv, store: store, ca: ca, iss: iss}
}

func keys(t *testing.T) (*ecdsa.PrivateKey, *ecdsa.PrivateKey) {
	t.Helper()
	a, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	b, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	return a, b
}

func (r *issueRig) post(t *testing.T, req issueRequest) (int, map[string]string) {
	t.Helper()
	body, _ := json.Marshal(req)
	resp, err := r.srv.Client().Post(r.srv.URL+issuePath, "application/json", bytes.NewReader(body))
	require.NoError(t, err)
	defer resp.Body.Close()
	var out map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func pubPEM(t *testing.T, k *ecdsa.PrivateKey) string {
	t.Helper()
	s, err := device.PublicKeyPEM(&k.PublicKey)
	require.NoError(t, err)
	return s
}

func TestIssue_HappyPath(t *testing.T) {
	r := newIssueRig(t)
	token, rec, err := r.store.mint("sim-leaf1", "SIM0001", "device", "amd64", "leaf1.lab", "test", time.Hour)
	require.NoError(t, err)
	require.Equal(t, pkgIssued, rec.Status)

	iak, idev := keys(t)
	code, out := r.post(t, issueRequest{Token: token, Serial: "SIM0001", IAKPubPEM: pubPEM(t, iak), IDevIDPubPEM: pubPEM(t, idev),
		ChassisManufacturer: "Lab", ChassisPartNumber: "SIM"})
	require.Equal(t, http.StatusOK, code, out["error"])

	pool := x509.NewCertPool()
	pool.AddCert(r.ca)
	iakCert, err := certutil.ParseCertPEM(out["iak_cert_pem"])
	require.NoError(t, err)
	idevCert, err := certutil.ParseCertPEM(out["idevid_cert_pem"])
	require.NoError(t, err)
	require.NoError(t, certutil.VerifyChain(iakCert, pool, nil, time.Now()))
	require.NoError(t, certutil.VerifyChain(idevCert, pool, nil, time.Now()))
	require.True(t, certutil.SamePublicKey(iakCert.PublicKey, &iak.PublicKey))
	require.True(t, certutil.SamePublicKey(idevCert.PublicKey, &idev.PublicKey))
	for _, c := range []*x509.Certificate{iakCert, idevCert} {
		s, err := certutil.SerialOf(c)
		require.NoError(t, err)
		require.Equal(t, "SIM0001", s)
	}
	require.Equal(t, []string{"leaf1.lab"}, idevCert.DNSNames, "server_name from the token record becomes the IDevID SAN")
	require.Equal(t, certutil.CertPEM(r.ca), out["vendor_ca_pem"])

	// Consumed and persisted.
	list := r.store.list()
	require.Len(t, list, 1)
	require.Equal(t, pkgConsumed, list[0].Status)
	reloaded, err := newPackageStore(r.store.path)
	require.NoError(t, err)
	require.Equal(t, pkgConsumed, reloaded.list()[0].Status)

	// Reuse is refused.
	code, out = r.post(t, issueRequest{Token: token, Serial: "SIM0001", IAKPubPEM: pubPEM(t, iak), IDevIDPubPEM: pubPEM(t, idev)})
	require.Equal(t, http.StatusConflict, code, out["error"])
}

func TestIssue_DeviceClientRoundTrip(t *testing.T) {
	r := newIssueRig(t)
	token, _, err := r.store.mint("sim-leaf1", "SIM0001", "device", "amd64", "", "test", time.Hour)
	require.NoError(t, err)
	iak, idev := keys(t)
	issued, err := device.RequestCerts(context.Background(), r.srv.URL, certutil.CertPEM(r.srv.Certificate()),
		device.IssueRequest{Token: token + "\n", Serial: "SIM0001"}, &iak.PublicKey, &idev.PublicKey)
	require.NoError(t, err)
	require.True(t, certutil.SamePublicKey(issued.IAKCert.PublicKey, &iak.PublicKey))
	require.Equal(t, r.ca.Raw, issued.VendorCA.Raw)
	require.Empty(t, issued.IDevIDCert.DNSNames)

	// Wrong pin: the client refuses to talk at all.
	_, err = device.RequestCerts(context.Background(), r.srv.URL, certutil.CertPEM(r.ca),
		device.IssueRequest{Token: token, Serial: "SIM0001"}, &iak.PublicKey, &idev.PublicKey)
	require.Error(t, err)
}

func TestIssue_Refusals(t *testing.T) {
	r := newIssueRig(t)
	iak, idev := keys(t)
	good := func(tok string) issueRequest {
		return issueRequest{Token: tok, Serial: "SIM0001", IAKPubPEM: pubPEM(t, iak), IDevIDPubPEM: pubPEM(t, idev)}
	}

	code, _ := r.post(t, good("nope"))
	require.Equal(t, http.StatusNotFound, code, "unknown token")

	token, _, err := r.store.mint("sim-leaf1", "SIM0001", "device", "amd64", "", "test", time.Hour)
	require.NoError(t, err)
	req := good(token)
	req.Serial = "OTHER"
	code, out := r.post(t, req)
	require.Equal(t, http.StatusForbidden, code, out["error"])
	// A refused request does not burn the token.
	require.Equal(t, pkgIssued, r.store.list()[0].Status)

	req = good(token)
	req.IDevIDPubPEM = req.IAKPubPEM
	code, _ = r.post(t, req)
	require.Equal(t, http.StatusBadRequest, code, "same key for both")

	req = good(token)
	req.IAKPubPEM = "garbage"
	code, _ = r.post(t, req)
	require.Equal(t, http.StatusBadRequest, code)

	// Expired.
	r.iss.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	code, _ = r.post(t, good(token))
	require.Equal(t, http.StatusGone, code)
	r.iss.now = time.Now

	// Superseded by a newer mint for the same node.
	token2, _, err := r.store.mint("sim-leaf1", "SIM0001", "device", "amd64", "", "test", time.Hour)
	require.NoError(t, err)
	code, out = r.post(t, good(token))
	require.Equal(t, http.StatusConflict, code, out["error"])
	code, _ = r.post(t, good(token2))
	require.Equal(t, http.StatusOK, code)

	// Revoked.
	token3, _, _ := r.store.mint("sim-leaf2", "SIM0002", "device", "amd64", "", "test", time.Hour)
	n, err := r.store.revoke("sim-leaf2", time.Now())
	require.NoError(t, err)
	require.Equal(t, 1, n)
	req = good(token3)
	req.Serial = "SIM0002"
	code, _ = r.post(t, req)
	require.Equal(t, http.StatusConflict, code)
}

func TestPackageStore_MintValidity(t *testing.T) {
	store, _ := newPackageStore("")
	_, _, err := store.mint("n", "s", "device", "amd64", "", "t", 8*24*time.Hour)
	require.Error(t, err, "over the 7 day cap")
	_, _, err = store.mint("n", "s", "device", "amd64", "", "t", 0)
	require.Error(t, err)
}
