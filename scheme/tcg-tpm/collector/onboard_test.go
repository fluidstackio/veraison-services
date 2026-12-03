// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// withOnboarding enables the onboarding API on a device-side test env and
// starts a services listener for it. The packaging dir is the real one from
// the repo, so the bundle a test receives is what a device would.
func withOnboarding(t testing.TB, e *testEnv) (*httptest.Server, *http.Client, *onboardStore) {
	t.Helper()
	servicesCA, servicesKey := mkCA(t, "services")
	pool := x509.NewCertPool()
	pool.AddCert(servicesCA)
	e.c.servicesPool = pool

	withAttestorBuild(t, e, []byte("#!/bin/sh\necho attestor\n"))
	store, err := newOnboardStore(filepath.Join(t.TempDir(), "onboard.json"))
	if err != nil {
		t.Fatal(err)
	}
	e.c.creds = store
	serverLeaf, _ := x509.ParseCertificate(e.srv.TLS.Certificates[0].Certificate[0])
	e.c.onboard = &onboardConfig{
		caCert: e.bootstrapCA, caKey: e.bootstrapKey,
		publicURL: "https://collector.example:9443", serverPin: admission.SPKISHA256(serverLeaf),
		packagingDir: "../packaging", defaultTTL: 24 * time.Hour, maxTTL: admission.MaxBoundBootstrapValidity,
	}

	ssrv := httptest.NewUnstartedServer(e.c.servicesHandler())
	ssrv.TLS = admission.ServerTLSConfigMultiCA(e.srv.TLS.Certificates[0], pool)
	ssrv.StartTLS()
	t.Cleanup(ssrv.Close)
	svc := mkClientCert(t, servicesCA, servicesKey, "operator")
	return ssrv, e.client(svc), store
}

func postOnboard(t testing.TB, client *http.Client, url string, req onboardRequest) *http.Response {
	t.Helper()
	body, _ := json.Marshal(req)
	resp, err := client.Post(url+"/v1/onboard", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// ekOf returns the sha-256 of the EK public key inside an EK cert PEM.
func ekOf(t testing.TB, ekPEM string) string {
	t.Helper()
	cert, err := parseCertPEM(ekPEM)
	if err != nil {
		t.Fatal(err)
	}
	sha, err := admission.EKSHA256(cert.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return sha
}

func readBundle(t testing.TB, tgz []byte) map[string]struct {
	mode int64
	data []byte
} {
	t.Helper()
	out := map[string]struct {
		mode int64
		data []byte
	}{}
	gz, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		data, _ := io.ReadAll(tr)
		out[h.Name] = struct {
			mode int64
			data []byte
		}{h.Mode, data}
	}
	return out
}

func TestOnboard_IssuesBundle(t *testing.T) {
	e := setup(t)
	ssrv, client, store := withOnboarding(t, e)
	ek := strings.Repeat("1a", 32)

	resp := postOnboard(t, client, ssrv.URL, onboardRequest{NodeID: "og-new-1", EKSHA256: ek, Platform: "opengear-cm8100/25.11.2", Validity: "72h"})
	if resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("status %s: %s", resp.Status, b)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/gzip" {
		t.Fatalf("content-type %q", ct)
	}
	fp := resp.Header.Get("X-Onboard-Fingerprint")
	tgz, _ := io.ReadAll(resp.Body)
	files := readBundle(t, tgz)
	root := "og-og-new-1/"
	for name, mode := range map[string]int64{
		"fs-tpm-attestor": 0o755, "first-boot.sh": 0o755, "fs-attestor.conf": 0o600, "README.txt": 0o644,
		"bootstrap/bootstrap.crt": 0o644, "bootstrap/bootstrap.key": 0o600,
	} {
		f, ok := files[root+name]
		if !ok {
			t.Fatalf("bundle lacks %s", name)
		}
		if f.mode != mode {
			t.Fatalf("%s mode %o want %o", name, f.mode, mode)
		}
	}
	conf := string(files[root+"fs-attestor.conf"].data)
	if !strings.Contains(conf, `NODE_ID="og-new-1"`) || !strings.Contains(conf, `COLLECTOR_URL="https://collector.example:9443"`) ||
		!strings.Contains(conf, `SERVER_PIN="`+e.c.onboard.serverPin+`"`) || strings.Contains(conf, "@") {
		t.Fatalf("config not rendered:\n%s", conf)
	}
	// The credential inside is bound to the EK, lives 72h, chains to the bootstrap CA.
	block := files[root+"bootstrap/bootstrap.crt"].data
	cert, err := parseCertPEM(string(block))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := admission.BootstrapEKSHA256(cert); got != ek {
		t.Fatalf("bound EK %q", got)
	}
	if n, _ := admission.NodeIDFromCert(cert); n != "og-new-1" {
		t.Fatalf("node %q", n)
	}
	if d := time.Until(cert.NotAfter); d > 72*time.Hour+time.Minute || d < 71*time.Hour {
		t.Fatalf("validity %s", d)
	}
	if !admission.ChainsTo(cert, e.c.bootstrapPool) {
		t.Fatal("bootstrap cert does not chain to the bootstrap CA")
	}
	if admission.CertSHA256(cert) != fp {
		t.Fatal("fingerprint header does not match the cert")
	}
	rec, ok := store.get(fp)
	if !ok || rec.Status != onboardIssued || rec.IssuedBy != "operator" || rec.NodeID != "og-new-1" {
		t.Fatalf("store: %+v", rec)
	}

	// Listing shows it; a second issue for the same node supersedes the first.
	resp2 := postOnboard(t, client, ssrv.URL, onboardRequest{NodeID: "og-new-1", EKSHA256: ek, Format: "json"})
	if resp2.StatusCode != http.StatusCreated {
		t.Fatalf("json issue: %s", resp2.Status)
	}
	j := decode[onboardJSON](t, resp2)
	if j.ServerPin != e.c.onboard.serverPin || !strings.Contains(j.BootstrapKeyPEM, "PRIVATE KEY") || j.Fingerprint == fp {
		t.Fatalf("json: %+v", j)
	}
	if rec, _ := store.get(fp); rec.Status != onboardSuperseded {
		t.Fatalf("first credential should be superseded, is %s", rec.Status)
	}
	lresp, _ := client.Get(ssrv.URL + "/v1/onboard")
	var lst struct {
		Credentials []onboardRecord `json:"credentials"`
	}
	_ = json.NewDecoder(lresp.Body).Decode(&lst)
	if len(lst.Credentials) != 2 {
		t.Fatalf("list: %d", len(lst.Credentials))
	}
}

func TestOnboard_Validation(t *testing.T) {
	e := setup(t)
	ssrv, client, _ := withOnboarding(t, e)
	ek := strings.Repeat("2b", 32)
	cases := []struct {
		name string
		req  onboardRequest
		want int
	}{
		{"8 days refused", onboardRequest{NodeID: "og-x", EKSHA256: ek, Validity: "192h"}, 400},
		{"bad ek", onboardRequest{NodeID: "og-x", EKSHA256: "zz"}, 400},
		{"bad node id", onboardRequest{NodeID: "../etc", EKSHA256: ek}, 400},
		{"unknown arch", onboardRequest{NodeID: "og-x", EKSHA256: ek, Arch: "riscv64"}, 400},
		{"http collector url", onboardRequest{NodeID: "og-x", EKSHA256: ek, CollectorURL: "http://x"}, 400},
		{"bad format", onboardRequest{NodeID: "og-x", EKSHA256: ek, Format: "zip"}, 400},
		{"exactly 7 days ok", onboardRequest{NodeID: "og-x", EKSHA256: ek, Validity: "168h"}, 201},
	}
	for _, tc := range cases {
		resp := postOnboard(t, client, ssrv.URL, tc.req)
		if resp.StatusCode != tc.want {
			b, _ := io.ReadAll(resp.Body)
			t.Errorf("%s: status %d want %d: %s", tc.name, resp.StatusCode, tc.want, b)
		}
	}
	// With an EK inventory, an EK outside it cannot be issued for.
	e.c.ekAllowlist = map[string]bool{strings.Repeat("3c", 32): true}
	if resp := postOnboard(t, client, ssrv.URL, onboardRequest{NodeID: "og-x", EKSHA256: ek}); resp.StatusCode != 409 {
		t.Fatalf("EK outside inventory: %s", resp.Status)
	}
	// A non-services client is refused by the middleware.
	other := mkClientCert(t, e.enrollCA, e.enrollKey, "device")
	ssrvPool := x509.NewCertPool()
	_ = ssrvPool
	body, _ := json.Marshal(onboardRequest{NodeID: "og-x", EKSHA256: ek})
	_, err := e.client(other).Post(ssrv.URL+"/v1/onboard", "application/json", bytes.NewReader(body))
	if err == nil {
		t.Fatal("a device credential reached the onboarding API")
	}
}

// enrollEK posts enroll/ek with the given bootstrap cert and EK cert PEM.
func enrollEK(t testing.TB, e *testEnv, boot tls.Certificate, ekPEM string) (*http.Response, string, string) {
	t.Helper()
	akPEM, akName, akPublic := mkAKReq(t)
	body, _ := json.Marshal(wire.EnrollEKRequest{EKCertPEM: ekPEM, AKPubPEM: akPEM, AKNameB64: akName, AKPublicB64: akPublic})
	resp, err := e.client(boot).Post(e.srv.URL+wire.PathEnrollEK, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return resp, akPEM, akName
}

func detectionOf(t testing.TB, resp *http.Response) string {
	t.Helper()
	var body struct {
		Detection *wire.Detection `json:"detection"`
		Error     string          `json:"error"`
	}
	b, _ := io.ReadAll(resp.Body)
	_ = json.Unmarshal(b, &body)
	if body.Detection != nil {
		return string(body.Detection.Kind)
	}
	return body.Error
}

func TestEnroll_BoundBootstrapMustMatchEK(t *testing.T) {
	e := setup(t)
	withOnboarding(t, e)
	ekPEM := mkEKCert(t, e.stCA, e.stKey)
	otherEK := mkEKCert(t, e.stCA, e.stKey)

	// Bound to the wrong EK: refused with the dedicated detection.
	wrong := mkClientCertEK(t, e.bootstrapCA, e.bootstrapKey, "og-b", ekOf(t, otherEK))
	resp, _, _ := enrollEK(t, e, wrong, ekPEM)
	if resp.StatusCode != http.StatusForbidden || detectionOf(t, resp) != string(admission.DetectBootstrapEKMismatch) {
		t.Fatalf("wrong EK: %s %s", resp.Status, detectionOf(t, resp))
	}
	// Bound to the right EK: challenge issued.
	right := mkClientCertEK(t, e.bootstrapCA, e.bootstrapKey, "og-b", ekOf(t, ekPEM))
	resp, _, _ = enrollEK(t, e, right, ekPEM)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("right EK: %s %s", resp.Status, detectionOf(t, resp))
	}
	// Unbound still works by default, and is refused when bound is required.
	legacy := mkClientCert(t, e.bootstrapCA, e.bootstrapKey, "og-legacy")
	if resp, _, _ := enrollEK(t, e, legacy, ekPEM); resp.StatusCode != http.StatusOK {
		t.Fatalf("legacy unbound: %s", resp.Status)
	}
	e.c.requireBoundBootstrap = true
	resp, _, _ = enrollEK(t, e, legacy, ekPEM)
	if resp.StatusCode != http.StatusForbidden || detectionOf(t, resp) != string(admission.DetectBootstrapUnbound) {
		t.Fatalf("require-bound: %s %s", resp.Status, detectionOf(t, resp))
	}
}

// Foundry records a TPM as ek_cert_hash, the SHA-256 over the EK certificate
// DER. That value must work wherever an EK fingerprint is accepted.
func TestEnroll_FoundryEKCertHashNamesTheEK(t *testing.T) {
	e := setup(t)
	withOnboarding(t, e)
	ekPEM := mkEKCert(t, e.stCA, e.stKey)
	blk, _ := pem.Decode([]byte(ekPEM))
	sum := sha256.Sum256(blk.Bytes)
	certHash := hex.EncodeToString(sum[:])

	bound := mkClientCertEK(t, e.bootstrapCA, e.bootstrapKey, "og-f", certHash)
	if resp, _, _ := enrollEK(t, e, bound, ekPEM); resp.StatusCode != http.StatusOK {
		t.Fatalf("bound by certificate hash: %s %s", resp.Status, detectionOf(t, resp))
	}

	e.c.ekAllowlist = map[string]bool{certHash: true}
	if resp, _, _ := enrollEK(t, e, bound, ekPEM); resp.StatusCode != http.StatusOK {
		t.Fatalf("inventory by certificate hash: %s %s", resp.Status, detectionOf(t, resp))
	}
	e.c.ekAllowlist = map[string]bool{strings.Repeat("3c", 32): true}
	resp, _, _ := enrollEK(t, e, bound, ekPEM)
	if resp.StatusCode != http.StatusForbidden || detectionOf(t, resp) != string(admission.DetectEKNotEndorsed) {
		t.Fatalf("EK outside inventory: %s %s", resp.Status, detectionOf(t, resp))
	}
}

func TestEnroll_BoundBootstrapIsSingleUse(t *testing.T) {
	e := setup(t)
	ssrv, client, store := withOnboarding(t, e)
	ekPEM := mkEKCert(t, e.stCA, e.stKey)
	ek := ekOf(t, ekPEM)

	// Issue through the API and use the credential it returns.
	resp := postOnboard(t, client, ssrv.URL, onboardRequest{NodeID: "og-once", EKSHA256: ek, Format: "json"})
	j := decode[onboardJSON](t, resp)
	boot, err := tls.X509KeyPair([]byte(j.BootstrapCertPEM), []byte(j.BootstrapKeyPEM))
	if err != nil {
		t.Fatal(err)
	}

	// Full enrolment: ek -> activate, recovering the secret from the pending
	// challenge (what the TPM would do).
	r1, _, _ := enrollEK(t, e, boot, ekPEM)
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("enroll/ek: %s %s", r1.Status, detectionOf(t, r1))
	}
	ch := decode[wire.EnrollEKResponse](t, r1)
	pe, _ := e.c.pending.load(ch.EnrollID)
	secret := pe.challenge.Secret
	actBody, _ := json.Marshal(wire.EnrollActivateRequest{
		EnrollID: ch.EnrollID, RecoveredSecretB64: base64.StdEncoding.EncodeToString(secret), CSRPEM: mkCSR(t),
	})
	r2, err := e.client(boot).Post(e.srv.URL+wire.PathEnrollActivate, "application/json", bytes.NewReader(actBody))
	if err != nil {
		t.Fatal(err)
	}
	if r2.StatusCode != http.StatusOK {
		t.Fatalf("activate: %s %s", r2.Status, detectionOf(t, r2))
	}
	rec, _ := store.get(j.Fingerprint)
	if rec.Status != onboardConsumed || rec.ConsumedAt == nil || rec.ConsumedBy == "" {
		t.Fatalf("not consumed: %+v", rec)
	}

	// The same credential cannot open a second enrolment.
	r3, _, _ := enrollEK(t, e, boot, ekPEM)
	if r3.StatusCode != http.StatusForbidden || detectionOf(t, r3) != string(admission.DetectBootstrapReused) {
		t.Fatalf("reuse: %s %s", r3.Status, detectionOf(t, r3))
	}

	// A revoked credential is refused before use.
	resp = postOnboard(t, client, ssrv.URL, onboardRequest{NodeID: "og-rev", EKSHA256: ek, Format: "json"})
	j2 := decode[onboardJSON](t, resp)
	req, _ := http.NewRequest(http.MethodDelete, ssrv.URL+"/v1/onboard/"+j2.Fingerprint, nil)
	dresp, err := client.Do(req)
	if err != nil || dresp.StatusCode != http.StatusOK {
		t.Fatalf("revoke: %v %v", err, dresp)
	}
	boot2, _ := tls.X509KeyPair([]byte(j2.BootstrapCertPEM), []byte(j2.BootstrapKeyPEM))
	r4, _, _ := enrollEK(t, e, boot2, ekPEM)
	if r4.StatusCode != http.StatusForbidden || detectionOf(t, r4) != string(admission.DetectBootstrapReused) {
		t.Fatalf("revoked: %s %s", r4.Status, detectionOf(t, r4))
	}

	// Single use survives a restart: reload the store from disk.
	reloaded, err := newOnboardStore(store.path)
	if err != nil {
		t.Fatal(err)
	}
	if rec, _ := reloaded.get(j.Fingerprint); rec.Status != onboardConsumed {
		t.Fatalf("persisted status %s", rec.Status)
	}
}
