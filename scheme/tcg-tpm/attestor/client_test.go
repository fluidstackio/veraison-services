// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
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
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/bundle"
	"github.com/veraison/services/scheme/tcg-tpm/enrolllog"
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// fakeAgent stands in for the TPM so the HTTP flow is testable without hardware.
type fakeAgent struct {
	gotCred, gotSecret []byte
	gotNonce           []byte
	recovered          []byte
}

func (f *fakeAgent) EKCertPEM() (string, error) { return "EK-CERT-PEM", nil }

func (f *fakeAgent) AK() (string, []byte, []byte, error) {
	return "AK-PUB-PEM", []byte{0x00, 0x0b, 1, 2, 3}, []byte("AK-PUBLIC-AREA"), nil
}

func (f *fakeAgent) ActivateCredential(cred, secret []byte) ([]byte, error) {
	f.gotCred, f.gotSecret = cred, secret
	return f.recovered, nil
}

var testNonce = []byte("nonce-bytes-0123")

func (f *fakeAgent) Quote(nonce []byte) ([]byte, error) {
	f.gotNonce = nonce
	b := &bundle.Bundle{
		SchemaVersion: bundle.SchemaVersion, NodeID: "og",
		Quote: []byte{1}, Signature: []byte{2}, PCRs: []bundle.PCR{{Index: 0, Value: []byte{3}}},
	}
	return b.Encode()
}

// issue signs a CSR the way the collector does, with a throwaway CA.
func issue(t testing.TB, csrPEM string) string {
	t.Helper()
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		t.Fatal("no CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	nodeURI, _ := url.Parse("urn:fluidstack:tpm:node-id:og-1")
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "og-1"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		URIs: []*url.URL{nodeURI},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, csr.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func writeJSON(t *testing.T, w http.ResponseWriter, v any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func TestEnrollFlow(t *testing.T) {
	ag := &fakeAgent{recovered: []byte("the-secret")}
	var gotActivate wire.EnrollActivateRequest
	var gotPlatform, gotAKPublic, issued string

	mux := http.NewServeMux()
	mux.HandleFunc(wire.PathEnrollEK, func(w http.ResponseWriter, r *http.Request) {
		var req wire.EnrollEKRequest
		_ = json.Unmarshal(mustReadAll(r.Body), &req)
		gotPlatform = req.Platform
		gotAKPublic = req.AKPublicB64
		writeJSON(t, w, wire.EnrollEKResponse{
			EnrollID:      "e1",
			CredBlobB64:   base64.StdEncoding.EncodeToString([]byte("CRED")),
			SecretBlobB64: base64.StdEncoding.EncodeToString([]byte("SEC")),
		})
	})
	mux.HandleFunc(wire.PathEnrollActivate, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &gotActivate)
		issued = issue(t, gotActivate.CSRPEM)
		writeJSON(t, w, wire.CertResponse{ClientCertPEM: issued})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	keyPEM, certPEM, offer, err := enrollFlow(ag, ts.Client(), ts.URL, "opengear-cm8100/25.11.2", enrolllog.New(enrolllog.RoleClient, "test"))
	if err != nil {
		t.Fatal(err)
	}
	if string(certPEM) != issued {
		t.Fatalf("cert = %q", certPEM)
	}
	if block, _ := pem.Decode(keyPEM); block == nil || block.Type != "PRIVATE KEY" {
		t.Fatalf("key is not a PRIVATE KEY PEM")
	}

	// The agent activated the exact blobs the server sent.
	if string(ag.gotCred) != "CRED" || string(ag.gotSecret) != "SEC" {
		t.Fatalf("activate got cred=%q secret=%q", ag.gotCred, ag.gotSecret)
	}
	// The recovered secret and a CSR reached the activate endpoint.
	rec, _ := base64.StdEncoding.DecodeString(gotActivate.RecoveredSecretB64)
	if string(rec) != "the-secret" {
		t.Fatalf("recovered secret relayed as %q", rec)
	}
	if gotActivate.EnrollID != "e1" || gotActivate.CSRPEM == "" {
		t.Fatalf("activate request incomplete: %+v", gotActivate)
	}
	if want := base64.StdEncoding.EncodeToString([]byte("AK-PUBLIC-AREA")); gotAKPublic != want {
		t.Fatalf("AK public area not sent to enroll/ek: %q", gotAKPublic)
	}
	if gotPlatform != "opengear-cm8100/25.11.2" {
		t.Fatalf("platform not sent to enroll/ek: %q", gotPlatform)
	}
	// The device described its own binary, and no offer came back from this server.
	if gotActivate.Attestor == nil || gotActivate.Attestor.Version != Version || gotActivate.Attestor.Arch == "" {
		t.Fatalf("attestor self-info not sent: %+v", gotActivate.Attestor)
	}
	if offer != nil {
		t.Fatalf("unexpected offer %+v", offer)
	}
}

func TestAttestFlow(t *testing.T) {
	ag := &fakeAgent{}
	var gotEvidenceCT string
	var gotAttestID string

	mux := http.NewServeMux()
	mux.HandleFunc(wire.PathAttestChallenge, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(t, w, wire.ChallengeResponse{
			AttestID: "a1",
			NonceB64: base64.StdEncoding.EncodeToString(testNonce),
		})
	})
	mux.HandleFunc(wire.PathAttestEvidence, func(w http.ResponseWriter, r *http.Request) {
		gotEvidenceCT = r.Header.Get("Content-Type")
		gotAttestID = r.URL.Query().Get(wire.QueryAttestID)
		if _, err := bundle.DecodeBundle(mustReadAll(r.Body)); err != nil {
			t.Errorf("server could not decode bundle: %v", err)
		}
		writeJSON(t, w, wire.EvidenceResponse{EAR: json.RawMessage(`"demo-ear"`)})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	ear, err := attestFlow(ag, ts.Client(), ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	if string(ear) != `"demo-ear"` {
		t.Fatalf("ear = %q", ear)
	}
	if string(ag.gotNonce) != string(testNonce) {
		t.Fatalf("quote nonce = %q", ag.gotNonce)
	}
	if gotAttestID != "a1" {
		t.Fatalf("attest_id = %q", gotAttestID)
	}
	if gotEvidenceCT != bundle.EvidenceMediaType {
		t.Fatalf("evidence content-type = %q", gotEvidenceCT)
	}
}

func TestRenewFlow(t *testing.T) {
	var issued string
	mux := http.NewServeMux()
	mux.HandleFunc(wire.PathAttestRenew, func(w http.ResponseWriter, r *http.Request) {
		var req wire.RenewRequest
		_ = json.Unmarshal(mustReadAll(r.Body), &req)
		if req.CSRPEM == "" {
			t.Error("renew request carried no CSR")
		}
		issued = issue(t, req.CSRPEM)
		writeJSON(t, w, wire.CertResponse{ClientCertPEM: issued})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	keyPEM, certPEM, err := renewFlow(ts.Client(), ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	if string(certPEM) != issued {
		t.Fatalf("cert = %q", certPEM)
	}
	if block, _ := pem.Decode(keyPEM); block == nil || block.Type != "PRIVATE KEY" {
		t.Fatalf("renew key is not a PRIVATE KEY PEM")
	}
}

func TestFlow_SurfacesDetection(t *testing.T) {
	ag := &fakeAgent{recovered: []byte("x")}
	mux := http.NewServeMux()
	mux.HandleFunc(wire.PathEnrollEK, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		writeJSON(t, w, wire.ErrorResponse{Detection: &wire.Detection{
			Kind: "ek-chain-invalid", Detail: "nope",
		}})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	_, _, _, err := enrollFlow(ag, ts.Client(), ts.URL, "", enrolllog.New(enrolllog.RoleClient, "test"))
	if err == nil {
		t.Fatal("expected an error")
	}
	if got := err.Error(); !strings.Contains(got, "ek-chain-invalid") {
		t.Fatalf("error does not surface the detection: %q", got)
	}
}

func mustReadAll(r io.Reader) []byte {
	b, _ := io.ReadAll(r)
	return b
}

// Regression: a certificate that was not for the device's new key (or not a
// certificate at all) was written over the working credential.
func TestRenewFlow_RejectsWrongCert(t *testing.T) {
	_, otherCSR, err := genKeyCSR()
	if err != nil {
		t.Fatal(err)
	}
	for name, cert := range map[string]string{"other key": issue(t, otherCSR), "garbage": "NOT-A-CERT"} {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, wire.CertResponse{ClientCertPEM: cert})
		}))
		if _, _, err := renewFlow(ts.Client(), ts.URL); err == nil {
			t.Errorf("%s: accepted", name)
		}
		ts.Close()
	}
}

// Regression: an attestor offer with a sha256 under 12 chars panicked enroll
// after the collector had already issued the credential.
func TestEnrollFlow_ShortOfferDigestDoesNotPanic(t *testing.T) {
	ag := &fakeAgent{recovered: []byte("s")}
	mux := http.NewServeMux()
	mux.HandleFunc(wire.PathEnrollEK, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(t, w, wire.EnrollEKResponse{EnrollID: "e1", CredBlobB64: "AA==", SecretBlobB64: "AA=="})
	})
	mux.HandleFunc(wire.PathEnrollActivate, func(w http.ResponseWriter, r *http.Request) {
		var req wire.EnrollActivateRequest
		_ = json.Unmarshal(mustReadAll(r.Body), &req)
		writeJSON(t, w, wire.CertResponse{ClientCertPEM: issue(t, req.CSRPEM), Attestor: &wire.AttestorOffer{SHA256: "ab", Required: true}})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	if _, _, _, err := enrollFlow(ag, ts.Client(), ts.URL, "", enrolllog.New(enrolllog.RoleClient, "test")); err != nil {
		t.Fatal(err)
	}
}

// Regression: attest_id was pasted into the query string unescaped, and an
// empty attest_id or a nonce of the wrong size was quoted.
func TestAttestFlow_ChallengeHandling(t *testing.T) {
	var gotID string
	ch := wire.ChallengeResponse{AttestID: "a1&x=y#z", NonceB64: base64.StdEncoding.EncodeToString(testNonce)}
	mux := http.NewServeMux()
	mux.HandleFunc(wire.PathAttestChallenge, func(w http.ResponseWriter, r *http.Request) { writeJSON(t, w, ch) })
	mux.HandleFunc(wire.PathAttestEvidence, func(w http.ResponseWriter, r *http.Request) {
		gotID = r.URL.Query().Get(wire.QueryAttestID)
		writeJSON(t, w, wire.EvidenceResponse{EAR: json.RawMessage(`"ok"`)})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	if _, err := attestFlow(&fakeAgent{}, ts.Client(), ts.URL); err != nil || gotID != ch.AttestID {
		t.Fatalf("attest_id relayed as %q (%v)", gotID, err)
	}
	ch.AttestID = ""
	if _, err := attestFlow(&fakeAgent{}, ts.Client(), ts.URL); err == nil {
		t.Fatal("empty attest_id accepted")
	}
	ch.AttestID, ch.NonceB64 = "a1", ""
	ag := &fakeAgent{}
	if _, err := attestFlow(ag, ts.Client(), ts.URL); err == nil || ag.gotNonce != nil {
		t.Fatalf("empty nonce quoted: %v", err)
	}
}

// Regression: a response over the cap was silently truncated and its read
// error ignored.
func TestDo_RejectsOversizeResponse(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`"` + strings.Repeat("a", maxResponseBytes) + `"`))
	}))
	defer ts.Close()
	var s string
	if err := getJSON(ts.Client(), ts.URL, &s); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversize response: %v", err)
	}
}

// writeTestCred writes a self-signed client credential and returns its paths.
func writeTestCred(t *testing.T) (certPath, keyPath string) {
	t.Helper()
	keyPEM, csr, err := genKeyCSR()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath = filepath.Join(dir, "c.crt"), filepath.Join(dir, "c.key")
	if err := writeCredential(keyPath, keyPEM, certPath, []byte(issue(t, csr))); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func spkiPin(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// Regression: with both --server-pin and --server-ca set, InsecureSkipVerify
// turned the CA check off and only the pin was enforced. The client also
// followed redirects and accepted TLS 1.2.
func TestDialer(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	ts.StartTLS()
	defer ts.Close()
	certPath, keyPath := writeTestCred(t)
	dir := t.TempDir()
	goodCA := filepath.Join(dir, "good.pem")
	_ = os.WriteFile(goodCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0o600)
	otherCA := filepath.Join(dir, "other.pem")
	_ = os.WriteFile(otherCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: selfSignedDER(t)}), 0o600)
	pin := spkiPin(ts.Certificate())
	wrongPin := strings.Repeat("00", 32)

	for _, c := range []struct {
		name, ca, pin string
		ok            bool
	}{
		{"pin", "", pin, true},
		{"second of two pins", "", wrongPin + "," + strings.ToUpper(pin), true},
		{"wrong pin", "", wrongPin, false},
		{"ca", goodCA, "", true},
		{"wrong ca", otherCA, "", false},
		{"pin and ca", goodCA, pin, true},
		{"pin right, ca wrong", otherCA, pin, false},
		{"ca right, pin wrong", goodCA, wrongPin, false},
	} {
		httpc, err := dialer(certPath, keyPath, c.ca, c.pin)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		err = getJSON(httpc, ts.URL, nil)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok=%v", c.name, err, c.ok)
		}
	}

	httpc, _ := dialer(certPath, keyPath, "", pin)
	if err := getJSON(httpc, ts.URL+"/redirect", nil); err == nil || !strings.Contains(err.Error(), "302") {
		t.Errorf("redirect followed: %v", err)
	}
	if _, err := dialer(certPath, keyPath, "", ""); err == nil {
		t.Error("dialer with no pin and no CA accepted")
	}
	if _, err := dialer(certPath, keyPath, "", "abc"); err == nil {
		t.Error("short pin accepted")
	}

	old := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	old.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	old.StartTLS()
	defer old.Close()
	httpc, _ = dialer(certPath, keyPath, "", spkiPin(old.Certificate()))
	if err := getJSON(httpc, old.URL, nil); err == nil {
		t.Error("TLS 1.2 collector accepted")
	}
}

// Regression: an http:// collector was dialled in the clear, with no mTLS and no
// pin, and could deliver an attestor build.
func TestClientFlagsRequireHTTPS(t *testing.T) {
	for _, u := range []string{"http://collector:9443", "collector:9443", "https://", "https://u:p@collector", "ftp://x"} {
		c := &clientFlags{collector: u, serverPin: strings.Repeat("ab", 32)}
		if err := c.check(); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
	c := &clientFlags{collector: "https://collector:9443/", serverPin: "x"}
	if err := c.check(); err != nil || c.collector != "https://collector:9443" {
		t.Fatalf("%v %q", err, c.collector)
	}
	if _, err := uploadTarget("http://logs", "https://c"); err == nil {
		t.Error("http log upload URL accepted")
	}
	if got, _ := uploadTarget("", "https://c"); got != "https://c"+wire.PathEnrollLog {
		t.Errorf("default upload target %q", got)
	}
}

// Regression: os.WriteFile kept an existing key file's mode (e.g. 0644) and
// wrote in place, so a crash mid-write lost the credential.
func TestWriteCredential(t *testing.T) {
	dir := t.TempDir()
	key, cert := filepath.Join(dir, "client.key"), filepath.Join(dir, "client.crt")
	_ = os.WriteFile(key, []byte("old"), 0o644)
	if err := writeCredential(key, []byte("new-key"), cert, []byte("new-cert")); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(key)
	got, _ := os.ReadFile(key)
	if st.Mode().Perm() != 0o600 || string(got) != "new-key" {
		t.Fatalf("key mode %o content %q", st.Mode().Perm(), got)
	}
	if st, _ := os.Stat(cert); st.Mode().Perm() != 0o644 {
		t.Fatalf("cert mode %o", st.Mode().Perm())
	}
	// A failed write leaves the old pair and no temp files.
	if err := writeCredential(key, []byte("k2"), filepath.Join(dir, "missing", "c"), []byte("c2")); err == nil {
		t.Fatal("write into a missing dir succeeded")
	}
	if got, _ := os.ReadFile(key); string(got) != "new-key" {
		t.Fatalf("key replaced despite failure: %q", got)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 2 {
		t.Fatalf("leftover files: %v", ents)
	}
}
