// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/bundle"
	"github.com/veraison/services/scheme/tcg-tpm/credactivation"
	"github.com/veraison/services/scheme/tcg-tpm/enrolllog"
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// serveAs runs h for a request arriving with leaf as the TLS client cert.
func serveAs(h http.HandlerFunc, leaf *x509.Certificate, method, target string, body []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, bytes.NewReader(body))
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
	w := httptest.NewRecorder()
	h(w, r)
	return w
}

// checkErrorBody asserts a non-2xx answer is a well-formed ErrorResponse.
func checkErrorBody(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code/100 == 2 {
		return
	}
	var er wire.ErrorResponse
	if err := json.Unmarshal(w.Body.Bytes(), &er); err != nil || er.Error == "" {
		t.Fatalf("status %d with body %q", w.Code, w.Body.Bytes())
	}
}

func leafOf(t testing.TB, c tls.Certificate) *x509.Certificate {
	t.Helper()
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

// FuzzWireRequests decodes arbitrary bodies as each JSON request the device
// and services APIs take. Whatever decodes survives a marshal/decode round trip.
func FuzzWireRequests(f *testing.F) {
	f.Add(uint8(0), []byte(`{"ek_cert_pem":"x","ak_pub_pem":"y","ak_name_b64":"AAs=","platform":"p"}`))
	f.Add(uint8(1), []byte(`{"enroll_id":"a","recovered_secret_b64":"","csr_pem":"","attestor":{"version":"v","arch":"arm64"}}`))
	f.Add(uint8(2), []byte(`{"csr_pem":"x","attestor":null}`))
	f.Add(uint8(3), []byte(`{"sealed":{"transcript":{}}}`))
	f.Add(uint8(4), []byte(`{"node_id":"og-1","ek_sha256":"00","validity":"24h"}`))
	f.Add(uint8(0), []byte(`{} {}`))
	f.Add(uint8(5), []byte(`{"csr_pem":"x","agent":"fsattest/0.1.0"}`))
	f.Add(uint8(6), []byte(`{"csr_pem":"x"}`))
	f.Fuzz(func(t *testing.T, which uint8, body []byte) {
		mk := []func() any{
			func() any { return &wire.EnrollEKRequest{} },
			func() any { return &wire.EnrollActivateRequest{} },
			func() any { return &wire.RenewRequest{} },
			func() any { return &wire.EnrollLogUpload{} },
			func() any { return &onboardRequest{} },
			func() any { return &wire.EnrollHostRequest{} },
			func() any { return &wire.SPDMRenewRequest{} },
		}[int(which)%7]
		v := mk()
		if decodeJSON(bytes.NewReader(body), v) != nil {
			return
		}
		again, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := decodeJSON(bytes.NewReader(again), mk()); err != nil {
			t.Fatalf("round trip of %s: %v", again, err)
		}
	})
}

// FuzzParsePEM: the PEM parsers never panic on arbitrary text.
func FuzzParsePEM(f *testing.F) {
	e := setup(f)
	f.Add(mkEKCert(f, e.stCA, e.stKey))
	f.Add(mkCSR(f))
	pub, _ := mkAK(f)
	f.Add(pub)
	f.Add("-----BEGIN CERTIFICATE-----\n\n-----END CERTIFICATE-----\n")
	f.Fuzz(func(t *testing.T, s string) {
		if c, err := parseCertPEM(s); err == nil && c == nil {
			t.Fatal("nil certificate without error")
		}
		if c, err := parseCSRPEM(s); err == nil && c == nil {
			t.Fatal("nil CSR without error")
		}
		if k, err := parsePubPEM(s); err == nil && k == nil {
			t.Fatal("nil key without error")
		}
	})
}

// FuzzEnrollEK drives POST /v1/enroll/ek with arbitrary bodies. A challenge is
// issued only for a request whose EK chains to the ST CA.
func FuzzEnrollEK(f *testing.F) {
	e := setup(f)
	leaf := leafOf(f, mkClientCert(f, e.bootstrapCA, e.bootstrapKey, "og-fz"))
	ekPEM := mkEKCert(f, e.stCA, e.stKey)
	akPEM, akName := mkAK(f)
	good, _ := json.Marshal(wire.EnrollEKRequest{EKCertPEM: ekPEM, AKPubPEM: akPEM, AKNameB64: akName, Platform: "opengear-cm8100/25.11.2"}) // refused: no public area
	f.Add(good)
	pemAK, nameAK, publicAK := mkAKArea(f, tpm2.FlagSignerDefault)
	withArea, _ := json.Marshal(wire.EnrollEKRequest{EKCertPEM: ekPEM, AKPubPEM: pemAK, AKNameB64: nameAK, AKPublicB64: publicAK})
	f.Add(withArea)
	f.Add([]byte(`{"ek_cert_pem":"","ak_pub_pem":"","ak_name_b64":"!"}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		e.c.pending.mu.Lock()
		e.c.pending.m = nil
		e.c.pending.mu.Unlock()
		w := serveAs(func(w http.ResponseWriter, r *http.Request) { e.c.handleEnrollEK(w, r, leaf) }, leaf, http.MethodPost, wire.PathEnrollEK, body)
		checkErrorBody(t, w)
		if w.Code != http.StatusOK {
			return
		}
		var req wire.EnrollEKRequest
		if decodeJSON(bytes.NewReader(body), &req) != nil {
			t.Fatal("challenge issued for a body that does not decode")
		}
		if req.AKPublicB64 == "" {
			t.Fatal("challenge issued without the AK public area the collector requires")
		}
		ek, err := parseCertPEM(req.EKCertPEM)
		if err != nil {
			t.Fatal("challenge issued without an EK certificate")
		}
		admission.AllowTPMEKCriticalExtensions(ek)
		if _, err := ek.Verify(x509.VerifyOptions{Roots: e.c.stCAPool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
			t.Fatalf("challenge issued for an EK that does not chain: %v", err)
		}
		resp := decode[wire.EnrollEKResponse](t, w.Result())
		if _, ok := e.c.pending.load(resp.EnrollID); !ok {
			t.Fatal("challenge issued but not held")
		}
	})
}

// FuzzEnrollActivate drives POST /v1/enroll/activate against one open
// challenge. A certificate is issued only for that challenge's secret.
func FuzzEnrollActivate(f *testing.F) {
	e := setup(f)
	boot := mkClientCert(f, e.bootstrapCA, e.bootstrapKey, "og-fz")
	leaf := leafOf(f, boot)
	secret := bytes.Repeat([]byte{7}, 32)
	good, _ := json.Marshal(wire.EnrollActivateRequest{EnrollID: "fz", RecoveredSecretB64: base64.StdEncoding.EncodeToString(secret), CSRPEM: mkCSR(f)})
	f.Add(good)
	f.Add([]byte(`{"enroll_id":"fz","recovered_secret_b64":"BwcH","csr_pem":""}`))
	f.Add([]byte(`{"enroll_id":"other"}`))
	ekPub := leaf.PublicKey
	f.Fuzz(func(t *testing.T, body []byte) {
		err := e.c.pending.put("fz", &pendingEnroll{
			nodeID: "og-fz", ekPub: ekPub, akPub: ekPub,
			challenge: &credactivation.Challenge{Secret: secret},
			bindFP:    admission.CertSHA256(leaf), log: enrolllog.New(enrolllog.RoleServer, serverAgent),
		}, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		w := serveAs(func(w http.ResponseWriter, r *http.Request) { e.c.handleEnrollActivate(w, r, leaf) }, leaf, http.MethodPost, wire.PathEnrollActivate, body)
		checkErrorBody(t, w)
		if w.Code != http.StatusOK {
			return
		}
		var req wire.EnrollActivateRequest
		_ = decodeJSON(bytes.NewReader(body), &req)
		got, _ := base64.StdEncoding.DecodeString(req.RecoveredSecretB64)
		if req.EnrollID != "fz" || !bytes.Equal(got, secret) {
			t.Fatalf("certificate issued for %q without the secret", req.EnrollID)
		}
		resp := decode[wire.CertResponse](t, w.Result())
		cert, err := parseCertPEM(resp.ClientCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := admission.NodeIDFromCert(cert); n != "og-fz" {
			t.Fatalf("issued for node %q", n)
		}
	})
}

// FuzzAttestEvidence drives POST /v1/attest/evidence with arbitrary CBOR. Only
// a bundle for the channel's own node reaches the verifier.
func FuzzAttestEvidence(f *testing.F) {
	e := setup(f)
	dev := e.enrollPinnedDevice(f, "og-fz")
	leaf := leafOf(f, dev)
	sessionURL, _, err := e.c.veraison.openSession()
	if err != nil {
		f.Fatal(err)
	}
	b := &bundle.Bundle{SchemaVersion: bundle.SchemaVersion, NodeID: "og-fz", Quote: []byte("q"), Signature: []byte("s"),
		PCRs: []bundle.PCR{{Index: 0, Value: make([]byte, 32)}}}
	data, _ := b.Encode()
	f.Add(data)
	b.NodeID = "og-other"
	data, _ = b.Encode()
	f.Add(data)
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, body []byte) {
		if err := e.c.attests.put("fz", &pendingAttest{sessionURL: sessionURL, bindFP: admission.CertSHA256(leaf)}, time.Minute); err != nil {
			t.Fatal(err)
		}
		w := serveAs(func(w http.ResponseWriter, r *http.Request) { e.c.handleAttestEvidence(w, r, leaf) }, leaf,
			http.MethodPost, wire.PathAttestEvidence+"?"+wire.QueryAttestID+"=fz", body)
		checkErrorBody(t, w)
		if w.Code != http.StatusOK {
			return
		}
		got, err := bundle.DecodeBundle(body)
		if err != nil || got.NodeID != "og-fz" {
			t.Fatalf("relayed a bundle for %v: %v", got, err)
		}
	})
}

// FuzzAttestRenew drives POST /v1/attest/renew. A renewed certificate keeps the
// node and EK binding of the pin, whatever the CSR asks for.
func FuzzAttestRenew(f *testing.F) {
	e := setup(f)
	leaf := leafOf(f, e.enrollPinnedDevice(f, "og-fz"))
	pin, _ := e.c.reg.ByNodeID("og-fz")
	good, _ := json.Marshal(wire.RenewRequest{CSRPEM: mkCSR(f)})
	f.Add(good)
	f.Add([]byte(`{"csr_pem":"-----BEGIN CERTIFICATE REQUEST-----\nAA==\n-----END CERTIFICATE REQUEST-----\n"}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		w := serveAs(func(w http.ResponseWriter, r *http.Request) { e.c.handleAttestRenew(w, r, leaf) }, leaf, http.MethodPost, wire.PathAttestRenew, body)
		checkErrorBody(t, w)
		if w.Code != http.StatusOK {
			return
		}
		resp := decode[wire.CertResponse](t, w.Result())
		cert, err := parseCertPEM(resp.ClientCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		n, _ := admission.NodeIDFromCert(cert)
		ek, _ := admission.EKSHA256FromCert(cert)
		if n != "og-fz" || ek != pin.EKSHA256 {
			t.Fatalf("renewed as %q / %q", n, ek)
		}
	})
}

// FuzzEnrollLog drives POST /v1/enroll/log. Only a transcript signed by the
// node's pinned credential is stored.
func FuzzEnrollLog(f *testing.F) {
	e := setup(f)
	e.c.logDir = f.TempDir()
	sealed, _ := sealedFor(f, e, "og-fz")
	sj, _ := json.Marshal(sealed)
	good, _ := json.Marshal(wire.EnrollLogUpload{SealedJSON: sj})
	f.Add(good)
	f.Add([]byte(`{"sealed":{"transcript":{},"signer_cert":"x"}}`))
	leaf := leafOf(f, mkClientCert(f, e.bootstrapCA, e.bootstrapKey, "og-fz"))
	pin, _ := e.c.reg.ByNodeID("og-fz")
	f.Fuzz(func(t *testing.T, body []byte) {
		w := serveAs(func(w http.ResponseWriter, r *http.Request) { e.c.handleEnrollLog(w, r, leaf) }, leaf, http.MethodPost, wire.PathEnrollLog, body)
		checkErrorBody(t, w)
		if w.Code != http.StatusOK {
			return
		}
		var up wire.EnrollLogUpload
		var s enrolllog.Sealed
		_ = decodeJSON(bytes.NewReader(body), &up)
		_ = json.Unmarshal(up.SealedJSON, &s)
		signer, err := parseCertPEM(s.SignerCert)
		if err != nil || admission.CertSHA256(signer) != pin.ClientCertSHA256 {
			t.Fatal("stored a transcript not signed by the pinned credential")
		}
	})
}

// FuzzOnboard drives POST /v1/onboard. A bundle is issued only for a valid
// request, and every path in it stays under its own og-<node>/ root.
func FuzzOnboard(f *testing.F) {
	e := setup(f)
	withOnboarding(f, e)
	e.c.creds, _ = newOnboardStore("")
	svc := leafOf(f, mkClientCert(f, e.bootstrapCA, e.bootstrapKey, "operator"))
	ek := strings.Repeat("1a", 32)
	for _, req := range []onboardRequest{
		{NodeID: "og-1", EKSHA256: ek},
		{NodeID: "og-1", EKSHA256: ek, Format: "json", Platform: "p/1", CollectorURL: "https://c.example:1/x"},
		{NodeID: "../x", EKSHA256: ek},
	} {
		b, _ := json.Marshal(req)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		w := serveAs(func(w http.ResponseWriter, r *http.Request) { e.c.handleOnboard(w, r, svc) }, svc, http.MethodPost, "/v1/onboard", body)
		checkErrorBody(t, w)
		if w.Code != http.StatusCreated {
			return
		}
		var req onboardRequest
		_ = decodeJSON(bytes.NewReader(body), &req)
		if !nodeIDRe.MatchString(req.NodeID) || (req.Platform != "" && !platformRe.MatchString(req.Platform)) ||
			(req.CollectorURL != "" && !collectorURLRe.MatchString(req.CollectorURL)) {
			t.Fatalf("issued for %+v", req)
		}
		if w.Header().Get("Content-Type") != "application/gzip" {
			return
		}
		gz, err := gzip.NewReader(w.Body)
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
			if !strings.HasPrefix(h.Name, "og-"+req.NodeID+"/") || strings.Contains(h.Name, "..") || filepath.IsAbs(h.Name) {
				t.Fatalf("bundle path %q", h.Name)
			}
		}
	})
}

// FuzzOnboardStore loads arbitrary store files and runs the credential life
// cycle over what loads. Every loaded record is one single use can be enforced
// on, and nothing panics.
func FuzzOnboardStore(f *testing.F) {
	fp := strings.Repeat("a", 64)
	f.Add([]byte(`{"credentials":{"`+fp+`":{"fingerprint":"`+fp+`","node_id":"og-1","status":"issued"}}}`), fp)
	f.Add([]byte(`{"credentials":{"`+fp+`":null}}`), fp)
	f.Add([]byte(`{"credentials":{"ab":{"fingerprint":"ab","status":"consumed"}}}`), "ab")
	f.Fuzz(func(t *testing.T, data []byte, fp string) {
		recs, err := parseOnboardStore(data)
		if err != nil {
			return
		}
		for k, r := range recs {
			if r == nil || !admission.IsSHA256Hex(k) || r.Fingerprint != k {
				t.Fatalf("loaded %q: %+v", k, r)
			}
		}
		s := &onboardStore{recs: recs, inflight: map[string]bool{}}
		_ = s.issue(&onboardRecord{Fingerprint: strings.Repeat("c", 64), NodeID: "og-1"})
		if s.claim(fp) == nil {
			if s.claim(fp) == nil {
				t.Fatal("claimed twice")
			}
			if err := s.consume(fp, "og-1", "", "", time.Now()); err != nil {
				t.Fatal(err)
			}
			s.release(fp)
			if s.usable(fp) == nil {
				t.Fatal("usable after consume")
			}
		}
		_, _ = s.revoke(fp, time.Now())
		_ = s.list()
	})
}

// FuzzEndorsementStore loads arbitrary endorsement files without panicking;
// the device list is sorted.
func FuzzEndorsementStore(f *testing.F) {
	f.Add([]byte(`{"devices":{"og-1":{"node_id":"og-1","at":"2026-01-01T00:00:00Z","ear":{}}}}`))
	f.Add([]byte(`{"devices":{"og-1":null}}`))
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(dir, "e.json")
		_ = os.WriteFile(path, data, 0o600)
		s, err := newEndorsementStore(path)
		if err != nil {
			return
		}
		l := s.list()
		if !sort.SliceIsSorted(l, func(i, j int) bool { return l[i].NodeID < l[j].NodeID }) {
			t.Fatal("unsorted list")
		}
	})
}

// FuzzParseAllowlist: every loaded EK fingerprint is canonical.
func FuzzParseAllowlist(f *testing.F) {
	f.Add("# x\n" + strings.Repeat("AB", 32) + "\n\n")
	f.Add(strings.Repeat("ab", 31))
	f.Fuzz(func(t *testing.T, s string) {
		m, err := parseAllowlist(strings.NewReader(s))
		if err != nil {
			return
		}
		for k := range m {
			if !admission.IsSHA256Hex(k) {
				t.Fatalf("loaded %q", k)
			}
		}
	})
}

// FuzzResolveRef: whatever Location the verifier answers, a session URL never
// leaves the verifier's scheme and host.
func FuzzResolveRef(f *testing.F) {
	base := "https://v.example:8443/challenge-response/v1/newSession"
	f.Add("session/1")
	f.Add("//evil/x")
	f.Add("https://v.example:8443/../x")
	f.Fuzz(func(t *testing.T, ref string) {
		got, err := resolveRef(base, ref)
		if err != nil {
			return
		}
		u, err := url.Parse(got)
		if err != nil || u.Scheme != "https" || u.Host != "v.example:8443" {
			t.Fatalf("%q resolved to %q", ref, got)
		}
	})
}
