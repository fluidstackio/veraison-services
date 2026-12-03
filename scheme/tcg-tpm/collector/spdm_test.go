// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/events"
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// spdmNonce is the session nonce the SPDM fake Veraison issues.
var spdmNonce = bytes.Repeat([]byte{0xfb, 0xff}, spdmNonceSize/2) // "-" and "_" in base64url

// spdmFake is a Veraison that issues a 32-byte nonce and records what was
// submitted to its session.
type spdmFake struct {
	mu          sync.Mutex
	contentType []string
}

func (f *spdmFake) submissions() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.contentType...)
}

// useSPDMVeraison points the collector at an spdmFake.
func (e *testEnv) useSPDMVeraison(t testing.TB) *spdmFake {
	t.Helper()
	f := &spdmFake{}
	mux := http.NewServeMux()
	mux.HandleFunc("/challenge-response/v1/newSession", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "session/1")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"nonce": base64.RawURLEncoding.EncodeToString(spdmNonce)})
	})
	mux.HandleFunc("/challenge-response/v1/session/1", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.contentType = append(f.contentType, r.Header.Get("Content-Type"))
		f.mu.Unlock()
		io.WriteString(w, `{"ear.status":"affirming"}`)
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	e.c.veraison = &veraisonClient{http: ts.Client(), base: ts.URL}
	return f
}

// mkHostBootstrap mints a host bootstrap credential on the test bootstrap CA.
func (e *testEnv) mkHostBootstrap(t testing.TB, nodeID string) tls.Certificate {
	t.Helper()
	bs, err := admission.MintBootstrap(admission.BootstrapParams{
		NodeID: nodeID, Kind: admission.KindSPDMHost, Validity: 24 * time.Hour, CACert: e.bootstrapCA, CAKey: e.bootstrapKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(bs.CertPEM, bs.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// pinnedHost mints and pins a per-host cert directly.
func (e *testEnv) pinnedHost(t testing.TB, nodeID string) tls.Certificate {
	t.Helper()
	csrPEM, key := mkCSRKey(t)
	csr, _ := parseCSRPEM(csrPEM)
	ic, err := admission.SignHostCSR(admission.HostIssueParams{NodeID: nodeID, CSR: csr, CACert: e.enrollCA, CAKey: e.enrollKey})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.c.reg.Upsert(ic.Entry); err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{ic.Cert.Raw}, PrivateKey: key}
}

func mkCSRKey(t testing.TB) (string, *ecdsa.PrivateKey) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "host"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), k
}

// spdmBundle encodes a minimal fsattest bundle: the keys the collector reads
// plus one it does not.
func spdmBundle(t testing.TB, node, target string, nonce []byte) []byte {
	t.Helper()
	b, err := cbor.Marshal(map[int]any{1: 1, 3: node, 4: target, 9: nonce, 10: []byte("measurements")})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func post(t testing.TB, c *http.Client, url, ctype string, body []byte) *http.Response {
	t.Helper()
	resp, err := c.Post(url, ctype, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func get(t testing.TB, c *http.Client, url string) *http.Response {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// expect checks a response's status and, if want is set, its detection kind.
func expect(t testing.TB, what string, resp *http.Response, code int, want admission.DetectionKind) {
	t.Helper()
	er := decode[wire.ErrorResponse](t, resp)
	if resp.StatusCode != code {
		t.Fatalf("%s: status %s, want %d (%+v)", what, resp.Status, code, er)
	}
	got := ""
	if er.Detection != nil {
		got = er.Detection.Kind
	}
	if got != string(want) {
		t.Fatalf("%s: detection %q, want %q (%s)", what, got, want, er.Error)
	}
}

func (e *testEnv) enrollHost(t testing.TB, boot tls.Certificate) (*http.Response, *ecdsa.PrivateKey) {
	t.Helper()
	csrPEM, key := mkCSRKey(t)
	body, _ := json.Marshal(wire.EnrollHostRequest{CSRPEM: csrPEM, Agent: "fsattest/0.1.0"})
	return post(t, e.client(boot), e.srv.URL+wire.PathEnrollHost, "application/json", body), key
}

func (e *testEnv) spdmChallenge(t testing.TB, c *http.Client) wire.SPDMChallengeResponse {
	t.Helper()
	resp := get(t, c, e.srv.URL+wire.PathSPDMChallenge)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("challenge: %s", resp.Status)
	}
	return decode[wire.SPDMChallengeResponse](t, resp)
}

func (e *testEnv) spdmEvidence(t testing.TB, c *http.Client, id string, body []byte) *http.Response {
	t.Helper()
	return post(t, c, e.srv.URL+wire.PathSPDMEvidence+"?"+wire.QueryAttestID+"="+id, wire.SPDMEvidenceMediaType, body)
}

// certFrom pairs a returned client cert PEM with the key its CSR was made from.
func certFrom(t testing.TB, resp *http.Response, key *ecdsa.PrivateKey) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	if resp.StatusCode != http.StatusOK {
		er := decode[wire.ErrorResponse](t, resp)
		t.Fatalf("status %s: %+v", resp.Status, er)
	}
	cr := decode[wire.HostCertResponse](t, resp)
	leaf, err := parseCertPEM(cr.ClientCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}, leaf
}

func TestSPDM_EnrollAttestRenew(t *testing.T) {
	e := setup(t)
	fake := e.useSPDMVeraison(t)

	resp, key := e.enrollHost(t, e.mkHostBootstrap(t, "h-1"))
	host, leaf := certFrom(t, resp, key)
	if n, _ := admission.NodeIDFromCert(leaf); n != "h-1" {
		t.Fatalf("node %q", n)
	}
	if k, _ := admission.KindFromCert(leaf); k != admission.KindSPDMHost {
		t.Fatalf("kind %q", k)
	}
	if !admission.ChainsTo(leaf, e.c.enrollPool) {
		t.Fatal("host cert does not chain to the enrollment CA")
	}
	if pin, ok := e.c.reg.ByNodeID("h-1"); !ok || pin.Kind != admission.KindSPDMHost || pin.EKSHA256 != "" ||
		pin.ClientCertSHA256 != admission.CertSHA256(leaf) {
		t.Fatalf("pin %+v", pin)
	}

	// Two targets: one session each, and neither endorsement overwrites the other.
	client := e.client(host)
	for _, target := range []string{"GPU_0", "/redfish/v1/ComponentIntegrity/GPU_1"} {
		ch := e.spdmChallenge(t, client)
		nonce, err := base64.StdEncoding.DecodeString(ch.NonceB64)
		if err != nil || !bytes.Equal(nonce, spdmNonce) || ch.AttestID == "" || !ch.ExpiresAt.After(time.Now()) {
			t.Fatalf("challenge %+v", ch)
		}
		r := e.spdmEvidence(t, client, ch.AttestID, spdmBundle(t, "h-1", target, nonce))
		if r.StatusCode != http.StatusOK {
			t.Fatalf("evidence: %s %+v", r.Status, decode[wire.ErrorResponse](t, r))
		}
		got := decode[wire.SPDMEvidenceResponse](t, r)
		if got.TargetID != target || got.Tier != events.TierAffirming || len(got.EAR) == 0 {
			t.Fatalf("evidence response %+v", got)
		}
	}
	if subs := fake.submissions(); len(subs) != 2 || subs[0] != wire.SPDMEvidenceMediaType {
		t.Fatalf("relayed as %v", subs)
	}
	if recs := e.c.endorsements.spdmTargets("h-1"); len(recs) != 2 {
		t.Fatalf("endorsements %+v", recs)
	}
	if _, ok := e.c.endorsements.get("h-1"); ok {
		t.Fatal("an SPDM record answered as the TPM endorsement")
	}
	if ev := e.rec.Recent(1)[0]; ev.Action != events.ActionSPDMEvidence || ev.TargetID == "" || ev.NodeID != "h-1" {
		t.Fatalf("event %+v", ev)
	}

	// Renewal moves the pin: the old cert is refused, the new one accepted.
	csrPEM, key2 := mkCSRKey(t)
	body, _ := json.Marshal(wire.SPDMRenewRequest{CSRPEM: csrPEM})
	renewed, _ := certFrom(t, post(t, client, e.srv.URL+wire.PathSPDMRenew, "application/json", body), key2)
	expect(t, "old cert after renew", get(t, e.client(host), e.srv.URL+wire.PathSPDMChallenge),
		http.StatusForbidden, admission.DetectCredentialMismatch)
	e.spdmChallenge(t, e.client(renewed))
}

func TestEnrollHost_BootstrapIsSingleUse(t *testing.T) {
	e := setup(t)
	boot := e.mkHostBootstrap(t, "h-once")
	if resp, _ := e.enrollHost(t, boot); resp.StatusCode != http.StatusOK {
		t.Fatalf("first enroll: %s", resp.Status)
	}
	resp, _ := e.enrollHost(t, boot)
	expect(t, "second enroll", resp, http.StatusForbidden, admission.DetectBootstrapReused)
	if ev := e.rec.Recent(1)[0]; ev.Action != events.ActionEnrollHost || ev.Detail != string(admission.DetectBootstrapReused) {
		t.Fatalf("refusal recorded as %s %q, want %s", ev.Action, ev.Detail, events.ActionEnrollHost)
	}

	// An enrolment in progress holds the credential.
	boot2 := e.mkHostBootstrap(t, "h-race")
	fp := admission.CertSHA256(leafOf(t, boot2))
	if err := e.c.creds.claim(fp); err != nil {
		t.Fatal(err)
	}
	resp, _ = e.enrollHost(t, boot2)
	expect(t, "parallel enroll", resp, http.StatusForbidden, admission.DetectBootstrapReused)
}

func TestEnrollHost_OverCapRefused(t *testing.T) {
	e := setup(t)
	sans, _ := admission.HostSANs("h-long")
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "h-long"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: sans,
	}, e.bootstrapCA, key.Public(), e.bootstrapKey)
	if err != nil {
		t.Fatal(err)
	}
	resp, _ := e.enrollHost(t, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key})
	expect(t, "30-day host bootstrap", resp, http.StatusForbidden, admission.DetectBootstrapCertInvalid)
}

func TestEnrollHost_CannotTakeOverATPMNode(t *testing.T) {
	e := setup(t)
	e.enrollPinnedDevice(t, "og-taken")
	boot := e.mkHostBootstrap(t, "og-taken")
	resp, _ := e.enrollHost(t, boot)
	expect(t, "host over TPM pin", resp, http.StatusForbidden, admission.DetectHostKindMismatch)
	if pin, _ := e.c.reg.ByNodeID("og-taken"); pin.Kind != "" {
		t.Fatal("the TPM pin was replaced")
	}
	if err := e.c.creds.usable(admission.CertSHA256(leafOf(t, boot))); err != nil {
		t.Fatalf("a refused enrolment spent the credential: %v", err)
	}
}

func TestEnrollHost_BadRequests(t *testing.T) {
	e := setup(t)
	client := e.client(e.mkHostBootstrap(t, "h-bad"))
	for name, body := range map[string]string{
		"not json":      "{",
		"unknown field": `{"csr_pem":"x","ek":"y"}`,
		"no csr":        `{"agent":"fsattest/1"}`,
		"bad agent":     `{"csr_pem":"x","agent":"fsattest $(id)"}`,
	} {
		expect(t, name, post(t, client, e.srv.URL+wire.PathEnrollHost, "application/json", []byte(body)), http.StatusBadRequest, "")
	}
}

// Every route refuses a credential of the wrong tier or kind.
func TestSPDM_TierAndKindGuards(t *testing.T) {
	e := setup(t)
	e.useSPDMVeraison(t)
	hostBoot := e.client(e.mkHostBootstrap(t, "h-g"))
	tpmBoot := e.client(mkClientCert(t, e.bootstrapCA, e.bootstrapKey, "og-g"))
	host := e.client(e.pinnedHost(t, "h-p"))
	tpm := e.client(e.enrollPinnedDevice(t, "og-p"))
	csr, _ := json.Marshal(wire.SPDMRenewRequest{CSRPEM: mkCSR(t)})
	u := e.srv.URL

	for _, c := range []struct {
		name   string
		resp   *http.Response
		detect admission.DetectionKind
	}{
		{"TPM bootstrap on enroll/host", post(t, tpmBoot, u+wire.PathEnrollHost, "application/json", csr), admission.DetectHostKindMismatch},
		{"host bootstrap on enroll/ek", post(t, hostBoot, u+wire.PathEnrollEK, "application/json", []byte("{}")), admission.DetectHostKindMismatch},
		{"host bootstrap on enroll/activate", post(t, hostBoot, u+wire.PathEnrollActivate, "application/json", []byte("{}")), admission.DetectHostKindMismatch},
		{"per-host cert on enroll/host", post(t, host, u+wire.PathEnrollHost, "application/json", csr), admission.DetectBootstrapCertInvalid},
		{"host bootstrap on spdm/challenge", get(t, hostBoot, u+wire.PathSPDMChallenge), ""},
		{"host cert on attest/challenge", get(t, host, u+wire.PathAttestChallenge), admission.DetectHostKindMismatch},
		{"host cert on attest/renew", post(t, host, u+wire.PathAttestRenew, "application/json", csr), admission.DetectHostKindMismatch},
		{"host cert on attest/evidence", post(t, host, u+wire.PathAttestEvidence+"?attest_id=x", "application/cbor", nil), admission.DetectHostKindMismatch},
		{"TPM cert on spdm/challenge", get(t, tpm, u+wire.PathSPDMChallenge), admission.DetectHostKindMismatch},
		{"TPM cert on spdm/renew", post(t, tpm, u+wire.PathSPDMRenew, "application/json", csr), admission.DetectHostKindMismatch},
		{"TPM cert on spdm/evidence", post(t, tpm, u+wire.PathSPDMEvidence+"?attest_id=x", wire.SPDMEvidenceMediaType, nil), admission.DetectHostKindMismatch},
	} {
		expect(t, c.name, c.resp, http.StatusForbidden, c.detect)
	}
}

func TestSPDMEvidence_Refusals(t *testing.T) {
	e := setup(t)
	fake := e.useSPDMVeraison(t)
	hostCert := e.pinnedHost(t, "h-r")
	host := e.client(hostCert)
	other := e.client(e.pinnedHost(t, "h-other"))
	tpm := e.client(e.enrollPinnedDevice(t, "og-r"))
	good := spdmBundle(t, "h-r", "GPU_0", spdmNonce)

	// Unknown, reused, foreign and expired attest_ids.
	expect(t, "unknown id", e.spdmEvidence(t, host, "nope", good), http.StatusForbidden, "")
	ch := e.spdmChallenge(t, host)
	if r := e.spdmEvidence(t, host, ch.AttestID, good); r.StatusCode != http.StatusOK {
		t.Fatalf("first use: %s", r.Status)
	}
	expect(t, "reused id", e.spdmEvidence(t, host, ch.AttestID, good), http.StatusForbidden, "")
	tpmCh := decode[wire.ChallengeResponse](t, get(t, tpm, e.srv.URL+wire.PathAttestChallenge))
	expect(t, "TPM attest_id", e.spdmEvidence(t, host, tpmCh.AttestID, good), http.StatusForbidden, "")
	ch = e.spdmChallenge(t, other)
	expect(t, "another host's id", e.spdmEvidence(t, host, ch.AttestID, good), http.StatusForbidden, "")
	if err := e.c.spdmAttests.put("old", &pendingSPDMAttest{nonce: spdmNonce, bindFP: admission.CertSHA256(leafOf(t, hostCert))}, -time.Second); err != nil {
		t.Fatal(err)
	}
	expect(t, "expired id", e.spdmEvidence(t, host, "old", good), http.StatusForbidden, "")

	// Bundle checks, each on a fresh session.
	dup := spdmBundle(t, "h-r", "GPU_0", spdmNonce)
	dup = append([]byte{dup[0] + 1}, dup[1:]...)      // one more pair in the map header
	dup = append(dup, 0x03, 0x64, 'e', 'v', 'i', 'l') // 3: "evil"
	for _, c := range []struct {
		name   string
		ctype  string
		body   []byte
		code   int
		detect admission.DetectionKind
	}{
		{"node mismatch", wire.SPDMEvidenceMediaType, spdmBundle(t, "h-other", "GPU_0", spdmNonce), http.StatusConflict, admission.DetectSPDMNodeMismatch},
		{"nonce mismatch", wire.SPDMEvidenceMediaType, spdmBundle(t, "h-r", "GPU_0", bytes.Repeat([]byte{1}, 32)), http.StatusConflict, admission.DetectSPDMNonceMismatch},
		{"wrong media type", bundleMediaTypeTPM, good, http.StatusUnsupportedMediaType, ""},
		{"duplicate key", wire.SPDMEvidenceMediaType, dup, http.StatusBadRequest, ""},
		{"not a map", wire.SPDMEvidenceMediaType, []byte{0x80}, http.StatusBadRequest, ""},
		{"bad target", wire.SPDMEvidenceMediaType, spdmBundle(t, "h-r", "GPU 0", spdmNonce), http.StatusBadRequest, ""},
	} {
		ch := e.spdmChallenge(t, host)
		resp := post(t, host, e.srv.URL+wire.PathSPDMEvidence+"?"+wire.QueryAttestID+"="+ch.AttestID, c.ctype, c.body)
		expect(t, c.name, resp, c.code, c.detect)
	}

	// Oversize, in process: over the network the server may close before the
	// client has finished writing.
	ch = e.spdmChallenge(t, host)
	leaf := leafOf(t, hostCert)
	r := httptest.NewRequest(http.MethodPost, wire.PathSPDMEvidence+"?"+wire.QueryAttestID+"="+ch.AttestID,
		bytes.NewReader(make([]byte, maxBody+1)))
	r.Header.Set("Content-Type", wire.SPDMEvidenceMediaType)
	w := httptest.NewRecorder()
	e.c.handleSPDMEvidence(w, r, leaf)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize: %d %s", w.Code, w.Body.Bytes())
	}

	if n := len(fake.submissions()); n != 1 {
		t.Fatalf("%d bundles reached the verifier, want only the first", n)
	}
}

// bundleMediaTypeTPM is the TPM evidence media type, refused on the SPDM route.
const bundleMediaTypeTPM = "application/vnd.fluidstack.tcg-tpm-evidence+cbor"

func TestSPDMChallenge_RefusesShortVerifierNonce(t *testing.T) {
	e := setup(t) // the default fake issues a 5-byte nonce
	expect(t, "short nonce", get(t, e.client(e.pinnedHost(t, "h-n")), e.srv.URL+wire.PathSPDMChallenge), http.StatusBadGateway, "")
}

func TestDecodeSPDMHeader(t *testing.T) {
	ok := spdmBundle(t, "h", "GPU_0", spdmNonce)
	if h, err := decodeSPDMHeader(ok); err != nil || h.NodeID != "h" || h.TargetID != "GPU_0" || !bytes.Equal(h.Nonce, spdmNonce) {
		t.Fatalf("%+v %v", h, err)
	}
	enc := func(v any) []byte { b, _ := cbor.Marshal(v); return b }
	for name, data := range map[string][]byte{
		"empty":         nil,
		"array":         enc([]any{1, 2}),
		"null":          {0xf6},
		"trailing":      append(append([]byte{}, ok...), 0x00),
		"no node":       enc(map[int]any{4: "t", 9: []byte{1}}),
		"no nonce":      enc(map[int]any{3: "h", 4: "t"}),
		"no target":     enc(map[int]any{3: "h", 9: []byte{1}}),
		"node as bytes": enc(map[int]any{3: []byte("h"), 4: "t", 9: []byte{1}}),
		"nonce as text": enc(map[int]any{3: "h", 4: "t", 9: "n"}),
		"long target":   enc(map[int]any{3: "h", 4: strings.Repeat("a", 257), 9: []byte{1}}),
		"text key":      enc(map[any]any{3: "h", 4: "t", 9: []byte{1}, "x": 1}),
		"bad utf-8":     {0xa4, 0x03, 0x61, 'h', 0x04, 0x61, 't', 0x09, 0x41, 0x01, 0x0a, 0x61, 0xff},      // 10: invalid UTF-8
		"tagged key":    {0xa4, 0x03, 0x61, 'h', 0xd1, 0x04, 0x61, 't', 0x09, 0x41, 0x01, 0x04, 0x61, 'u'}, // 17(4) beside 4
		"tagged nonce":  enc(map[int]any{3: "h", 4: "t", 9: cbor.Tag{Number: 64, Content: []byte{1}}}),
	} {
		if _, err := decodeSPDMHeader(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestServices_SPDMEndorsements(t *testing.T) {
	e := setup(t)
	e.c.endorsements.putTarget("h-s", "GPU_1", "warning", "", time.Now(), []byte(`{"a":1}`))
	e.c.endorsements.putTarget("h-s", "GPU_0", "affirming", "", time.Now(), []byte(`{"a":0}`))
	e.c.endorsements.put("h-s-tpm", "affirming", "p", time.Now(), []byte(`{}`))

	r := httptest.NewRequest(http.MethodGet, "/v1/devices/h-s/spdm", nil)
	r.SetPathValue("node", "h-s")
	w := httptest.NewRecorder()
	e.c.handleGetSPDMEndorsements(w, r, nil)
	var got struct {
		Targets []endorsementRecord `json:"targets"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got.Targets) != 2 || got.Targets[0].TargetID != "GPU_0" {
		t.Fatalf("%d %s", w.Code, w.Body.Bytes())
	}
	r.SetPathValue("node", "h-s-tpm")
	w = httptest.NewRecorder()
	e.c.handleGetSPDMEndorsements(w, r, nil)
	if w.Code != http.StatusNotFound {
		t.Fatalf("TPM device answered with SPDM records: %d", w.Code)
	}
	if n := len(e.c.endorsements.list()); n != 3 {
		t.Fatalf("list has %d rows, want 3", n)
	}
}

// The device listener refuses a client that offers nothing newer than TLS 1.2.
func TestDeviceListener_TLS13Only(t *testing.T) {
	e := setup(t)
	old := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates: []tls.Certificate{e.pinnedHost(t, "h-tls")}, RootCAs: e.serverCAPool, MaxVersion: tls.VersionTLS12,
	}}}
	if resp, err := old.Get(e.srv.URL + wire.PathSPDMChallenge); err == nil {
		resp.Body.Close()
		t.Fatalf("TLS 1.2 client admitted: %s", resp.Status)
	}
}

// The outbound Veraison / provisioning client refuses a TLS 1.2 server.
func TestMTLSClient_TLS13Only(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	ts.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	ts.StartTLS()
	defer ts.Close()
	dir := t.TempDir()
	ca, caKey := mkCA(t, "client-ca")
	cc := mkClientCert(t, ca, caKey, "collector")
	keyDER, _ := x509.MarshalPKCS8PrivateKey(cc.PrivateKey)
	certPath, keyPath := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cc.Certificate[0]}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	hc, err := mtlsHTTPClient(certPath, keyPath, "", admission.SPKISHA256(ts.Certificate()))
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := hc.Get(ts.URL); err == nil {
		resp.Body.Close()
		t.Fatal("collector client spoke TLS 1.2")
	}
}

// Veraison sends the session nonce as unpadded base64url.
func TestDecodeVerifierNonce(t *testing.T) {
	raw := []byte{0xfb, 0xff, 0xfe, 0x01}
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.StdEncoding, base64.RawStdEncoding} {
		got, err := decodeVerifierNonce(enc.EncodeToString(raw))
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("%q: %x %v", enc.EncodeToString(raw), got, err)
		}
	}
	if _, err := decodeVerifierNonce("not base64!"); err == nil {
		t.Fatal("accepted a non-base64 nonce")
	}
}
