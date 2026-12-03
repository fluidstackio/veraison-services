// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

// Regression tests for the hardening pass: each names the failure it pins.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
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

	"github.com/google/go-tpm/tpm2"
	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// Open challenges used to live in a sync.Map that nothing ever swept: a
// bootstrap holder could open enrolments forever and grow memory without bound.
func TestTTLMap_SweepsExpiredAndCaps(t *testing.T) {
	var m ttlMap[int]
	for i := 0; i < 100; i++ {
		if err := m.put(fmt.Sprint("old", i), i, -time.Second); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.put("live", 1, time.Minute); err != nil {
		t.Fatal(err)
	}
	if len(m.m) != 1 {
		t.Fatalf("expired entries kept: %d", len(m.m))
	}
	for i := 1; i < maxPending; i++ {
		_ = m.put(fmt.Sprint("l", i), i, time.Minute)
	}
	if err := m.put("over", 0, time.Minute); err == nil {
		t.Fatal("a full table accepted another challenge")
	}
	if _, ok, live := m.take("live"); !ok || !live {
		t.Fatal("live entry not taken")
	}
	if _, ok, _ := m.take("live"); ok {
		t.Fatal("an entry was taken twice")
	}
	if err := m.put("exp", 0, -time.Second); err != nil {
		t.Fatal(err)
	}
	if _, ok, live := m.take("exp"); !ok || live {
		t.Fatal("an expired entry was reported live")
	}
}

// Two enrolments opened with one bound credential (a copied bundle) both
// passed the single-use check and could both mint: the check at activate and
// the consume after it were not one atomic step. And with the onboarding API
// off, bound credentials were never tracked at all.
func TestEnrollActivate_BoundCredentialMintsOnce(t *testing.T) {
	e := setup(t) // onboarding API off
	ekPEM := mkEKCert(t, e.stCA, e.stKey)
	boot := mkClientCertEK(t, e.bootstrapCA, e.bootstrapKey, "og-race", ekOf(t, ekPEM))
	leaf, _ := x509.ParseCertificate(boot.Certificate[0])
	fp := admission.CertSHA256(leaf)

	open := func() (string, []byte) {
		t.Helper()
		r, _, _ := enrollEK(t, e, boot, ekPEM)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("enroll/ek: %s %s", r.Status, detectionOf(t, r))
		}
		ch := decode[wire.EnrollEKResponse](t, r)
		pe, _ := e.c.pending.load(ch.EnrollID)
		return ch.EnrollID, pe.challenge.Secret
	}
	id1, s1 := open()
	id2, s2 := open()

	// The first enrolment holds the credential while the second activates.
	if err := e.c.creds.claim(fp); err != nil {
		t.Fatal(err)
	}
	if r := activate(t, e, boot, id2, s2); r.StatusCode != http.StatusForbidden || detectionOf(t, r) != string(admission.DetectBootstrapReused) {
		t.Fatalf("parallel activate: %s", r.Status)
	}
	e.c.creds.release(fp)
	if r := activate(t, e, boot, id1, s1); r.StatusCode != http.StatusOK {
		t.Fatalf("activate: %s %s", r.Status, detectionOf(t, r))
	}
	if r, _, _ := enrollEK(t, e, boot, ekPEM); r.StatusCode != http.StatusForbidden || detectionOf(t, r) != string(admission.DetectBootstrapReused) {
		t.Fatalf("reuse without the onboarding API: %s", r.Status)
	}
}

// The seven-day cap on bound credentials was enforced only when this collector
// minted them; one minted elsewhere could live for years.
func TestEnroll_BoundCredentialOverCapRefused(t *testing.T) {
	e := setup(t)
	ekPEM := mkEKCert(t, e.stCA, e.stKey)
	sans, _ := admission.ClientSANs("og-long", ekOf(t, ekPEM))
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "og-long"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: sans,
	}, e.bootstrapCA, key.Public(), e.bootstrapKey)
	if err != nil {
		t.Fatal(err)
	}
	boot := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	if r, _, _ := enrollEK(t, e, boot, ekPEM); r.StatusCode != http.StatusForbidden || detectionOf(t, r) != string(admission.DetectBootstrapCertInvalid) {
		t.Fatalf("30-day bound credential: %s", r.Status)
	}
}

// mkAKArea returns an AK as the device reports it: PEM, TPM name and the TPM
// public area, with the given attributes.
func mkAKArea(t testing.TB, attrs tpm2.KeyProp) (pubPEM, nameB64, publicB64 string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(k.Public())
	public, err := tpm2.Public{
		Type: tpm2.AlgECC, NameAlg: tpm2.AlgSHA256, Attributes: attrs,
		ECCParameters: &tpm2.ECCParams{
			Sign:    &tpm2.SigScheme{Alg: tpm2.AlgECDSA, Hash: tpm2.AlgSHA256},
			CurveID: tpm2.CurveNISTP256,
			Point:   tpm2.ECPoint{XRaw: k.X.FillBytes(make([]byte, 32)), YRaw: k.Y.FillBytes(make([]byte, 32))},
		},
	}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(public)
	name := append(binary.BigEndian.AppendUint16(nil, uint16(tpm2.AlgSHA256)), sum[:]...)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		base64.StdEncoding.EncodeToString(name), base64.StdEncoding.EncodeToString(public)
}

func postEnrollEK(t testing.TB, e *testEnv, boot tls.Certificate, req wire.EnrollEKRequest) *http.Response {
	t.Helper()
	body, _ := json.Marshal(req)
	resp, err := e.client(boot).Post(e.srv.URL+wire.PathEnrollEK, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// Credential activation is bound to the AK name only, and nothing tied that
// name to the AK key the device offered: a genuine TPM's AK name could carry a
// software key into the AK anchor.
func TestEnrollEK_AKNameMustNameTheOfferedAK(t *testing.T) {
	e := setup(t)
	ekPEM := mkEKCert(t, e.stCA, e.stKey)
	boot := mkClientCert(t, e.bootstrapCA, e.bootstrapKey, "og-ak")
	akPEM, akName, akPublic := mkAKArea(t, tpm2.FlagSignerDefault)

	ok := postEnrollEK(t, e, boot, wire.EnrollEKRequest{EKCertPEM: ekPEM, AKPubPEM: akPEM, AKNameB64: akName, AKPublicB64: akPublic})
	if ok.StatusCode != http.StatusOK {
		t.Fatalf("genuine AK: %s %s", ok.Status, detectionOf(t, ok))
	}
	otherPEM, otherName, otherPublic := mkAKArea(t, tpm2.FlagSignerDefault)
	_, _, unrestricted := mkAKArea(t, tpm2.FlagSignerDefault&^tpm2.FlagRestricted)
	for name, req := range map[string]wire.EnrollEKRequest{
		"name of another AK":       {EKCertPEM: ekPEM, AKPubPEM: akPEM, AKNameB64: otherName, AKPublicB64: akPublic},
		"PEM of another key":       {EKCertPEM: ekPEM, AKPubPEM: otherPEM, AKNameB64: akName, AKPublicB64: akPublic},
		"area of another AK":       {EKCertPEM: ekPEM, AKPubPEM: akPEM, AKNameB64: akName, AKPublicB64: otherPublic},
		"unrestricted signing key": {EKCertPEM: ekPEM, AKPubPEM: akPEM, AKNameB64: akName, AKPublicB64: unrestricted},
	} {
		r := postEnrollEK(t, e, boot, req)
		if r.StatusCode != http.StatusForbidden || detectionOf(t, r) != string(admission.DetectAKNotBound) {
			t.Errorf("%s: %s", name, r.Status)
		}
	}
	// Required by default; a lab can turn the requirement off.
	if r := postEnrollEK(t, e, boot, wire.EnrollEKRequest{EKCertPEM: ekPEM, AKPubPEM: akPEM, AKNameB64: akName}); r.StatusCode != http.StatusForbidden ||
		detectionOf(t, r) != string(admission.DetectAKNotBound) {
		t.Fatalf("no AK public area with --require-ak-public: %s", r.Status)
	}
	e.c.requireAKPublic = false
	if r := postEnrollEK(t, e, boot, wire.EnrollEKRequest{EKCertPEM: ekPEM, AKPubPEM: akPEM, AKNameB64: akName}); r.StatusCode != http.StatusOK {
		t.Fatalf("no AK public area with --require-ak-public=false: %s", r.Status)
	}
}

// mkAKReq is an AK as a current attestor reports it: PEM, name and public area.
func mkAKReq(t testing.TB) (pubPEM, nameB64, publicB64 string) {
	return mkAKArea(t, tpm2.FlagSignerDefault)
}

// The platform string rides into logs, the pin, the AK anchor and -- for
// onboarding -- a config file the device's first-boot.sh sources as root, so
// shell metacharacters there were command injection on the device.
func TestPlatformAndURLAreInert(t *testing.T) {
	e := setup(t)
	ekPEM := mkEKCert(t, e.stCA, e.stKey)
	boot := mkClientCert(t, e.bootstrapCA, e.bootstrapKey, "og-plat")
	akPEM, akName, akPublic := mkAKReq(t)
	for _, p := range []string{`x"; reboot; "`, "a$(id)", "line\nbreak", strings.Repeat("a", 129)} {
		r := postEnrollEK(t, e, boot, wire.EnrollEKRequest{EKCertPEM: ekPEM, AKPubPEM: akPEM, AKNameB64: akName, AKPublicB64: akPublic, Platform: p})
		if r.StatusCode != http.StatusBadRequest {
			t.Errorf("enroll platform %q: %s", p, r.Status)
		}
	}

	ssrv, client, _ := withOnboarding(t, e)
	ek := strings.Repeat("4d", 32)
	for name, req := range map[string]onboardRequest{
		"platform $()":     {NodeID: "og-x", EKSHA256: ek, Platform: "a$(id)"},
		"platform quote":   {NodeID: "og-x", EKSHA256: ek, Platform: `a"b`},
		"url $()":          {NodeID: "og-x", EKSHA256: ek, CollectorURL: "https://x/$(reboot)"},
		"url backtick":     {NodeID: "og-x", EKSHA256: ek, CollectorURL: "https://x/`id`"},
		"url quote":        {NodeID: "og-x", EKSHA256: ek, CollectorURL: `https://x/"`},
		"url userinfo":     {NodeID: "og-x", EKSHA256: ek, CollectorURL: "https://a@x"},
		"url newline":      {NodeID: "og-x", EKSHA256: ek, CollectorURL: "https://x\nEVIL=1"},
		"url with no host": {NodeID: "og-x", EKSHA256: ek, CollectorURL: "https://"},
	} {
		if r := postOnboard(t, client, ssrv.URL, req); r.StatusCode != http.StatusBadRequest {
			t.Errorf("onboard %s: %s", name, r.Status)
		}
	}
	if r := postOnboard(t, client, ssrv.URL, onboardRequest{NodeID: "og-x", EKSHA256: ek, Format: "json",
		Platform: "opengear-cm8100/25.11.2", CollectorURL: "https://collector.site-1.example:9443/base"}); r.StatusCode != http.StatusCreated {
		t.Fatalf("plain values refused: %s", r.Status)
	}
}

// Revoking a short fingerprint sliced fp[:12] and panicked the handler.
func TestOnboardRevoke_MalformedFingerprint(t *testing.T) {
	e := setup(t)
	ssrv, client, _ := withOnboarding(t, e)
	for _, fp := range []string{"ab", strings.Repeat("z", 64)} {
		req, _ := http.NewRequest(http.MethodDelete, ssrv.URL+"/v1/onboard/"+fp, nil)
		r, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if r.StatusCode != http.StatusBadRequest {
			t.Errorf("revoke %q: %s", fp, r.Status)
		}
	}
}

// A failure building the bundle came after the credential was recorded, so it
// superseded the node's previous credential for a bundle never delivered.
func TestOnboard_FailedBundleKeepsPreviousCredential(t *testing.T) {
	e := setup(t)
	ssrv, client, store := withOnboarding(t, e)
	ek := strings.Repeat("5e", 32)
	j := decode[onboardJSON](t, postOnboard(t, client, ssrv.URL, onboardRequest{NodeID: "og-keep", EKSHA256: ek, Format: "json"}))
	e.c.onboard.packagingDir = t.TempDir() // no first-boot.sh
	if r := postOnboard(t, client, ssrv.URL, onboardRequest{NodeID: "og-keep", EKSHA256: ek}); r.StatusCode != http.StatusInternalServerError {
		t.Fatalf("broken packaging: %s", r.Status)
	}
	if rec, _ := store.get(j.Fingerprint); rec.Status != onboardIssued {
		t.Fatalf("previous credential is %s", rec.Status)
	}
}

// A store with a null or misfiled record dereferenced nil on the next issue,
// and short keys panicked the fp[:12] log slicing.
func TestOnboardStore_RefusesRecordsItCannotEnforce(t *testing.T) {
	fp := strings.Repeat("a", 64)
	for name, body := range map[string]string{
		"null record":    `{"credentials":{"` + fp + `":null}}`,
		"short key":      `{"credentials":{"ab":{"fingerprint":"ab","status":"issued"}}}`,
		"misfiled":       `{"credentials":{"` + fp + `":{"fingerprint":"` + strings.Repeat("b", 64) + `","status":"issued"}}}`,
		"unknown status": `{"credentials":{"` + fp + `":{"fingerprint":"` + fp + `","status":"fresh"}}}`,
	} {
		if _, err := parseOnboardStore([]byte(body)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	path := filepath.Join(t.TempDir(), "onboard.json")
	s, _ := newOnboardStore(path)
	if err := s.issue(&onboardRecord{Fingerprint: fp, NodeID: "og-1"}); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("store file mode: %v %v", fi.Mode(), err)
	}
	if _, err := newOnboardStore(path); err != nil {
		t.Fatalf("a saved store does not reload: %v", err)
	}
}

// Request bodies were decoded leniently: a second JSON value after the first
// was ignored.
func TestDecodeJSON_Strict(t *testing.T) {
	var req wire.RenewRequest
	for _, body := range []string{`{"csr_pem":"x"} {}`, `{"csr_pem":"x","extra":1}`, `{"csr_pem":"x"} x`, ``} {
		if err := decodeJSON(strings.NewReader(body), &req); err == nil {
			t.Errorf("%q accepted", body)
		}
	}
	if err := decodeJSON(strings.NewReader(" {\"csr_pem\":\"x\"}\n"), &req); err != nil {
		t.Fatalf("plain body: %v", err)
	}
}

// The binary was hashed at startup but read from disk per download, so a file
// replaced on disk was served under the old hash.
func TestAttestBinary_ServesTheBytesItHashed(t *testing.T) {
	e := setup(t)
	p := filepath.Join(t.TempDir(), "fs-tpm-attestor")
	_ = os.WriteFile(p, []byte("BUILD-1"), 0o755)
	builds, err := loadAttestorBuilds(map[string]string{"arm64": p})
	if err != nil {
		t.Fatal(err)
	}
	e.c.attestors = builds
	_ = os.WriteFile(p, []byte("SWAPPED"), 0o755)
	dev := e.enrollPinnedDevice(t, "og-bin")
	r, err := e.client(dev).Get(e.srv.URL + wire.PathAttestBinary)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(r.Body)
	if string(got) != "BUILD-1" {
		t.Fatalf("served %q", got)
	}
}

// A transcript was accepted from any enrollment-CA cert naming the node, not
// only the pinned one; and the uploaded bytes were stored even where they
// carried fields the signature never covered.
func TestEnrollLog_PinnedSignerAndCanonicalStore(t *testing.T) {
	e := setup(t)
	dir := t.TempDir()
	e.c.logDir = dir

	sealed, _ := sealedFor(t, e, "og-log-9")
	var raw map[string]any
	_ = json.Unmarshal(sealed.Transcript, &raw)
	raw["injected"] = "not covered by the signature"
	sealed.Transcript, _ = json.Marshal(raw)
	if r := postLog(t, e, "og-log-9", sealed); r.StatusCode != http.StatusOK {
		t.Fatalf("upload: %s", r.Status)
	}
	stored, _ := os.ReadFile(filepath.Join(dir, "og-log-9-client.json"))
	if bytes.Contains(stored, []byte("injected")) {
		t.Fatal("stored transcript carries a field the signature does not cover")
	}

	old, _ := sealedFor(t, e, "og-log-10")
	e.enrollPinnedDevice(t, "og-log-10") // re-enrolled: a new credential is pinned
	if r := postLog(t, e, "og-log-10", old); r.StatusCode != http.StatusForbidden {
		t.Fatalf("superseded signer: %s", r.Status)
	}
}

// Concurrent puts each wrote the same fixed temp file and renamed it, so the
// store on disk could be torn.
func TestEndorsementStore_ConcurrentPutsPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "endorsements.json")
	s, _ := newEndorsementStore(path)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s.put(fmt.Sprint("og-", i), "affirming", "", time.Now(), []byte(`{"ear":1}`))
		}(i)
	}
	wg.Wait()
	back, err := newEndorsementStore(path)
	if err != nil || len(back.list()) != 20 {
		t.Fatalf("reloaded %v: %v", back, err)
	}
}

// With both --veraison-ca and --veraison-pin, InsecureSkipVerify (set for the
// pin) silently dropped the CA check.
func TestMTLSClient_PinAndCAAreBothEnforced(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer ts.Close()
	dir := t.TempDir()
	write := func(name string, typ string, der []byte) string {
		p := filepath.Join(dir, name)
		_ = os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600)
		return p
	}
	ca, caKey := mkCA(t, "client-ca")
	cc := mkClientCert(t, ca, caKey, "collector")
	keyDER, _ := x509.MarshalPKCS8PrivateKey(cc.PrivateKey)
	certPath, keyPath := write("c.pem", "CERTIFICATE", cc.Certificate[0]), write("k.pem", "PRIVATE KEY", keyDER)
	rightCA := write("right.pem", "CERTIFICATE", ts.Certificate().Raw)
	otherCA, _ := mkCA(t, "other")
	wrongCA := write("wrong.pem", "CERTIFICATE", otherCA.Raw)
	pin := admission.SPKISHA256(ts.Certificate())

	for name, tc := range map[string]struct {
		ca, pin string
		ok      bool
	}{
		"pin only":      {"", pin, true},
		"CA only":       {rightCA, "", true},
		"pin and CA":    {rightCA, pin, true},
		"pin, wrong CA": {wrongCA, pin, false},
		"CA, wrong pin": {rightCA, strings.Repeat("0", 64), false},
	} {
		hc, err := mtlsHTTPClient(certPath, keyPath, tc.ca, tc.pin)
		if err != nil {
			t.Fatal(err)
		}
		_, err = hc.Get(ts.URL)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err=%v", name, err)
		}
	}
}

// The session Location was followed wherever it pointed, so a verifier answer
// could send device evidence to another host.
func TestResolveRef_StaysOnTheVerifier(t *testing.T) {
	for _, ref := range []string{"https://evil.example/x", "//evil.example/x", "http://v:8443/x"} {
		if _, err := resolveRef("https://v:8443/challenge-response/v1/newSession", ref); err == nil {
			t.Errorf("%q accepted", ref)
		}
	}
}

func TestParseAllowlist(t *testing.T) {
	m, err := parseAllowlist(strings.NewReader("# inventory\n\n" + strings.Repeat("AB", 32) + "\n"))
	if err != nil || !m[strings.Repeat("ab", 32)] {
		t.Fatalf("%v %v", m, err)
	}
	// A typo used to load as an entry that silently never matched.
	if _, err := parseAllowlist(strings.NewReader(strings.Repeat("ab", 31) + "\n")); err == nil {
		t.Fatal("a 62-hex line was accepted")
	}
}

func TestArchFlags_RejectsUnsafeArch(t *testing.T) {
	var a archFlags
	for _, v := range []string{"../x=/p", "arm64&x=1=/p", "=/p", "arm64="} {
		if err := a.Set(v); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
	if err := a.Set("arm64=/opt/a"); err != nil {
		t.Fatal(err)
	}
}

// The device listener refuses a client that offers nothing newer than TLS 1.2.
func TestDeviceListener_TLS13Only(t *testing.T) {
	e := setup(t)
	old := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates: []tls.Certificate{e.enrollPinnedDevice(t, "og-tls")}, RootCAs: e.serverCAPool, MaxVersion: tls.VersionTLS12,
	}}}
	if resp, err := old.Get(e.srv.URL + wire.PathAttestChallenge); err == nil {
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
