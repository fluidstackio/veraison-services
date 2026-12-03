// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/events"
	"github.com/veraison/services/scheme/tcg-tpm/sitesign"
)

func ev(ts, node, action, result, tier, detail string) events.Event {
	t, _ := time.Parse(time.RFC3339, ts)
	return events.Event{Time: t, NodeID: node, Action: action, Result: result, Tier: tier, Detail: detail}
}

func hex64(c byte) string { return strings.Repeat(string(c), 64) }

func TestAggregate(t *testing.T) {
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	A, R := events.ResultOK, events.ResultRejected
	evs := []events.Event{
		ev("2026-10-14T09:00:00Z", "og-1", events.ActionAttestEvidence, A, "affirming", "affirming"),
		ev("2026-10-15T08:00:00Z", "og-1", events.ActionAttestEvidence, A, "warning", "warning"),
		ev("2026-10-15T09:00:00Z", "og-2", events.ActionEnrollActivate, A, "", "enrolled"),
		ev("2026-10-15T10:00:00Z", "og-1", events.ActionAttestRenew, A, "", "renewed"),
		ev("2026-10-15T10:30:00Z", "og-1", events.ActionAttestEvidence, A, "affirming", "affirming"),
		ev("2026-10-15T11:00:00Z", "unknown", events.ActionEnrollEK, R, "", "ek-not-endorsed"),
		ev("2026-10-15T11:15:00Z", "og-1", events.ActionAttestEvidence, R, "", "quote-rejected"),
		ev("2026-10-15T11:30:00Z", "og-2", events.ActionAttestEvidence, R, "", "quote-rejected"),
	}

	reg := admission.NewRegistry()
	for _, id := range []string{"og-1", "og-2"} {
		if err := reg.Upsert(admission.Entry{
			NodeID: id, ClientCertSHA256: hex64('a'), EKSHA256: hex64('b'),
			NotAfter: "2026-10-18T09:00:00Z",
		}); err != nil {
			t.Fatal(err)
		}
	}

	ds := aggregate(evs, reg, now, 14, 10)

	// activity: 14 days, today has 2 attestations/1 enrol/1 renewal, yesterday 1.
	if len(ds.activity) != 14 {
		t.Fatalf("activity rows = %d, want 14", len(ds.activity))
	}
	today := ds.activity[13]
	if today.Date != "2026-10-15" || today.Attestations != 2 || today.Enrollments != 1 || today.Renewals != 1 {
		t.Fatalf("today row wrong: %+v", today)
	}
	if y := ds.activity[12]; y.Date != "2026-10-14" || y.Attestations != 1 {
		t.Fatalf("yesterday row wrong: %+v", y)
	}

	// tiers
	tiers := map[string]int{}
	for _, r := range ds.tiers {
		tiers[r.Tier] = r.Count
	}
	if tiers["affirming"] != 2 || tiers["warning"] != 1 {
		t.Fatalf("tiers wrong: %+v", ds.tiers)
	}

	// detections: quote-rejected (2, critical) first, then ek-not-endorsed (1, high).
	if len(ds.detections) != 2 || ds.detections[0].Kind != "quote-rejected" || ds.detections[0].Count != 2 ||
		ds.detections[0].Severity != "critical" {
		t.Fatalf("detections wrong: %+v", ds.detections)
	}
	if ds.detections[1].Kind != "ek-not-endorsed" || ds.detections[1].Severity != "high" ||
		ds.detections[1].Phase != events.PhaseEnroll {
		t.Fatalf("second detection wrong: %+v", ds.detections[1])
	}

	// devices
	dv := map[string]deviceRow{}
	for _, d := range ds.devices {
		dv[d.NodeID] = d
	}
	if d := dv["og-1"]; d.LastTier != "affirming" || d.Detections != 1 || d.CertExpires == "" {
		t.Fatalf("og-1 device wrong: %+v", d)
	}
	if d := dv["og-2"]; d.LastTier != "pending" || d.Detections != 1 {
		t.Fatalf("og-2 device wrong: %+v", d)
	}

	// feed: newest first.
	if len(ds.feed) != 8 || ds.feed[0].NodeID != "og-2" || ds.feed[0].Result != events.ResultRejected {
		t.Fatalf("feed head wrong: %+v", ds.feed[0])
	}
}

func TestReadAnchorRefusesPrivateKeys(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "ca.key")
	if err := os.WriteFile(key, []byte("-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readAnchor(anchorSpec{kind: "tpm_enrollment_ca", path: key}); err == nil {
		t.Fatal("a private key file was accepted as an anchor")
	}
	empty := filepath.Join(dir, "none.crt")
	if err := os.WriteFile(empty, []byte("not pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readAnchor(anchorSpec{kind: "tpm_enrollment_ca", path: empty}); err == nil {
		t.Fatal("a file without a certificate was accepted as an anchor")
	}
}

func TestAnchorFlagRequiresTPMKind(t *testing.T) {
	var a anchorFlags
	if err := a.Set("scv_root=/x.crt"); err == nil {
		t.Fatal("non-tpm kind accepted")
	}
	if err := a.Set("tpm_ek_root=/x.crt"); err != nil {
		t.Fatal(err)
	}
	if len(a) != 1 || a[0].kind != "tpm_ek_root" {
		t.Fatalf("unexpected %+v", a)
	}
}

func TestReadTOFU(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tofu.json")
	blob := `{"b/2":{"class":"b/2","node_id":"n2","pcrs":[0],"pcr_digest":"00","baselined_at":"2026-01-02T00:00:00Z"},
	         "a/1":{"class":"a/1","node_id":"n1","pcrs":[0,7],"pcr_digest":"11","pcr_values":{"0":"aa","7":"bb"},"corim_sha256":"cc","baselined_at":"2026-01-01T00:00:00Z"}}`
	if err := os.WriteFile(path, []byte(blob), 0o600); err != nil {
		t.Fatal(err)
	}
	rims, err := readTOFU(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(rims) != 2 || rims[0].Class != "a/1" || rims[1].Class != "b/2" {
		t.Fatalf("unexpected order/content: %+v", rims)
	}
	if rims[0].PCRValues["7"] != "bb" || rims[1].PCRValues != nil {
		t.Fatalf("pcr_values not carried: %+v", rims)
	}
}

// siteKey writes a fresh collector key in the contract's format and returns its
// path (the .kid sidecar beside it) and the public half as base64 raw bytes.
func siteKey(t *testing.T, kid string) (string, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	path := filepath.Join(t.TempDir(), "collector.key")
	os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
	os.WriteFile(path+".kid", []byte(kid+"\n"), 0o600)
	return path, base64.StdEncoding.EncodeToString(pub)
}

// TestSitePushSignsTheBytesItSends stands in for the site ingest listener: it
// takes the body exactly as received, verifies X-Site-Signature over it with the
// pinned public key, and shows that one flipped byte breaks it. It also checks
// the EAR rides verbatim under events[].ear and the record id is the body hash.
func TestSitePushSignsTheBytesItSends(t *testing.T) {
	keyPath, pub := siteKey(t, "wdl2-collector-20261022")
	signer, err := sitesign.Load(keyPath, "")
	if err != nil {
		t.Fatal(err)
	}
	jwt := "eyJhbGciOiJFUzI1NiJ9.eyJlYXIuc3RhdHVzIjoiYWZmaXJtaW5nIn0.c2ln"
	evs := []events.Event{
		ev("2026-10-22T00:49:02Z", "og-1", events.ActionAttestEvidence, events.ResultOK, "affirming", "affirming"),
	}
	evs[0].Phase = events.PhaseAttest
	evs[0].EAR = jwt

	var gotBody []byte
	var gotHdr http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		gotHdr = r.Header.Clone()
		if r.URL.Path != "/ingest/attest" {
			t.Errorf("path = %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"seq":7,"id":%q}`, r.Header.Get("X-Site-Record-Id"))
	}))
	defer srv.Close()

	p := buildPayload(evs, nil, "wdl2", "test")
	res, err := pushSite(siteIngestURL(srv.URL), "tok", signer, p)
	if err != nil {
		t.Fatal(err)
	}
	if res.Seq != 7 || res.Dup || res.ID != recordID(gotBody) {
		t.Fatalf("result %+v, id want %s", res, recordID(gotBody))
	}
	if gotHdr.Get("Authorization") != "Bearer tok" || gotHdr.Get(sitesign.HeaderKeyID) != "wdl2-collector-20261022" {
		t.Fatalf("headers: %v", gotHdr)
	}
	sig := gotHdr.Get(sitesign.HeaderSignature)
	if err := sitesign.Verify(pub, gotBody, sig); err != nil {
		t.Fatalf("the bytes received do not verify: %v", err)
	}
	tampered := append([]byte(nil), gotBody...)
	tampered[len(tampered)/3] ^= 0x40
	if err := sitesign.Verify(pub, tampered, sig); err == nil {
		t.Fatal("a body with one flipped byte still verified")
	}

	// The EAR is the compact JWT verbatim under events[].ear; the site names itself.
	var sent struct {
		Site   string `json:"site"`
		Events []struct {
			EAR  string `json:"ear"`
			Tier string `json:"tier"`
		} `json:"events"`
	}
	if err := json.Unmarshal(gotBody, &sent); err != nil {
		t.Fatal(err)
	}
	if sent.Site != "wdl2" || len(sent.Events) != 1 || sent.Events[0].EAR != jwt || sent.Events[0].Tier != "affirming" {
		t.Fatalf("sent body: %s", gotBody)
	}
}

func TestSitePushRejectsSiteErrors(t *testing.T) {
	keyPath, _ := siteKey(t, "k")
	signer, _ := sitesign.Load(keyPath, "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"signature does not verify"}`, http.StatusForbidden)
	}))
	defer srv.Close()
	if _, err := pushSite(srv.URL+"/ingest/attest", "tok", signer, buildPayload(nil, nil, "wdl2", "")); err == nil ||
		!strings.Contains(err.Error(), "403") {
		t.Fatalf("403 not surfaced: %v", err)
	}
	// 200 + dup is the idempotent re-push.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"seq":3,"id":"x","dup":true}`)
	}))
	defer srv2.Close()
	res, err := pushSite(srv2.URL+"/ingest/attest", "tok", signer, buildPayload(nil, nil, "wdl2", ""))
	if err != nil || !res.Dup || res.Seq != 3 {
		t.Fatalf("dup: %v %+v", err, res)
	}
}

func TestSiteIngestURL(t *testing.T) {
	for in, want := range map[string]string{
		"http://localhost:9470":                "http://localhost:9470/ingest/attest",
		"http://localhost:9470/":               "http://localhost:9470/ingest/attest",
		"http://localhost:9470/ingest/attest":  "http://localhost:9470/ingest/attest",
		"http://localhost:9470/ingest/attest/": "http://localhost:9470/ingest/attest",
	} {
		if got := siteIngestURL(in); got != want {
			t.Errorf("%s -> %s, want %s", in, got, want)
		}
	}
}

// fsattest host events count as enrolments, renewals and attestations, and the
// SPDM detections are shaded high.
func TestAggregate_SPDMHost(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	evs := []events.Event{
		{Time: now, NodeID: "h-1", Action: events.ActionEnrollHost, Result: events.ResultOK},
		{Time: now, NodeID: "h-1", Action: events.ActionSPDMRenew, Result: events.ResultOK},
		{Time: now, NodeID: "h-1", Action: events.ActionSPDMEvidence, Result: events.ResultOK, Tier: events.TierAffirming, TargetID: "GPU_0"},
		{Time: now, NodeID: "h-1", Action: events.ActionSPDMEvidence, Result: events.ResultRejected, Detail: "spdm-nonce-mismatch"},
	}
	ds := aggregate(evs, nil, now, 1, 10)
	if a := ds.activity[0]; a.Attestations != 1 || a.Enrollments != 1 || a.Renewals != 1 {
		t.Fatalf("activity %+v", a)
	}
	for _, k := range []string{"spdm-node-mismatch", "spdm-nonce-mismatch", "host-kind-mismatch"} {
		if severityOf(k) != "high" {
			t.Errorf("%s: %s", k, severityOf(k))
		}
	}
}
