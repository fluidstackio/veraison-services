// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/credactivation"
	"github.com/veraison/services/scheme/tcg-tpm/enrolllog"
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

func TestBuildAKAnchorCoRIM(t *testing.T) {
	ak, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cbor, err := buildAKAnchorCoRIM("og-cm8100-0001", "opengear-cm8100/25.11.2", ak.Public(), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(cbor) == 0 {
		t.Fatal("empty CoRIM")
	}
	// The node-id and class go in as raw byte strings; the AK as a PEM key.
	for _, want := range [][]byte{[]byte("og-cm8100-0001"), []byte("opengear-cm8100/25.11.2"), []byte("PUBLIC KEY")} {
		if !bytes.Contains(cbor, want) {
			t.Fatalf("CoRIM is missing %q", want)
		}
	}
	// node-id and class are both required.
	if _, err := buildAKAnchorCoRIM("", "class", ak.Public(), false); err == nil {
		t.Fatal("expected an error with no node-id")
	}
	if _, err := buildAKAnchorCoRIM("node", "", ak.Public(), false); err == nil {
		t.Fatal("expected an error with no class")
	}
}

// TestAKAnchorCoRIM_DeterministicPerNode is what makes replace-on-re-enroll work:
// the same node yields the same CoRIM (tag) ID across builds, so a re-submit targets
// the same manifest; different nodes get different IDs.
func TestAKAnchorCoRIM_DeterministicPerNode(t *testing.T) {
	if a, b := anchorCorimID("og-1"), anchorCorimID("og-1"); a != b {
		t.Fatalf("CoRIM ID not stable for a node: %s != %s", a, b)
	}
	if anchorCorimID("og-1") == anchorCorimID("og-2") {
		t.Fatal("different nodes share a CoRIM ID")
	}
	// The CoRIM ID and the CoMID tag ID must not coincide for the same node.
	if anchorCorimID("og-1") == anchorTagID("og-1") {
		t.Fatal("CoRIM ID and CoMID tag ID coincide")
	}
	// replace=true: two builds for one node/AK are byte-identical (resubmit hits the
	// same manifest); a different node differs.
	ak, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	a, err := buildAKAnchorCoRIM("og-dup", "cls", ak.Public(), true)
	if err != nil {
		t.Fatal(err)
	}
	b, err := buildAKAnchorCoRIM("og-dup", "cls", ak.Public(), true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("replace=true: CoRIM for the same node/AK is not reproducible")
	}
	c, err := buildAKAnchorCoRIM("og-other", "cls", ak.Public(), true)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, c) {
		t.Fatal("replace=true: CoRIMs for different nodes are identical")
	}

	// replace=false (default): IDs are random, so two builds differ even for one node.
	d, err := buildAKAnchorCoRIM("og-dup", "cls", ak.Public(), false)
	if err != nil {
		t.Fatal(err)
	}
	e, err := buildAKAnchorCoRIM("og-dup", "cls", ak.Public(), false)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(d, e) {
		t.Fatal("replace=false: expected random IDs to differ between builds")
	}
}

func TestProvClientSubmit(t *testing.T) {
	// Success: 200 with status success.
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := fmt.Sprintf(`%s; profile="%s"`, provMediaType, provProfile)
		if r.Header.Get("Content-Type") != want {
			t.Errorf("content-type = %q, want %q", r.Header.Get("Content-Type"), want)
		}
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, `{"status":"success"}`)
	}))
	defer okSrv.Close()
	if err := unsignedProvClient(okSrv.Client(), okSrv.URL).submit([]byte("corim")); err != nil {
		t.Fatalf("submit should succeed: %v", err)
	}

	// Regression: a 2xx that does not say success is not taken as one.
	for _, body := range []string{"", "not json", `{}`, `{"status":"processing"}`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, body) }))
		if err := unsignedProvClient(srv.Client(), srv.URL).submit([]byte("corim")); err == nil {
			t.Errorf("submit succeeded on 200 %q", body)
		}
		srv.Close()
	}

	// 500 is a failure.
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer badSrv.Close()
	if err := unsignedProvClient(badSrv.Client(), badSrv.URL).submit([]byte("corim")); err == nil {
		t.Fatal("submit should fail on 500")
	}

	// 200 with a failed status is a failure.
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"status":"failed","failure-reason":"bad corim"}`)
	}))
	defer failSrv.Close()
	if err := unsignedProvClient(failSrv.Client(), failSrv.URL).submit([]byte("corim")); err == nil {
		t.Fatal("submit should fail on status=failed")
	}
}

// primeActivate seeds a pending enrollment bound to the given bootstrap cert, with a
// real credential-activation challenge the test can answer.
func primeActivate(t testing.TB, e *testEnv, enrollID, nodeID string, bootstrap tls.Certificate) []byte {
	t.Helper()
	ek, _ := rsa.GenerateKey(rand.Reader, 2048)
	ak, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	name := make([]byte, 2+32)
	binary.BigEndian.PutUint16(name[:2], 0x000b)
	_, _ = rand.Read(name[2:])
	ch, err := credactivation.Make(&ek.PublicKey, name, 0)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(bootstrap.Certificate[0])
	if err := e.c.pending.put(enrollID, &pendingEnroll{
		nodeID: nodeID, platform: "opengear-cm8100/25.11.2",
		ekPub: &ek.PublicKey, akPub: ak.Public(), challenge: ch,
		bindFP: admission.CertSHA256(leaf), log: enrolllog.New(enrolllog.RoleServer, serverAgent),
	}, time.Minute); err != nil {
		t.Fatal(err)
	}
	return ch.Secret
}

func activate(t testing.TB, e *testEnv, boot tls.Certificate, enrollID string, secret []byte) *http.Response {
	t.Helper()
	body, _ := json.Marshal(wire.EnrollActivateRequest{
		EnrollID: enrollID, RecoveredSecretB64: base64.StdEncoding.EncodeToString(secret), CSRPEM: mkCSR(t),
	})
	resp, err := e.client(boot).Post(e.srv.URL+wire.PathEnrollActivate, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestEnrollActivate_ProvisionsThenIssues(t *testing.T) {
	e := setup(t)
	var gotCoRIM bool
	provSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCoRIM = true
		_, _ = io.WriteString(w, `{"status":"success"}`)
	}))
	defer provSrv.Close()
	e.c.provision = unsignedProvClient(provSrv.Client(), provSrv.URL)

	boot := mkClientCert(t, e.bootstrapCA, e.bootstrapKey, "og-prov")
	secret := primeActivate(t, e, "e1", "og-prov", boot)

	resp := activate(t, e, boot, "e1", secret)
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("activate status %s: %s", resp.Status, b)
	}
	resp.Body.Close()
	if !gotCoRIM {
		t.Fatal("the AK anchor was not provisioned")
	}
	if _, ok := e.c.reg.ByNodeID("og-prov"); !ok {
		t.Fatal("device was not pinned after successful enrolment")
	}
}

func TestEnrollActivate_ProvisionFailClosed(t *testing.T) {
	e := setup(t)
	provSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer provSrv.Close()
	e.c.provision = unsignedProvClient(provSrv.Client(), provSrv.URL)

	boot := mkClientCert(t, e.bootstrapCA, e.bootstrapKey, "og-fail")
	secret := primeActivate(t, e, "e2", "og-fail", boot)

	resp := activate(t, e, boot, "e2", secret)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %s, want 502", resp.Status)
	}
	resp.Body.Close()
	// Fail closed: no cert issued, so no pin.
	if _, ok := e.c.reg.ByNodeID("og-fail"); ok {
		t.Fatal("device was pinned despite provisioning failure")
	}
}
