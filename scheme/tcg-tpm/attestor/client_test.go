// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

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

func (f *fakeAgent) AK() (string, []byte, error) {
	return "AK-PUB-PEM", []byte{0x00, 0x0b, 1, 2, 3}, nil
}

func (f *fakeAgent) ActivateCredential(cred, secret []byte) ([]byte, error) {
	f.gotCred, f.gotSecret = cred, secret
	return f.recovered, nil
}

func (f *fakeAgent) Quote(nonce []byte) ([]byte, error) {
	f.gotNonce = nonce
	b := &bundle.Bundle{
		SchemaVersion: bundle.SchemaVersion, NodeID: "og",
		Quote: []byte{1}, Signature: []byte{2}, PCRs: []bundle.PCR{{Index: 0, Value: []byte{3}}},
	}
	return b.Encode()
}

func writeJSON(t *testing.T, w http.ResponseWriter, v any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func TestEnrollFlow(t *testing.T) {
	ag := &fakeAgent{recovered: []byte("the-secret")}
	var gotActivate wire.EnrollActivateRequest
	var gotPlatform string

	mux := http.NewServeMux()
	mux.HandleFunc(wire.PathEnrollEK, func(w http.ResponseWriter, r *http.Request) {
		var req wire.EnrollEKRequest
		_ = json.Unmarshal(mustReadAll(r.Body), &req)
		gotPlatform = req.Platform
		writeJSON(t, w, wire.EnrollEKResponse{
			EnrollID:      "e1",
			CredBlobB64:   base64.StdEncoding.EncodeToString([]byte("CRED")),
			SecretBlobB64: base64.StdEncoding.EncodeToString([]byte("SEC")),
		})
	})
	mux.HandleFunc(wire.PathEnrollActivate, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &gotActivate)
		writeJSON(t, w, wire.CertResponse{ClientCertPEM: "ISSUED-CERT"})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	keyPEM, certPEM, offer, err := enrollFlow(ag, ts.Client(), ts.URL, "opengear-cm8100/25.11.2", enrolllog.New(enrolllog.RoleClient, "test"))
	if err != nil {
		t.Fatal(err)
	}
	if string(certPEM) != "ISSUED-CERT" {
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
			NonceB64: base64.StdEncoding.EncodeToString([]byte("nonce-bytes")),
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
	if string(ag.gotNonce) != "nonce-bytes" {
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
	mux := http.NewServeMux()
	mux.HandleFunc(wire.PathAttestRenew, func(w http.ResponseWriter, r *http.Request) {
		var req wire.RenewRequest
		_ = json.Unmarshal(mustReadAll(r.Body), &req)
		if req.CSRPEM == "" {
			t.Error("renew request carried no CSR")
		}
		writeJSON(t, w, wire.CertResponse{ClientCertPEM: "RENEWED-CERT"})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	keyPEM, certPEM, err := renewFlow(ts.Client(), ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	if string(certPEM) != "RENEWED-CERT" {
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
	if got := err.Error(); !contains(got, "ek-chain-invalid") {
		t.Fatalf("error does not surface the detection: %q", got)
	}
}

func mustReadAll(r io.Reader) []byte {
	b, _ := io.ReadAll(r)
	return b
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
