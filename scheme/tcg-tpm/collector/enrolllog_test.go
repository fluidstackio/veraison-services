// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/veraison/services/scheme/tcg-tpm/enrolllog"
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// sealedFor builds a device-signed sealed transcript for nodeID using an issued
// enrollment cert + key, optionally returning the raw Sealed to mutate.
func sealedFor(t *testing.T, e *testEnv, nodeID string) (*enrolllog.Sealed, crypto.Signer) {
	t.Helper()
	devCert := e.enrollPinnedDevice(t, nodeID)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: devCert.Certificate[0]})
	key := devCert.PrivateKey.(crypto.Signer)

	lg := enrolllog.New(enrolllog.RoleClient, "test/0.1.0")
	lg.Identify(nodeID, "opengear-cm8100/25.11.2", "e1")
	lg.OK("read-ek-cert", "ok")
	lg.OK("enroll/activate", "issued")

	sealed, err := enrolllog.Seal(lg.Finalize(enrolllog.OutcomeEnrolled), key, certPEM, "device-client-key")
	if err != nil {
		t.Fatal(err)
	}
	return sealed, key
}

func postLog(t *testing.T, e *testEnv, bootNode string, sealed *enrolllog.Sealed) *http.Response {
	t.Helper()
	boot := mkClientCert(t, e.bootstrapCA, e.bootstrapKey, bootNode)
	sealedJSON, _ := json.Marshal(sealed)
	body, _ := json.Marshal(wire.EnrollLogUpload{SealedJSON: sealedJSON})
	resp, err := e.client(boot).Post(e.srv.URL+wire.PathEnrollLog, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestEnrollLog_UploadStored(t *testing.T) {
	e := setup(t)
	dir := t.TempDir()
	e.c.logDir = dir

	sealed, _ := sealedFor(t, e, "og-log-1")
	resp := postLog(t, e, "og-log-1", sealed)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %s", resp.Status)
	}
	got := decode[wire.EnrollLogResponse](t, resp)
	if !got.Stored || got.Hash != sealed.Hash {
		t.Fatalf("response = %+v (want stored, hash %s)", got, sealed.Hash)
	}

	// The stored file verifies against its embedded signer cert.
	stored := filepath.Join(dir, "og-log-1-client.json")
	b, err := os.ReadFile(stored)
	if err != nil {
		t.Fatalf("stored log not written: %v", err)
	}
	var back enrolllog.Sealed
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	signer, err := parseCertPEM(back.SignerCert)
	if err != nil {
		t.Fatal(err)
	}
	if err := enrolllog.Verify(&back, signer.PublicKey); err != nil {
		t.Fatalf("stored log does not verify: %v", err)
	}
}

func TestEnrollLog_TamperedRejected(t *testing.T) {
	e := setup(t)
	e.c.logDir = t.TempDir()

	sealed, _ := sealedFor(t, e, "og-log-2")
	// Flip a step result in the embedded transcript, leaving the signature intact.
	tr, _ := sealed.Decode()
	tr.Steps[0].Result = enrolllog.ResultFail
	raw, _ := json.Marshal(tr)
	sealed.Transcript = raw

	resp := postLog(t, e, "og-log-2", sealed)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("tampered log: status %s, want 400", resp.Status)
	}
}

func TestEnrollLog_NodeMismatchRejected(t *testing.T) {
	e := setup(t)
	e.c.logDir = t.TempDir()

	// Log signed by og-log-3's cert, uploaded over a bootstrap channel for og-other.
	sealed, _ := sealedFor(t, e, "og-log-3")
	resp := postLog(t, e, "og-other", sealed)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("node-mismatch: status %s, want 403", resp.Status)
	}
}

func TestEnrollLog_LoggingDisabledVerifiesButNotStored(t *testing.T) {
	e := setup(t)
	// logDir left empty: verify-only.
	sealed, _ := sealedFor(t, e, "og-log-4")
	resp := postLog(t, e, "og-log-4", sealed)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %s", resp.Status)
	}
	got := decode[wire.EnrollLogResponse](t, resp)
	if got.Stored {
		t.Fatalf("expected Stored=false when logging is disabled")
	}
}
