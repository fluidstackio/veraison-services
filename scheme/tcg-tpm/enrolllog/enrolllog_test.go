// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package enrolllog

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func newKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func buildLog() *Log {
	lg := New(RoleClient, "test/0.1.0")
	lg.Identify("og-cm8100-sim-0001", "opengear-cm8100/25.11.2", "e1")
	lg.OK("read-ek-cert", "ok")
	lg.OK("activate-credential", "ok")
	lg.Fail("something", nil) // records a failed step without an error value
	return lg
}

func TestSealVerifyRoundTrip(t *testing.T) {
	key := newKey(t)
	sealed, err := Seal(buildLog().Finalize(OutcomeEnrolled), key, nil, "device-client-key")
	if err != nil {
		t.Fatal(err)
	}
	if sealed.HashAlg != "sha-256" || sealed.SigAlg != "ecdsa-sha256" {
		t.Fatalf("alg metadata = %q / %q", sealed.HashAlg, sealed.SigAlg)
	}
	if err := Verify(sealed, key.Public()); err != nil {
		t.Fatalf("verify: %v", err)
	}

	// The embedded transcript decodes back and records the steps in order.
	tr, err := sealed.Decode()
	if err != nil {
		t.Fatal(err)
	}
	if tr.Outcome != OutcomeEnrolled || len(tr.Steps) != 3 {
		t.Fatalf("decoded transcript = %+v", tr)
	}
	for i, s := range tr.Steps {
		if s.Seq != i+1 {
			t.Fatalf("step %d has seq %d", i, s.Seq)
		}
	}
}

func TestVerifyWrongKeyFails(t *testing.T) {
	sealed, err := Seal(buildLog().Finalize(OutcomeEnrolled), newKey(t), nil, "x")
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(sealed, newKey(t).Public()); err == nil {
		t.Fatal("expected verification against a different key to fail")
	}
}

func TestVerifyTamperedTranscriptFails(t *testing.T) {
	key := newKey(t)
	sealed, err := Seal(buildLog().Finalize(OutcomeEnrolled), key, nil, "x")
	if err != nil {
		t.Fatal(err)
	}

	// Flip the outcome in the embedded transcript but leave hash/signature intact.
	var tr Transcript
	if err := json.Unmarshal(sealed.Transcript, &tr); err != nil {
		t.Fatal(err)
	}
	tr.Outcome = OutcomeFailed
	raw, _ := json.Marshal(tr)
	sealed.Transcript = raw

	if err := Verify(sealed, key.Public()); err == nil {
		t.Fatal("expected tampered transcript to fail the hash check")
	}
}

func TestWriteSealedAndUnsigned(t *testing.T) {
	dir := t.TempDir()
	key := newKey(t)
	sealed, err := Seal(buildLog().Finalize(OutcomeEnrolled), key, nil, "x")
	if err != nil {
		t.Fatal(err)
	}

	sp := filepath.Join(dir, "sealed.json")
	if err := WriteSealed(sp, sealed); err != nil {
		t.Fatal(err)
	}
	var back Sealed
	b, _ := os.ReadFile(sp)
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("re-read sealed: %v", err)
	}
	if err := Verify(&back, key.Public()); err != nil {
		t.Fatalf("verify re-read: %v", err)
	}

	up := filepath.Join(dir, "unsigned.json")
	if err := WriteUnsigned(up, buildLog().Finalize(OutcomeFailed)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(up); err != nil {
		t.Fatalf("unsigned not written: %v", err)
	}
}
