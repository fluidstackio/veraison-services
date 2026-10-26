// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/veraison/services/scheme/tcg-tpm/events"
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

func withAttestorBuild(t *testing.T, e *testEnv, data []byte) attestorBuild {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fs-tpm-attestor")
	if err := os.WriteFile(p, data, 0o755); err != nil {
		t.Fatal(err)
	}
	builds, err := loadAttestorBuilds(map[string]string{"arm64": p})
	if err != nil {
		t.Fatal(err)
	}
	e.c.attestors = builds
	return builds["arm64"]
}

func TestActivate_OffersAttestorWhenDifferent(t *testing.T) {
	e := setup(t)
	withOnboarding(t, e)
	build := withAttestorBuild(t, e, []byte("ATTESTOR-BUILD-v2"))
	ekPEM := mkEKCert(t, e.stCA, e.stKey)
	boot := mkClientCertEK(t, e.bootstrapCA, e.bootstrapKey, "og-upd", ekOf(t, ekPEM))

	activate := func(info *wire.AttestorInfo) wire.CertResponse {
		t.Helper()
		r1, _, _ := enrollEK(t, e, boot, ekPEM)
		if r1.StatusCode != http.StatusOK {
			t.Fatalf("enroll/ek: %s %s", r1.Status, detectionOf(t, r1))
		}
		ch := decode[wire.EnrollEKResponse](t, r1)
		v, _ := e.c.pending.Load(ch.EnrollID)
		secret := v.(*pendingEnroll).challenge.Secret
		body, _ := json.Marshal(wire.EnrollActivateRequest{
			EnrollID: ch.EnrollID, RecoveredSecretB64: base64.StdEncoding.EncodeToString(secret), CSRPEM: mkCSR(t), Attestor: info,
		})
		r2, err := e.client(boot).Post(e.srv.URL+wire.PathEnrollActivate, "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if r2.StatusCode != http.StatusOK {
			t.Fatalf("activate: %s %s", r2.Status, detectionOf(t, r2))
		}
		return decode[wire.CertResponse](t, r2)
	}

	// A device running something else gets a required offer.
	resp := activate(&wire.AttestorInfo{Version: "fs-tpm-attestor/0.1.0", Arch: "arm64", SHA256: "00"})
	if resp.Attestor == nil || !resp.Attestor.Required || resp.Attestor.SHA256 != build.sha256 || resp.Attestor.Size != build.size ||
		resp.Attestor.Version != wire.AttestorVersion || resp.Attestor.Path != wire.PathAttestBinary+"?arch=arm64" {
		t.Fatalf("offer: %+v", resp.Attestor)
	}
	// The bootstrap credential is now consumed; use the issued one for the rest.
	// (A device running the shipped build gets an offer that is not required.)
	e.c.onboard.store.recs = map[string]*onboardRecord{}
	resp = activate(&wire.AttestorInfo{Version: wire.AttestorVersion, Arch: "arm64", SHA256: build.sha256})
	if resp.Attestor == nil || resp.Attestor.Required {
		t.Fatalf("current build should not be required: %+v", resp.Attestor)
	}
	// An arch we have no build for gets no offer at all.
	e.c.onboard.store.recs = map[string]*onboardRecord{}
	resp = activate(&wire.AttestorInfo{Version: "x", Arch: "riscv64"})
	if resp.Attestor != nil {
		t.Fatalf("unexpected offer for unknown arch: %+v", resp.Attestor)
	}
}

func TestAttestBinary_ServedToEnrolledDeviceOnly(t *testing.T) {
	e := setup(t)
	data := bytes.Repeat([]byte("B"), 70000)
	build := withAttestorBuild(t, e, data)
	dev := e.enrollPinnedDevice(t, "og-dl")

	resp, err := e.client(dev).Get(e.srv.URL + wire.PathAttestBinary + "?arch=arm64")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %s", resp.Status)
	}
	got, _ := io.ReadAll(resp.Body)
	sum := sha256.Sum256(got)
	if !bytes.Equal(got, data) || resp.Header.Get("X-Attestor-SHA256") != build.sha256 || hex.EncodeToString(sum[:]) != build.sha256 ||
		resp.Header.Get("X-Attestor-Version") != wire.AttestorVersion || resp.ContentLength != int64(len(data)) {
		t.Fatalf("delivery mismatch: %d bytes, headers %v", len(got), resp.Header)
	}
	// Delivery is recorded as an enrol-phase event.
	found := false
	for _, ev := range e.rec.Recent(50) {
		if ev.NodeID == "og-dl" && ev.Action == events.ActionEnrollAttestor && ev.Result == events.ResultOK {
			found = true
		}
	}
	if !found {
		t.Fatal("delivery event not recorded")
	}
	// Unknown arch: 404. Bootstrap credential: refused by attestOnly.
	if r, _ := e.client(dev).Get(e.srv.URL + wire.PathAttestBinary + "?arch=mips"); r.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown arch: %s", r.Status)
	}
	boot := mkClientCert(t, e.bootstrapCA, e.bootstrapKey, "og-dl")
	if r, _ := e.client(boot).Get(e.srv.URL + wire.PathAttestBinary); r.StatusCode != http.StatusForbidden {
		t.Fatalf("bootstrap credential fetched the binary: %s", r.Status)
	}
}
