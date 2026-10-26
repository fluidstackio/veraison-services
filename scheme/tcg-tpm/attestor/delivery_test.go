// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

func TestFetchAttestor_VerifiesAndInstalls(t *testing.T) {
	build := []byte("#!/bin/sh\necho v2\n")
	sum := sha256.Sum256(build)
	offer := &wire.AttestorOffer{Version: "v2", Arch: "arm64", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(build)), Required: true, Path: wire.PathAttestBinary + "?arch=arm64"}
	served := build
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != wire.PathAttestBinary || r.URL.Query().Get("arch") != "arm64" {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("X-Attestor-SHA256", offer.SHA256)
		_, _ = w.Write(served)
	}))
	defer srv.Close()

	out := filepath.Join(t.TempDir(), "attestor.new")
	path, err := fetchAttestor(srv.Client(), srv.URL, offer, out, false)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(path)
	st, _ := os.Stat(path)
	if string(got) != string(build) || st.Mode().Perm() != 0o755 {
		t.Fatalf("written %q mode %o", got, st.Mode().Perm())
	}
	// Tampered bytes: nothing is kept.
	served = append([]byte("X"), build[1:]...)
	if _, err := fetchAttestor(srv.Client(), srv.URL, offer, out, false); err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("tampered build accepted: %v", err)
	}
	if _, err := os.Stat(out + ".part"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partial file left behind")
	}
	// Short delivery: refused on size.
	served = build[:5]
	if _, err := fetchAttestor(srv.Client(), srv.URL, offer, out, false); err == nil || !strings.Contains(err.Error(), "bytes") {
		t.Fatalf("short build accepted: %v", err)
	}
}

func TestSelfInfoDescribesThisBinary(t *testing.T) {
	info := selfInfo()
	if info.Version != Version || info.Arch == "" || len(info.SHA256) != 64 {
		t.Fatalf("%+v", info)
	}
}

func TestAttestLoop_RoundsAndStop(t *testing.T) {
	n := 0
	rounds := attestLoop(context.Background(), time.Millisecond, 3, func() error {
		n++
		if n == 2 {
			return errors.New("transient")
		}
		return nil
	})
	if rounds != 3 || n != 3 {
		t.Fatalf("rounds %d n %d", rounds, n)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := attestLoop(ctx, time.Hour, 0, func() error { return nil }); r != 1 {
		t.Fatalf("cancelled loop ran %d rounds", r)
	}
}

func TestCronSpecAndScheduleFiles(t *testing.T) {
	cases := map[time.Duration]string{60 * time.Minute: "7 */1 * * *", 15 * time.Minute: "*/15 * * * *", 6 * time.Hour: "7 */6 * * *"}
	for every, want := range cases {
		got, err := cronSpec(every, 7)
		if err != nil || got != want {
			t.Errorf("%s: got %q %v want %q", every, got, err, want)
		}
	}
	for _, bad := range []time.Duration{7 * time.Minute, 90 * time.Minute, 5 * time.Hour, 30 * time.Second} {
		if _, err := cronSpec(bad, 0); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	files, err := scheduleFiles("systemd", "/opt/fs-tpm-attestor", "/opt/og/fs-attestor.conf", 60*time.Minute, 3)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(files["fs-tpm-attest.timer"], "OnUnitActiveSec=1h0m0s") || !strings.Contains(files["fs-tpm-attest.service"], "ExecStart=/opt/fs-tpm-attestor attest --config /opt/og/fs-attestor.conf") {
		t.Fatalf("units:\n%v", files)
	}
	cron, err := scheduleFiles("cron", "/opt/fs-tpm-attestor", "/opt/og/fs-attestor.conf", 60*time.Minute, 3)
	if err != nil || !strings.Contains(cron["fs-tpm-attest"], "3 */1 * * * root /opt/fs-tpm-attestor attest --config /opt/og/fs-attestor.conf") {
		t.Fatalf("cron: %v %v", cron, err)
	}
}

func TestLoadConfAndAttestConfig(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "fs-attestor.conf")
	_ = os.WriteFile(conf, []byte(`# comment
NODE_ID="og-1"
COLLECTOR_URL="https://collector.lab:9443"
SERVER_PIN="`+strings.Repeat("ab", 32)+`"
TPM='swtpm:host=127.0.0.1,port=2321'
CLIENT_CERT="state/client.crt"
CLIENT_KEY=/abs/client.key
PCRS="sha256:0,1,4,7"
`), 0o600)
	c, err := attestConfigFrom(conf)
	if err != nil {
		t.Fatal(err)
	}
	if c.nodeID != "og-1" || c.tpm != "swtpm:host=127.0.0.1,port=2321" || c.clientCert != filepath.Join(dir, "state/client.crt") ||
		c.clientKey != "/abs/client.key" || c.akCtx != "0x81010002" || c.pcrs != "sha256:0,1,4,7" {
		t.Fatalf("%+v", c)
	}
	q := c.quoteCfg()
	if q.quoteCmd != "tpm2_quote" || q.pcrreadCmd != "tpm2_pcrread" || q.agentVer != Version || q.tpm != c.tpm {
		t.Fatalf("config path lost the tool defaults: %+v", q)
	}
	_ = os.WriteFile(conf, []byte(`NODE_ID="og-1"`), 0o600)
	if _, err := attestConfigFrom(conf); err == nil {
		t.Fatal("config without collector accepted")
	}
}

func TestEarSummaryReadsJWTStatus(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"submods":{"TCG-TPM":{"ear.status":"affirming"}}}`))
	in := []byte(`{"status":"complete","result":"eyJhbGciOiJFUzI1NiJ9.` + payload + `.sig"}`)
	if got := earSummary(in); got != "ear.status=affirming (TCG-TPM)" {
		t.Fatalf("got %q", got)
	}
	if got := earSummary([]byte(`{"tier":"warning"}`)); got != "ear.status=warning" {
		t.Fatalf("got %q", got)
	}
	if got := earSummary([]byte("garbage")); got != "attested (7 bytes)" {
		t.Fatalf("got %q", got)
	}
}
