// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/veraison/services/scheme/tcg-tpm/attestz"
	"github.com/veraison/services/scheme/tcg-tpm/attestz/certutil"
)

// dashStub is the dashboard's three bearer routes, recording what is posted.
type dashStub struct {
	srv      *httptest.Server
	items    []workItem
	mu       sync.Mutex
	posted   []packageResult
	postCode int // 0 = 200
	auth     []string
	sites    []string
}

func newDashStub(t *testing.T, items []workItem) *dashStub {
	t.Helper()
	d := &dashStub{items: items}
	mux := http.NewServeMux()
	record := func(r *http.Request) {
		d.mu.Lock()
		d.auth = append(d.auth, r.Header.Get("Authorization"))
		d.sites = append(d.sites, r.URL.Query().Get("site"))
		d.mu.Unlock()
	}
	mux.HandleFunc("GET /api/enroll/worklist", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		_ = json.NewEncoder(w).Encode(map[string]any{"packages": d.items})
	})
	mux.HandleFunc("GET /api/enroll/inventory", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		var sw []map[string]any
		for _, it := range d.items {
			sw = append(sw, map[string]any{"node_id": it.NodeID, "addr": it.Addr, "serial": it.Serial, "class": it.Class,
				"pcrs": it.PCRs, "hash": it.Hash, "ssl_profile_id": it.SSLProfileID, "server_name": it.ServerName, "mode": it.Mode,
				"kind": it.Kind, "transport": it.Transport})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"switches": sw})
	})
	mux.HandleFunc("POST /api/enroll/package", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		var res packageResult
		require.NoError(t, json.NewDecoder(http.MaxBytesReader(w, r.Body, 48<<20)).Decode(&res))
		d.mu.Lock()
		d.posted = append(d.posted, res)
		code := d.postCode
		d.mu.Unlock()
		if code != 0 {
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "no"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"stored": true, "package_id": res.RequestID})
	})
	d.srv = httptest.NewTLSServer(mux)
	t.Cleanup(d.srv.Close)
	return d
}

func (d *dashStub) client(t *testing.T, site string) *dashboardClient {
	t.Helper()
	dir := t.TempDir()
	tok := filepath.Join(dir, "tok")
	require.NoError(t, os.WriteFile(tok, []byte("secret-token\n"), 0o600))
	ca := filepath.Join(dir, "ca.crt")
	require.NoError(t, os.WriteFile(ca, []byte(certutil.CertPEM(d.srv.Certificate())), 0o644))
	c, err := newDashboardClient(d.srv.URL, tok, ca, site)
	require.NoError(t, err)
	return c
}

func testPackager(t *testing.T, mode string) *packager {
	t.Helper()
	dir := t.TempDir()
	owner, _, err := certutil.NewCA("owner", time.Hour)
	require.NoError(t, err)
	issueCA, _, err := certutil.NewCA("issue", time.Hour)
	require.NoError(t, err)
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
		return p
	}
	f := &flags{
		ownerCACert: write("owner.crt", certutil.CertPEM(owner)),
		issueCA:     write("issue.crt", certutil.CertPEM(issueCA)),
		deviceBins:  map[string]string{"": write("fs-attestz-device", "#!/bin/sh\necho fake\n")},
		issueURL:    "https://bridge.lab:9446",
		packageFile: filepath.Join(dir, "packages.json"),
		transport:   mode, arch: "amd64", issueValidity: 2 * time.Hour,
	}
	p, err := newPackager(f)
	require.NoError(t, err)
	return p
}

// item is a worklist request as the dashboard sends it; transport is the
// contract's name, mode the derived legacy one.
func item(transport string) workItem {
	mode := map[string]string{transportAttestzNative: "native", transportAttestzDevice: "device"}[transport]
	kind := "linux-tpm"
	if transport == transportAttestzNative {
		kind = "arista-eos"
	}
	return workItem{RequestID: "11111111-2222-3333-4444-555555555555", NodeID: "sim-leaf1", Serial: "SIM0001",
		Kind: kind, Transport: transport, Mode: mode,
		Addr: "127.0.0.1:19339", Class: "lab/sim/1", Arch: "amd64", Hash: "sha384",
		PCRs: []int{0, 1, 2, 3, 4, 5, 6, 7}, Site: "lab", RequestedAt: "2026-10-26T00:00:00Z"}
}

func TestWorklist_BuildsAndPushesDevicePackage(t *testing.T) {
	d := newDashStub(t, []workItem{item(transportAttestzDevice)})
	p := testPackager(t, transportAttestzDevice)
	p.f.once = true
	require.NoError(t, p.worklistLoop(context.Background(), d.client(t, "lab")))

	require.Len(t, d.posted, 1)
	res := d.posted[0]
	require.Equal(t, "built", res.Status)
	require.Equal(t, item(transportAttestzDevice).RequestID, res.RequestID)
	require.Equal(t, "sim-leaf1", res.NodeID)
	require.Equal(t, transportAttestzDevice, res.Transport)
	require.Equal(t, "amd64", res.Arch)
	require.Equal(t, attestz.AgentVersion, res.BuilderVersion)
	require.Equal(t, "enroll-sim-leaf1-attestz-device.tar.gz", res.Filename)
	require.Empty(t, res.Fingerprint)
	require.NotNil(t, res.CredentialExpiresAt)
	exp, err := time.Parse(time.RFC3339, *res.CredentialExpiresAt)
	require.NoError(t, err)
	require.WithinDuration(t, time.Now().Add(2*time.Hour), exp, time.Minute)

	raw, err := base64.StdEncoding.DecodeString(res.PackageB64)
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	require.Equal(t, hex.EncodeToString(sum[:]), res.SHA256)

	// The token inside the package is the one the store knows (by hash).
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	require.NoError(t, err)
	tr := tar.NewReader(gz)
	var token string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		if h.Name == "enroll-sim-leaf1/issue-token" {
			b, _ := io.ReadAll(tr)
			token = string(bytes.TrimSpace(b))
		}
	}
	require.NotEmpty(t, token)
	rec, err := p.store.consume(token, "SIM0001", time.Now())
	require.NoError(t, err)
	require.Equal(t, "dashboard:"+res.RequestID, rec.IssuedBy)

	// Bearer + site scoping were sent.
	require.Equal(t, "Bearer secret-token", d.auth[0])
	require.Equal(t, "lab", d.sites[0])
	require.Equal(t, "", d.sites[1], "POST carries no site query")
}

func TestWorklist_NativePackage(t *testing.T) {
	d := newDashStub(t, []workItem{item(transportAttestzNative)})
	p := testPackager(t, transportAttestzNative)
	p.f.once = true
	require.NoError(t, p.worklistLoop(context.Background(), d.client(t, "")))
	require.Len(t, d.posted, 1)
	require.Equal(t, "built", d.posted[0].Status)
	require.Nil(t, d.posted[0].CredentialExpiresAt)
	require.Equal(t, transportAttestzNative, d.posted[0].Transport)
	require.Equal(t, "enroll-sim-leaf1-attestz-native.tar.gz", d.posted[0].Filename)
	require.Empty(t, p.store.list(), "native packages mint no token")
}

func TestWorklist_FailedBuildIsReported(t *testing.T) {
	bad := item(transportAttestzDevice)
	bad.Class = "" // inventory validation fails
	d := newDashStub(t, []workItem{bad})
	p := testPackager(t, transportAttestzDevice)
	p.f.once = true
	require.NoError(t, p.worklistLoop(context.Background(), d.client(t, "")))
	require.Len(t, d.posted, 1)
	require.Equal(t, "failed", d.posted[0].Status)
	require.Contains(t, d.posted[0].Error, "class")
	require.Empty(t, d.posted[0].PackageB64)
}

func TestWorklist_ConflictRevokesOrphanToken(t *testing.T) {
	d := newDashStub(t, []workItem{item(transportAttestzDevice)})
	d.postCode = http.StatusConflict
	p := testPackager(t, transportAttestzDevice)
	p.f.once = true
	require.NoError(t, p.worklistLoop(context.Background(), d.client(t, "")))
	list := p.store.list()
	require.Len(t, list, 1)
	require.Equal(t, pkgRevoked, list[0].Status)
}

func TestFetchInventory(t *testing.T) {
	d := newDashStub(t, []workItem{item(transportAttestzNative)})
	inv, err := d.client(t, "lab").FetchInventory(context.Background())
	require.NoError(t, err)
	require.Len(t, inv.Switches, 1)
	require.Equal(t, "127.0.0.1:19339", inv.Switches[0].Addr)
	require.Equal(t, "sha384", inv.Switches[0].Hash)
	require.Equal(t, "arista-eos", inv.Switches[0].Kind, "extra dashboard fields ride along")
	require.Equal(t, transportAttestzNative, inv.Switches[0].Transport)
}

// A fleet mixes architectures: --device-bin takes <arch>=<path> entries, and a
// bare path applies to --arch only. A request for an arch with no binary fails
// before a token is minted.
func TestPackager_DeviceBinPerArch(t *testing.T) {
	p := testPackager(t, transportAttestzDevice)
	bare := p.f.deviceBins[""]
	arm := filepath.Join(t.TempDir(), "device-arm64")
	require.NoError(t, os.WriteFile(arm, []byte("#!/bin/sh\necho arm\n"), 0o600))
	p.f.deviceBins["arm64"] = arm

	got, err := p.deviceBinPath("amd64")
	require.NoError(t, err)
	require.Equal(t, bare, got)
	got, err = p.deviceBinPath("arm64")
	require.NoError(t, err)
	require.Equal(t, arm, got)
	_, err = p.deviceBinPath("riscv64")
	require.ErrorContains(t, err, "no --device-bin for riscv64")
	require.ErrorContains(t, err, "amd64, arm64")

	before := len(p.store.list())
	s := &Switch{NodeID: "wdl2-leaf9", Serial: "SER9", Addr: "10.0.0.9:9339", Class: "c", PCRs: []int{0}, Hash: "sha384"}
	_, _, err = p.build(s, "device", "riscv64", "cli:test")
	require.ErrorContains(t, err, "no --device-bin")
	require.Len(t, p.store.list(), before, "no token minted for a package that cannot be built")

	res, _, err := p.build(s, "device", "arm64", "cli:test")
	require.NoError(t, err)
	require.NotEmpty(t, res.Bytes)
}

// A worklist item that only says mode (a dashboard from before the enrollment
// page) still builds; an unknown transport is reported failed, not retried.
func TestWorklist_LegacyModeAndUnknownTransport(t *testing.T) {
	legacy := item(transportAttestzDevice)
	legacy.Transport, legacy.Kind = "", ""
	weird := item(transportAttestzNative)
	weird.RequestID = "22222222-2222-3333-4444-555555555555"
	weird.Transport = "carrier-pigeon"
	d := newDashStub(t, []workItem{legacy, weird})
	p := testPackager(t, transportAttestzDevice)
	p.f.once = true
	require.NoError(t, p.worklistLoop(context.Background(), d.client(t, "")))
	require.Len(t, d.posted, 2)
	require.Equal(t, "built", d.posted[0].Status)
	require.Equal(t, transportAttestzDevice, d.posted[0].Transport)
	require.Equal(t, "failed", d.posted[1].Status)
	require.Contains(t, d.posted[1].Error, "unknown transport")
}
