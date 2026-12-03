// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// dashboardClient talks to the Bare Metal Security dashboard with an ingest
// bearer token: the inventory, the package worklist, and the package push.
// Shapes per docs/dashboard-contract.md. The dashboard is a public HTTPS
// endpoint, so system roots apply; --dashboard-ca pins a lab one.
type dashboardClient struct {
	http  *http.Client
	base  string
	token string
	site  string
}

func newDashboardClient(base, tokenFile, caPath, site string) (*dashboardClient, error) {
	if base == "" || tokenFile == "" {
		return nil, fmt.Errorf("--dashboard-url and --token-file go together")
	}
	tok, err := os.ReadFile(tokenFile)
	if err != nil {
		return nil, fmt.Errorf("reading token file: %w", err)
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS13}
	if caPath != "" {
		pemBytes, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("dashboard CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("dashboard CA contained no certificates")
		}
		tc.RootCAs = pool
	}
	return &dashboardClient{
		http:  &http.Client{Timeout: 120 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}},
		base:  strings.TrimRight(base, "/"),
		token: strings.TrimSpace(string(tok)),
		site:  site,
	}, nil
}

func (d *dashboardClient) do(ctx context.Context, method, path string, body any, out any) (int, error) {
	u := d.base + path
	if d.site != "" && method == http.MethodGet {
		q := url.Values{"site": {d.site}}
		u += "?" + q.Encode()
	}
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rdr)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+d.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := d.http.Do(req)
	if err != nil {
		return 0, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode/100 != 2 {
		return resp.StatusCode, fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(string(data)))
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, fmt.Errorf("%s %s: decoding response: %w", method, path, err)
		}
	}
	return resp.StatusCode, nil
}

// FetchInventory loads the bridge inventory from the dashboard and validates
// it exactly as LoadInventory validates a file.
func (d *dashboardClient) FetchInventory(ctx context.Context) (*Inventory, error) {
	var inv Inventory
	if _, err := d.do(ctx, http.MethodGet, "/api/enroll/inventory", nil, &inv); err != nil {
		return nil, err
	}
	if err := inv.Validate(); err != nil {
		return nil, fmt.Errorf("dashboard inventory: %w", err)
	}
	return &inv, nil
}

// workItem is one package request from GET /api/enroll/worklist. Kind says
// what the device is; Transport says how it enrolls (and so what the package
// is). Mode is the dashboard's derivation of Transport into the bridge's
// native/device vocabulary; it is empty for connect-back.
type workItem struct {
	RequestID    string `json:"request_id"`
	NodeID       string `json:"node_id"`
	Kind         string `json:"kind"`
	Transport    string `json:"transport"`
	Serial       string `json:"serial"`
	Addr         string `json:"addr"`
	Class        string `json:"class"`
	Mode         string `json:"mode"`
	Arch         string `json:"arch"`
	Hash         string `json:"hash"`
	PCRs         []int  `json:"pcrs"`
	SSLProfileID string `json:"ssl_profile_id"`
	ServerName   string `json:"server_name"`
	EKSHA256     string `json:"ek_sha256"`
	Platform     string `json:"platform"`
	Site         string `json:"site"`
	RequestedAt  string `json:"requested_at"`
}

// transport resolves the item's transport, deriving it from a legacy `mode`
// when the dashboard sent only that.
func (it workItem) transport() string {
	if it.Transport != "" {
		return it.Transport
	}
	switch it.Mode {
	case "native":
		return transportAttestzNative
	case "device":
		return transportAttestzDevice
	}
	return ""
}

func (d *dashboardClient) Worklist(ctx context.Context) ([]workItem, error) {
	var out struct {
		Packages []workItem `json:"packages"`
	}
	if _, err := d.do(ctx, http.MethodGet, "/api/enroll/worklist", nil, &out); err != nil {
		return nil, err
	}
	return out.Packages, nil
}

// packageResult is POST /api/enroll/package. CredentialExpiresAt is the
// single-use credential inside the package (issuance token, or the
// connect-back bootstrap cert's notAfter); Fingerprint is the bootstrap cert's
// sha-256 for connect-back, so the dashboard can name it for revocation.
type packageResult struct {
	RequestID           string  `json:"request_id"`
	NodeID              string  `json:"node_id"`
	Status              string  `json:"status"`
	Transport           string  `json:"transport,omitempty"`
	Arch                string  `json:"arch,omitempty"`
	BuilderVersion      string  `json:"builder_version,omitempty"`
	Filename            string  `json:"filename,omitempty"`
	SHA256              string  `json:"sha256,omitempty"`
	PackageB64          string  `json:"package_b64,omitempty"`
	CredentialExpiresAt *string `json:"credential_expires_at"`
	Fingerprint         string  `json:"fingerprint,omitempty"`
	Notes               string  `json:"notes,omitempty"`
	Error               string  `json:"error,omitempty"`
}

// PushPackage posts a result. 404/409 mean the dashboard no longer wants this
// one (deleted, superseded, or already built): reported as handled=false, no
// error, so a poll loop moves on.
func (d *dashboardClient) PushPackage(ctx context.Context, res packageResult) (handled bool, err error) {
	code, err := d.do(ctx, http.MethodPost, "/api/enroll/package", res, nil)
	if err != nil && (code == http.StatusNotFound || code == http.StatusConflict) {
		return false, nil
	}
	return err == nil, err
}
