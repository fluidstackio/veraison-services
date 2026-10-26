// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/attestz/certutil"
)

// Transports a device row can ask for (docs/dashboard-contract.md). The two
// attestz transports are packages the bridge builds; connect-back is a bundle
// the TCG-TPM collector mints, which the bridge only relays.
const (
	transportAttestzNative = "attestz-native"
	transportAttestzDevice = "attestz-device"
	transportConnectBack   = "connect-back"
)

// onboardClient calls the collector's onboarding API (POST /v1/onboard on its
// services listener) with the operator mTLS credential, for connect-back
// devices such as the Opengear CM8100. The bundle it returns carries an
// EK-bound, single-use bootstrap credential; see scheme/tcg-tpm/collector.
type onboardClient struct {
	http     *http.Client
	base     string
	validity time.Duration
}

// onboardBundle is what the collector returned for one request.
type onboardBundle struct {
	Filename    string
	Bytes       []byte
	NotAfter    *time.Time // X-Onboard-Not-After
	Fingerprint string     // X-Onboard-Fingerprint: sha-256 of the bootstrap cert
}

// onboardRefused is a non-2xx answer from the collector: the request itself was
// rejected (bad EK, unknown arch, onboarding disabled), so the worklist item
// is reported as failed rather than retried.
type onboardRefused struct {
	Status int
	Body   string
}

func (e *onboardRefused) Error() string {
	return fmt.Sprintf("collector refused onboarding (%d): %s", e.Status, e.Body)
}

func newOnboardClient(f *flags) (*onboardClient, error) {
	var missing []string
	for _, c := range []struct {
		name, val string
	}{
		{"--onboard-url", f.onboardURL}, {"--onboard-ca", f.onboardCA},
		{"--onboard-client-cert", f.onboardClientCert}, {"--onboard-client-key", f.onboardClientKey},
	} {
		if c.val == "" {
			missing = append(missing, c.name)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("connect-back packages need %s", strings.Join(missing, ", "))
	}
	if !strings.HasPrefix(f.onboardURL, "https://") {
		return nil, errors.New("--onboard-url must be https://")
	}
	pool, err := certutil.LoadPool(f.onboardCA)
	if err != nil {
		return nil, fmt.Errorf("onboard CA: %w", err)
	}
	cert, err := tls.LoadX509KeyPair(f.onboardClientCert, f.onboardClientKey)
	if err != nil {
		return nil, fmt.Errorf("onboard client credential: %w", err)
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, Certificates: []tls.Certificate{cert}}
	return &onboardClient{
		http:     &http.Client{Timeout: 120 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}},
		base:     strings.TrimRight(f.onboardURL, "/"),
		validity: f.onboardValidity,
	}, nil
}

// onboardRequest mirrors the collector's POST /v1/onboard body.
type onboardRequest struct {
	NodeID   string `json:"node_id"`
	EKSHA256 string `json:"ek_sha256"`
	Platform string `json:"platform,omitempty"`
	Arch     string `json:"arch,omitempty"`
	Format   string `json:"format"`
	Validity string `json:"validity,omitempty"`
}

// Mint asks the collector for the bundle. A non-2xx answer is *onboardRefused;
// anything else (dial, TLS, read) is a transient error the caller may retry.
func (c *onboardClient) Mint(ctx context.Context, nodeID, ekSHA256, platform, arch string) (*onboardBundle, error) {
	req := onboardRequest{NodeID: nodeID, EKSHA256: strings.ToLower(strings.TrimSpace(ekSHA256)),
		Platform: platform, Arch: arch, Format: "tar"}
	if c.validity > 0 {
		req.Validity = c.validity.String()
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/v1/onboard", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	hr.Header.Set("Content-Type", "application/json")
	hr.Header.Set("Accept", "application/gzip, application/json")
	resp, err := c.http.Do(hr)
	if err != nil {
		return nil, fmt.Errorf("POST /v1/onboard: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, fmt.Errorf("POST /v1/onboard: reading bundle: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		msg := strings.TrimSpace(string(data))
		var je struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &je) == nil && je.Error != "" {
			msg = je.Error
		}
		if msg == "" {
			msg = resp.Status
		}
		return nil, &onboardRefused{Status: resp.StatusCode, Body: msg}
	}
	if len(data) < 2 || data[0] != 0x1f || data[1] != 0x8b {
		return nil, &onboardRefused{Status: resp.StatusCode, Body: "collector returned something other than a gzip bundle"}
	}
	b := &onboardBundle{Bytes: data, Fingerprint: strings.TrimSpace(resp.Header.Get("X-Onboard-Fingerprint"))}
	if v := resp.Header.Get("X-Onboard-Not-After"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return nil, fmt.Errorf("POST /v1/onboard: X-Onboard-Not-After %q: %w", v, err)
		}
		b.NotAfter = &t
	}
	b.Filename = "og-" + nodeID + ".tar.gz"
	if cd := resp.Header.Get("Content-Disposition"); cd != "" {
		if _, params, err := mime.ParseMediaType(cd); err == nil {
			if n := safeBundleName(params["filename"]); n != "" {
				b.Filename = n
			}
		}
	}
	return b, nil
}

// safeBundleName keeps a filename the dashboard will store and a browser will
// receive to a plain charset; anything else falls back to og-<node>.tar.gz.
func safeBundleName(n string) string {
	n = strings.TrimSpace(n)
	if n == "" || len(n) > 128 || !strings.HasSuffix(n, ".tar.gz") {
		return ""
	}
	for _, r := range n {
		if !(r == '.' || r == '-' || r == '_' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return ""
		}
	}
	if strings.HasPrefix(n, ".") {
		return ""
	}
	return n
}
