// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package verifier is the one Veraison client the TCG-TPM verifier-side
// services share: open a challenge-response session, submit an evidence
// bundle, and provision CoRIMs (AK trust anchors, golden PCR reference
// values). The attestz bridge uses it; the collector and fs-tpm-baseline
// still carry their own copies of the same logic and should migrate here.
package verifier

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/bundle"
	"github.com/veraison/services/scheme/tcg-tpm/corimsign"
	"github.com/veraison/services/scheme/tcg-tpm/events"
)

const (
	// Profile is the CoRIM profile every TCG-TPM provisioning submission carries.
	Profile = "tag:fluidstack.io,2026:veraison/tcg-tpm"

	provMediaType  = "application/rim+cbor"
	provSubmitPath = "/endorsement-provisioning/v1/submit"
	newSessionPath = "/challenge-response/v1/newSession"
	nonceSize      = 32
)

// MTLSHTTPClient builds an HTTP client that presents the given client
// credential and verifies the server by CA bundle (caPath), by SPKI SHA-256
// pin (serverPin, 64 hex chars), or both. At least one must be set.
func MTLSHTTPClient(certPath, keyPath, caPath, serverPin string) (*http.Client, error) {
	if caPath == "" && serverPin == "" {
		return nil, errors.New("one of a server CA bundle or a server SPKI pin is required")
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("loading client credential: %w", err)
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}

	if serverPin != "" {
		pin := strings.ToLower(strings.TrimSpace(serverPin))
		if _, err := hex.DecodeString(pin); err != nil || len(pin) != 64 {
			return nil, fmt.Errorf("server pin must be 64 hex chars")
		}
		tc.InsecureSkipVerify = true // replaced by the SPKI pin below
		tc.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("server presented no certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if got := hex.EncodeToString(sum[:]); got != pin {
				return fmt.Errorf("server SPKI %s does not match pin %s", got, pin)
			}
			return nil
		}
	}
	if caPath != "" {
		pemBytes, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("reading server CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("server CA contained no certificates")
		}
		tc.RootCAs = pool
	}

	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}}, nil
}

// Client talks to one Veraison deployment: its verification service (sessions
// and evidence) and, optionally, its provisioning service (CoRIMs).
type Client struct {
	http       *http.Client
	verifyBase string
	provBase   string

	signer         *corimsign.Signer
	unsigned       bool
	user, password string
}

// WithCoRIMSigner makes SubmitCoRIM wrap each CoRIM in COSE_Sign1 and post it
// as application/rim+cose, which a provisioning service with
// require-signed-corim needs.
func (c *Client) WithCoRIMSigner(s *corimsign.Signer) *Client {
	c.signer = s
	return c
}

// WithUnsignedCoRIMs lets SubmitCoRIM post bare CoRIMs (application/rim+cbor)
// when no signer is set. Without it, and without a signer, SubmitCoRIM
// refuses.
func (c *Client) WithUnsignedCoRIMs() *Client {
	c.unsigned = true
	return c
}

// WithProvisioningBasicAuth sends HTTP basic auth on provisioning requests.
func (c *Client) WithProvisioningBasicAuth(user, password string) *Client {
	c.user, c.password = user, password
	return c
}

// New wraps an HTTP client. verifyBase is the verification service base URL;
// provBase is the provisioning base URL and may be empty, in which case
// SubmitCoRIM refuses with a clear error.
func New(httpc *http.Client, verifyBase, provBase string) *Client {
	if httpc == nil {
		httpc = &http.Client{Timeout: 30 * time.Second}
	}
	return &Client{
		http:       httpc,
		verifyBase: strings.TrimRight(verifyBase, "/"),
		provBase:   strings.TrimRight(provBase, "/"),
	}
}

// OpenSession opens a challenge-response session and returns its absolute URL
// and the raw nonce Veraison issued.
func (c *Client) OpenSession(ctx context.Context) (string, []byte, error) {
	if c.verifyBase == "" {
		return "", nil, errors.New("no verification service URL configured")
	}
	reqURL := fmt.Sprintf("%s%s?nonceSize=%d", c.verifyBase, newSessionPath, nonceSize)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, nil)
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return "", nil, fmt.Errorf("newSession: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return "", nil, fmt.Errorf("newSession: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}

	loc := resp.Header.Get("Location")
	if loc == "" {
		return "", nil, errors.New("newSession returned no Location header")
	}
	sessionURL, err := resolveRef(reqURL, loc)
	if err != nil {
		return "", nil, err
	}

	var parsed struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || parsed.Nonce == "" {
		return "", nil, errors.New("could not read nonce from session body")
	}
	nonce, err := decodeNonce(parsed.Nonce)
	if err != nil {
		return "", nil, fmt.Errorf("session nonce: %w", err)
	}
	return sessionURL, nonce, nil
}

// SubmitEvidence posts a CBOR evidence bundle to an open session and returns
// the attestation result (EAR) body verbatim.
func (c *Client) SubmitEvidence(ctx context.Context, sessionURL string, wire []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sessionURL, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", bundle.EvidenceMediaType)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("submitting evidence: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("evidence rejected: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	return body, nil
}

// SubmitCoRIM posts a CoRIM under the TCG-TPM profile to the provisioning
// service, signed when a signer is set and bare only under
// WithUnsignedCoRIMs, and fails on a non-2xx status or a non-success status in
// the response body (Veraison reports a refused CoRIM as 200 with status
// failed).
func (c *Client) SubmitCoRIM(ctx context.Context, corimCBOR []byte) error {
	if c.provBase == "" {
		return errors.New("no provisioning service URL configured; cannot submit CoRIM")
	}
	body, contentType := corimCBOR, corimsign.ContentType(false, Profile)
	switch {
	case c.signer != nil:
		signed, err := c.signer.Sign(corimCBOR)
		if err != nil {
			return fmt.Errorf("signing CoRIM: %w", err)
		}
		body, contentType = signed, corimsign.ContentType(true, Profile)
	case !c.unsigned:
		return errors.New("no CoRIM signer configured, and unsigned CoRIMs are not enabled")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.provBase+provSubmitPath, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	if c.user != "" {
		req.SetBasicAuth(c.user, c.password)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("submitting CoRIM: %w", err)
	}
	defer resp.Body.Close()
	body, _ = io.ReadAll(resp.Body)
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("provisioning rejected: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	var r struct {
		Status        string `json:"status"`
		FailureReason string `json:"failure-reason"`
	}
	if json.Unmarshal(body, &r) == nil && r.Status != "" &&
		!strings.EqualFold(r.Status, "success") && !strings.EqualFold(r.Status, "complete") {
		hint := ""
		if strings.Contains(r.FailureReason, "already in store") {
			hint = " (the Veraison store keeps the first CoRIM under a manifest ID and has no withdraw API: " +
				"build anchors with replace=false, or enable the store's force option before replacing)"
		}
		return fmt.Errorf("provisioning status %q: %s%s", r.Status, r.FailureReason, hint)
	}
	return nil
}

// TierFromEAR returns the verdict tier of an EAR body (see events.TierFromEAR).
func TierFromEAR(ear []byte) string {
	return events.TierFromEAR(ear)
}

func resolveRef(base, ref string) (string, error) {
	b, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("parsing base URL: %w", err)
	}
	r, err := url.Parse(ref)
	if err != nil {
		return "", fmt.Errorf("parsing Location %q: %w", ref, err)
	}
	return b.ResolveReference(r).String(), nil
}

func decodeNonce(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) > 0 {
			return b, nil
		}
	}
	return nil, errors.New("not valid base64")
}
