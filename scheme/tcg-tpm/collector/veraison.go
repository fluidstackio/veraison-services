// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/bundle"
)

// veraisonClient dials Veraison's challenge-response verification API as its mTLS
// client. The collector is Veraison's client just as the device is the collector's;
// this is the far side of the relay.
type veraisonClient struct {
	http *http.Client
	base string
}

// mtlsHTTPClient builds an mTLS client presenting cert/key and trusting the server
// by CA bundle or by a pinned SPKI fingerprint (the "no trust store" path). It backs
// both the Veraison verification client and the provisioning client, which share the
// collector's identity.
func mtlsHTTPClient(certPath, keyPath, caPath, serverPin string) (*http.Client, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("loading client credential: %w", err)
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}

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

// newVeraisonClient builds the Veraison verification mTLS client.
func newVeraisonClient(certPath, keyPath, caPath, serverPin, base string) (*veraisonClient, error) {
	httpc, err := mtlsHTTPClient(certPath, keyPath, caPath, serverPin)
	if err != nil {
		return nil, err
	}
	return &veraisonClient{http: httpc, base: strings.TrimRight(base, "/")}, nil
}

// openSession opens a challenge-response session and returns its URL and the nonce
// as the base64 string the verifier issued (passed straight through to the device).
func (vc *veraisonClient) openSession() (sessionURL, nonceB64 string, err error) {
	newSessionURL := vc.base + "/challenge-response/v1/newSession"
	resp, err := vc.http.Post(newSessionURL+"?nonceSize=32", "application/json", nil)
	if err != nil {
		return "", "", fmt.Errorf("newSession: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("newSession: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}

	loc := resp.Header.Get("Location")
	if loc == "" {
		return "", "", fmt.Errorf("newSession returned no Location header")
	}
	// The Location is relative to the newSession request URL (e.g. "session/<id>"),
	// not to the API root, so resolve it against the request URL -- otherwise the
	// "/challenge-response/v1" prefix is dropped and the submit 404s.
	if sessionURL, err = resolveRef(newSessionURL, loc); err != nil {
		return "", "", err
	}

	var parsed struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || parsed.Nonce == "" {
		return "", "", fmt.Errorf("could not read nonce from session body")
	}
	return sessionURL, parsed.Nonce, nil
}

// submit posts the CBOR evidence bundle to the session and returns the EAR.
func (vc *veraisonClient) submit(sessionURL string, wire []byte) ([]byte, error) {
	req, err := http.NewRequest(http.MethodPost, sessionURL, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", bundle.EvidenceMediaType)
	resp, err := vc.http.Do(req)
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
