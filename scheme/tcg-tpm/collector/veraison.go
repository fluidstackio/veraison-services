// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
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

	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/bundle"
)

// veraisonClient dials Veraison's challenge-response verification API as its mTLS
// client. The collector is Veraison's client just as the device is the collector's;
// this is the far side of the relay.
type veraisonClient struct {
	http *http.Client
	base string
}

// maxVerifierResponse caps what is read back from Veraison.
const maxVerifierResponse = 4 << 20

// mtlsHTTPClient builds an mTLS client presenting cert/key and trusting the server
// by CA bundle, by a pinned SPKI fingerprint (the "no trust store" path), or by
// both, in which case the server must pass both. It backs both the Veraison
// verification client and the provisioning client, which share the collector's
// identity. TLS 1.3 only; redirects are not followed.
func mtlsHTTPClient(certPath, keyPath, caPath, serverPin string) (*http.Client, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("loading client credential: %w", err)
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}

	var roots *x509.CertPool // nil: no CA given
	if caPath != "" {
		pemBytes, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("reading server CA: %w", err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("server CA contained no certificates")
		}
		tc.RootCAs = roots
	}
	if serverPin != "" {
		pin := strings.ToLower(strings.TrimSpace(serverPin))
		if !admission.IsSHA256Hex(pin) {
			return nil, fmt.Errorf("server pin must be 64 hex chars")
		}
		// VerifyConnection runs after Go's chain and name checks; only a pin
		// without a CA turns those off.
		tc.InsecureSkipVerify = roots == nil
		tc.VerifyConnection = func(cs tls.ConnectionState) error {
			return checkPin(cs, pin)
		}
	}
	return &http.Client{
		Timeout:       30 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: tc},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// checkPin verifies a server leaf against an SPKI pin.
func checkPin(cs tls.ConnectionState, pin string) error {
	if len(cs.PeerCertificates) == 0 {
		return fmt.Errorf("server presented no certificate")
	}
	if got := admission.SPKISHA256(cs.PeerCertificates[0]); got != pin {
		return fmt.Errorf("server SPKI %s does not match pin %s", got, pin)
	}
	return nil
}

// newVeraisonClient builds the Veraison verification mTLS client.
func newVeraisonClient(certPath, keyPath, caPath, serverPin, base string) (*veraisonClient, error) {
	httpc, err := mtlsHTTPClient(certPath, keyPath, caPath, serverPin)
	if err != nil {
		return nil, err
	}
	return &veraisonClient{http: httpc, base: strings.TrimRight(base, "/")}, nil
}

// readResponse reads at most maxVerifierResponse bytes of a response body.
func readResponse(resp *http.Response) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxVerifierResponse+1))
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}
	if len(body) > maxVerifierResponse {
		return nil, fmt.Errorf("response exceeds %d bytes", maxVerifierResponse)
	}
	return body, nil
}

// excerpt is a bounded, single-line view of a response body for an error.
func excerpt(body []byte) string {
	if len(body) > 256 {
		body = body[:256]
	}
	return fmt.Sprintf("%q", strings.TrimSpace(string(body)))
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
	body, err := readResponse(resp)
	if err != nil {
		return "", "", fmt.Errorf("newSession: %w", err)
	}
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("newSession: %s: %s", resp.Status, excerpt(body))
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

// submit posts the TPM CBOR evidence bundle to the session and returns the EAR.
func (vc *veraisonClient) submit(sessionURL string, wire []byte) ([]byte, error) {
	return vc.submitAs(sessionURL, bundle.EvidenceMediaType, wire)
}

// submitAs posts evidence of the given media type to the session and returns
// the EAR. The media type selects the Veraison scheme that appraises it.
func (vc *veraisonClient) submitAs(sessionURL, mediaType string, wire []byte) ([]byte, error) {
	req, err := http.NewRequest(http.MethodPost, sessionURL, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", mediaType)
	resp, err := vc.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("submitting evidence: %w", err)
	}
	defer resp.Body.Close()
	body, err := readResponse(resp)
	if err != nil {
		return nil, fmt.Errorf("submitting evidence: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("evidence rejected: %s: %s", resp.Status, excerpt(body))
	}
	return body, nil
}

// resolveRef resolves a Location against base and refuses one that leaves
// base's scheme and host: the session URL is where device evidence is sent.
func resolveRef(base, ref string) (string, error) {
	b, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("parsing base URL: %w", err)
	}
	r, err := url.Parse(ref)
	if err != nil {
		return "", fmt.Errorf("parsing Location %q: %w", ref, err)
	}
	u := b.ResolveReference(r)
	if u.Scheme != b.Scheme || u.Host != b.Host {
		return "", fmt.Errorf("Location %q leaves the verifier at %s://%s", ref, b.Scheme, b.Host)
	}
	return u.String(), nil
}
