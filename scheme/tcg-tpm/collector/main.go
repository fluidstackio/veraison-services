// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Command fs-tpm-collector conveys a device's TPM evidence to Veraison over
// mutual TLS.
//
// It is the Verifier-facing conveyer, deliberately separate from the attestor
// that produces the evidence (../attestor). The collector holds the network
// identity -- the per-device, EK-bound client certificate the public side pins --
// and the knowledge of where Veraison is; the attestor holds only the TPM. The
// collector opens a challenge-response session, asks the attestor to quote over
// that session's nonce, and submits the result.
//
// The attestor is reached through --attestor-cmd: an opaque command the collector
// runs with the session nonce in $FS_NONCE, which must emit the CBOR evidence
// bundle on stdout (e.g. `ssh dev fs-tpm-attestor --nonce "$FS_NONCE" --out -`).
// That keeps "how the attestor is reached" out of the collector, and keeps the
// attestor with no network role at all.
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
	"os/exec"
	"strings"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/bundle"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "fs-tpm-collector: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	fs := parseFlags()
	if err := fs.validate(); err != nil {
		return err
	}

	client, err := mtlsClient(fs.clientCert, fs.clientKey, fs.serverCA, fs.serverPin)
	if err != nil {
		return err
	}

	// 1. Open a session; the verifier mints the nonce.
	sessionURL, nonce, err := openSession(client, fs.veraisonURL)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "opened session %s\n", sessionURL)

	// 2. Ask the attestor to quote over that nonce and return the bundle.
	wire, err := runAttestor(fs.attestorCmd, nonce)
	if err != nil {
		return err
	}
	b, err := bundle.DecodeBundle(wire)
	if err != nil {
		return fmt.Errorf("attestor returned an unusable bundle: %w", err)
	}
	fmt.Fprintf(os.Stderr, "collected %d-byte bundle for node %s\n", len(wire), b.NodeID)
	if fs.out != "" {
		if err := os.WriteFile(fs.out, wire, 0o600); err != nil {
			return fmt.Errorf("writing --out: %w", err)
		}
	}

	// 3. Submit over the mutual-TLS channel; the public side pins this channel to
	//    the device and will reject it if the credential does not match the EK.
	ear, err := submitEvidence(client, sessionURL, wire)
	if err != nil {
		return err
	}
	if fs.earOut != "" {
		if err := os.WriteFile(fs.earOut, ear, 0o600); err != nil {
			return fmt.Errorf("writing --ear-out: %w", err)
		}
		fmt.Fprintf(os.Stderr, "wrote attestation result to %s\n", fs.earOut)
	}
	fmt.Println(string(ear))
	return nil
}

// runAttestor executes the attestor command with the nonce in $FS_NONCE and
// returns whatever it writes to stdout (the CBOR bundle).
func runAttestor(attestorCmd string, nonceB64 string) ([]byte, error) {
	cmd := exec.Command("sh", "-c", attestorCmd)
	cmd.Env = append(os.Environ(),
		"FS_NONCE="+nonceB64,
	)
	cmd.Stderr = os.Stderr
	var buf bytes.Buffer
	cmd.Stdout = &buf
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("attestor command failed: %w", err)
	}
	if buf.Len() == 0 {
		return nil, fmt.Errorf("attestor produced no bundle on stdout")
	}
	return buf.Bytes(), nil
}

// mtlsClient builds an HTTP client that presents the per-device certificate and
// trusts the server either by CA bundle or by a pinned SPKI fingerprint. Pinning
// is the "no other trust" path: a single expected server identity, no trust store.
func mtlsClient(certPath, keyPath, caPath, serverPin string) (*http.Client, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("loading client credential: %w", err)
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}

	if serverPin != "" {
		pin := strings.ToLower(strings.TrimSpace(serverPin))
		if _, err := hex.DecodeString(pin); err != nil || len(pin) != 64 {
			return nil, fmt.Errorf("--server-pin must be 64 hex chars")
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
		pem, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("reading --server-ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("--server-ca contained no certificates")
		}
		tc.RootCAs = pool
	}

	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}}, nil
}

// openSession opens a challenge-response session and returns its URL and the
// nonce as the base64 string the verifier issued (passed straight to the attestor).
func openSession(client *http.Client, base string) (sessionURL, nonceB64 string, err error) {
	base = strings.TrimRight(base, "/")
	resp, err := client.Post(base+"/challenge-response/v1/newSession?nonceSize=32", "application/json", nil)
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
	if sessionURL, err = resolveRef(base, loc); err != nil {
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

// submitEvidence posts the bundle to the session and returns the EAR.
func submitEvidence(client *http.Client, sessionURL string, wire []byte) ([]byte, error) {
	req, err := http.NewRequest(http.MethodPost, sessionURL, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", bundle.EvidenceMediaType)
	resp, err := client.Do(req)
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
