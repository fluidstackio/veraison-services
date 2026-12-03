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
	"os"
	"strings"
	"time"
)

const provSubmitPath = "/endorsement-provisioning/v1/submit"

// provClient submits endorsement CoRIMs to Veraison's provisioning service over an
// mTLS identity, trusting the server by CA bundle or by a pinned SPKI fingerprint.
// It mirrors the collector's provisioning client; baseline provisioning and the
// collector's AK-anchor provisioning speak the same endpoint.
type provClient struct {
	http *http.Client
	url  string
}

func newProvClient(certPath, keyPath, caPath, serverPin, base string) (*provClient, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("loading provisioning client credential: %w", err)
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

	return &provClient{
		http: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}},
		url:  strings.TrimRight(base, "/"),
	}, nil
}

// submit POSTs an unsigned CoRIM and reports whether provisioning succeeded,
// treating a non-2xx response, or a 2xx whose status is not success, as failure so
// a baseline fails closed when the golden values did not land.
func (p *provClient) submit(corimCBOR []byte) error {
	req, err := http.NewRequest(http.MethodPost, p.url+provSubmitPath, bytes.NewReader(corimCBOR))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", fmt.Sprintf(`%s; profile="%s"`, provMediaType, profileString))
	resp, err := p.http.Do(req)
	if err != nil {
		return fmt.Errorf("submitting CoRIM: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("provisioning rejected: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	var r struct {
		Status        string `json:"status"`
		FailureReason string `json:"failure-reason"`
	}
	if json.Unmarshal(body, &r) == nil && r.Status != "" &&
		!strings.EqualFold(r.Status, "success") && !strings.EqualFold(r.Status, "complete") {
		return fmt.Errorf("provisioning status %q: %s", r.Status, r.FailureReason)
	}
	return nil
}
