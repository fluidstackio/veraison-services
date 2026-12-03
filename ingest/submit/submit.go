// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package submit posts CoRIMs to Veraison's provisioning service and treats
// anything but an explicit success as failure, so a reference value that did
// not land is never reported as provisioned.
package submit

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	SubmitPath        = "/endorsement-provisioning/v1/submit"
	sessionMediaType  = "application/vnd.veraison.provisioning-session+json"
	MediaTypeSigned   = "application/rim+cose"
	MediaTypeUnsigned = "application/rim+cbor"
)

// Client reaches one provisioning service. Auth is whichever the deployment
// uses: mTLS (the lab) or basic (the cluster's keycloak-backed provisioner
// role); both may be empty for a lab with auth: none.
type Client struct {
	BaseURL    string
	CAFile     string
	ClientCert string
	ClientKey  string
	Username   string
	// PasswordFile keeps the secret out of argv and the environment.
	PasswordFile string
	Timeout      time.Duration
	http         *http.Client
	password     string
}

func (c *Client) init() error {
	if c.http != nil {
		return nil
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.CAFile != "" {
		pemBytes, err := os.ReadFile(c.CAFile)
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return fmt.Errorf("%s: no CA certificate", c.CAFile)
		}
		tc.RootCAs = pool
	}
	if c.ClientCert != "" || c.ClientKey != "" {
		cert, err := tls.LoadX509KeyPair(c.ClientCert, c.ClientKey)
		if err != nil {
			return fmt.Errorf("client credential: %w", err)
		}
		tc.Certificates = []tls.Certificate{cert}
	}
	if c.PasswordFile != "" {
		b, err := os.ReadFile(c.PasswordFile)
		if err != nil {
			return err
		}
		c.password = strings.TrimSpace(string(b))
	}
	to := c.Timeout
	if to <= 0 {
		to = 60 * time.Second
	}
	c.http = &http.Client{Timeout: to, Transport: &http.Transport{TLSClientConfig: tc}}
	return nil
}

// Submit posts one CoRIM. signed selects the media type; profile goes in the
// media-type parameter and must equal the CoRIM's own profile or VTS refuses.
func (c *Client) Submit(ctx context.Context, data []byte, signed bool, profile string) error {
	if err := c.init(); err != nil {
		return err
	}
	mt := MediaTypeUnsigned
	if signed {
		mt = MediaTypeSigned
	}
	if profile == "" {
		return errors.New("a profile is required to submit (the scheme is selected by it)")
	}
	url := strings.TrimRight(c.BaseURL, "/") + SubmitPath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", fmt.Sprintf(`%s; profile="%s"`, mt, profile))
	req.Header.Set("Accept", sessionMediaType)
	if c.Username != "" {
		req.SetBasicAuth(c.Username, c.password)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("submit: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("provisioning rejected: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	var r struct {
		Status        string `json:"status"`
		FailureReason string `json:"failure-reason"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return fmt.Errorf("provisioning: unexpected response: %s", strings.TrimSpace(string(body)))
	}
	if !strings.EqualFold(r.Status, "success") && !strings.EqualFold(r.Status, "complete") {
		return fmt.Errorf("provisioning status %q: %s", r.Status, r.FailureReason)
	}
	return nil
}
