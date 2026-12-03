// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package device

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/attestz/certutil"
)

// Issuance client: a device-mode switch obtaining its IAK and IDevID
// certificates from the bridge with the single-use token from its package.
// The private keys stay here; only public halves go over the wire, and every
// returned certificate is checked against the key it is supposed to certify
// and against the CA the bridge says issued it, before anything is stored.

// IssueRequest is the body of POST /v1/issue (docs/dashboard-contract.md).
type IssueRequest struct {
	Token               string `json:"token"`
	Serial              string `json:"serial"`
	IAKPubPEM           string `json:"iak_pub_pem"`
	IDevIDPubPEM        string `json:"idevid_pub_pem"`
	ChassisManufacturer string `json:"chassis_manufacturer,omitempty"`
	ChassisPartNumber   string `json:"chassis_part_number,omitempty"`
}

// IssueResponse is what comes back.
type IssueResponse struct {
	IAKCertPEM    string `json:"iak_cert_pem"`
	IDevIDCertPEM string `json:"idevid_cert_pem"`
	VendorCAPEM   string `json:"vendor_ca_pem"`
}

// Issued is the verified result.
type Issued struct {
	IAKCert    *x509.Certificate
	IDevIDCert *x509.Certificate
	VendorCA   *x509.Certificate
}

// PublicKeyPEM encodes a public key as a PKIX PEM block.
func PublicKeyPEM(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// RequestCerts posts the public keys with the token and verifies the reply.
// caPEM pins the bridge's issuance listener (bridge-services-ca.crt).
func RequestCerts(ctx context.Context, issueURL, caPEM string, req IssueRequest, iakPub, idevidPub crypto.PublicKey) (*Issued, error) {
	if !strings.HasPrefix(issueURL, "https://") {
		return nil, errors.New("issue: URL must be https")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(caPEM)) {
		return nil, errors.New("issue: bridge-services CA contained no certificates")
	}
	httpc := &http.Client{
		Timeout:   60 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool}},
	}
	var err error
	if req.IAKPubPEM, err = PublicKeyPEM(iakPub); err != nil {
		return nil, fmt.Errorf("issue: IAK public key: %w", err)
	}
	if req.IDevIDPubPEM, err = PublicKeyPEM(idevidPub); err != nil {
		return nil, fmt.Errorf("issue: IDevID public key: %w", err)
	}
	req.Token = strings.TrimSpace(req.Token)
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(issueURL, "/")+"/v1/issue", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	resp, err := httpc.Do(hreq)
	if err != nil {
		return nil, fmt.Errorf("issue: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		if e.Error == "" {
			e.Error = strings.TrimSpace(string(data))
		}
		return nil, fmt.Errorf("issue: bridge refused (%s): %s", resp.Status, e.Error)
	}
	var out IssueResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("issue: decoding response: %w", err)
	}
	return verifyIssued(out, req.Serial, iakPub, idevidPub)
}

func verifyIssued(out IssueResponse, serial string, iakPub, idevidPub crypto.PublicKey) (*Issued, error) {
	ca, err := certutil.ParseCertPEM(out.VendorCAPEM)
	if err != nil {
		return nil, fmt.Errorf("issue: vendor CA in response: %w", err)
	}
	iak, err := certutil.ParseCertPEM(out.IAKCertPEM)
	if err != nil {
		return nil, fmt.Errorf("issue: IAK cert in response: %w", err)
	}
	idev, err := certutil.ParseCertPEM(out.IDevIDCertPEM)
	if err != nil {
		return nil, fmt.Errorf("issue: IDevID cert in response: %w", err)
	}
	if !certutil.SamePublicKey(iak.PublicKey, iakPub) {
		return nil, errors.New("issue: the IAK certificate is not over this device's IAK")
	}
	if !certutil.SamePublicKey(idev.PublicKey, idevidPub) {
		return nil, errors.New("issue: the IDevID certificate is not over this device's IDevID key")
	}
	for _, c := range []*x509.Certificate{iak, idev} {
		got, err := certutil.SerialOf(c)
		if err != nil {
			return nil, fmt.Errorf("issue: %w", err)
		}
		if got != serial {
			return nil, fmt.Errorf("issue: certificate %q is bound to serial %q, not %q", c.Subject.CommonName, got, serial)
		}
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	now := time.Now()
	if err := certutil.VerifyChain(iak, pool, nil, now); err != nil {
		return nil, fmt.Errorf("issue: IAK cert: %w", err)
	}
	if err := certutil.VerifyChain(idev, pool, nil, now); err != nil {
		return nil, fmt.Errorf("issue: IDevID cert: %w", err)
	}
	return &Issued{IAKCert: iak, IDevIDCert: idev, VendorCA: ca}, nil
}
