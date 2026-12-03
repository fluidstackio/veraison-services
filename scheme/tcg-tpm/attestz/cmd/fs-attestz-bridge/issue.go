// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/attestz/certutil"
)

// Issuance API: how a device-mode switch obtains its IAK and IDevID
// certificates. The switch has no identity yet, so this listener does not ask
// for a client certificate; the single-use token minted into its package is
// the authorisation, and the serial it names is the binding. The bridge acts
// as the "vendor" for such switches with its self-vendor CA, which it also
// trusts at enrollment. A native Arista switch never calls this: its certs
// come from the factory.

const (
	issueCertValidity = 10 * 365 * 24 * time.Hour
	issueMaxBody      = 64 << 10
	issuePath         = "/v1/issue"
)

type issueRequest struct {
	Token               string `json:"token"`
	Serial              string `json:"serial"`
	IAKPubPEM           string `json:"iak_pub_pem"`
	IDevIDPubPEM        string `json:"idevid_pub_pem"`
	ChassisManufacturer string `json:"chassis_manufacturer,omitempty"`
	ChassisPartNumber   string `json:"chassis_part_number,omitempty"`
}

type issueResponse struct {
	IAKCertPEM    string `json:"iak_cert_pem"`
	IDevIDCertPEM string `json:"idevid_cert_pem"`
	VendorCAPEM   string `json:"vendor_ca_pem"`
}

type issuer struct {
	store  *packageStore
	caCert *x509.Certificate
	caKey  crypto.Signer
	log    *log.Logger
	now    func() time.Time
}

func newIssuer(store *packageStore, caCert *x509.Certificate, caKey crypto.Signer, logger *log.Logger) (*issuer, error) {
	if store == nil || caCert == nil || caKey == nil {
		return nil, errors.New("issuer needs a package store and the self-vendor CA cert + key")
	}
	if !caCert.IsCA {
		return nil, errors.New("self-vendor CA cert is not a CA")
	}
	if !certutil.SamePublicKey(caCert.PublicKey, caKey.Public()) {
		return nil, errors.New("self-vendor CA key does not match its cert")
	}
	if logger == nil {
		logger = log.Default()
	}
	return &issuer{store: store, caCert: caCert, caKey: caKey, log: logger, now: time.Now}, nil
}

func (i *issuer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+issuePath, i.handleIssue)
	return mux
}

func (i *issuer) handleIssue(w http.ResponseWriter, r *http.Request) {
	var req issueRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, issueMaxBody))
	if err := dec.Decode(&req); err != nil {
		i.fail(w, r, 400, "bad request body: "+err.Error())
		return
	}
	if req.Token == "" || req.Serial == "" || req.IAKPubPEM == "" || req.IDevIDPubPEM == "" {
		i.fail(w, r, 400, "token, serial, iak_pub_pem and idevid_pub_pem are required")
		return
	}
	iakPub, err := parseECDSAPubPEM(req.IAKPubPEM)
	if err != nil {
		i.fail(w, r, 400, "iak_pub_pem: "+err.Error())
		return
	}
	idevPub, err := parseECDSAPubPEM(req.IDevIDPubPEM)
	if err != nil {
		i.fail(w, r, 400, "idevid_pub_pem: "+err.Error())
		return
	}
	if certutil.SamePublicKey(iakPub, idevPub) {
		i.fail(w, r, 400, "IAK and IDevID must be distinct keys")
		return
	}

	// Validate before consuming: nothing is burnt on a malformed request.
	rec, err := i.store.consume(req.Token, req.Serial, i.now())
	if err != nil {
		var ie *issueError
		if errors.As(err, &ie) {
			i.fail(w, r, ie.status, ie.msg)
			return
		}
		i.fail(w, r, 500, "store: "+err.Error())
		return
	}

	iak, err := certutil.IssueLeaf(i.caCert, i.caKey, iakPub, certutil.Template{
		Subject: certutil.SubjectWithSerial("IAK", req.Serial), Role: certutil.RoleAttestation, Validity: issueCertValidity,
	})
	if err != nil {
		i.fail(w, r, 500, "issuing IAK cert: "+err.Error())
		return
	}
	tmpl := certutil.Template{
		Subject: certutil.SubjectWithSerial("IDevID", req.Serial), Role: certutil.RoleDevID, Validity: issueCertValidity,
	}
	if rec.ServerName != "" {
		tmpl.DNSNames = []string{rec.ServerName}
	}
	idev, err := certutil.IssueLeaf(i.caCert, i.caKey, idevPub, tmpl)
	if err != nil {
		i.fail(w, r, 500, "issuing IDevID cert: "+err.Error())
		return
	}
	i.log.Printf("issue: node=%s serial=%s chassis=%q/%q from %s: IAK+IDevID issued (token consumed)",
		rec.NodeID, req.Serial, req.ChassisManufacturer, req.ChassisPartNumber, r.RemoteAddr)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(issueResponse{
		IAKCertPEM: certutil.CertPEM(iak), IDevIDCertPEM: certutil.CertPEM(idev), VendorCAPEM: certutil.CertPEM(i.caCert),
	})
}

func (i *issuer) fail(w http.ResponseWriter, r *http.Request, code int, msg string) {
	i.log.Printf("issue: %d %s from %s", code, msg, r.RemoteAddr)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func parseECDSAPubPEM(s string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(s))
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("not a PUBLIC KEY PEM block")
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("key is %T, not ECDSA", k)
	}
	return pub, nil
}

// serveIssue runs the issuance listener until ctx is done.
func serveIssue(ctx context.Context, addr, certPath, keyPath string, i *issuer) error {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return fmt.Errorf("issue listener credential: %w", err)
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           i.handler(),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}},
		ReadHeaderTimeout: 10 * time.Second,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServeTLS("", "") }()
	i.log.Printf("fs-attestz-bridge issuance API listening on %s (%s)", addr, issuePath)
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdown)
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
