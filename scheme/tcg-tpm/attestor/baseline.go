// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/base64"
	"flag"
	"fmt"
	"net/http"
	"net/url"

	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// runBaseline records this device's current PCRs as the golden reference values for
// its firmware class (TOFU). It connects back to the baseline server exactly as
// attest does -- same per-device credential and pinned server -- so here --collector
// is the baseline server's URL. The baseline server verifies the quote is a genuine,
// fresh TPM signature before provisioning the PCRs; it does not judge the values.
func runBaseline(args []string) error {
	fs := flag.NewFlagSet("baseline", flag.ExitOnError)
	cc := addClientFlags(fs)
	clientCert := fs.String("client-cert", "", "per-device client cert PEM (required)")
	clientKey := fs.String("client-key", "", "per-device client key PEM (required)")
	_ = fs.Parse(args)

	if *clientCert == "" || *clientKey == "" {
		return fmt.Errorf("--client-cert and --client-key are required")
	}
	if err := cc.check(); err != nil {
		return err
	}
	if cc.nodeID == "" {
		return fmt.Errorf("--node-id is required (it must match the quote and the channel cert)")
	}
	httpc, err := dialer(*clientCert, *clientKey, cc.serverCA, cc.serverPin)
	if err != nil {
		return err
	}
	ag := newExecAgent(cc.quoteCfg(), "", "")

	resp, err := baselineFlow(ag, httpc, cc.collector)
	if err != nil {
		return err
	}
	fmt.Printf("baselined class %q (golden PCRs %v, provisioned=%v)\n", resp.Class, resp.PCRs, resp.Provisioned)
	return nil
}

// baselineFlow asks for a nonce, quotes over it, and submits the quote plus the AK
// public key so the baseline server can verify the signature and record the PCRs.
func baselineFlow(ag tpmAgent, httpc *http.Client, base string) (*wire.BaselineResponse, error) {
	var ch wire.BaselineChallengeResponse
	if err := getJSON(httpc, base+wire.PathBaselineChallenge, &ch); err != nil {
		return nil, fmt.Errorf("baseline/challenge: %w", err)
	}
	if ch.BaselineID == "" {
		return nil, fmt.Errorf("baseline/challenge: no baseline_id")
	}
	nonce, err := decodeNonce(ch.NonceB64)
	if err != nil {
		return nil, fmt.Errorf("baseline/challenge: %w", err)
	}
	ev, err := ag.Quote(nonce)
	if err != nil {
		return nil, fmt.Errorf("quote: %w", err)
	}
	akPEM, _, _, err := ag.AK()
	if err != nil {
		return nil, fmt.Errorf("reading AK: %w", err)
	}

	var resp wire.BaselineResponse
	u := base + wire.PathBaselineMeasurements + "?" + url.Values{wire.QueryBaselineID: {ch.BaselineID}}.Encode()
	if err := postJSON(httpc, u, wire.BaselineMeasurementsRequest{
		BundleB64: base64.StdEncoding.EncodeToString(ev),
		AKPubPEM:  akPEM,
	}, &resp); err != nil {
		return nil, fmt.Errorf("baseline/measurements: %w", err)
	}
	return &resp, nil
}
