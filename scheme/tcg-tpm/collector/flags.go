// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
)

type flags struct {
	veraisonURL string
	clientCert  string
	clientKey   string
	serverCA    string
	serverPin   string
	attestorCmd string
	out         string
	earOut      string
}

func parseFlags() *flags {
	f := &flags{}
	flag.StringVar(&f.veraisonURL, "veraison-url", "", "Veraison verification base URL (required)")
	flag.StringVar(&f.clientCert, "client-cert", "", "per-device client certificate PEM (required)")
	flag.StringVar(&f.clientKey, "client-key", "", "per-device client key PEM (required)")
	flag.StringVar(&f.serverCA, "server-ca", "", "PEM bundle to verify the server")
	flag.StringVar(&f.serverPin, "server-pin", "", "hex sha-256 of the server cert SubjectPublicKeyInfo to pin")
	flag.StringVar(&f.attestorCmd, "attestor-cmd", "",
		`command that emits the CBOR bundle on stdout, with the nonce in $FS_NONCE `+
			`(e.g. 'ssh dev fs-tpm-attestor --node-id X --nonce "$FS_NONCE" --out -') (required)`)
	flag.StringVar(&f.out, "out", "", "optionally save the collected bundle here")
	flag.StringVar(&f.earOut, "ear-out", "", "optionally write the attestation result (EAR) here")
	flag.Parse()
	return f
}

func (f *flags) validate() error {
	switch {
	case f.veraisonURL == "":
		return fmt.Errorf("--veraison-url is required")
	case f.clientCert == "" || f.clientKey == "":
		return fmt.Errorf("--client-cert and --client-key are required (the per-device credential)")
	case f.attestorCmd == "":
		return fmt.Errorf("--attestor-cmd is required")
	case f.serverCA == "" && f.serverPin == "":
		return fmt.Errorf("one of --server-ca or --server-pin is required")
	}
	return nil
}
