// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"time"
)

type flags struct {
	listen string

	serverCert string
	serverKey  string

	enrollmentCACert string
	enrollmentCAKey  string
	bootstrapCACert  string
	stCACert         string

	pinFile       string
	ekAllowlist   string
	eventsFile    string
	enrollLogDir  string
	anchorReplace bool

	servicesListen  string
	servicesCACert  string
	endorsementFile string

	veraisonURL        string
	veraisonClientCert string
	veraisonClientKey  string
	veraisonCA         string
	veraisonPin        string
	provisionURL       string

	certValidity time.Duration
	enrollTTL    time.Duration
	attestTTL    time.Duration
}

func parseFlags() *flags {
	f := &flags{}
	flag.StringVar(&f.listen, "listen", ":9443", "address to serve the mTLS API on")
	flag.StringVar(&f.serverCert, "server-cert", "", "collector server certificate PEM (required)")
	flag.StringVar(&f.serverKey, "server-key", "", "collector server key PEM (required)")
	flag.StringVar(&f.enrollmentCACert, "enrollment-ca-cert", "", "enrollment CA cert PEM; signs per-device certs (required)")
	flag.StringVar(&f.enrollmentCAKey, "enrollment-ca-key", "", "enrollment CA key PEM (required)")
	flag.StringVar(&f.bootstrapCACert, "bootstrap-ca-cert", "", "CA PEM accepted on enroll routes (bootstrap / IDevID) (required)")
	flag.StringVar(&f.stCACert, "st-ca-cert", "", "ST TPM CA PEM, to chain device EK certs (required)")
	flag.StringVar(&f.pinFile, "pin-file", "pins.json", "pin registry JSON")
	flag.StringVar(&f.ekAllowlist, "ek-allowlist", "", "optional file of endorsed EK sha-256 fingerprints, one per line (the ODM/foundry inventory); omit to disable (lab)")
	flag.StringVar(&f.eventsFile, "events-file", "", "optional JSONL interaction log for the dashboard; omit to keep events in memory only")
	flag.StringVar(&f.enrollLogDir, "enroll-log-dir", "", "optional directory for signed per-enrollment transcripts (the collector's own, and devices' uploaded ones); omit to disable")
	flag.BoolVar(&f.anchorReplace, "replace-anchor-on-reenroll", false, "key each device's AK anchor deterministically so a re-enrollment replaces its prior anchor (one live anchor per node); REQUIRES the Veraison store configured to replace duplicates (store force)")
	flag.StringVar(&f.servicesListen, "services-listen", "", "optional address for the services-facing endorsement API (its own listener/port); omit to disable")
	flag.StringVar(&f.servicesCACert, "services-ca-cert", "", "CA PEM whose clients may read the services API (required with --services-listen)")
	flag.StringVar(&f.endorsementFile, "endorsement-file", "", "optional JSON file to persist the latest-EAR store across restarts; omit to keep it in memory only")
	flag.StringVar(&f.veraisonURL, "veraison-url", "", "Veraison verification base URL (required)")
	flag.StringVar(&f.veraisonClientCert, "veraison-client-cert", "", "collector's client cert to Veraison, PEM (required)")
	flag.StringVar(&f.veraisonClientKey, "veraison-client-key", "", "collector's client key to Veraison, PEM (required)")
	flag.StringVar(&f.veraisonCA, "veraison-ca", "", "PEM bundle to verify Veraison")
	flag.StringVar(&f.veraisonPin, "veraison-pin", "", "hex sha-256 of Veraison's server SPKI to pin")
	flag.StringVar(&f.provisionURL, "provision-url", "", "Veraison provisioning base URL (e.g. https://HOST:9443); enrolment provisions the AK anchor there. Omit to disable (lab: provision manually)")
	flag.DurationVar(&f.certValidity, "cert-validity", 72*time.Hour, "per-device cert lifetime (keep short; it is renewable)")
	flag.DurationVar(&f.enrollTTL, "enroll-ttl", 2*time.Minute, "single-use enroll_id lifetime")
	flag.DurationVar(&f.attestTTL, "attest-ttl", 2*time.Minute, "single-use attest_id lifetime")
	flag.Parse()
	return f
}

func (f *flags) validate() error {
	switch {
	case f.serverCert == "" || f.serverKey == "":
		return fmt.Errorf("--server-cert and --server-key are required")
	case f.enrollmentCACert == "" || f.enrollmentCAKey == "":
		return fmt.Errorf("--enrollment-ca-cert and --enrollment-ca-key are required")
	case f.bootstrapCACert == "":
		return fmt.Errorf("--bootstrap-ca-cert is required")
	case f.stCACert == "":
		return fmt.Errorf("--st-ca-cert is required")
	case f.veraisonURL == "":
		return fmt.Errorf("--veraison-url is required")
	case f.veraisonClientCert == "" || f.veraisonClientKey == "":
		return fmt.Errorf("--veraison-client-cert and --veraison-client-key are required")
	case f.veraisonCA == "" && f.veraisonPin == "":
		return fmt.Errorf("one of --veraison-ca or --veraison-pin is required")
	case f.servicesListen != "" && f.servicesCACert == "":
		return fmt.Errorf("--services-ca-cert is required with --services-listen")
	}
	return nil
}
