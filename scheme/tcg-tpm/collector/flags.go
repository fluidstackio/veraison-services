// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"strings"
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

	bootstrapCAKey        string
	publicURL             string
	attestorBins          archFlags
	packagingDir          string
	onboardFile           string
	onboardDefaultTTL     time.Duration
	onboardMaxTTL         time.Duration
	requireBoundBootstrap bool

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
	flag.StringVar(&f.bootstrapCAKey, "bootstrap-ca-key", "", "bootstrap CA key PEM; enables the onboarding API (POST /v1/onboard on the services listener) that mints EK-bound single-use bootstrap credentials")
	flag.StringVar(&f.publicURL, "public-url", "", "collector URL devices dial, rendered into onboarding bundles (required with --bootstrap-ca-key)")
	flag.Var(&f.attestorBins, "attestor-bin", "arch=path of a cross-built fs-tpm-attestor to ship in onboarding bundles; repeatable (e.g. arm64=/opt/attestor/linux-arm64/fs-tpm-attestor)")
	flag.StringVar(&f.packagingDir, "packaging-dir", "", "directory holding first-boot.sh and templates/fs-attestor.conf.in for onboarding bundles (required with --bootstrap-ca-key)")
	flag.StringVar(&f.onboardFile, "onboard-file", "", "JSON file recording issued onboarding credentials and their use; omit to keep in memory only (single-use then does not survive a restart)")
	flag.DurationVar(&f.onboardDefaultTTL, "onboard-default-validity", 24*time.Hour, "bootstrap credential lifetime when the request names none")
	flag.DurationVar(&f.onboardMaxTTL, "onboard-max-validity", admission.MaxBoundBootstrapValidity, "longest bootstrap credential the onboarding API will issue (hard cap 168h)")
	flag.BoolVar(&f.requireBoundBootstrap, "require-bound-bootstrap", false, "refuse enrolment with a bootstrap credential that is not EK-bound (legacy ZTP overlays)")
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
	case f.bootstrapCAKey != "" && f.servicesListen == "":
		return fmt.Errorf("--bootstrap-ca-key (onboarding) needs --services-listen: the API is served there")
	case f.bootstrapCAKey != "" && (f.publicURL == "" || f.packagingDir == "" || len(f.attestorBins) == 0):
		return fmt.Errorf("--bootstrap-ca-key (onboarding) needs --public-url, --packaging-dir and at least one --attestor-bin")
	case f.bootstrapCAKey != "" && (f.onboardMaxTTL > admission.MaxBoundBootstrapValidity || f.onboardMaxTTL <= 0):
		return fmt.Errorf("--onboard-max-validity must be within (0, %s]", admission.MaxBoundBootstrapValidity)
	case f.bootstrapCAKey != "" && (f.onboardDefaultTTL <= 0 || f.onboardDefaultTTL > f.onboardMaxTTL):
		return fmt.Errorf("--onboard-default-validity must be within (0, --onboard-max-validity]")
	}
	return nil
}

// archFlags collects repeated --attestor-bin arch=path pairs.
type archFlags map[string]string

func (a *archFlags) String() string {
	var parts []string
	for k, v := range *a {
		parts = append(parts, k+"="+v)
	}
	return strings.Join(parts, ",")
}

func (a *archFlags) Set(v string) error {
	arch, path, ok := strings.Cut(v, "=")
	if !ok || arch == "" || path == "" {
		return fmt.Errorf("--attestor-bin wants arch=path, got %q", v)
	}
	if *a == nil {
		*a = archFlags{}
	}
	(*a)[arch] = path
	return nil
}
