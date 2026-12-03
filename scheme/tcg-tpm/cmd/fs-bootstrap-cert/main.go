// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Command fs-bootstrap-cert mints a per-device bootstrap credential: an ECDSA
// key and a client certificate signed by the bootstrap CA, carrying only the
// device's node-id SAN.
//
// This is the credential a device presents at /v1/enroll to open the enrollment
// channel. It is a bearer credential, deliberately NOT EK-bound: it carries no
// ek-sha256 SAN and asserts nothing about the TPM. The collector's enrollOnly
// middleware only checks that it chains to the bootstrap CA and reads the
// node-id from its SAN; the device's TPM identity is established inside the
// channel by EK-chain validation and credential activation.
//
// With --host it mints an fsattest host bootstrap credential instead: node-id
// and urn:fluidstack:kind:spdm-host SANs, no EK, single-use, at most 7 days,
// accepted only on /v1/enroll/host (docs/fsattest-callback.md).
//
// In production these are rendered per device from foundry into the ZTP overlay.
// This command is the lab / dev stand-in for that rendering step.
package main

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "fs-bootstrap-cert: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		caCertPath = flag.String("ca-cert", "", "bootstrap CA certificate, PEM (required)")
		caKeyPath  = flag.String("ca-key", "", "bootstrap CA private key, PEM PKCS#8/EC (required)")
		nodeID     = flag.String("node-id", "", "device identity; becomes the node-id SAN and CN (required)")
		days       = flag.Int("days", 30, "bootstrap certificate validity in days (keep short; it is renewable); capped at 7 with --ek-sha256")
		ekSHA256   = flag.String("ek-sha256", "", "bind the credential to this TPM EK (hex sha-256 of the EK public key, or of the EK certificate: foundry's ek_cert_hash): single-use, max 7 days")
		host       = flag.Bool("host", false, "mint an fsattest SPDM host bootstrap credential (kind spdm-host, no EK): single-use, max 7 days, default 7")
		outCert    = flag.String("out-cert", "", "output path for the bootstrap cert PEM (default bootstrap-<node>.crt)")
		outKey     = flag.String("out-key", "", "output path for the bootstrap key PEM (default bootstrap-<node>.key)")
	)
	flag.Parse()

	if *caCertPath == "" || *caKeyPath == "" || *nodeID == "" {
		return fmt.Errorf("--ca-cert, --ca-key and --node-id are required")
	}
	var kind string
	if *host {
		if *ekSHA256 != "" {
			return fmt.Errorf("--host and --ek-sha256 are exclusive: a host credential has no EK")
		}
		kind = admission.KindSPDMHost
		if !flagSet("days") {
			*days = 7
		}
	}
	if *outCert == "" {
		*outCert = "bootstrap-" + *nodeID + ".crt"
	}
	if *outKey == "" {
		*outKey = "bootstrap-" + *nodeID + ".key"
	}

	caCert, err := loadCert(*caCertPath)
	if err != nil {
		return fmt.Errorf("CA cert: %w", err)
	}
	caKey, err := loadPrivateKey(*caKeyPath)
	if err != nil {
		return fmt.Errorf("CA key: %w", err)
	}

	bs, err := admission.MintBootstrap(admission.BootstrapParams{
		NodeID: *nodeID, EKSHA256: *ekSHA256, Kind: kind, Validity: time.Duration(*days) * 24 * time.Hour,
		CACert: caCert, CAKey: caKey,
	})
	if err != nil {
		return err
	}
	certPEM, keyPEM, cert := bs.CertPEM, bs.KeyPEM, bs.Cert

	if err := os.WriteFile(*outCert, certPEM, 0o644); err != nil {
		return fmt.Errorf("writing cert: %w", err)
	}
	if err := os.WriteFile(*outKey, keyPEM, 0o600); err != nil {
		return fmt.Errorf("writing key: %w", err)
	}

	fmt.Printf("issued bootstrap cert for %s\n", *nodeID)
	fmt.Printf("  cert:     %s\n", *outCert)
	fmt.Printf("  key:      %s (device-only; do not retain centrally)\n", *outKey)
	fmt.Printf("  not after:%s\n", cert.NotAfter.UTC().Format(time.RFC3339))
	fmt.Printf("  node SAN: %s%s\n", admission.URNNodeID, *nodeID)
	if *ekSHA256 != "" {
		fmt.Printf("  ek SAN:   %s%s (single-use, EK-bound)\n", admission.URNEKSHA256, *ekSHA256)
		fmt.Printf("  sha256:   %s\n", bs.SHA256)
	}
	if *host {
		fmt.Printf("  kind SAN: %s%s (single-use, host)\n", admission.URNKind, admission.KindSPDMHost)
		fmt.Printf("  sha256:   %s\n", bs.SHA256)
	}
	return nil
}

// flagSet reports whether the named flag was given on the command line.
func flagSet(name string) bool {
	set := false
	flag.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}

// mintBootstrapCert is the unbound form, kept for the tests and any caller of
// the old signature; new code uses admission.MintBootstrap directly.
func mintBootstrapCert(caCert *x509.Certificate, caKey crypto.Signer, nodeID string, validity time.Duration) (certPEM, keyPEM []byte, cert *x509.Certificate, err error) {
	if validity == 0 {
		validity = 30 * 24 * time.Hour
	}
	bs, err := admission.MintBootstrap(admission.BootstrapParams{NodeID: nodeID, Validity: validity, CACert: caCert, CAKey: caKey})
	if err != nil {
		return nil, nil, nil, err
	}
	return bs.CertPEM, bs.KeyPEM, bs.Cert, nil
}

func loadCert(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if block, _ := pem.Decode(data); block != nil {
		data = block.Bytes
	}
	return x509.ParseCertificate(data)
}

func loadPrivateKey(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	der := data
	if block, _ := pem.Decode(data); block != nil {
		der = block.Bytes
	}
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		s, ok := k.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("key is not a signer")
		}
		return s, nil
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	return nil, fmt.Errorf("unsupported private key format (want PKCS#8 or SEC1 EC)")
}
