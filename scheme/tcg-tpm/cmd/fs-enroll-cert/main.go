// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Command fs-enroll-cert mints the per-device mTLS client certificate for an
// Opengear CM8100 and records its pin on the public side.
//
// It is the channel half of enrollment, run once per device after the EK has
// been validated and the AK bound: the certificate is signed by the enrollment
// CA and bound to this device's EK, and the pin registry gets the exact cert and
// EK fingerprints the attestation gateway will hold the device to. The generated
// private key is written once, for the device, and never kept centrally.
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
		fmt.Fprintf(os.Stderr, "fs-enroll-cert: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		caCertPath = flag.String("ca-cert", "", "enrollment CA certificate, PEM (required)")
		caKeyPath  = flag.String("ca-key", "", "enrollment CA private key, PEM PKCS#8/EC (required)")
		ekPath     = flag.String("ek-pub", "", "device EK public key, PEM or DER SubjectPublicKeyInfo (required)")
		akPath     = flag.String("ak-pub", "", "device AK public key, PEM or DER (optional, recorded in the pin)")
		nodeID     = flag.String("node-id", "", "device identity; must match the attestation node_id (required)")
		days       = flag.Int("days", 90, "client certificate validity in days")
		outCert    = flag.String("out-cert", "", "output path for the client cert PEM (default client-<node>.crt)")
		outKey     = flag.String("out-key", "", "output path for the client key PEM (default client-<node>.key)")
		pinFile    = flag.String("pin-file", "pins.json", "pin registry JSON to upsert")
	)
	flag.Parse()

	switch {
	case *caCertPath == "", *caKeyPath == "", *ekPath == "", *nodeID == "":
		return fmt.Errorf("--ca-cert, --ca-key, --ek-pub and --node-id are required")
	}
	if *outCert == "" {
		*outCert = "client-" + *nodeID + ".crt"
	}
	if *outKey == "" {
		*outKey = "client-" + *nodeID + ".key"
	}

	caCert, err := loadCert(*caCertPath)
	if err != nil {
		return fmt.Errorf("CA cert: %w", err)
	}
	caKey, err := loadPrivateKey(*caKeyPath)
	if err != nil {
		return fmt.Errorf("CA key: %w", err)
	}
	ekPub, err := loadPublicKey(*ekPath)
	if err != nil {
		return fmt.Errorf("EK public key: %w", err)
	}
	var akPub crypto.PublicKey
	if *akPath != "" {
		if akPub, err = loadPublicKey(*akPath); err != nil {
			return fmt.Errorf("AK public key: %w", err)
		}
	}

	ic, err := admission.IssueClientCert(admission.IssueParams{
		NodeID:   *nodeID,
		EKPub:    ekPub,
		AKPub:    akPub,
		CACert:   caCert,
		CAKey:    caKey,
		Validity: time.Duration(*days) * 24 * time.Hour,
	})
	if err != nil {
		return err
	}

	if err := os.WriteFile(*outCert, ic.CertPEM, 0o644); err != nil {
		return fmt.Errorf("writing cert: %w", err)
	}
	if err := os.WriteFile(*outKey, ic.KeyPEM, 0o600); err != nil {
		return fmt.Errorf("writing key: %w", err)
	}

	reg, err := admission.LoadRegistry(*pinFile)
	if err != nil {
		return err
	}
	if err := reg.Upsert(ic.Entry); err != nil {
		return fmt.Errorf("recording pin: %w", err)
	}
	if err := reg.Save(*pinFile); err != nil {
		return fmt.Errorf("saving pin registry: %w", err)
	}

	fmt.Printf("issued client cert for %s\n", *nodeID)
	fmt.Printf("  cert:     %s\n", *outCert)
	fmt.Printf("  key:      %s (device-only; do not retain centrally)\n", *outKey)
	fmt.Printf("  cert fp:  %s\n", ic.Entry.ClientCertSHA256)
	fmt.Printf("  ek fp:    %s\n", ic.Entry.EKSHA256)
	fmt.Printf("  not after:%s\n", ic.Entry.NotAfter)
	fmt.Printf("  pinned in %s\n", *pinFile)
	return nil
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

func loadPublicKey(path string) (crypto.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	der := data
	if block, _ := pem.Decode(data); block != nil {
		der = block.Bytes
	}
	return x509.ParsePKIXPublicKey(der)
}
