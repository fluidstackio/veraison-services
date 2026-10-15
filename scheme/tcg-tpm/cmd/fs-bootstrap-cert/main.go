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
// In production these are rendered per device from foundry into the ZTP overlay.
// This command is the lab / dev stand-in for that rendering step.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net/url"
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
		days       = flag.Int("days", 30, "bootstrap certificate validity in days (keep short; it is renewable)")
		outCert    = flag.String("out-cert", "", "output path for the bootstrap cert PEM (default bootstrap-<node>.crt)")
		outKey     = flag.String("out-key", "", "output path for the bootstrap key PEM (default bootstrap-<node>.key)")
	)
	flag.Parse()

	if *caCertPath == "" || *caKeyPath == "" || *nodeID == "" {
		return fmt.Errorf("--ca-cert, --ca-key and --node-id are required")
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

	certPEM, keyPEM, cert, err := mintBootstrapCert(caCert, caKey, *nodeID, time.Duration(*days)*24*time.Hour)
	if err != nil {
		return err
	}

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
	return nil
}

// mintBootstrapCert generates a device key and signs a bootstrap client cert
// with caKey. The cert carries only the node-id URI SAN -- it is not EK-bound --
// and is client-auth only. The node-id SAN uses the same prefix admission reads
// (admission.URNNodeID / admission.NodeIDFromCert), so the collector can extract
// the node identity, but no ek-sha256 SAN is present.
func mintBootstrapCert(caCert *x509.Certificate, caKey crypto.Signer, nodeID string, validity time.Duration) (certPEM, keyPEM []byte, cert *x509.Certificate, err error) {
	if caCert == nil || caKey == nil {
		return nil, nil, nil, fmt.Errorf("bootstrap CA cert and key are required")
	}
	if nodeID == "" {
		return nil, nil, nil, fmt.Errorf("node id is required")
	}
	if validity == 0 {
		validity = 30 * 24 * time.Hour
	}

	// Only the node-id SAN -- no EK binding. Built here (not via admission.ClientSANs,
	// which is EK-bound), matching the prefix admission.NodeIDFromCert reads.
	nodeURI, err := url.Parse(admission.URNNodeID + nodeID)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("building node-id SAN: %w", err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generating device key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generating serial: %w", err)
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: nodeID},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		URIs:                  []*url.URL{nodeURI},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, key.Public(), caKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("signing bootstrap certificate: %w", err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parsing minted certificate: %w", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("marshalling device key: %w", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, cert, nil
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
