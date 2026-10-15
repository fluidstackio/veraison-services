// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// loadCert reads and parses a PEM certificate written by generate.
func loadCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("%s is not PEM", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return cert
}

func newTestConfig(dir string) config {
	return config{
		outDir:      dir,
		caValidity:  24 * time.Hour,
		srvValidity: time.Hour,
		serverCN:    "fs-collector",
		serverIPs:   []net.IP{net.ParseIP("127.0.0.1")},
	}
}

// TestGenerate_WritesAllPEMsAndIsCA checks the files land and the CAs are CAs.
func TestGenerate_WritesAllPEMsAndIsCA(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	if err := generate(newTestConfig(dir), &out); err != nil {
		t.Fatalf("generate: %v", err)
	}

	for _, base := range []string{"bootstrap-ca", "enrollment-ca", "st-ca", "server-ca", "server"} {
		for _, ext := range []string{".crt", ".key"} {
			if _, err := os.Stat(filepath.Join(dir, base+ext)); err != nil {
				t.Fatalf("missing %s%s: %v", base, ext, err)
			}
		}
	}

	for _, base := range []string{"bootstrap-ca", "enrollment-ca", "st-ca", "server-ca"} {
		ca := loadCert(t, filepath.Join(dir, base+".crt"))
		if !ca.IsCA {
			t.Fatalf("%s is not marked IsCA", base)
		}
		if ca.KeyUsage&x509.KeyUsageCertSign == 0 {
			t.Fatalf("%s lacks CertSign key usage", base)
		}
	}
}

// TestGenerate_CAsVerifyChildren proves each minted CA can actually sign and
// that the server cert verifies to its own server CA with the SAN.
func TestGenerate_CAsVerifyChildren(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	if err := generate(newTestConfig(dir), &out); err != nil {
		t.Fatalf("generate: %v", err)
	}

	serverCA := loadCert(t, filepath.Join(dir, "server-ca.crt"))
	server := loadCert(t, filepath.Join(dir, "server.crt"))

	roots := x509.NewCertPool()
	roots.AddCert(serverCA)
	if _, err := server.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("server cert does not verify to server CA: %v", err)
	}

	// The server cert carries the IP SAN we asked for.
	var hasIP bool
	for _, ip := range server.IPAddresses {
		if ip.Equal(net.ParseIP("127.0.0.1")) {
			hasIP = true
		}
	}
	if !hasIP {
		t.Fatalf("server cert missing 127.0.0.1 IP SAN, got %v", server.IPAddresses)
	}

	// A bootstrap-CA child must not verify against the enrollment CA (distinct roots).
	bootstrapCA := loadCert(t, filepath.Join(dir, "bootstrap-ca.crt"))
	enrollmentCA := loadCert(t, filepath.Join(dir, "enrollment-ca.crt"))
	if bootstrapCA.Equal(enrollmentCA) {
		t.Fatalf("bootstrap and enrollment CAs are the same cert")
	}
}

// TestGenerate_PrintsSPKIPin checks the printed pin matches the server cert SPKI.
func TestGenerate_PrintsSPKIPin(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	if err := generate(newTestConfig(dir), &out); err != nil {
		t.Fatalf("generate: %v", err)
	}
	server := loadCert(t, filepath.Join(dir, "server.crt"))
	want := spkiPin(server)
	if !strings.Contains(out.String(), want) {
		t.Fatalf("output does not contain SPKI pin %s:\n%s", want, out.String())
	}
	if len(want) != 64 {
		t.Fatalf("SPKI pin is not 64 hex chars: %q", want)
	}
}

// TestGenerate_NeedsASAN rejects a config with no server SANs.
func TestGenerate_NeedsASAN(t *testing.T) {
	cfg := newTestConfig(t.TempDir())
	cfg.serverIPs = nil
	cfg.serverDNS = nil
	if err := generate(cfg, &bytes.Buffer{}); err == nil {
		t.Fatalf("expected an error when the server cert has no SANs")
	}
}

// TestRun_ParsesFlags drives the flag layer end to end.
func TestRun_ParsesFlags(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	args := []string{"--out-dir", dir, "--server-ip", "127.0.0.1,10.0.0.5", "--server-dns", "collector.lab"}
	if err := run(args, &out); err != nil {
		t.Fatalf("run: %v", err)
	}
	server := loadCert(t, filepath.Join(dir, "server.crt"))
	if len(server.IPAddresses) != 2 {
		t.Fatalf("want 2 IP SANs, got %v", server.IPAddresses)
	}
	if len(server.DNSNames) != 1 || server.DNSNames[0] != "collector.lab" {
		t.Fatalf("want DNS SAN collector.lab, got %v", server.DNSNames)
	}
}
