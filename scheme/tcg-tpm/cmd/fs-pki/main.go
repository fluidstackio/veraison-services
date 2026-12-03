// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Command fs-pki bootstraps a lab PKI for the TCG-TPM connect-back collector.
//
// It writes, as PEM files in an output directory, the four trust roots and the
// server credential the collector needs to come up:
//
//   - a bootstrap CA   -- signs per-device bootstrap certs, accepted on /v1/enroll
//   - an enrollment CA  -- signs per-device EK-bound certs, accepted on /v1/attest
//   - an ST-TPM test CA -- a lab stand-in for the STMicro TPM CA used to chain EKs
//   - a server CA + a collector server cert/key signed by it (IP/DNS SANs)
//
// and prints the server cert's SPKI sha-256 pin (hex), which devices bake into
// their ZTP overlay and pin on every connection.
//
// This is explicitly lab tooling. In production the bootstrap, enrollment and
// server CAs are generated offline and their keys live on an HSM, and the real
// ST TPM CA is STMicro's, not a key minted here. fs-pki exists so a developer
// can stand up the whole trust fabric on a laptop with one command.
package main

import (
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "fs-pki: %v\n", err)
		os.Exit(1)
	}
}

// config is a resolved fs-pki invocation.
type config struct {
	outDir      string
	caValidity  time.Duration
	srvValidity time.Duration
	serverCN    string
	serverIPs   []net.IP
	serverDNS   []string
}

func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("fs-pki", flag.ContinueOnError)
	fs.SetOutput(out)
	var (
		outDir     = fs.String("out-dir", "pki", "directory to write the PEM files into (created if absent)")
		caDays     = fs.Int("ca-days", 3650, "CA certificate validity in days")
		serverDays = fs.Int("server-days", 365, "collector server certificate validity in days")
		serverCN   = fs.String("server-cn", "fs-collector", "collector server certificate common name")
		serverIPs  = fs.String("server-ip", "127.0.0.1", "comma-separated IP SANs for the server cert")
		serverDNS  = fs.String("server-dns", "", "comma-separated DNS SANs for the server cert (optional)")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	ips, err := parseIPs(*serverIPs)
	if err != nil {
		return err
	}
	cfg := config{
		outDir:      *outDir,
		caValidity:  time.Duration(*caDays) * 24 * time.Hour,
		srvValidity: time.Duration(*serverDays) * 24 * time.Hour,
		serverCN:    *serverCN,
		serverIPs:   ips,
		serverDNS:   splitCSV(*serverDNS),
	}
	return generate(cfg, out)
}

// generate mints the roots and the server credential and writes them out.
func generate(cfg config, out io.Writer) error {
	if len(cfg.serverIPs) == 0 && len(cfg.serverDNS) == 0 {
		return fmt.Errorf("the server cert needs at least one IP or DNS SAN")
	}
	if err := os.MkdirAll(cfg.outDir, 0o755); err != nil {
		return fmt.Errorf("creating output dir: %w", err)
	}

	bootstrap, err := genCA("fs-bootstrap-ca", cfg.caValidity)
	if err != nil {
		return err
	}
	enrollment, err := genCA("fs-enrollment-ca", cfg.caValidity)
	if err != nil {
		return err
	}
	stCA, err := genCA("fs-st-tpm-test-ca", cfg.caValidity)
	if err != nil {
		return err
	}
	serverCA, err := genCA("fs-server-ca", cfg.caValidity)
	if err != nil {
		return err
	}
	server, err := genServerCert(serverCA, cfg.serverCN, cfg.serverIPs, cfg.serverDNS, cfg.srvValidity)
	if err != nil {
		return err
	}

	for _, w := range []struct {
		base string
		kp   *keypair
	}{
		{"bootstrap-ca", bootstrap},
		{"enrollment-ca", enrollment},
		{"st-ca", stCA},
		{"server-ca", serverCA},
		{"server", server},
	} {
		if err := writeKeypair(cfg.outDir, w.base, w.kp); err != nil {
			return err
		}
	}

	pin := spkiPin(server.Cert)
	fmt.Fprintf(out, "wrote lab PKI to %s\n", cfg.outDir)
	fmt.Fprintf(out, "  bootstrap-ca.crt/.key   signs per-device bootstrap certs (/v1/enroll)\n")
	fmt.Fprintf(out, "  enrollment-ca.crt/.key  signs per-device EK-bound certs (/v1/attest)\n")
	fmt.Fprintf(out, "  st-ca.crt/.key          lab stand-in for the STMicro TPM CA\n")
	fmt.Fprintf(out, "  server-ca.crt/.key      signs the collector server cert\n")
	fmt.Fprintf(out, "  server.crt/.key         collector server cert (SANs: %s)\n", sansDesc(cfg))
	fmt.Fprintf(out, "collector server SPKI pin (hex sha-256): %s\n", pin)
	return nil
}

// writeKeypair writes <dir>/<base>.crt (0644) and <dir>/<base>.key (0600).
func writeKeypair(dir, base string, kp *keypair) error {
	kb, err := keyPEM(kp.Key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, base+".crt"), certPEM(kp.Cert), 0o644); err != nil {
		return fmt.Errorf("writing %s cert: %w", base, err)
	}
	if err := os.WriteFile(filepath.Join(dir, base+".key"), kb, 0o600); err != nil {
		return fmt.Errorf("writing %s key: %w", base, err)
	}
	return nil
}

func parseIPs(csv string) ([]net.IP, error) {
	var ips []net.IP
	for _, s := range splitCSV(csv) {
		ip := net.ParseIP(s)
		if ip == nil {
			return nil, fmt.Errorf("invalid IP SAN %q", s)
		}
		ips = append(ips, ip)
	}
	return ips, nil
}

// splitCSV splits a comma-separated list, trimming spaces and dropping empties.
func splitCSV(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func sansDesc(cfg config) string {
	var parts []string
	for _, ip := range cfg.serverIPs {
		parts = append(parts, ip.String())
	}
	parts = append(parts, cfg.serverDNS...)
	return strings.Join(parts, ", ")
}
