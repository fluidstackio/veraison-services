// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Command fs-tpm-collector is the connect-back gateway for TCG-TPM attestation: an
// mTLS server that enrolls Opengear CM8100 devices and relays their evidence to
// Veraison.
//
// It inverts the earlier ssh-driven collector. Devices dial in and present a client
// certificate; the collector authorizes per route by which CA signed it (bootstrap
// on /v1/enroll, enrollment on /v1/attest), runs credential activation at
// enrollment to prove the AK lives on the device's EK, mints a short-lived
// per-device credential, and -- for routine attestation -- opens a Veraison session
// and conveys the device's quote. It holds the enrollment authority and the pin
// registry; the device holds only its TPM and its key.
//
// See docs/connect-back-protocol.md and docs/device-identity-and-enrollment.md.
package main

import (
	"bufio"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/events"
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "fs-tpm-collector: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	f := parseFlags()
	if err := f.validate(); err != nil {
		return err
	}

	serverCert, err := tls.LoadX509KeyPair(f.serverCert, f.serverKey)
	if err != nil {
		return fmt.Errorf("loading server credential: %w", err)
	}
	enrollCA, err := loadCert(f.enrollmentCACert)
	if err != nil {
		return fmt.Errorf("enrollment CA cert: %w", err)
	}
	enrollKey, err := loadSigner(f.enrollmentCAKey)
	if err != nil {
		return fmt.Errorf("enrollment CA key: %w", err)
	}
	bootstrapPool, err := loadPool(f.bootstrapCACert)
	if err != nil {
		return fmt.Errorf("bootstrap CA: %w", err)
	}
	stPool, err := loadPool(f.stCACert)
	if err != nil {
		return fmt.Errorf("ST TPM CA: %w", err)
	}

	enrollPool := x509.NewCertPool()
	enrollPool.AddCert(enrollCA)
	// The tiers are told apart by CA alone, so an enrollment CA the bootstrap
	// pool also trusts would let an enrolled credential open enrolment.
	if _, err := enrollCA.Verify(x509.VerifyOptions{Roots: bootstrapPool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err == nil {
		return fmt.Errorf("--bootstrap-ca-cert must not contain or chain the enrollment CA")
	}

	allow, err := loadAllowlist(f.ekAllowlist)
	if err != nil {
		return fmt.Errorf("ek allowlist: %w", err)
	}
	if allow == nil {
		log.Printf("WARNING: --ek-allowlist not set; EK endorsement checking is DISABLED (lab only)")
	}

	reg, err := admission.LoadRegistry(f.pinFile)
	if err != nil {
		return err
	}
	vc, err := newVeraisonClient(f.veraisonClientCert, f.veraisonClientKey, f.veraisonCA, f.veraisonPin, f.veraisonURL)
	if err != nil {
		return err
	}
	var prov *provClient
	if f.provisionURL != "" {
		if prov, err = newProvClientFromFlags(f); err != nil {
			return fmt.Errorf("provisioning client: %w", err)
		}
	} else {
		log.Printf("WARNING: --provision-url not set; enrolment does not provision AK anchors (provision manually with provisioning/provision.sh)")
	}
	rec, err := events.NewRecorder(f.eventsFile, 1000)
	if err != nil {
		return err
	}
	defer rec.Close()

	if err := ensureLogDir(f.enrollLogDir); err != nil {
		return fmt.Errorf("enroll-log dir: %w", err)
	}
	if f.enrollLogDir == "" {
		log.Printf("WARNING: --enroll-log-dir not set; signed enrollment transcripts are DISABLED")
	}

	endorsements, err := newEndorsementStore(f.endorsementFile)
	if err != nil {
		return err
	}

	// The services API runs on a SEPARATE listener (own port, own client CA) rather
	// than a route group on the device-facing listener: it keeps the blast radius
	// isolated -- a services client never shares a handshake surface with devices,
	// and the two can be firewalled apart -- at the cost of one extra listener.
	var servicesPool *x509.CertPool
	if f.servicesListen != "" {
		servicesPool, err = loadPool(f.servicesCACert)
		if err != nil {
			return fmt.Errorf("services CA: %w", err)
		}
	}

	attestors, err := loadAttestorBuilds(f.attestorBins)
	if err != nil {
		return err
	}
	if len(attestors) > 0 {
		log.Printf("attestor builds (%s) for delivery at enrolment: %v", wire.AttestorVersion, archList(attestors))
	}

	creds, err := newOnboardStore(f.onboardFile)
	if err != nil {
		return err
	}
	if f.onboardFile == "" {
		log.Printf("WARNING: --onboard-file not set; single use of EK-bound bootstrap credentials does not survive a restart")
	}

	var onboard *onboardConfig
	if f.bootstrapCAKey != "" {
		bootCA, err := loadCert(f.bootstrapCACert)
		if err != nil {
			return fmt.Errorf("bootstrap CA cert: %w", err)
		}
		bootKey, err := loadSigner(f.bootstrapCAKey)
		if err != nil {
			return fmt.Errorf("bootstrap CA key: %w", err)
		}
		for _, rel := range []string{"first-boot.sh", "templates/fs-attestor.conf.in"} {
			if _, err := os.Stat(filepath.Join(f.packagingDir, rel)); err != nil {
				return fmt.Errorf("--packaging-dir: %w", err)
			}
		}
		leaf, err := x509.ParseCertificate(serverCert.Certificate[0])
		if err != nil {
			return err
		}
		onboard = &onboardConfig{
			caCert: bootCA, caKey: bootKey, publicURL: f.publicURL, serverPin: admission.SPKISHA256(leaf),
			packagingDir: f.packagingDir, defaultTTL: f.onboardDefaultTTL, maxTTL: f.onboardMaxTTL,
		}
		log.Printf("onboarding API enabled: bundles dial %s (server pin %s…), attestor builds: %v",
			f.publicURL, short(onboard.serverPin), archList(attestors))
	}
	if !f.requireBoundBootstrap {
		log.Printf("WARNING: --require-bound-bootstrap not set; unbound (legacy) bootstrap credentials are accepted")
	}
	if !f.requireAKPublic {
		log.Printf("WARNING: --require-ak-public=false; an enrolment without the AK public area is accepted, so the AK name is not checked against the AK (lab only)")
	}

	c := &collector{
		enrollmentCA:  enrollCA,
		enrollmentKey: enrollKey,
		bootstrapPool: bootstrapPool,
		enrollPool:    enrollPool,
		stCAPool:      stPool,
		ekAllowlist:   allow,
		certValidity:  f.certValidity,
		enrollTTL:     f.enrollTTL,
		attestTTL:     f.attestTTL,
		reg:           reg,
		regPath:       f.pinFile,
		veraison:      vc,
		provision:     prov,
		events:        rec,
		endorsements:  endorsements,
		servicesPool:  servicesPool,
		logDir:        f.enrollLogDir,
		anchorReplace: f.anchorReplace,
		creds:         creds,
		onboard:       onboard,
		attestors:     attestors,

		requireBoundBootstrap: f.requireBoundBootstrap,
		requireAKPublic:       f.requireAKPublic,
	}
	c.verifier = admission.NewVerifier(reg, func(d admission.Detection) {
		log.Printf("DETECTION %s", d.Error())
		c.recordDetection(d, false)
	})
	c.hostVerifier = admission.NewVerifier(reg, func(d admission.Detection) {
		log.Printf("DETECTION %s", d.Error())
		c.recordDetection(d, true)
	})
	c.spireVerifier = admission.NewVerifier(reg, func(d admission.Detection) {
		log.Printf("DETECTION %s", d.Error())
		c.recordSPIREDetection(d)
	})

	// Accept client certs chaining to either the bootstrap or the enrollment CA;
	// per-route middleware decides which tier is allowed where.
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(enrollCA)
	if err := addPoolCerts(clientCAs, f.bootstrapCACert); err != nil {
		return err
	}

	// Each listener runs until it fails; the first failure stops the collector.
	errc := make(chan error, 2)
	serve := func(name string, srv *http.Server) {
		log.Printf("fs-tpm-collector %s listening on %s", name, srv.Addr)
		errc <- fmt.Errorf("%s listener: %w", name, srv.ListenAndServeTLS("", ""))
	}
	go serve("device API", newServer(f.listen, c.handler(), admission.ServerTLSConfigMultiCA(serverCert, clientCAs)))
	// The services listener reuses the server identity but accepts only clients
	// chaining to the services CA; the device CAs are not in its pool.
	if f.servicesListen != "" {
		go serve("services API", newServer(f.servicesListen, c.servicesHandler(), admission.ServerTLSConfigMultiCA(serverCert, servicesPool)))
	}
	return <-errc
}

// newServer bounds every phase of a connection, so a client that trickles
// headers or a body, or never reads the response, cannot hold it open. The
// write timeout leaves room for an attestor download and the Veraison round
// trips a handler waits on.
func newServer(addr string, h http.Handler, tc *tls.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		TLSConfig:         tc,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       time.Minute,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}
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

func loadSigner(path string) (crypto.Signer, error) {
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

func loadPool(path string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if err := addPoolCerts(pool, path); err != nil {
		return nil, err
	}
	return pool, nil
}

func addPoolCerts(pool *x509.CertPool, path string) error {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return fmt.Errorf("%s contained no certificates", path)
	}
	return nil
}

// loadAllowlist reads endorsed EK fingerprints, one hex sha-256 per line, of the
// EK public key or the EK certificate (see admission.EKIdentity); # comments and
// blank lines are ignored. An empty path returns nil: endorsement checking off,
// for lab use.
func loadAllowlist(path string) (map[string]bool, error) {
	if path == "" {
		return nil, nil
	}
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer fh.Close()

	return parseAllowlist(fh)
}

func parseAllowlist(rd io.Reader) (map[string]bool, error) {
	m := map[string]bool{}
	sc := bufio.NewScanner(rd)
	for n := 1; sc.Scan(); n++ {
		line := strings.ToLower(strings.TrimSpace(sc.Text()))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !admission.IsSHA256Hex(line) {
			return nil, fmt.Errorf("line %d: not a 64-hex sha-256", n)
		}
		m[line] = true
	}
	return m, sc.Err()
}
