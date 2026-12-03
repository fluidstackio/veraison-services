// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// fs-tpm-baseline is the TOFU golden-measurement ingester: a connect-back mTLS
// server an already-enrolled device dials to record its own current PCRs as the
// golden reference values for its firmware class. It is the fallback for devices
// whose firmware has no vendor-published reference values -- trust on first use.
//
// It does NOT judge the measurements for correctness: it accepts whatever the TPM
// signs. What it does verify is that the measurements are a genuine, fresh TPM
// signature from the enrolled device -- the quote is signed by the AK pinned at
// enrollment, over a nonce this server issued, and the submitted PCRs are the ones
// that quote committed to. The authenticated PCRs are then provisioned to Veraison
// as reference values keyed by the device's firmware class. The first device of a
// class sets the baseline; a second is refused unless --force (a firmware update is
// a deliberate act). Correctness of the golden values is the operator's TOFU bet,
// not something this tool asserts.
package main

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	scheme "github.com/veraison/services/scheme/tcg-tpm"
	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/bundle"
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "fs-tpm-baseline: %v\n", err)
		os.Exit(1)
	}
}

type config struct {
	listen       string
	serverCert   string
	serverKey    string
	enrollmentCA string
	pinFile      string
	provisionURL string
	veraisonCA   string
	veraisonPin  string
	veraisonCert string
	veraisonKey  string
	tofuFile     string
	force        bool
	challengeTTL time.Duration

	signingKey   string
	signingCert  string
	unsigned     bool
	provUser     string
	provPassword string
}

func parseConfig(args []string) (config, error) {
	fs := flag.NewFlagSet("fs-tpm-baseline", flag.ContinueOnError)
	var c config
	fs.StringVar(&c.listen, "listen", ":9444", "address to serve the baseline mTLS API on")
	fs.StringVar(&c.serverCert, "server-cert", "", "baseline server certificate PEM (required)")
	fs.StringVar(&c.serverKey, "server-key", "", "baseline server key PEM (required)")
	fs.StringVar(&c.enrollmentCA, "enrollment-ca-cert", "", "enrollment CA PEM; devices present the per-device cert it signed (required)")
	fs.StringVar(&c.pinFile, "pin-file", "", "pin registry JSON written by the collector at enrollment (required)")
	fs.StringVar(&c.provisionURL, "provision-url", "", "Veraison provisioning base URL, e.g. https://HOST:9443 (required)")
	fs.StringVar(&c.veraisonCA, "veraison-ca", "", "PEM bundle to verify Veraison provisioning")
	fs.StringVar(&c.veraisonPin, "veraison-pin", "", "hex sha-256 of Veraison provisioning's server SPKI to pin")
	fs.StringVar(&c.veraisonCert, "veraison-client-cert", "", "client cert presented to Veraison provisioning (required)")
	fs.StringVar(&c.veraisonKey, "veraison-client-key", "", "client key for Veraison provisioning (required)")
	fs.StringVar(&c.tofuFile, "tofu-file", "tofu.json", "JSON record of which classes have been baselined")
	fs.BoolVar(&c.force, "force", false, "re-baseline a class that already has golden PCRs (a firmware update; off by default)")
	fs.DurationVar(&c.challengeTTL, "challenge-ttl", 2*time.Minute, "single-use baseline nonce lifetime")
	fs.StringVar(&c.signingKey, "provision-signing-key", "", "PEM private key that signs golden-PCR CoRIMs (COSE_Sign1, application/rim+cose)")
	fs.StringVar(&c.signingCert, "provision-signing-cert", "", "PEM certificate of --provision-signing-key, followed by any intermediates")
	fs.BoolVar(&c.unsigned, "provision-unsigned", false, "post CoRIMs unsigned (application/rim+cbor); only a Veraison without require-signed-corim takes them")
	fs.StringVar(&c.provUser, "provision-user", "", "HTTP basic-auth user for the provisioning service; omit for none")
	fs.StringVar(&c.provPassword, "provision-password-file", "", "file holding the basic-auth password for --provision-user")
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}
	switch {
	case c.serverCert == "" || c.serverKey == "":
		return config{}, fmt.Errorf("--server-cert and --server-key are required")
	case c.enrollmentCA == "":
		return config{}, fmt.Errorf("--enrollment-ca-cert is required")
	case c.pinFile == "":
		return config{}, fmt.Errorf("--pin-file is required")
	case c.provisionURL == "":
		return config{}, fmt.Errorf("--provision-url is required")
	case c.veraisonCert == "" || c.veraisonKey == "":
		return config{}, fmt.Errorf("--veraison-client-cert and --veraison-client-key are required")
	case c.veraisonCA == "" && c.veraisonPin == "":
		return config{}, fmt.Errorf("one of --veraison-ca or --veraison-pin is required")
	case (c.signingKey == "") != (c.signingCert == ""):
		return config{}, fmt.Errorf("--provision-signing-key and --provision-signing-cert go together")
	case c.signingKey != "" && c.unsigned:
		return config{}, fmt.Errorf("--provision-unsigned contradicts --provision-signing-key")
	case c.signingKey == "" && !c.unsigned:
		return config{}, fmt.Errorf("--provision-signing-key and --provision-signing-cert are required (or --provision-unsigned for a Veraison that takes unsigned CoRIMs)")
	case (c.provUser == "") != (c.provPassword == ""):
		return config{}, fmt.Errorf("--provision-user and --provision-password-file go together")
	}
	return c, nil
}

// pending is a single-use baseline nonce bound to the connection it was issued on.
type pending struct {
	nodeID  string
	nonce   []byte
	bindFP  string
	expires time.Time
}

type server struct {
	live   *liveRegistry // the collector-shared pin registry, reloaded on change
	prov   *provClient
	tofu   *tofuStore
	force  bool
	ttl    time.Duration
	nonces sync.Map // baseline_id -> *pending
}

func run(args []string) error {
	cfg, err := parseConfig(args)
	if err != nil {
		return err
	}

	serverCert, err := tls.LoadX509KeyPair(cfg.serverCert, cfg.serverKey)
	if err != nil {
		return fmt.Errorf("loading server credential: %w", err)
	}
	enrollPool, err := loadPool(cfg.enrollmentCA)
	if err != nil {
		return fmt.Errorf("enrollment CA: %w", err)
	}
	live, err := newLiveRegistry(cfg.pinFile)
	if err != nil {
		return fmt.Errorf("pin registry: %w", err)
	}
	prov, err := newProvClient(cfg.veraisonCert, cfg.veraisonKey, cfg.veraisonCA, cfg.veraisonPin, cfg.provisionURL)
	if err != nil {
		return err
	}
	if err := prov.configure(cfg); err != nil {
		return err
	}
	tofu, err := loadTOFU(cfg.tofuFile)
	if err != nil {
		return err
	}

	s := &server{
		live:  live,
		prov:  prov,
		tofu:  tofu,
		force: cfg.force,
		ttl:   cfg.challengeTTL,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET "+wire.PathBaselineChallenge, s.handleChallenge)
	mux.HandleFunc("POST "+wire.PathBaselineMeasurements, s.handleMeasurements)

	// mTLS: the device must present a cert chaining to the enrollment CA, and the
	// pin/EK check runs against the current shared registry (reloaded on change), so
	// a device enrolled after this server started is still admitted.
	httpServer := &http.Server{
		Addr:    cfg.listen,
		Handler: mux,
		TLSConfig: &tls.Config{
			MinVersion:       tls.VersionTLS13,
			Certificates:     []tls.Certificate{serverCert},
			ClientAuth:       tls.RequireAndVerifyClientCert,
			ClientCAs:        enrollPool,
			VerifyConnection: s.live.verifyConnection,
		},
	}
	if cfg.force {
		log.Printf("WARNING: --force set; an existing class baseline will be overwritten")
	}
	log.Printf("fs-tpm-baseline listening on %s (tofu: %s, provisioning: %s)", cfg.listen, cfg.tofuFile, cfg.provisionURL)
	return httpServer.ListenAndServeTLS("", "")
}

// handleChallenge issues a fresh nonce for the baseline quote, bound to this
// connection and this (already-pinned) device.
func (s *server) handleChallenge(w http.ResponseWriter, r *http.Request) {
	leaf := peerLeaf(r)
	if leaf == nil {
		writeErr(w, http.StatusForbidden, "no client certificate")
		return
	}
	nodeID, err := admission.NodeIDFromCert(leaf)
	if err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	id, err := randomID()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.nonces.Store(id, &pending{
		nodeID:  nodeID,
		nonce:   nonce,
		bindFP:  admission.CertSHA256(leaf),
		expires: time.Now().Add(s.ttl),
	})
	writeJSON(w, http.StatusOK, wire.BaselineChallengeResponse{
		BaselineID: id,
		NonceB64:   base64.StdEncoding.EncodeToString(nonce),
	})
}

// handleMeasurements verifies the quote is a fresh, genuine TPM signature from the
// enrolled device, then records its PCRs as the firmware class's golden values. It
// does not evaluate the PCR values themselves -- TOFU accepts what the TPM signs.
func (s *server) handleMeasurements(w http.ResponseWriter, r *http.Request) {
	leaf := peerLeaf(r)
	if leaf == nil {
		writeErr(w, http.StatusForbidden, "no client certificate")
		return
	}
	id := r.URL.Query().Get(wire.QueryBaselineID)
	v, ok := s.nonces.LoadAndDelete(id)
	if !ok {
		writeErr(w, http.StatusForbidden, "unknown or already-used baseline_id")
		return
	}
	pe := v.(*pending)
	if time.Now().After(pe.expires) {
		writeErr(w, http.StatusForbidden, "baseline_id has expired")
		return
	}
	if pe.bindFP != admission.CertSHA256(leaf) {
		writeErr(w, http.StatusForbidden, "baseline_id was issued on a different connection")
		return
	}

	var req wire.BaselineMeasurementsRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	wireBytes, err := base64.StdEncoding.DecodeString(req.BundleB64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("bundle_b64: %v", err))
		return
	}
	b, err := bundle.DecodeBundle(wireBytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("evidence bundle: %v", err))
		return
	}
	// The bundle must come from the device that owns this channel.
	if b.NodeID != pe.nodeID {
		writeErr(w, http.StatusConflict, fmt.Sprintf("bundle node-id %q does not match the channel device %q", b.NodeID, pe.nodeID))
		return
	}

	// The device must be enrolled, so we know its firmware class and its pinned AK.
	reg, err := s.live.current()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, fmt.Sprintf("loading pin registry: %v", err))
		return
	}
	entry, ok := reg.ByNodeID(pe.nodeID)
	if !ok {
		writeErr(w, http.StatusForbidden, "device is not enrolled")
		return
	}
	if entry.Platform == "" {
		writeErr(w, http.StatusConflict, "device reported no platform/class at enrollment; golden PCRs cannot be keyed")
		return
	}

	// Parse the offered AK and tie it to the AK pinned at enrollment: the golden
	// values must be signed by the same key future attestations will be verified
	// against, or the baseline is meaningless.
	akPub, err := parseECDSAPublicKeyPEM(req.AKPubPEM)
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("ak_pub_pem: %v", err))
		return
	}
	akFP, err := admission.EKSHA256(akPub)
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("hashing AK: %v", err))
		return
	}
	if entry.AKSHA256 != "" && !equalFold(akFP, entry.AKSHA256) {
		writeErr(w, http.StatusConflict, fmt.Sprintf("offered AK %s is not the AK pinned at enrollment %s", akFP, entry.AKSHA256))
		return
	}

	// "Accept whatever the TPM signs" -- but prove the TPM signed it: the quote is
	// signed by that AK, over the nonce we issued, and the PCRs are the ones the
	// quote committed to. No comparison to any known-good is made.
	q, err := scheme.DecodeQuote(b.Quote, b.Signature)
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("decoding quote: %v", err))
		return
	}
	if err := q.VerifySignature(akPub); err != nil {
		writeErr(w, http.StatusForbidden, fmt.Sprintf("quote signature: %v", err))
		return
	}
	if err := q.VerifyNonce(pe.nonce); err != nil {
		writeErr(w, http.StatusForbidden, fmt.Sprintf("quote freshness: %v", err))
		return
	}
	if err := q.CheckBinding(b.PCRMap()); err != nil {
		writeErr(w, http.StatusForbidden, fmt.Sprintf("PCRs are not the ones the quote signed: %v", err))
		return
	}

	// TOFU: first baseline of a class wins; a later one needs --force.
	class := entry.Platform
	if prev, exists := s.tofu.get(class); exists && !s.force {
		writeErr(w, http.StatusConflict, fmt.Sprintf(
			"class %q already baselined by %s at %s; rerun with --force to re-baseline (a firmware update)",
			class, prev.NodeID, prev.BaselinedAt.Format(time.RFC3339)))
		return
	}

	corimCBOR, err := buildRefValCoRIM(class, b.PCRs)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, fmt.Sprintf("building reference values: %v", err))
		return
	}
	if err := s.prov.submit(corimCBOR); err != nil {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("provisioning golden PCRs: %v", err))
		return
	}

	values := make(map[string]string, len(b.PCRs))
	for _, p := range b.PCRs {
		values[strconv.Itoa(p.Index)] = hex.EncodeToString(p.Value)
	}
	corimSum := sha256.Sum256(corimCBOR)
	if err := s.tofu.record(tofuRecord{
		Class:       class,
		NodeID:      pe.nodeID,
		PCRs:        b.SortedIndices(),
		PCRDigest:   hex.EncodeToString([]byte(q.Attest.AttestedQuoteInfo.PCRDigest)),
		PCRValues:   values,
		CoRIMSHA256: hex.EncodeToString(corimSum[:]),
		BaselinedAt: time.Now().UTC(),
	}); err != nil {
		// Golden values are already in Veraison; failing to persist the record is a
		// provenance loss, not a correctness one, but surface it.
		writeErr(w, http.StatusInternalServerError, fmt.Sprintf("recording baseline: %v", err))
		return
	}

	log.Printf("baselined class %q from %s (%d golden PCRs)", class, pe.nodeID, len(b.PCRs))
	writeJSON(w, http.StatusOK, wire.BaselineResponse{
		Class:       class,
		PCRs:        b.SortedIndices(),
		Provisioned: true,
	})
}

// --- helpers ---

func parseECDSAPublicKeyPEM(p string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(p))
	if block == nil {
		return nil, fmt.Errorf("not PEM")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("AK is %T; the CM8100 AK is expected to be ECDSA", key)
	}
	return ec, nil
}

func loadPool(path string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("%s contained no certificates", path)
	}
	return pool, nil
}

func peerLeaf(r *http.Request) *x509.Certificate {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil
	}
	return r.TLS.PeerCertificates[0]
}

func randomID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

func readJSON(r *http.Request, v any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, wire.ErrorResponse{Error: msg})
}
