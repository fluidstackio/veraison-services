// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/events"
)

// Onboarding: an operator (or foundry) asks the collector for everything a new
// box needs to connect back -- the attestor binary, the first-boot runner, the
// rendered config and a bootstrap credential -- as one downloadable bundle.
//
// The credential is the part that matters. It is bound to the TPM EK the
// operator says the box has (the ek-sha256 SAN), lives at most seven days, and
// enrols exactly one device: the collector refuses it for any other EK and
// consumes it the moment the enrolment it opened succeeds. Stolen from the
// bundle, it is worth one enrolment of one specific TPM within one week, and
// nothing after that. This is served on the services listener (operator CA),
// never on the device-facing one.

// onboardRecord is one issued credential and its fate.
type onboardRecord struct {
	Fingerprint string    `json:"fingerprint"` // sha256 of the bootstrap cert DER
	NodeID      string    `json:"node_id"`
	EKSHA256    string    `json:"ek_sha256"`
	Platform    string    `json:"platform,omitempty"`
	Serial      string    `json:"serial"`
	IssuedAt    time.Time `json:"issued_at"`
	IssuedBy    string    `json:"issued_by"` // CN of the services client
	NotAfter    time.Time `json:"not_after"`
	// Status: issued -> consumed (enrolled a device) | superseded (a newer
	// credential for the same node was issued) | revoked (operator).
	Status     string     `json:"status"`
	ConsumedAt *time.Time `json:"consumed_at,omitempty"`
	ConsumedBy string     `json:"consumed_by,omitempty"` // sha256 of the issued client cert
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

const (
	onboardIssued     = "issued"
	onboardConsumed   = "consumed"
	onboardSuperseded = "superseded"
	onboardRevoked    = "revoked"
)

// onboardStore persists issued credentials. Keyed by certificate fingerprint,
// which is what the enrol path can read off the client leaf.
type onboardStore struct {
	path string
	mu   sync.Mutex
	recs map[string]*onboardRecord
}

func newOnboardStore(path string) (*onboardStore, error) {
	s := &onboardStore{path: path, recs: map[string]*onboardRecord{}}
	if path == "" {
		return s, nil
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading onboard store: %w", err)
	}
	var on struct {
		Credentials map[string]*onboardRecord `json:"credentials"`
	}
	if err := json.Unmarshal(data, &on); err != nil {
		return nil, fmt.Errorf("parsing onboard store: %w", err)
	}
	if on.Credentials != nil {
		s.recs = on.Credentials
	}
	return s, nil
}

// saveLocked writes the store atomically (0600). Caller holds mu.
func (s *onboardStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(struct {
		Credentials map[string]*onboardRecord `json:"credentials"`
	}{s.recs}, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// issue records a new credential and supersedes any still-live one for the
// same node: one outstanding credential per node, so a re-issue (lost bundle,
// wrong EK typed) does not leave the old one usable.
func (s *onboardStore) issue(rec *onboardRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.recs {
		if r.NodeID == rec.NodeID && r.Status == onboardIssued {
			r.Status = onboardSuperseded
		}
	}
	rec.Status = onboardIssued
	s.recs[rec.Fingerprint] = rec
	return s.saveLocked()
}

func (s *onboardStore) get(fp string) (onboardRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.recs[fp]
	if !ok {
		return onboardRecord{}, false
	}
	return *r, true
}

// consume marks a credential used. An unknown fingerprint (a bound credential
// minted outside this collector, e.g. by fs-bootstrap-cert) is recorded on
// first use so it, too, is single-use from then on.
func (s *onboardStore) consume(fp, nodeID, ekSHA, clientFP string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.recs[fp]
	if !ok {
		r = &onboardRecord{Fingerprint: fp, NodeID: nodeID, EKSHA256: ekSHA, IssuedBy: "external", IssuedAt: now, Status: onboardIssued}
		s.recs[fp] = r
	}
	if r.Status != onboardIssued {
		return fmt.Errorf("credential is %s", r.Status)
	}
	r.Status = onboardConsumed
	r.ConsumedAt = &now
	r.ConsumedBy = clientFP
	return s.saveLocked()
}

func (s *onboardStore) revoke(fp string, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.recs[fp]
	if !ok {
		return false, nil
	}
	if r.Status == onboardIssued || r.Status == onboardSuperseded {
		r.Status = onboardRevoked
		r.RevokedAt = &now
	}
	return true, s.saveLocked()
}

func (s *onboardStore) list() []onboardRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]onboardRecord, 0, len(s.recs))
	for _, r := range s.recs {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IssuedAt.After(out[j].IssuedAt) })
	return out
}

// onboardConfig is what the collector needs to issue bundles; nil disables the API.
type onboardConfig struct {
	caCert       *x509.Certificate
	caKey        crypto.Signer
	store        *onboardStore
	publicURL    string            // what devices dial
	serverPin    string            // SPKI sha-256 of the collector server cert
	attestorBins map[string]string // arch -> path of a cross-built fs-tpm-attestor
	packagingDir string            // holds first-boot.sh and templates/fs-attestor.conf.in
	defaultTTL   time.Duration
	maxTTL       time.Duration
}

// onboardRequest is the POST /v1/onboard body.
type onboardRequest struct {
	NodeID   string `json:"node_id"`
	EKSHA256 string `json:"ek_sha256"`
	Platform string `json:"platform,omitempty"`
	// Validity as a Go duration ("24h", "7d" is not valid: use "168h"). Default
	// is the collector's --onboard-default-validity; max is 7 days.
	Validity string `json:"validity,omitempty"`
	// Arch selects the attestor build in the bundle (default arm64).
	Arch string `json:"arch,omitempty"`
	// CollectorURL overrides --public-url for this bundle (a site-local name).
	CollectorURL string `json:"collector_url,omitempty"`
	// Format: "tar" (default) returns the bundle; "json" returns the pieces for
	// an integrator that assembles its own overlay.
	Format string `json:"format,omitempty"`
}

// onboardJSON is the format=json response.
type onboardJSON struct {
	NodeID           string    `json:"node_id"`
	EKSHA256         string    `json:"ek_sha256"`
	Platform         string    `json:"platform,omitempty"`
	Fingerprint      string    `json:"fingerprint"`
	NotAfter         time.Time `json:"not_after"`
	CollectorURL     string    `json:"collector_url"`
	ServerPin        string    `json:"server_pin"`
	BootstrapCertPEM string    `json:"bootstrap_cert_pem"`
	BootstrapKeyPEM  string    `json:"bootstrap_key_pem"`
}

var nodeIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// handleOnboard issues a credential and returns the bundle.
func (c *collector) handleOnboard(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate) {
	oc := c.onboard
	if oc == nil {
		writeErr(w, http.StatusNotImplemented, nil, "onboarding is not enabled on this collector (--bootstrap-ca-key)")
		return
	}
	var req onboardRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, nil, err.Error())
		return
	}
	if !nodeIDRe.MatchString(req.NodeID) {
		writeErr(w, http.StatusBadRequest, nil, "node_id must be 1-128 of [A-Za-z0-9._-], starting alphanumeric")
		return
	}
	req.EKSHA256 = strings.ToLower(strings.TrimSpace(req.EKSHA256))
	if b, err := hex.DecodeString(req.EKSHA256); err != nil || len(b) != 32 {
		writeErr(w, http.StatusBadRequest, nil, "ek_sha256 must be the 64-hex sha-256 of the device EK public key")
		return
	}
	if c.ekAllowlist != nil && !c.ekAllowlist[req.EKSHA256] {
		// The inventory is the source of truth for which TPMs we own; issuing
		// for an EK outside it would let the credential enrol a box we do not.
		writeErr(w, http.StatusConflict, nil, "ek_sha256 is not in the endorsed EK inventory")
		return
	}
	ttl := oc.defaultTTL
	if req.Validity != "" {
		d, err := time.ParseDuration(req.Validity)
		if err != nil || d <= 0 {
			writeErr(w, http.StatusBadRequest, nil, "validity must be a positive Go duration, e.g. 24h or 168h")
			return
		}
		ttl = d
	}
	if ttl > oc.maxTTL {
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("validity %s exceeds the maximum %s", ttl, oc.maxTTL))
		return
	}
	arch := req.Arch
	if arch == "" {
		arch = "arm64"
	}
	format := req.Format
	if format == "" {
		format = "tar"
	}
	if format != "tar" && format != "json" {
		writeErr(w, http.StatusBadRequest, nil, "format must be tar or json")
		return
	}
	binPath := oc.attestorBins[arch]
	if format == "tar" && binPath == "" {
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("no attestor build for arch %q on this collector (have: %s)", arch, strings.Join(archList(oc.attestorBins), ", ")))
		return
	}
	collectorURL := oc.publicURL
	if req.CollectorURL != "" {
		if !strings.HasPrefix(req.CollectorURL, "https://") {
			writeErr(w, http.StatusBadRequest, nil, "collector_url must be https://")
			return
		}
		collectorURL = req.CollectorURL
	}

	bs, err := admission.MintBootstrap(admission.BootstrapParams{
		NodeID: req.NodeID, EKSHA256: req.EKSHA256, Validity: ttl, CACert: oc.caCert, CAKey: oc.caKey,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, nil, err.Error())
		return
	}
	rec := &onboardRecord{
		Fingerprint: bs.SHA256, NodeID: req.NodeID, EKSHA256: req.EKSHA256, Platform: req.Platform,
		Serial: bs.Cert.SerialNumber.Text(16), IssuedAt: time.Now().UTC(), IssuedBy: leaf.Subject.CommonName,
		NotAfter: bs.Cert.NotAfter.UTC(),
	}
	if err := oc.store.issue(rec); err != nil {
		writeErr(w, http.StatusInternalServerError, nil, fmt.Sprintf("recording credential: %v", err))
		return
	}
	log.Printf("onboard: issued bootstrap credential %s for %s (ek %s, until %s) to %s",
		bs.SHA256[:12], req.NodeID, req.EKSHA256[:12], rec.NotAfter.Format(time.RFC3339), rec.IssuedBy)
	c.record(events.Event{
		NodeID: req.NodeID, Phase: events.PhaseEnroll, Action: events.ActionEnrollOnboard,
		Result: events.ResultOK, Detail: "issued",
	})

	w.Header().Set("X-Onboard-Fingerprint", bs.SHA256)
	w.Header().Set("X-Onboard-Not-After", rec.NotAfter.Format(time.RFC3339))
	if format == "json" {
		writeJSON(w, http.StatusCreated, onboardJSON{
			NodeID: req.NodeID, EKSHA256: req.EKSHA256, Platform: req.Platform, Fingerprint: bs.SHA256,
			NotAfter: rec.NotAfter, CollectorURL: collectorURL, ServerPin: oc.serverPin,
			BootstrapCertPEM: string(bs.CertPEM), BootstrapKeyPEM: string(bs.KeyPEM),
		})
		return
	}
	tgz, err := buildBundle(bundleInputs{
		nodeID: req.NodeID, platform: req.Platform, collectorURL: collectorURL, serverPin: oc.serverPin,
		ekSHA256: req.EKSHA256, notAfter: rec.NotAfter, fingerprint: bs.SHA256,
		bootstrapCert: bs.CertPEM, bootstrapKey: bs.KeyPEM, attestorPath: binPath, packagingDir: oc.packagingDir,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, nil, fmt.Sprintf("building bundle: %v", err))
		return
	}
	name := "og-" + req.NodeID + ".tar.gz"
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(tgz)
}

func archList(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// handleOnboardList returns every issued credential and its status.
func (c *collector) handleOnboardList(w http.ResponseWriter, r *http.Request, _ *x509.Certificate) {
	if c.onboard == nil {
		writeErr(w, http.StatusNotImplemented, nil, "onboarding is not enabled on this collector")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Credentials []onboardRecord `json:"credentials"`
	}{c.onboard.store.list()})
}

// handleOnboardRevoke marks a credential unusable before its expiry.
func (c *collector) handleOnboardRevoke(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate) {
	if c.onboard == nil {
		writeErr(w, http.StatusNotImplemented, nil, "onboarding is not enabled on this collector")
		return
	}
	fp := strings.ToLower(r.PathValue("fp"))
	found, err := c.onboard.store.revoke(fp, time.Now().UTC())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, nil, err.Error())
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, nil, "no such credential")
		return
	}
	log.Printf("onboard: credential %s revoked by %s", fp[:12], leaf.Subject.CommonName)
	rec, _ := c.onboard.store.get(fp)
	writeJSON(w, http.StatusOK, rec)
}

// checkBootstrapBinding is the enrol-path half of onboarding: a bound credential
// must name the EK the device offers, and must not have been used or revoked.
// It returns a detection to reject with, or nil.
func (c *collector) checkBootstrapBinding(leaf *x509.Certificate, nodeID, offeredEK string) error {
	bound, err := admission.BootstrapEKSHA256(leaf)
	if err != nil {
		return c.verifier.Reject(admission.DetectBootstrapCertInvalid, nodeID, "bootstrap EK SAN: %v", err)
	}
	if bound == "" {
		if c.requireBoundBootstrap {
			return c.verifier.Reject(admission.DetectBootstrapUnbound, nodeID,
				"this collector accepts only EK-bound bootstrap credentials")
		}
		return nil
	}
	if bound != offeredEK {
		return c.verifier.Reject(admission.DetectBootstrapEKMismatch, nodeID,
			"bootstrap credential is bound to EK %s but the device offered EK %s", bound[:12], offeredEK[:12])
	}
	if c.onboard != nil {
		if rec, ok := c.onboard.store.get(admission.CertSHA256(leaf)); ok && rec.Status != onboardIssued {
			return c.verifier.Reject(admission.DetectBootstrapReused, nodeID,
				"bootstrap credential %s is %s", rec.Fingerprint[:12], rec.Status)
		}
	}
	return nil
}

// consumeBootstrap retires a bound credential after the enrolment it opened
// succeeded. Unbound (legacy) credentials are left alone.
func (c *collector) consumeBootstrap(leaf *x509.Certificate, nodeID, ekSHA, clientFP string) {
	bound, _ := admission.BootstrapEKSHA256(leaf)
	if bound == "" || c.onboard == nil {
		return
	}
	if err := c.onboard.store.consume(admission.CertSHA256(leaf), nodeID, ekSHA, clientFP, time.Now().UTC()); err != nil {
		log.Printf("onboard: consuming credential for %s: %v", nodeID, err)
	}
}

// --- bundle ---

type bundleInputs struct {
	nodeID, platform, collectorURL, serverPin, ekSHA256, fingerprint string
	notAfter                                                         time.Time
	bootstrapCert, bootstrapKey                                      []byte
	attestorPath, packagingDir                                       string
}

// buildBundle produces the same layout as packaging/package-device.sh, from the
// same first-boot.sh and config template, so a bundle from the API and one from
// the script are interchangeable on the device.
func buildBundle(in bundleInputs) ([]byte, error) {
	firstBoot, err := os.ReadFile(filepath.Join(in.packagingDir, "first-boot.sh"))
	if err != nil {
		return nil, fmt.Errorf("packaging dir: %w", err)
	}
	tmpl, err := os.ReadFile(filepath.Join(in.packagingDir, "templates", "fs-attestor.conf.in"))
	if err != nil {
		return nil, fmt.Errorf("packaging dir: %w", err)
	}
	attestor, err := os.ReadFile(in.attestorPath)
	if err != nil {
		return nil, fmt.Errorf("attestor binary: %w", err)
	}
	conf := string(tmpl)
	for k, v := range map[string]string{
		"@NODE_ID@": in.nodeID, "@PLATFORM@": in.platform, "@COLLECTOR_URL@": in.collectorURL, "@SERVER_PIN@": in.serverPin,
	} {
		conf = strings.ReplaceAll(conf, k, v)
	}
	if regexp.MustCompile(`@[A-Z_]+@`).MatchString(conf) {
		return nil, fmt.Errorf("config template has unrendered placeholders")
	}
	readme := fmt.Sprintf(`Bring-up bundle for %s

  bootstrap credential  bound to TPM EK sha-256 %s
                        single use: enrols this one device, then is consumed
                        expires %s
                        fingerprint %s
  collector             %s  (server SPKI pin %s)

On the device, as root:  ./first-boot.sh
`, in.nodeID, in.ekSHA256, in.notAfter.Format(time.RFC3339), in.fingerprint, in.collectorURL, in.serverPin)

	root := "og-" + in.nodeID + "/"
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	now := time.Now()
	add := func(name string, mode int64, data []byte) error {
		return addTarFile(tw, root+name, mode, data, now)
	}
	for _, d := range []string{"", "bootstrap/", "ek/", "state/"} {
		if err := tw.WriteHeader(&tar.Header{Name: root + d, Typeflag: tar.TypeDir, Mode: 0o700, ModTime: now}); err != nil {
			return nil, err
		}
	}
	steps := []struct {
		name string
		mode int64
		data []byte
	}{
		{"fs-tpm-attestor", 0o755, attestor},
		{"first-boot.sh", 0o755, firstBoot},
		{"fs-attestor.conf", 0o600, []byte(conf)},
		{"README.txt", 0o644, []byte(readme)},
		{"bootstrap/bootstrap.crt", 0o644, in.bootstrapCert},
		{"bootstrap/bootstrap.key", 0o600, in.bootstrapKey},
	}
	for _, s := range steps {
		if err := add(s.name, s.mode, s.data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func addTarFile(tw *tar.Writer, name string, mode int64, data []byte, mod time.Time) error {
	if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: mode, Size: int64(len(data)), ModTime: mod}); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}
