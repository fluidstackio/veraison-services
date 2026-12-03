// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// endorsementRecord is the latest attestation outcome kept for a device so other
// services can read it back: the signed EAR verbatim, plus the coarse verdict and
// the pin's platform. The EAR is held as JSON (a JWT the verifier returned is
// wrapped as a JSON string, mirroring handleAttestEvidence) so the record both
// serves and persists as-is.
type endorsementRecord struct {
	NodeID string `json:"node_id"`
	// TargetID is the SPDM target of a host's record; empty for a TPM device.
	TargetID string          `json:"target_id,omitempty"`
	Tier     string          `json:"tier,omitempty"`
	Platform string          `json:"platform,omitempty"`
	At       time.Time       `json:"at"`
	EAR      json.RawMessage `json:"ear"`
}

// endorsementSummary is one row of GET /v1/devices: enough for a dashboard or PEP
// to list devices and their last verdict without pulling every EAR.
type endorsementSummary struct {
	NodeID   string    `json:"node_id"`
	TargetID string    `json:"target_id,omitempty"`
	Tier     string    `json:"tier,omitempty"`
	At       time.Time `json:"at"`
}

// endorsementList is the GET /v1/devices body.
type endorsementList struct {
	Devices []endorsementSummary `json:"devices"`
}

// endorsementStore is the in-memory, concurrency-safe latest-EAR store, keyed by
// endorsementKey: node id for a TPM device, node id and target for an SPDM host. If path is non-empty it is also mirrored to a JSON file (atomically, so
// a crash never leaves a torn file) and reloaded on start; the map is authoritative.
type endorsementStore struct {
	mu   sync.RWMutex
	path string
	m    map[string]endorsementRecord
}

// newEndorsementStore returns a store, loading any records previously persisted to
// path. An empty path keeps the store in memory only.
func newEndorsementStore(path string) (*endorsementStore, error) {
	s := &endorsementStore{path: path, m: map[string]endorsementRecord{}}
	if path == "" {
		return s, nil
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading endorsement store: %w", err)
	}
	var on struct {
		Devices map[string]endorsementRecord `json:"devices"`
	}
	if err := json.Unmarshal(data, &on); err != nil {
		return nil, fmt.Errorf("parsing endorsement store: %w", err)
	}
	if on.Devices != nil {
		s.m = on.Devices
	}
	return s, nil
}

// endorsementKey keys a record. Node ids never contain "/" (nodeIDRe), so an
// SPDM key cannot collide with a TPM one or with another node's.
func endorsementKey(nodeID, targetID string) string {
	if targetID == "" {
		return nodeID
	}
	return nodeID + "/spdm/" + targetID
}

// put records a device's latest EAR and returns the record. ear is the signed
// EAR exactly as Veraison returned it; if it is not itself JSON (e.g. a bare
// JWT) it is wrapped as a JSON string so the record stays well-formed. A
// persistence failure is logged, not returned, so recording never fails the
// device's attestation.
func (s *endorsementStore) put(nodeID, tier, platform string, at time.Time, ear []byte) endorsementRecord {
	return s.putTarget(nodeID, "", tier, platform, at, ear)
}

// putTarget is put for one SPDM target of a host; targetID "" is a TPM device.
func (s *endorsementStore) putTarget(nodeID, targetID, tier, platform string, at time.Time, ear []byte) endorsementRecord {
	raw := json.RawMessage(ear)
	if !json.Valid(ear) {
		raw, _ = json.Marshal(string(ear)) // a string always marshals
	}
	rec := endorsementRecord{NodeID: nodeID, TargetID: targetID, Tier: tier, Platform: platform, At: at.UTC(), EAR: raw}

	// Hold the lock through the write, so concurrent puts persist in order.
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[endorsementKey(nodeID, targetID)] = rec
	if err := s.saveLocked(); err != nil {
		log.Printf("endorsement store: saving: %v", err)
	}
	return rec
}

// get returns the stored TPM record for a device, if one exists.
func (s *endorsementStore) get(nodeID string) (endorsementRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.m[nodeID]
	return rec, ok && rec.TargetID == ""
}

// spdmTargets returns a host's SPDM records, sorted by target.
func (s *endorsementStore) spdmTargets(nodeID string) []endorsementRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []endorsementRecord
	for _, rec := range s.m {
		if rec.NodeID == nodeID && rec.TargetID != "" {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TargetID < out[j].TargetID })
	return out
}

// list returns a summary of every known device, sorted by node id.
func (s *endorsementStore) list() []endorsementSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]endorsementSummary, 0, len(s.m))
	for _, rec := range s.m {
		out = append(out, endorsementSummary{NodeID: rec.NodeID, TargetID: rec.TargetID, Tier: rec.Tier, At: rec.At})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].NodeID != out[j].NodeID {
			return out[i].NodeID < out[j].NodeID
		}
		return out[i].TargetID < out[j].TargetID
	})
	return out
}

// saveLocked writes the store to disk atomically (0600). Caller holds mu. A
// no-op when persistence is off.
func (s *endorsementStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(struct {
		Devices map[string]endorsementRecord `json:"devices"`
	}{s.m}, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.path, append(data, '\n'))
}

// writeFileAtomic replaces path with data (0600) so that a reader or a crash
// sees either the old file or the new one: write a unique temp file in the same
// directory, fsync it, then rename it over path.
func writeFileAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // no-op once renamed
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// servicesHandler is the services-facing API, served on its own listener (see
// run()). It lets a PEP / foundry / tailnet controller read a device's latest
// endorsement without being in the device-facing path.
func (c *collector) servicesHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/devices", c.servicesOnly(c.handleListDevices))
	mux.HandleFunc("GET /v1/devices/{node}/endorsement", c.servicesOnly(c.handleGetEndorsement))
	mux.HandleFunc("GET /v1/devices/{node}/spdm", c.servicesOnly(c.handleGetSPDMEndorsements))
	// Onboarding: issue a bound single-use bootstrap credential + bundle.
	mux.HandleFunc("POST /v1/onboard", c.servicesOnly(c.handleOnboard))
	mux.HandleFunc("GET /v1/onboard", c.servicesOnly(c.handleOnboardList))
	mux.HandleFunc("DELETE /v1/onboard/{fp}", c.servicesOnly(c.handleOnboardRevoke))
	// SPIRE node attestation: the SPIRE server's veraison plugin, for an agent.
	mux.HandleFunc("POST "+wire.PathSPIREChallenge, c.servicesOnly(c.handleSPIREChallenge))
	mux.HandleFunc("POST "+wire.PathSPIREEvidence, c.servicesOnly(c.handleSPIREEvidence))
	return mux
}

// servicesOnly authorizes a services route: the client cert must chain to the
// services CA. The services listener already restricts the handshake to that CA;
// this is the matching application-layer check (and would still hold if the route
// group were ever folded onto a multi-CA listener).
func (c *collector) servicesOnly(h authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		leaf := peerLeaf(r)
		if leaf == nil {
			writeErr(w, http.StatusForbidden, nil, "no client certificate")
			return
		}
		if !admission.ChainsTo(leaf, c.servicesPool) {
			writeErr(w, http.StatusForbidden, nil, "client certificate is not a services credential")
			return
		}
		h(w, r, leaf)
	}
}

// handleGetEndorsement returns the latest stored EAR for a device, verbatim and
// signed, with the metadata to key and timestamp it. The signed EAR lets the
// consumer verify it independently rather than trust the collector -- the design's
// PEP boundary (docs/connect-back-protocol.md §5, §9). 404 if the device has never
// attested.
func (c *collector) handleGetEndorsement(w http.ResponseWriter, r *http.Request, _ *x509.Certificate) {
	rec, ok := c.endorsements.get(r.PathValue("node"))
	if !ok {
		writeErr(w, http.StatusNotFound, nil, "device has no recorded attestation")
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

// handleGetSPDMEndorsements returns the latest stored EAR for each SPDM target
// of a host, verbatim and signed. 404 if the host has none.
func (c *collector) handleGetSPDMEndorsements(w http.ResponseWriter, r *http.Request, _ *x509.Certificate) {
	recs := c.endorsements.spdmTargets(r.PathValue("node"))
	if len(recs) == 0 {
		writeErr(w, http.StatusNotFound, nil, "host has no recorded SPDM attestation")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Targets []endorsementRecord `json:"targets"`
	}{recs})
}

// handleListDevices returns a summary of every device with a recorded attestation.
func (c *collector) handleListDevices(w http.ResponseWriter, r *http.Request, _ *x509.Certificate) {
	writeJSON(w, http.StatusOK, endorsementList{Devices: c.endorsements.list()})
}
