// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package events records the collector's interactions with devices and Veraison:
// enrolments, attestations, renewals and detections. It is the source the
// attestation dashboard is built from -- the collector appends events here, and
// fs-dash-export aggregates them into the dashboard's datasets.
//
// The recorder is append-only (one JSON object per line) plus a bounded in-memory
// ring for a live view. It never blocks a request on disk: a write failure is
// logged, not returned.
package events

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sync"
	"time"
)

// Phases and actions, kept as constants so producers and the exporter agree.
const (
	PhaseEnroll = "enroll"
	PhaseAttest = "attest"
	PhaseRenew  = "renew"

	ActionEnrollEK        = "enroll.ek"
	ActionEnrollActivate  = "enroll.activate"
	ActionEnrollOnboard   = "enroll.onboard"  // a bootstrap credential issued for a node
	ActionEnrollAttestor  = "enroll.attestor" // the attestor binary delivered to a node
	ActionAttestChallenge = "attest.challenge"
	ActionAttestEvidence  = "attest.evidence"
	ActionAttestRenew     = "attest.renew"

	// fsattest SPDM host actions (docs/fsattest-callback.md).
	ActionEnrollHost   = "enroll.host"
	ActionSPDMEvidence = "spdm.evidence"
	ActionSPDMRenew    = "spdm.renew"

	// SPIRE node attestation actions (docs/node-bundle-and-spire.md).
	ActionSPIREChallenge = "spire.challenge"
	ActionSPIREEvidence  = "spire.evidence"

	ResultOK       = "ok"
	ResultRejected = "rejected"
)

// Event is one interaction. The JSON field names match the dashboard datasets.
type Event struct {
	Time   time.Time `json:"ts"`
	NodeID string    `json:"node_id"`
	Phase  string    `json:"phase"`
	Action string    `json:"action"`
	Result string    `json:"result"`
	// Tier is the EAR verdict for a completed attestation
	// (affirming|warning|contraindicated|unknown); empty otherwise.
	Tier string `json:"tier,omitempty"`
	// Detail is the detection kind for a rejection, or the outcome word for a
	// success (enrolled, renewed, or the tier for an attestation).
	Detail string `json:"detail,omitempty"`
	// EAR is the verifier's signed attestation result for a completed attestation,
	// as a compact JWS (the EAR JWT, verbatim); empty for every other event. Tier
	// is derived from it here for convenience, but a consumer that pins
	// Veraison's key verifies this token and reads the tier from it, never from
	// Tier. See JWTFromEAR for how the token is cut out of what Veraison returns.
	EAR string `json:"ear,omitempty"`
	// TargetID is the SPDM target an spdm.evidence event appraised; empty
	// otherwise.
	TargetID string `json:"target_id,omitempty"`
}

// Recorder appends events to a JSONL file (optional) and keeps the most recent in
// memory. It is safe for concurrent use.
type Recorder struct {
	mu   sync.Mutex
	f    *os.File
	enc  *json.Encoder
	ring []Event
	max  int
	now  func() time.Time
}

// NewRecorder opens (or creates) the JSONL log at path for appending and keeps up
// to ringSize events in memory. An empty path keeps the ring only.
func NewRecorder(path string, ringSize int) (*Recorder, error) {
	if ringSize <= 0 {
		ringSize = 500
	}
	r := &Recorder{max: ringSize, now: time.Now}
	if path != "" {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
		if err != nil {
			return nil, fmt.Errorf("opening events log: %w", err)
		}
		r.f = f
		r.enc = json.NewEncoder(f)
	}
	return r, nil
}

// Record stores an event. A zero Time is set to now. A disk write error is logged,
// never returned, so recording never fails a request.
func (r *Recorder) Record(e Event) {
	if e.Time.IsZero() {
		e.Time = r.now().UTC()
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	r.ring = append(r.ring, e)
	if len(r.ring) > r.max {
		r.ring = r.ring[len(r.ring)-r.max:]
	}
	if r.enc != nil {
		if err := r.enc.Encode(e); err != nil {
			log.Printf("events: writing log: %v", err)
		}
	}
}

// Recent returns up to n of the most recent events, newest first.
func (r *Recorder) Recent(n int) []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n <= 0 || n > len(r.ring) {
		n = len(r.ring)
	}
	out := make([]Event, 0, n)
	for i := len(r.ring) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, r.ring[i])
	}
	return out
}

// Close flushes and closes the log file, if any.
func (r *Recorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f != nil {
		return r.f.Close()
	}
	return nil
}
