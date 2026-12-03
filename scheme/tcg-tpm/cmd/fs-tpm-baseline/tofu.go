// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// tofuStore records which firmware classes have had their golden PCRs set, so a
// baseline is trust-on-first-use: the first device of a class establishes the
// reference every later device of that class is held to, and a second baseline is
// refused unless explicitly forced (a firmware update is a deliberate act, not a
// race between devices). The record is advisory for the operator; the authoritative
// golden values live in Veraison. It persists as JSON so the guarantee survives a
// restart.
type tofuStore struct {
	path string
	mu   sync.Mutex
	recs map[string]tofuRecord
}

// tofuRecord is what was accepted for a class, kept for provenance: who set it,
// when, which registers, and the composite digest the quote signed (so an operator
// can tell two baselines apart without re-reading Veraison).
type tofuRecord struct {
	Class     string `json:"class"`
	NodeID    string `json:"node_id"`
	PCRs      []int  `json:"pcrs"`
	PCRDigest string `json:"pcr_digest"`
	// PCRValues holds the golden value of each register (key: PCR index as a
	// decimal string, value: lowercase hex), i.e. exactly what the CoRIM carries,
	// so the dashboard can show the reference values without reading Veraison.
	// Absent on records written before this field existed.
	PCRValues map[string]string `json:"pcr_values,omitempty"`
	// CoRIMSHA256 is the hex sha256 of the CoRIM bytes submitted to Veraison --
	// the identity of what was provisioned, for an auditor to match against the
	// provisioning service's own record.
	CoRIMSHA256 string    `json:"corim_sha256,omitempty"`
	BaselinedAt time.Time `json:"baselined_at"`
}

func loadTOFU(path string) (*tofuStore, error) {
	s := &tofuStore{path: path, recs: map[string]tofuRecord{}}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading TOFU store: %w", err)
	}
	if err := json.Unmarshal(data, &s.recs); err != nil {
		return nil, fmt.Errorf("parsing TOFU store %s: %w", path, err)
	}
	return s, nil
}

// get returns the record for a class and whether one exists.
func (s *tofuStore) get(class string) (tofuRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.recs[class]
	return r, ok
}

// record stores (or, on a forced re-baseline, replaces) a class's baseline and
// persists the store.
func (s *tofuStore) record(r tofuRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recs[r.Class] = r
	blob, err := json.MarshalIndent(s.recs, "", "  ")
	if err != nil {
		return err
	}
	// Write-replace so a crash cannot leave a half-written store.
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, blob, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
