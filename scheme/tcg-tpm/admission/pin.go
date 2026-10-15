// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package admission

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Entry is the public-side pin for one enrolled device: the exact client
// credential it may present, and the EK that credential is bound to.
type Entry struct {
	NodeID string `json:"node_id"`
	// ClientCertSHA256 pins the exact client leaf certificate (hex SHA-256 of
	// its DER). Chaining to the enrollment CA is necessary but not sufficient --
	// a device presents the one credential minted for it, nothing else.
	ClientCertSHA256 string `json:"client_cert_sha256"`
	// EKSHA256 is the device's EK fingerprint as recorded at enrollment, when
	// credential activation proved the AK lives on this EK. The client cert's EK
	// SAN must equal this.
	EKSHA256 string `json:"ek_sha256"`
	// AKSHA256 optionally records the AK SPKI fingerprint for cross-reference.
	AKSHA256 string `json:"ak_sha256,omitempty"`
	// Platform is the device-reported platform / firmware class
	// (e.g. opengear-cm8100/25.11.2), recorded at enrollment. Informational.
	Platform string `json:"platform,omitempty"`
	// NotAfter optionally records the client cert expiry, RFC3339.
	NotAfter string `json:"not_after,omitempty"`
	// EnrolledAt is when the pin was written, RFC3339.
	EnrolledAt string `json:"enrolled_at,omitempty"`
}

// Registry is the public-side pin store, keyed by node id.
type Registry struct {
	mu      sync.RWMutex
	Devices map[string]Entry `json:"devices"`
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{Devices: map[string]Entry{}}
}

// LoadRegistry reads a pin registry from disk, returning an empty one if the
// file does not exist.
func LoadRegistry(path string) (*Registry, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return NewRegistry(), nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading pin registry: %w", err)
	}
	r := NewRegistry()
	if err := json.Unmarshal(data, r); err != nil {
		return nil, fmt.Errorf("parsing pin registry: %w", err)
	}
	if r.Devices == nil {
		r.Devices = map[string]Entry{}
	}
	return r, nil
}

// Save writes the registry to disk atomically (0600; it holds no secrets, but it
// is security-relevant state).
func (r *Registry) Save(path string) error {
	r.mu.RLock()
	defer r.mu.RUnlock()

	data, err := json.MarshalIndent(struct {
		Devices map[string]Entry `json:"devices"`
	}{r.Devices}, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Upsert records or replaces the pin for a device.
func (r *Registry) Upsert(e Entry) error {
	if e.NodeID == "" {
		return fmt.Errorf("entry has no node id")
	}
	if len(e.ClientCertSHA256) != 64 || len(e.EKSHA256) != 64 {
		return fmt.Errorf("entry fingerprints must be 64 hex chars")
	}
	e.NodeID = strings.TrimSpace(e.NodeID)
	e.ClientCertSHA256 = strings.ToLower(e.ClientCertSHA256)
	e.EKSHA256 = strings.ToLower(e.EKSHA256)
	if e.EnrolledAt == "" {
		e.EnrolledAt = time.Now().UTC().Format(time.RFC3339)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.Devices == nil {
		r.Devices = map[string]Entry{}
	}
	r.Devices[e.NodeID] = e
	return nil
}

// ByNodeID returns the pin for a device, if present.
func (r *Registry) ByNodeID(nodeID string) (Entry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.Devices[strings.TrimSpace(nodeID)]
	return e, ok
}

// NodeIDs lists the enrolled device ids, sorted.
func (r *Registry) NodeIDs() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ids := make([]string, 0, len(r.Devices))
	for id := range r.Devices {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
