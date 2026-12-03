// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package admission

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Entry is the public-side pin for one enrolled device: the exact client
// credential it may present, and the EK that credential is bound to. An SPDM
// host (Kind KindSPDMHost) has no EK; its pin is the credential alone.
type Entry struct {
	NodeID string `json:"node_id"`
	// Kind is "" for a TPM device and KindSPDMHost for an fsattest host.
	Kind string `json:"kind,omitempty"`
	// ClientCertSHA256 pins the exact client leaf certificate (hex SHA-256 of
	// its DER). Chaining to the enrollment CA is necessary but not sufficient --
	// a device presents the one credential minted for it, nothing else.
	ClientCertSHA256 string `json:"client_cert_sha256"`
	// EKSHA256 is the device's EK fingerprint as recorded at enrollment, when
	// credential activation proved the AK lives on this EK. The client cert's EK
	// SAN must equal this. Required for a TPM device, empty for a host.
	EKSHA256 string `json:"ek_sha256,omitempty"`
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
	var on struct {
		Devices map[string]Entry `json:"devices"`
	}
	if err := json.Unmarshal(data, &on); err != nil {
		return nil, fmt.Errorf("parsing pin registry: %w", err)
	}
	r := NewRegistry()
	for id, e := range on.Devices {
		if e.NodeID != id {
			return nil, fmt.Errorf("pin registry: entry %q is keyed as %q", e.NodeID, id)
		}
		if err := r.Upsert(e); err != nil {
			return nil, fmt.Errorf("pin registry: %q: %w", id, err)
		}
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
	return writeFileAtomic(path, append(data, '\n'))
}

// writeFileAtomic replaces path with data (0600) so that a reader or a crash
// sees either the old file or the new one, never a torn mix: write a unique
// temp file in the same directory, fsync it, then rename over path.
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

// Upsert records or replaces the pin for a device.
func (r *Registry) Upsert(e Entry) error {
	e.ClientCertSHA256 = strings.ToLower(e.ClientCertSHA256)
	e.EKSHA256 = strings.ToLower(e.EKSHA256)
	// No normalisation of the id: "og-1 " must not overwrite the pin of "og-1".
	if e.NodeID == "" || e.NodeID != strings.TrimSpace(e.NodeID) {
		return fmt.Errorf("entry node id %q is empty or padded", e.NodeID)
	}
	if !IsSHA256Hex(e.ClientCertSHA256) {
		return fmt.Errorf("entry fingerprints must be 64 hex chars")
	}
	switch e.Kind {
	case "":
		if !IsSHA256Hex(e.EKSHA256) {
			return fmt.Errorf("entry fingerprints must be 64 hex chars")
		}
	case KindSPDMHost:
		if e.EKSHA256 != "" || e.AKSHA256 != "" {
			return fmt.Errorf("an %s entry carries no EK or AK", KindSPDMHost)
		}
	default:
		return fmt.Errorf("entry kind %q is unknown", e.Kind)
	}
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
	e, ok := r.Devices[nodeID]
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
