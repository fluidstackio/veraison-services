// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/events"
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// Attestor delivery. A bring-up bundle may carry a minimal or stale attestor;
// the moment a device has established its AK and holds a per-device credential
// (activate, and again at every renew), the collector tells it whether the
// build it ships for the device's architecture differs from what the device
// is running. If so the device fetches it over the same channel, with the
// credential it just earned, and verifies the hash before installing. The
// collector never pushes: devices dial out, the collector only answers.

// attestorBuild is one shipped binary, read and hashed once at startup. Offers,
// downloads and bundles all serve these bytes, so what a device is told to
// expect is what it receives even if the file on disk changes.
type attestorBuild struct {
	data   []byte
	sha256 string
	size   int64
}

// loadAttestorBuilds reads and hashes each --attestor-bin.
func loadAttestorBuilds(bins map[string]string) (map[string]attestorBuild, error) {
	out := map[string]attestorBuild{}
	for arch, path := range bins {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("--attestor-bin %s: %w", arch, err)
		}
		if len(data) == 0 {
			return nil, fmt.Errorf("--attestor-bin %s: %s is empty", arch, path)
		}
		sum := sha256.Sum256(data)
		out[arch] = attestorBuild{data: data, sha256: hex.EncodeToString(sum[:]), size: int64(len(data))}
	}
	return out, nil
}

// attestorOffer builds the offer for a device that reported info. An update is
// required when the device runs something else, or cannot say what it runs.
func (c *collector) attestorOffer(nodeID string, info *wire.AttestorInfo) *wire.AttestorOffer {
	if len(c.attestors) == 0 {
		return nil
	}
	arch := "arm64"
	if info != nil && info.Arch != "" {
		arch = info.Arch
	}
	b, ok := c.attestors[arch]
	if !ok {
		return nil
	}
	required := info == nil || info.SHA256 != b.sha256
	if required {
		have := "nothing reported"
		if info != nil {
			have = fmt.Sprintf("%q/%q %q", info.Version, info.Arch, short(info.SHA256))
		}
		log.Printf("attestor: %s runs %s; offering %s/%s %s", nodeID, have, wire.AttestorVersion, arch, short(b.sha256))
	}
	return &wire.AttestorOffer{
		Version: wire.AttestorVersion, Arch: arch, SHA256: b.sha256, Size: b.size, Required: required,
		Path: wire.PathAttestBinary + "?" + wire.QueryArch + "=" + arch,
	}
}

// handleAttestBinary sends the build for ?arch= to an enrolled device.
func (c *collector) handleAttestBinary(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate) {
	nodeID, _ := admission.NodeIDFromCert(leaf) // attestOnly verified it
	arch := r.URL.Query().Get(wire.QueryArch)
	if arch == "" {
		arch = "arm64"
	}
	b, ok := c.attestors[arch]
	if !ok {
		writeErr(w, http.StatusNotFound, nil, fmt.Sprintf("no attestor build for arch %q on this collector", arch))
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(b.size, 10))
	w.Header().Set("X-Attestor-Version", wire.AttestorVersion)
	w.Header().Set("X-Attestor-SHA256", b.sha256)
	w.Header().Set("Content-Disposition", `attachment; filename="fs-tpm-attestor"`)
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(b.data); err != nil {
		log.Printf("attestor: delivering to %s: %v", nodeID, err)
		return
	}
	log.Printf("attestor: delivered %s/%s (%s) to %s", wire.AttestorVersion, arch, short(b.sha256), nodeID)
	c.record(events.Event{
		NodeID: nodeID, Phase: events.PhaseEnroll, Action: events.ActionEnrollAttestor,
		Result: events.ResultOK, Detail: "delivered " + wire.AttestorVersion + "/" + arch,
	})
}
