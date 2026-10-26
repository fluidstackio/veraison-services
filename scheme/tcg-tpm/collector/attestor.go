// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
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

// attestorBuild is one shipped binary, hashed once at startup.
type attestorBuild struct {
	path   string
	sha256 string
	size   int64
}

// loadAttestorBuilds hashes each --attestor-bin so offers and downloads agree.
func loadAttestorBuilds(bins map[string]string) (map[string]attestorBuild, error) {
	out := map[string]attestorBuild{}
	for arch, path := range bins {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("--attestor-bin %s: %w", arch, err)
		}
		h := sha256.New()
		n, err := io.Copy(h, f)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("--attestor-bin %s: %w", arch, err)
		}
		if n == 0 {
			return nil, fmt.Errorf("--attestor-bin %s: %s is empty", arch, path)
		}
		out[arch] = attestorBuild{path: path, sha256: hex.EncodeToString(h.Sum(nil)), size: n}
	}
	return out, nil
}

// attestorOffer builds the offer for a device that reported info (nil if it
// reported nothing and we still have a build: then an update is required, since
// a device that cannot say what it runs should get the known-good build).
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
	required := info == nil || info.SHA256 == "" || info.SHA256 != b.sha256
	if required {
		have := "none"
		if info != nil {
			have = info.Version + "/" + info.Arch + " " + short(info.SHA256)
		}
		log.Printf("attestor: %s runs %s; offering %s/%s %s", nodeID, have, wire.AttestorVersion, arch, short(b.sha256))
	}
	return &wire.AttestorOffer{
		Version: wire.AttestorVersion, Arch: arch, SHA256: b.sha256, Size: b.size, Required: required,
		Path: wire.PathAttestBinary + "?" + wire.QueryArch + "=" + arch,
	}
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// handleAttestBinary streams the build for ?arch= to an enrolled device.
func (c *collector) handleAttestBinary(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate) {
	nodeID, _ := admission.NodeIDFromCert(leaf)
	arch := r.URL.Query().Get(wire.QueryArch)
	if arch == "" {
		arch = "arm64"
	}
	b, ok := c.attestors[arch]
	if !ok {
		writeErr(w, http.StatusNotFound, nil, fmt.Sprintf("no attestor build for arch %q on this collector", arch))
		return
	}
	f, err := os.Open(b.path)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, nil, "attestor build unavailable")
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(b.size, 10))
	w.Header().Set("X-Attestor-Version", wire.AttestorVersion)
	w.Header().Set("X-Attestor-SHA256", b.sha256)
	w.Header().Set("Content-Disposition", `attachment; filename="fs-tpm-attestor"`)
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, f); err != nil {
		log.Printf("attestor: delivering to %s: %v", nodeID, err)
		return
	}
	log.Printf("attestor: delivered %s/%s (%s) to %s", wire.AttestorVersion, arch, short(b.sha256), nodeID)
	c.record(events.Event{
		NodeID: nodeID, Phase: events.PhaseEnroll, Action: events.ActionEnrollAttestor,
		Result: events.ResultOK, Detail: "delivered " + wire.AttestorVersion + "/" + arch,
	})
}
