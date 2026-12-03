// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// selfInfo describes the running binary for the collector's offer decision.
func selfInfo() *wire.AttestorInfo {
	info := &wire.AttestorInfo{Version: Version, Arch: runtime.GOARCH}
	if exe, err := os.Executable(); err == nil {
		if sum, err := fileSHA256(exe); err == nil {
			info.SHA256 = sum
		}
	}
	return info
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// maxAttestorSize caps an offered attestor build.
const maxAttestorSize = 64 << 20

// checkOffer rejects an offer the device must not act on: a build for another
// architecture (it would not run), a malformed digest or size, or a path that
// leaves the binary endpoint.
func checkOffer(o *wire.AttestorOffer) error {
	switch {
	case o.Arch != runtime.GOARCH:
		return fmt.Errorf("offer is for arch %q, this device is %s", o.Arch, runtime.GOARCH)
	case len(o.SHA256) != 2*sha256.Size || strings.Trim(o.SHA256, "0123456789abcdef") != "":
		return fmt.Errorf("offer sha256 %q is not 64 lowercase hex chars", o.SHA256)
	case o.Size <= 0 || o.Size > maxAttestorSize:
		return fmt.Errorf("offer size %d is outside 1-%d", o.Size, maxAttestorSize)
	case o.Path != wire.PathAttestBinary && !strings.HasPrefix(o.Path, wire.PathAttestBinary+"?"):
		return fmt.Errorf("offer path %q is not %s", o.Path, wire.PathAttestBinary)
	}
	return nil
}

// fetchAttestor downloads the offered build over the per-device credential and
// verifies its size and sha-256 against the offer before it is renamed into
// place: beside this executable (out, default <exe>.new) or, with install, over
// it. Nothing is executed.
func fetchAttestor(httpc *http.Client, base string, offer *wire.AttestorOffer, out string, install bool) (string, error) {
	if err := checkOffer(offer); err != nil {
		return "", err
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	switch {
	case install:
		out = exe
	case out == "":
		out = exe + ".new"
	}
	resp, err := httpc.Get(base + offer.Path)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096)) // best effort, for the message
		return "", serverError(resp.StatusCode, body)
	}
	if h := resp.Header.Get("X-Attestor-SHA256"); h != "" && h != offer.SHA256 {
		return "", fmt.Errorf("collector served sha256 %q but offered %s", h, offer.SHA256)
	}

	h := sha256.New()
	tmp, n, err := stageFile(out, io.TeeReader(io.LimitReader(resp.Body, offer.Size+1), h), 0o755)
	if err != nil {
		return "", fmt.Errorf("receiving attestor: %w", err)
	}
	if n != offer.Size {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("received %d bytes, offer said %d", n, offer.Size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != offer.SHA256 {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("delivered binary sha256 %s does not match the offer %s", got, offer.SHA256)
	}
	// On Linux the running process keeps its old inode, so renaming over its
	// own executable is safe.
	if err := commit(tmp, out); err != nil {
		return "", fmt.Errorf("installing %s: %w", out, err)
	}
	return filepath.Clean(out), nil
}
