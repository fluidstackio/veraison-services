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

// fetchAttestor downloads the offered build over the per-device credential,
// verifies size and sha-256 against the offer, and writes it next to this
// executable (or, with install, atomically over it). Nothing is executed and
// nothing replaces the running binary until the hash has matched.
func fetchAttestor(httpc *http.Client, base string, offer *wire.AttestorOffer, out string, install bool) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if out == "" {
		out = exe + ".new"
	}
	resp, err := httpc.Get(base + offer.Path)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", serverError(resp.StatusCode, body)
	}
	if h := resp.Header.Get("X-Attestor-SHA256"); h != "" && h != offer.SHA256 {
		return "", fmt.Errorf("collector served sha256 %s but offered %s", h, offer.SHA256)
	}
	tmp, err := os.OpenFile(out+".part", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, offer.Size+1))
	cerr := tmp.Close()
	if err != nil {
		os.Remove(out + ".part")
		return "", err
	}
	if cerr != nil {
		os.Remove(out + ".part")
		return "", cerr
	}
	if n != offer.Size {
		os.Remove(out + ".part")
		return "", fmt.Errorf("received %d bytes, offer said %d", n, offer.Size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != offer.SHA256 {
		os.Remove(out + ".part")
		return "", fmt.Errorf("delivered binary sha256 %s does not match the offer %s", got, offer.SHA256)
	}
	if install {
		// Rename over the running executable: Linux keeps the old inode mapped
		// for this process, so the swap is safe and atomic.
		if err := os.Rename(out+".part", exe); err != nil {
			return "", fmt.Errorf("installing over %s: %w", exe, err)
		}
		return exe, nil
	}
	if err := os.Rename(out+".part", out); err != nil {
		return "", err
	}
	return filepath.Clean(out), nil
}
