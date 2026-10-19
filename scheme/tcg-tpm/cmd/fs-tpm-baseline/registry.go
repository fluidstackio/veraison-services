// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/tls"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
)

// liveRegistry reads the pin registry the collector shares and reloads it when the
// file changes. The collector and the baseline run as independent processes against
// one shared registry: a baseline that only read the registry at startup would reject
// every device the collector enrolled since, so the pin check -- at the TLS handshake
// and in the handlers -- must see the current registry. The collector writes the file
// atomically (write-temp then rename), so a concurrent read is always a complete
// registry, never a half-written one.
type liveRegistry struct {
	path  string
	mu    sync.Mutex
	reg   *admission.Registry
	mtime time.Time
}

func newLiveRegistry(path string) (*liveRegistry, error) {
	l := &liveRegistry{path: path}
	if _, err := l.current(); err != nil { // fail fast if the path is unreadable
		return nil, err
	}
	return l, nil
}

// current returns the registry, reloading it if the file has changed since the last
// read. A missing file is an empty registry (no enrollments yet), reloaded once the
// collector writes one.
func (l *liveRegistry) current() (*admission.Registry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	fi, err := os.Stat(l.path)
	switch {
	case os.IsNotExist(err):
		if l.reg == nil {
			l.reg = admission.NewRegistry()
		}
		return l.reg, nil
	case err != nil:
		return nil, fmt.Errorf("stat pin registry: %w", err)
	}

	if l.reg == nil || fi.ModTime().After(l.mtime) {
		reg, err := admission.LoadRegistry(l.path)
		if err != nil {
			return nil, err
		}
		l.reg, l.mtime = reg, fi.ModTime()
	}
	return l.reg, nil
}

// verifyConnection is the TLS handshake pin/EK check, run against the current
// registry so a just-enrolled device is admitted.
func (l *liveRegistry) verifyConnection(cs tls.ConnectionState) error {
	reg, err := l.current()
	if err != nil {
		return fmt.Errorf("loading pin registry: %w", err)
	}
	return admission.NewVerifier(reg, nil).VerifyConnection(cs)
}
