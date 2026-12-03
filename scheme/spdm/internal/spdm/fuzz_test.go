// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0
package spdm

import (
	"os"
	"path/filepath"
	"testing"
)

// Payloads come from a BMC; no input may make the parsers panic.
func FuzzParsePayload(f *testing.F) {
	for _, name := range []string{"hgx-irot-gpu0-allblocks.bin", "hgx-irot-gpu0-foreign-request.bin"} {
		blob, err := os.ReadFile(filepath.Join("testdata", "hardware", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(blob, uint16(96))
	}
	f.Add([]byte{0x11, 0x60, 0, 0}, uint16(64))
	f.Fuzz(func(t *testing.T, buf []byte, sigLen uint16) {
		_, _ = ParsePayload(buf, int(sigLen))
		_, _ = ParseMeasurements(buf, int(sigLen))
		_ = HasPrependedRequest(buf)
	})
}
