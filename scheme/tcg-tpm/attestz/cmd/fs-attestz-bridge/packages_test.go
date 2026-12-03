// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The worklist (mints) and the issuance server (consumes) are separate
// processes sharing one file: a token minted by one must be redeemable by the
// other without a restart, and a consume must be visible back in the first.
func TestPackageStore_TwoProcessesShareTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "packages.json")
	minter, err := newPackageStore(path)
	require.NoError(t, err)
	server, err := newPackageStore(path) // opened before anything exists
	require.NoError(t, err)

	tok, _, err := minter.mint("leaf1", "S1", "device", "amd64", "", "test", time.Hour)
	require.NoError(t, err)

	rec, err := server.consume(tok, "S1", time.Now())
	require.NoError(t, err, "a token minted by another process must be known here")
	require.Equal(t, pkgConsumed, rec.Status)

	// And the minter sees the consumption, so a re-list is truthful.
	var seen string
	for _, r := range minter.list() {
		if r.NodeID == "leaf1" {
			seen = r.Status
		}
	}
	require.Equal(t, pkgConsumed, seen)

	_, err = server.consume(tok, "S1", time.Now())
	require.Error(t, err, "second use is refused")
}
