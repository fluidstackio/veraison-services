// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTOFUStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tofu.json")

	// A missing store opens empty, not an error.
	s, err := loadTOFU(path)
	require.NoError(t, err)
	_, ok := s.get("opengear-cm8100/25.11.2")
	assert.False(t, ok)

	// First baseline is recorded.
	rec := tofuRecord{
		Class:       "opengear-cm8100/25.11.2",
		NodeID:      "og-cm8100-0001",
		PCRs:        []int{0, 1, 4, 7},
		PCRDigest:   "deadbeef",
		BaselinedAt: time.Now().UTC(),
	}
	require.NoError(t, s.record(rec))
	got, ok := s.get(rec.Class)
	require.True(t, ok)
	assert.Equal(t, rec.NodeID, got.NodeID)
	assert.Equal(t, rec.PCRs, got.PCRs)

	// It persists across a reload, so the TOFU guarantee survives a restart.
	s2, err := loadTOFU(path)
	require.NoError(t, err)
	got2, ok := s2.get(rec.Class)
	require.True(t, ok)
	assert.Equal(t, rec.NodeID, got2.NodeID)
	assert.Equal(t, rec.PCRDigest, got2.PCRDigest)
}
