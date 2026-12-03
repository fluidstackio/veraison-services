// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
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
		PCRValues:   map[string]string{"0": "aa", "1": "bb", "4": "cc", "7": "dd"},
		CoRIMSHA256: "cafe",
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
	assert.Equal(t, rec.PCRValues, got2.PCRValues)
	assert.Equal(t, rec.CoRIMSHA256, got2.CoRIMSHA256)

	// A record written before pcr_values existed still loads (the dashboard shows
	// it as composite-only rather than the store refusing to open).
	legacy := filepath.Join(t.TempDir(), "tofu.json")
	require.NoError(t, os.WriteFile(legacy, []byte(`{"x/1":{"class":"x/1","node_id":"n","pcrs":[0],"pcr_digest":"00","baselined_at":"2026-01-01T00:00:00Z"}}`), 0o600))
	s3, err := loadTOFU(legacy)
	require.NoError(t, err)
	got3, ok := s3.get("x/1")
	require.True(t, ok)
	assert.Nil(t, got3.PCRValues)
}
