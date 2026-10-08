// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParsePCRSelection(t *testing.T) {
	bank, idx, err := parsePCRSelection("sha256:0,1,4,15")
	require.NoError(t, err)
	assert.Equal(t, "sha256", bank)
	assert.Equal(t, []int{0, 1, 4, 15}, idx)

	for _, bad := range []string{"", "sha256", "sha256:", ":0,1", "sha256:0,x", "sha256:0,999"} {
		_, _, err := parsePCRSelection(bad)
		assert.Error(t, err, "expected %q to be rejected", bad)
	}
}

func TestDecodeNonce(t *testing.T) {
	raw := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02}
	// Standard padded, raw-std, url, raw-url should all decode to the same bytes.
	for _, enc := range []string{
		"3q2+7wEC", // std padded
		"3q2+7wEC", // (std again; padding already minimal here)
		"3q2-7wEC", // url
	} {
		got, err := decodeNonce(enc)
		require.NoError(t, err, enc)
		assert.Equal(t, raw, got, enc)
	}

	_, err := decodeNonce("not valid base64 !!!")
	assert.Error(t, err)
}

// samplePCRRead mimics tpm2_pcrread's text output for sha256:0,1,4,15.
const samplePCRRead = `  sha256:
    0 : 0xA0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0
    1 : 0xB1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1
    4 : 0xC4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4
    15: 0xDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDF
`

func TestParsePCRRead(t *testing.T) {
	pcrs, err := parsePCRRead(samplePCRRead, "sha256", []int{0, 1, 4, 15})
	require.NoError(t, err)
	require.Len(t, pcrs, 4)

	// Returned in the requested order, with the raw 32-byte values decoded.
	assert.Equal(t, 0, pcrs[0].Index)
	assert.Equal(t, 15, pcrs[3].Index)
	want, _ := hex.DecodeString("A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0")
	assert.Equal(t, want, pcrs[0].Value)
	assert.Len(t, pcrs[3].Value, 32)
}

func TestParsePCRRead_MissingRegisterFails(t *testing.T) {
	// Ask for a PCR the output does not contain.
	_, err := parsePCRRead(samplePCRRead, "sha256", []int{0, 7})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "PCR 7")
}
