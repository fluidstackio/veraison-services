// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/corim/corim"
	"github.com/veraison/services/scheme/tcg-tpm/bundle"
)

func TestBuildRefValCoRIM_ValidatesUnderProfile(t *testing.T) {
	pcrs := []bundle.PCR{
		{Index: 0, Value: fill(32, 0)},
		{Index: 7, Value: fill(32, 7)},
	}
	cbor, err := buildRefValCoRIM("opengear-cm8100/25.11.2", pcrs)
	require.NoError(t, err)
	require.NotEmpty(t, cbor)

	// Decoding WITH validation runs the TCG-TPM profile's triple validators (keyed by
	// class, each measurement names a PCR and carries a digest). If the golden-value
	// shape were wrong, this is what the provisioning service would reject.
	uc, err := corim.UnmarshalAndValidateUnsignedCorimFromCBOR(cbor)
	require.NoError(t, err)
	require.NotNil(t, uc)
}

func TestBuildRefValCoRIM_Rejects(t *testing.T) {
	_, err := buildRefValCoRIM("", []bundle.PCR{{Index: 0, Value: fill(32, 0)}})
	assert.Error(t, err)

	_, err = buildRefValCoRIM("class", nil)
	assert.Error(t, err)
}

func fill(n int, b byte) []byte {
	s := make([]byte, n)
	for i := range s {
		s[i] = b
	}
	return s
}
