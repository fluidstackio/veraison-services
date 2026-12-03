// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package tcg_tpm

import "github.com/veraison/services/scheme/tcg-tpm/bundle"

// The evidence wire format lives in the leaf bundle package so the device-side
// attestation agent can share it without importing the server stack. These
// aliases keep the scheme's own code (and tests) reading as before.

type (
	Bundle = bundle.Bundle
	PCR    = bundle.PCR
)

const (
	SchemaVersion     = bundle.SchemaVersion
	EvidenceMediaType = bundle.EvidenceMediaType
)

var (
	ErrSchema    = bundle.ErrSchema
	DecodeBundle = bundle.DecodeBundle
)
