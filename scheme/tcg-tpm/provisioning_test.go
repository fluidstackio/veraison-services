// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package tcg_tpm

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/veraison/corim/comid"
	"github.com/veraison/services/scheme/common"
)

// schemeValidator rebuilds the profile's TriplesValidator so the shipped
// provisioning templates can be checked against the exact rules the scheme
// enforces at provisioning time.
func schemeValidator() *common.TriplesValidator {
	return &common.TriplesValidator{
		TAEnviromentValidator:     validateTAEnvironment,
		RefValEnviromentValidator: validateRefValEnvironment,
		MeasurementsValidator:     validateRefValMeasurements,
		CryptoKeysValidator: func(keys []*comid.CryptoKey) error {
			_, err := extractAKKey(keys)
			return err
		},
	}
}

func loadComid(t *testing.T, path string) *comid.Comid {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var c comid.Comid
	require.NoError(t, c.FromJSON(data), "parsing %s", path)
	require.NoError(t, c.Valid(), "comid.Valid() on %s", path)
	return &c
}

// TestProvisioningTemplates_PassSchemeValidation proves the committed CoMID
// templates would be accepted by the scheme's own provisioning validator -- a
// template that parses but can never match evidence is the expensive failure
// this guards against.
func TestProvisioningTemplates_PassSchemeValidation(t *testing.T) {
	v := schemeValidator()
	for _, f := range []string{"comid-og-ak.json", "comid-og-refval.json"} {
		c := loadComid(t, filepath.Join("provisioning", f))
		require.NoError(t, v.ValidTriples(&c.Triples), "ValidTriples on %s", f)
	}
}
