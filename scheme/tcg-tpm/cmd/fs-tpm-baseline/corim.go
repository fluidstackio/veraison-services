// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"strconv"

	"github.com/google/uuid"
	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
	"github.com/veraison/services/scheme/tcg-tpm/bundle"
)

// profileString and provMediaType mirror the TCG-TPM scheme (scheme/tcg-tpm:
// ProfileString) and Veraison's unsigned-CoRIM media type. They are duplicated so
// this tool names the profile without importing the verifier stack, exactly as the
// collector does.
const (
	profileString = "tag:fluidstack.io,2026:veraison/tcg-tpm"
	provMediaType = "application/rim+cbor"
)

// buildRefValCoRIM builds an unsigned CoRIM carrying one reference-value triple:
// the golden PCR digests for a firmware class, one measurement per register, the
// measurement name being the PCR index. It is keyed by class alone (not by the
// device instance), because the scheme shares golden PCRs across every device of a
// class and rejects instance-keyed reference values. The shape matches what the
// scheme's AppraiseClaims compares against (name == PCR index, one sha-256 digest).
func buildRefValCoRIM(class string, pcrs []bundle.PCR) ([]byte, error) {
	if class == "" {
		return nil, fmt.Errorf("a firmware class is required to key the golden PCRs")
	}
	if len(pcrs) == 0 {
		return nil, fmt.Errorf("no PCRs to record as golden")
	}

	var ms []comid.Measurement
	for _, p := range pcrs {
		name := strconv.Itoa(p.Index)
		digests := comid.Digests{*comid.NewDigestStringAlg("sha-256", p.Value)}
		ms = append(ms, comid.Measurement{Val: comid.Mval{Name: &name, Digests: &digests}})
	}

	regID := "https://fluidstack.io"
	c := comid.NewComid().
		SetTagIdentity(uuid.NewString(), 0).
		AddEntity("Fluidstack", &regID, comid.RoleTagCreator, comid.RoleCreator, comid.RoleMaintainer)
	c.AddReferenceValue(&comid.ValueTriple{
		Environment:  comid.Environment{Class: comid.NewClassBytes([]byte(class))},
		Measurements: comid.Measurements{Values: ms},
	})
	if err := c.Valid(); err != nil {
		return nil, fmt.Errorf("reference-value CoMID is invalid: %w", err)
	}

	uc := corim.NewUnsignedCorim().
		SetID(uuid.NewString()).
		SetProfile(profileString).
		AddComid(c)
	if uc == nil {
		return nil, fmt.Errorf("assembling CoRIM failed")
	}
	return uc.ToCBOR()
}
