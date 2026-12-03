// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"

	"github.com/google/uuid"
	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
	"github.com/veraison/services/scheme/tcg-tpm/bundle"
)

// The namespaces that key a node's AK anchor deterministically. They are shared
// with the collector so an anchor provisioned by either path replaces the
// other's for the same node (the Veraison store must be configured to replace
// duplicates).
var (
	anchorCorimNS = uuid.MustParse("6f2d9c1e-3b4a-5d6e-8f90-a1b2c3d4e5f6")
	anchorTagNS   = uuid.MustParse("7a3e0d2f-4c5b-6e7f-9001-b2c3d4e5f607")
)

const entityRegID = "https://fluidstack.io"

// BuildAKAnchorCoRIM builds the trust-anchor CoRIM for one device: environment
// keyed by instance = nodeID and the platform class, one verification key =
// the AK public key. With replace=true the CoRIM and tag IDs are derived from
// nodeID so a re-provision replaces the prior anchor rather than adding one.
func BuildAKAnchorCoRIM(nodeID, class string, akPub crypto.PublicKey, replace bool) ([]byte, error) {
	if nodeID == "" || class == "" {
		return nil, errors.New("node-id and class are required to provision an AK anchor")
	}
	if akPub == nil {
		return nil, errors.New("an AK public key is required to provision an AK anchor")
	}
	der, err := x509.MarshalPKIXPublicKey(akPub)
	if err != nil {
		return nil, fmt.Errorf("marshalling AK public key: %w", err)
	}
	akPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})

	akKey, err := comid.NewCryptoKey(string(akPEM), comid.PKIXBase64KeyType)
	if err != nil {
		return nil, fmt.Errorf("building AK crypto key: %w", err)
	}
	instance, err := comid.NewInstance([]byte(nodeID), comid.BytesType)
	if err != nil {
		return nil, fmt.Errorf("building instance from node-id: %w", err)
	}

	corimID, tagID := uuid.NewString(), uuid.NewString()
	if replace {
		corimID = uuid.NewSHA1(anchorCorimNS, []byte(nodeID)).String()
		tagID = uuid.NewSHA1(anchorTagNS, []byte(nodeID)).String()
	}

	regID := entityRegID
	c := comid.NewComid().
		SetTagIdentity(tagID, 0).
		AddEntity("Fluidstack", &regID, comid.RoleTagCreator, comid.RoleCreator, comid.RoleMaintainer)
	c.AddAttestVerifKey(&comid.KeyTriple{
		Environment: comid.Environment{
			Class:    comid.NewClassBytes([]byte(class)),
			Instance: instance,
		},
		VerifKeys: comid.CryptoKeys{akKey},
	})
	if err := c.Valid(); err != nil {
		return nil, fmt.Errorf("AK CoMID is invalid: %w", err)
	}

	uc := corim.NewUnsignedCorim().
		SetID(corimID).
		SetProfile(Profile).
		AddComid(c)
	if uc == nil {
		return nil, errors.New("assembling CoRIM failed")
	}
	return uc.ToCBOR()
}

// BuildRefValCoRIM builds the golden-PCR reference-value CoRIM for a firmware
// class: one measurement per PCR, named by its index, whose digest is the
// golden register value. The digest algorithm is inferred from the register
// width, so every PCR must come from the same bank.
func BuildRefValCoRIM(class string, pcrs []bundle.PCR) ([]byte, error) {
	if class == "" {
		return nil, errors.New("a firmware class is required to key the golden PCRs")
	}
	if len(pcrs) == 0 {
		return nil, errors.New("no PCRs to record as golden")
	}
	alg, err := digestAlgForWidth(pcrs)
	if err != nil {
		return nil, err
	}

	var ms []comid.Measurement
	for _, p := range pcrs {
		name := strconv.Itoa(p.Index)
		digests := comid.Digests{*comid.NewDigestStringAlg(alg, p.Value)}
		ms = append(ms, comid.Measurement{Val: comid.Mval{Name: &name, Digests: &digests}})
	}

	regID := entityRegID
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
		SetProfile(Profile).
		AddComid(c)
	if uc == nil {
		return nil, errors.New("assembling CoRIM failed")
	}
	return uc.ToCBOR()
}

func digestAlgForWidth(pcrs []bundle.PCR) (string, error) {
	width := len(pcrs[0].Value)
	for _, p := range pcrs {
		if len(p.Value) != width {
			return "", fmt.Errorf("PCR %d is %d bytes but PCR %d is %d: all golden PCRs must come from one bank",
				p.Index, len(p.Value), pcrs[0].Index, width)
		}
	}
	switch width {
	case 20:
		return "sha-1", nil
	case 32:
		return "sha-256", nil
	case 48:
		return "sha-384", nil
	case 64:
		return "sha-512", nil
	default:
		return "", fmt.Errorf("PCR width %d bytes does not match any TPM hash bank", width)
	}
}
