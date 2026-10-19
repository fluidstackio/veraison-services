// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package tcg_tpm

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
	"github.com/veraison/corim/extensions"
	"github.com/veraison/services/scheme/common"
)

// ProfileString identifies CoRIMs carrying TCG-TPM endorsements.
//
// Two triple kinds are provisioned under it. A trust anchor keyed by the device
// instance (node-id) carries the AK public key and names the platform class. A
// set of reference values keyed by that class carries the golden PCR digests,
// one measurement per register, the measurement name being the PCR index. Trust
// anchors are therefore per device, reference values per firmware version --
// which is why the class lives on the trust anchor and the reference lookup is by
// class alone.
const ProfileString = "tag:fluidstack.io,2026:veraison/tcg-tpm"

// validateTAEnvironment requires the trust anchor to name the device instance
// and the platform class: the instance is the quote lookup key, the class is
// what reference values are shared by.
func validateTAEnvironment(env *comid.Environment) error {
	if env.Instance == nil {
		return errors.New("trust anchor environment has no instance (the device node-id)")
	}
	if env.Class == nil || env.Class.ClassID == nil {
		return errors.New(
			"trust anchor environment has no class; reference values are shared " +
				"per platform class and the class must live on the trust anchor")
	}
	return nil
}

// validateRefValEnvironment requires reference values to be keyed by class, not
// by instance: golden PCRs are a property of the firmware, shared across every
// device of a class.
func validateRefValEnvironment(env *comid.Environment) error {
	if env.Class == nil || env.Class.ClassID == nil {
		return errors.New("reference-value environment has no class")
	}
	if env.Instance != nil {
		return errors.New(
			"reference-value environment is keyed by instance; golden PCRs are " +
				"shared per class, so key them by class only")
	}
	return nil
}

// validateRefValMeasurements rejects reference values that could never match:
// every measurement must name a PCR index and carry a digest. A silently
// unmatchable reference value is the most expensive kind of wrong answer here --
// it reports a healthy device as "unrecognized".
func validateRefValMeasurements(measurements []comid.Measurement) error {
	if len(measurements) == 0 {
		return errors.New("reference value carries no measurements")
	}
	for i, m := range measurements {
		if m.Val.Name == nil || *m.Val.Name == "" {
			return fmt.Errorf(
				"measurement %d: no name; the name must be the PCR index", i)
		}
		if _, err := parsePCRIndex(*m.Val.Name); err != nil {
			return fmt.Errorf(
				"measurement %d: name %q is not a PCR index: %w", i, *m.Val.Name, err)
		}
		if m.Val.Digests == nil || len(*m.Val.Digests) == 0 {
			return fmt.Errorf(
				"measurement %d: no digest; a PCR is matched by its digest", i)
		}
	}
	return nil
}

// extractAKKey pulls the single ECDSA AK public key out of a trust anchor.
func extractAKKey(keys []*comid.CryptoKey) (*ecdsa.PublicKey, error) {
	if n := len(keys); n != 1 {
		return nil, fmt.Errorf("expected exactly one trust-anchor key (the AK); found %d", n)
	}
	akPub := keys[0]
	if err := akPub.Valid(); err != nil {
		return nil, fmt.Errorf("could not parse ak-pub: %w", err)
	}
	key, err := common.DecodePublicKeyPEM([]byte(akPub.String()))
	if err != nil {
		return nil, err
	}
	ec, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("AK is a %T; the CM8100 AK is expected to be ECDSA", key)
	}
	return ec, nil
}

// verifyAgainstAnyAnchor checks the quote signature against each provisioned AK and
// returns nil as soon as one verifies. It fails closed, reporting the last reason, if
// none do -- so a node with several anchors (from re-enrollment) is appraised against
// whichever AK is actually live, without requiring the stale ones to be removed first.
func verifyAgainstAnyAnchor(q *Quote, trustAnchors []*comid.KeyTriple) error {
	var lastErr error
	for _, ta := range trustAnchors {
		akPub, err := extractAKKey(ta.VerifKeys)
		if err != nil {
			lastErr = err
			continue
		}
		if err := q.VerifySignature(akPub); err != nil {
			lastErr = err
			continue
		}
		return nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no trust anchor for the device")
	}
	return fmt.Errorf("no provisioned AK verifies the quote signature: %w", lastErr)
}

// parsePCRIndex reads a PCR register number from a reference value's measurement
// name.
func parsePCRIndex(name string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(name))
	if err != nil {
		return 0, fmt.Errorf("not an integer")
	}
	if n < 0 || n > 255 {
		return 0, fmt.Errorf("out of range 0-255")
	}
	return n, nil
}

func init() {
	profileID, err := corim.NewProfileFromString(ProfileString)
	if err != nil {
		panic(err)
	}

	validator := &common.TriplesValidator{
		TAEnviromentValidator:     validateTAEnvironment,
		RefValEnviromentValidator: validateRefValEnvironment,
		MeasurementsValidator:     validateRefValMeasurements,
		CryptoKeysValidator: func(keys []*comid.CryptoKey) error {
			_, err := extractAKKey(keys)
			return err
		},
	}

	extMap := extensions.NewMap().Add(comid.ExtTriples, validator)
	if err := corim.RegisterProfile(profileID, extMap); err != nil {
		panic(err)
	}
}
