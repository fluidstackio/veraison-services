// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package tcg_tpm appraises a raw TCG TPM 2.0 quote against golden PCR values.
//
// It exists for attesters -- the Opengear CM8100 / NGCS being the first -- that
// emit a plain tpm2_quote over a verifier-issued nonce rather than a stock
// profile's token. The attester holds an AK bound at enrollment to an
// ST-certified EK; this scheme consumes the quote that AK signs and decides
// whether the box booted the firmware we measured.
//
// Three things shape the design:
//
//   - Freshness is non-negotiable. The quote must carry the exact session nonce
//     Veraison issued as its qualifying data, checked in ValidateEvidenceIntegrity
//     and failed closed. This is the challenge-nonce freshness gap guarded against
//     here rather than assumed away.
//   - Per-register appraisal must be trustworthy. The signature only covers the
//     composite PCR digest, so the raw PCR values travel in the bundle and are
//     re-bound to that signed digest before any of them is believed. Only then can
//     the policy say "PCR 4 drifted" instead of "something differs".
//   - Trust anchors are per device, reference values per firmware. The AK is
//     keyed by the device node-id; the golden PCRs are keyed by the platform
//     class the trust anchor names, and so are shared across a fleet on one
//     firmware version.
package tcg_tpm

import (
	"encoding/hex"
	"fmt"

	"github.com/veraison/corim/comid"
	"github.com/veraison/ear"
	"github.com/veraison/services/handler"
	"github.com/veraison/services/log"
	"github.com/veraison/services/vts/appraisal"
	"go.uber.org/zap"
)

var Descriptor = handler.SchemeDescriptor{
	Name:         "TCG-TPM",
	VersionMajor: 1,
	VersionMinor: 0,
	CorimProfiles: []string{
		ProfileString,
	},
	EvidenceMediaTypes: []string{
		EvidenceMediaType,
	},
}

type Implementation struct {
	logger *zap.SugaredLogger
}

func NewImplementation() *Implementation {
	return &Implementation{
		logger: log.Named(Descriptor.Name),
	}
}

// GetTrustAnchorIDs names the device whose AK must be trusted.
//
// The lookup is by instance = node-id: the AK is per device, provisioned once at
// enrollment, and the quote signature is checked against it.
func (o *Implementation) GetTrustAnchorIDs(
	evidence *appraisal.Evidence,
) ([]*comid.Environment, error) {
	b, err := DecodeBundle(evidence.Data)
	if err != nil {
		return nil, handler.BadEvidence(err)
	}

	instance, err := comid.NewBytesInstance([]byte(b.NodeID))
	if err != nil {
		return nil, handler.BadEvidence(
			fmt.Errorf("building instance from node id %q: %w", b.NodeID, err))
	}

	return []*comid.Environment{{Instance: instance}}, nil
}

// GetReferenceValueIDs looks reference values up by the class the trust anchor
// names, never by instance.
//
// The golden PCRs for a firmware release are the same on every device of that
// class; keying them per instance would mean re-provisioning for every unit in
// the fleet.
func (o *Implementation) GetReferenceValueIDs(
	trustAnchors []*comid.KeyTriple,
	claims map[string]any,
) ([]*comid.Environment, error) {
	if len(trustAnchors) == 0 {
		return nil, fmt.Errorf("no trust anchor for the device; cannot locate reference values")
	}

	// A node may hold more than one anchor (re-enrollment); they are all for the same
	// device and normally the same firmware class. Return each distinct class so the
	// golden PCRs are found regardless of which anchor the quote is later verified
	// against.
	seen := map[string]bool{}
	var envs []*comid.Environment
	for _, ta := range trustAnchors {
		if ta.Environment.Class == nil {
			continue
		}
		key := fmt.Sprintf("%v", *ta.Environment.Class)
		if seen[key] {
			continue
		}
		seen[key] = true
		envs = append(envs, &comid.Environment{Class: ta.Environment.Class})
	}
	if len(envs) == 0 {
		return nil, handler.BadEvidence(
			"no trust anchor carries a class; cannot locate reference values")
	}
	return envs, nil
}

// ValidateComid defers to the profile's TriplesValidator, which runs at
// provisioning time and rejects endorsements that could never match.
func (o *Implementation) ValidateComid(c *comid.Comid) error {
	return nil
}

// ExtractClaims decodes the bundle into appraisable claims.
//
// It parses the quote but does not verify it: that is
// ValidateEvidenceIntegrity's job, and the pipeline runs it first. The raw PCR
// values are surfaced per register so the appraisal policy and the annotated
// evidence can both reason about them.
func (o *Implementation) ExtractClaims(
	evidence *appraisal.Evidence,
	trustAnchors []*comid.KeyTriple,
) (map[string]any, error) {
	b, err := DecodeBundle(evidence.Data)
	if err != nil {
		return nil, handler.BadEvidence(err)
	}

	q, err := DecodeQuote(b.Quote, b.Signature)
	if err != nil {
		return nil, handler.BadEvidence(err)
	}

	pcrs := make(map[string]any, len(b.PCRs))
	for _, p := range b.PCRs {
		pcrs[fmt.Sprintf("%d", p.Index)] = hex.EncodeToString(p.Value)
	}

	claims := map[string]any{
		"node-id":          b.NodeID,
		"agent-version":    b.AgentVersion,
		"hash-algorithm":   uint64(q.HashAlg()),
		"firmware-version": q.Attest.FirmwareVersion,
		"pcr-selection":    q.SelectedPCRs(),
		"pcr-digest":       hex.EncodeToString([]byte(q.Attest.AttestedQuoteInfo.PCRDigest)),
		"quote-nonce":      hex.EncodeToString([]byte(q.Attest.ExtraData)),
		"pcrs":             pcrs,
	}

	return claims, nil
}

// ValidateEvidenceIntegrity verifies the quote: AK signature, nonce freshness,
// and that the submitted PCR values are the ones the quote signed.
//
// All three are hard gates. Reaching AppraiseClaims means the quote is genuine,
// fresh, and its PCR values are authentic -- so appraisal only has to judge the
// values themselves, never whether to believe them.
func (o *Implementation) ValidateEvidenceIntegrity(
	evidence *appraisal.Evidence,
	trustAnchors []*comid.KeyTriple,
	endorsements []*comid.ValueTriple,
) error {
	b, err := DecodeBundle(evidence.Data)
	if err != nil {
		return handler.BadEvidence(err)
	}

	if len(trustAnchors) == 0 {
		return fmt.Errorf("no trust anchor for the device")
	}

	q, err := DecodeQuote(b.Quote, b.Signature)
	if err != nil {
		return handler.BadEvidence(err)
	}

	// 1. The quote is signed by one of the device's enrolled AKs.
	//
	// A node may hold more than one AK trust anchor -- re-enrollment or a TPM reset
	// provisions a new AK without the old anchor being removed (Veraison provisioning
	// is append-only). The device proves which anchor is live by signing the quote:
	// accept if any provisioned AK verifies it, and fail closed if none do. A stale
	// anchor is simply never the one that matches.
	if err := verifyAgainstAnyAnchor(q, trustAnchors); err != nil {
		return handler.BadEvidence(err)
	}

	// 2. The quote is fresh: its qualifying data is this session's nonce.
	if err := q.VerifyNonce(evidence.Nonce); err != nil {
		return handler.BadEvidence(err)
	}

	// 3. The raw PCR values are the ones the signed quote commits to. Without
	//    this, per-register appraisal would be trusting unsigned input.
	if err := q.CheckBinding(b.PCRMap()); err != nil {
		return handler.BadEvidence(err)
	}

	o.logger.Infow("TPM quote verified",
		"node-id", b.NodeID,
		"pcr-selection", q.SelectedPCRs(),
		"firmware-version", q.Attest.FirmwareVersion,
	)
	return nil
}

// AppraiseClaims compares the quoted PCRs against the provisioned golden values
// and reports what the evidence supports.
//
// By the time we get here the quote verified, so the signing AK is the one we
// enrolled for this device -- the instance identity is sound. The remaining
// judgement is about the measurements: whether every golden PCR provisioned for
// this class is present and equal. A drift is reported as a warning, not a hard
// failure, so the relying party can quarantine and triage (update vs. tamper)
// rather than treating firmware drift the same as a forged quote.
func (o *Implementation) AppraiseClaims(
	claims map[string]any,
	endorsements []*comid.ValueTriple,
) (*ear.AttestationResult, error) {
	result := handler.CreateAttestationResult(Descriptor.Name)
	appr := result.Submods[Descriptor.Name]

	// The signature verified against the per-device AK provisioned at enrollment.
	appr.TrustVector.InstanceIdentity = ear.TrustworthyInstanceClaim

	matched, total, err := matchPCRs(o.logger, claims, endorsements)
	if err != nil {
		return result, err
	}

	switch {
	case total == 0:
		// No golden PCRs provisioned for this class. The quote is sound but we
		// can say nothing about what the device is running.
		appr.TrustVector.Executables = ear.UnrecognizedRuntimeClaim
		o.logger.Warn("no reference values provisioned; cannot appraise PCRs")
	case matched == total:
		appr.TrustVector.Executables = ear.ApprovedRuntimeClaim
		o.logger.Infow("all golden PCRs matched", "count", matched)
	default:
		// Fresh, authentic quote whose PCRs do not match golden: the box booted
		// something other than the measured firmware. Warning -> quarantine, not
		// reject; a forged or stale quote never reaches here.
		appr.TrustVector.Executables = ear.UnsafeRuntimeClaim
		o.logger.Infow("PCR drift", "matched", matched, "expected", total)
	}

	appr.UpdateStatusFromTrustVector()
	appr.VeraisonAnnotatedEvidence = &claims

	return result, nil
}

// matchPCRs compares the evidence's PCR values against the reference values,
// returning how many of the provisioned registers were present and equal.
//
// Every provisioned PCR must be present in the evidence and match. A PCR in the
// evidence with no reference value is not a failure -- it is simply not
// something anyone has made a claim about. This is also how PCR 15 becomes
// "required, not optional": provision its golden sentinel and it must match.
func matchPCRs(
	logger *zap.SugaredLogger,
	claims map[string]any,
	endorsements []*comid.ValueTriple,
) (matched, total int, err error) {
	expected := map[int]string{}
	for _, triple := range endorsements {
		for _, m := range triple.Measurements.Values {
			if m.Val.Name == nil || m.Val.Digests == nil || len(*m.Val.Digests) == 0 {
				continue
			}
			idx, perr := parsePCRIndex(*m.Val.Name)
			if perr != nil {
				continue
			}
			expected[idx] = hex.EncodeToString((*m.Val.Digests)[0].Value)
		}
	}

	total = len(expected)
	if total == 0 {
		return 0, 0, nil
	}

	actual, _ := claims["pcrs"].(map[string]any)

	for idx, want := range expected {
		got, _ := actual[fmt.Sprintf("%d", idx)].(string)
		if got == "" {
			logger.Infow("reference value has no matching PCR in the quote", "pcr", idx)
			continue
		}
		if got == want {
			matched++
			continue
		}
		logger.Infow("PCR mismatch", "pcr", idx, "expected", want, "actual", got)
	}

	return matched, total, nil
}
