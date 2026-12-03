// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package bundle is the TCG-TPM evidence wire format, shared by the verifier
// scheme and the device-side attestation agent.
//
// It is a leaf: it depends only on the CBOR codec, so the agent that runs on the
// Opengear CM8100 can import exactly the types the verifier decodes without
// dragging in the Veraison server stack. One definition, both ends of the wire.
package bundle

import (
	"errors"
	"fmt"
	"sort"

	"github.com/fxamacker/cbor/v2"
)

// SchemaVersion is bumped when the field set changes in a way a reader must
// know about.
const SchemaVersion = "1"

// EvidenceMediaType is the content type the scheme appraises and the agent
// submits.
//
// Namespaced deliberately: Veraison refuses to register two plugins advertising
// the same media type, so a generic "tpm" type would collide with the stock
// parsec-tpm or tpm-enacttrust schemes. The "+cbor" suffix supersedes the bare
// placeholder in the Opengear runbook -- the bundle is CBOR, and the media type
// should say so.
const EvidenceMediaType = "application/vnd.fluidstack.tcg-tpm-evidence+cbor"

// ErrSchema is a bundle that cannot be appraised because a field it needs is
// missing or malformed. It is kept separate from a crypto failure so that
// "this bundle is incomplete" is never reported as "this device failed".
var ErrSchema = errors.New("evidence bundle schema error")

// PCR is one platform configuration register value as the device quoted it.
//
// The value is carried verbatim alongside the quote so appraisal can reason per
// register -- "PCR 4 drifted" rather than "the composite digest differs". The
// values are not trusted on their own: the quote's signed PCRDigest is re-derived
// from them, so a doctored PCR list fails binding before it reaches appraisal.
type PCR struct {
	// Index is the PCR number (0..255).
	Index int `json:"index" cbor:"1,keyasint"`
	// Value is the raw register contents, hash-length bytes.
	Value []byte `json:"value" cbor:"2,keyasint"`
}

// Bundle is one device's attestation evidence: the TPM quote, its signature,
// and the raw PCR values the quote commits to.
//
// Unlike the enacttrust token, the node identity is not inside the signed blob
// -- a TPMS_ATTEST quote does not carry one -- so it travels in the bundle and
// is what the trust anchor (the device's AK public key) is keyed by.
type Bundle struct {
	SchemaVersion string `json:"schema_version" cbor:"1,keyasint"`
	// AgentVersion identifies the device-side attestation agent that produced
	// the bundle. Informational, carried through to the annotated evidence.
	AgentVersion string `json:"agent_version,omitempty" cbor:"2,keyasint,omitempty"`

	// NodeID is the stable device identity (serial / foundry node-id) that the
	// AK trust anchor was provisioned against. It is the trust-anchor lookup key.
	NodeID string `json:"node_id" cbor:"3,keyasint"`

	// Quote is TPMS_ATTEST, byte for byte -- the message the AK signed
	// (tpm2_quote -m). The authoritative PCR selection, PCR digest, nonce
	// (ExtraData) and firmware version all live inside it.
	Quote []byte `json:"quote" cbor:"4,keyasint"`
	// Signature is TPMT_SIGNATURE over Quote (tpm2_quote -s).
	Signature []byte `json:"signature" cbor:"5,keyasint"`

	// PCRs are the raw register values the quote selected (tpm2_quote -o),
	// carried so appraisal can compare per register. They are bound back to the
	// signed quote before being trusted.
	PCRs []PCR `json:"pcrs" cbor:"6,keyasint"`

	// AKName is the TPM name of the AK (ak.name). Optional and informational:
	// the quote's QualifiedSigner already ties the evidence to the AK, and the
	// trust anchor carries the key the signature is checked against.
	AKName []byte `json:"ak_name,omitempty" cbor:"7,keyasint,omitempty"`
}

// Validate reports whether the bundle carries everything appraisal needs. It is
// deliberately strict: a bundle without a quote or PCRs is not a bundle whose
// signature failed, it is a bundle nobody can check.
func (b *Bundle) Validate() error {
	var missing []string
	for _, f := range []struct {
		name  string
		empty bool
	}{
		{"schema_version", b.SchemaVersion == ""},
		{"node_id", b.NodeID == ""},
		{"quote", len(b.Quote) == 0},
		{"signature", len(b.Signature) == 0},
		{"pcrs", len(b.PCRs) == 0},
	} {
		if f.empty {
			missing = append(missing, f.name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: missing %v", ErrSchema, missing)
	}
	if b.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: schema_version %q, this build reads %q",
			ErrSchema, b.SchemaVersion, SchemaVersion)
	}

	seen := map[int]struct{}{}
	for _, p := range b.PCRs {
		if p.Index < 0 || p.Index > 255 {
			return fmt.Errorf("%w: PCR index %d out of range 0-255", ErrSchema, p.Index)
		}
		if len(p.Value) == 0 {
			return fmt.Errorf("%w: PCR %d has an empty value", ErrSchema, p.Index)
		}
		if _, dup := seen[p.Index]; dup {
			return fmt.Errorf("%w: PCR %d appears more than once", ErrSchema, p.Index)
		}
		seen[p.Index] = struct{}{}
	}
	return nil
}

// PCRMap indexes the bundle's PCR values by register number.
func (b *Bundle) PCRMap() map[int][]byte {
	m := make(map[int][]byte, len(b.PCRs))
	for _, p := range b.PCRs {
		m[p.Index] = p.Value
	}
	return m
}

// SortedIndices returns the PCR indices present in the bundle, ascending.
func (b *Bundle) SortedIndices() []int {
	idx := make([]int, 0, len(b.PCRs))
	for _, p := range b.PCRs {
		idx = append(idx, p.Index)
	}
	sort.Ints(idx)
	return idx
}

// Encode serializes the bundle to its CBOR wire form.
func (b *Bundle) Encode() ([]byte, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	return cbor.Marshal(b)
}

// decMode refuses duplicate map keys, so no two readers of one bundle (the
// collector checking node_id against the channel, the verifier appraising it)
// can each take a different value for the same field.
var decMode = func() cbor.DecMode {
	dm, err := cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF}.DecMode()
	if err != nil {
		panic(err)
	}
	return dm
}()

// DecodeBundle reads the wire representation and checks it is appraisable.
func DecodeBundle(data []byte) (*Bundle, error) {
	var b Bundle
	if err := decMode.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("%w: decoding CBOR bundle: %v", ErrSchema, err)
	}
	if err := b.Validate(); err != nil {
		return nil, err
	}
	return &b, nil
}
