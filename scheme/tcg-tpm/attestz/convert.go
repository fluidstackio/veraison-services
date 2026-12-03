// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package attestz is the verifier side of the OpenConfig attestz protocol: it
// dials a switch's TpmEnrollz / TpmAttestz gRPC services, enrolls the switch
// under our owner CA, and turns an AttestResponse into the TCG-TPM scheme's
// evidence bundle so Veraison appraises a switch exactly as it appraises a
// server. The switch never dials us; the bridge always calls in.
package attestz

import (
	"crypto"
	"crypto/ecdsa"
	"encoding/binary"
	"fmt"
	"sort"

	tpm2 "github.com/google/go-tpm/tpm2"
	tcg_tpm "github.com/veraison/services/scheme/tcg-tpm"
	"github.com/veraison/services/scheme/tcg-tpm/attestz/pb"
	"github.com/veraison/services/scheme/tcg-tpm/bundle"
)

// AgentVersion is recorded in bundle.AgentVersion so an EAR says which path
// the evidence took.
const AgentVersion = "fs-attestz-bridge/0.1.0"

// QuoteFromTPM2B strips the TPM2B_ATTEST size prefix the attestz spec puts on
// `quoted`, yielding the bare TPMS_ATTEST the scheme's bundle carries. A bare
// TPMS_ATTEST is accepted as-is, for switches that already return one.
func QuoteFromTPM2B(b []byte) ([]byte, error) {
	if len(b) >= 2 {
		if n := int(binary.BigEndian.Uint16(b[:2])); n == len(b)-2 {
			inner := b[2:]
			if _, err := tpm2.DecodeAttestationData(inner); err == nil {
				return inner, nil
			}
		}
	}
	if _, err := tpm2.DecodeAttestationData(b); err == nil {
		return b, nil
	}
	return nil, fmt.Errorf("quoted is neither a TPM2B_ATTEST (size-prefixed) nor a bare TPMS_ATTEST (%d bytes)", len(b))
}

// AttestationCertPEM returns the oIAK cert the quote should verify under,
// preferring the structured attestation_cert over the deprecated top-level
// field. A TPM 1.2 AIK cert is an error: this bridge only speaks TPM 2.0.
func AttestationCertPEM(resp *pb.AttestResponse) (string, error) {
	if resp == nil {
		return "", fmt.Errorf("nil AttestResponse")
	}
	if ac := resp.GetAttestationCert(); ac != nil {
		if ac.GetAikCert() != "" {
			return "", fmt.Errorf("device returned a TPM 1.2 AIK cert; this bridge requires TPM 2.0 (oIAK)")
		}
		if ac.GetOiakCert() != "" {
			return ac.GetOiakCert(), nil
		}
	}
	if resp.GetOiakCert() != "" { //nolint:staticcheck // deprecated field kept for older devices
		return resp.GetOiakCert(), nil //nolint:staticcheck
	}
	return "", fmt.Errorf("AttestResponse carries no oIAK certificate")
}

// BundleFromAttestResponse converts an attestz response into the scheme's CBOR
// evidence bundle. Only the raw TPM format is accepted; an EAT token would
// need a different scheme path.
func BundleFromAttestResponse(resp *pb.AttestResponse, nodeID string) (*bundle.Bundle, error) {
	if resp == nil {
		return nil, fmt.Errorf("nil AttestResponse")
	}
	switch f := resp.GetFormat(); f {
	case pb.AttestResponse_ATTESTATION_FORMAT_TPM_RAW, pb.AttestResponse_ATTESTATION_FORMAT_UNSPECIFIED:
	case pb.AttestResponse_ATTESTATION_FORMAT_EAT_JWT, pb.AttestResponse_ATTESTATION_FORMAT_EAT_CWT:
		return nil, fmt.Errorf("attestation format %s: EAT not supported by this bridge yet", f)
	default:
		return nil, fmt.Errorf("unknown attestation format %d", f)
	}

	quote, err := QuoteFromTPM2B(resp.GetQuoted())
	if err != nil {
		return nil, err
	}

	values := resp.GetPcrValues()
	pcrs := make([]bundle.PCR, 0, len(values))
	for idx, v := range values {
		pcrs = append(pcrs, bundle.PCR{Index: int(idx), Value: v})
	}
	sort.Slice(pcrs, func(i, j int) bool { return pcrs[i].Index < pcrs[j].Index })

	b := &bundle.Bundle{
		SchemaVersion: bundle.SchemaVersion,
		AgentVersion:  AgentVersion,
		NodeID:        nodeID,
		Quote:         quote,
		Signature:     resp.GetQuoteSignature(),
		PCRs:          pcrs,
	}
	if err := b.Validate(); err != nil {
		return nil, err
	}
	return b, nil
}

// Preverify runs the scheme's integrity gates locally -- signature under the
// enrolled AK, nonce freshness, PCR-to-digest binding -- plus two bridge-side
// checks (the quote covers exactly the PCRs we asked for, in the bank we asked
// for) so a bad quote is diagnosed here rather than as a terse 4xx from
// Veraison.
func Preverify(b *bundle.Bundle, akPub *ecdsa.PublicKey, nonce []byte, requested []int, alg crypto.Hash) error {
	if b == nil {
		return fmt.Errorf("nil bundle")
	}
	if akPub == nil {
		return fmt.Errorf("no AK public key to verify against")
	}
	q, err := tcg_tpm.DecodeQuote(b.Quote, b.Signature)
	if err != nil {
		return err
	}
	if err := q.VerifySignature(akPub); err != nil {
		return err
	}
	if err := q.VerifyNonce(nonce); err != nil {
		return err
	}
	if err := q.CheckBinding(b.PCRMap()); err != nil {
		return err
	}

	got, err := tpmHash(q.HashAlg())
	if err != nil {
		return err
	}
	if got != alg {
		return fmt.Errorf("quote is over the %v bank, requested %v", got, alg)
	}

	if !sameSet(q.SelectedPCRs(), requested) {
		return fmt.Errorf("quote selects PCRs %v, requested %v", q.SelectedPCRs(), requested)
	}
	return nil
}

func sameSet(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[int]int, len(a))
	for _, x := range a {
		seen[x]++
	}
	for _, x := range b {
		if seen[x] == 0 {
			return false
		}
		seen[x]--
	}
	return true
}
