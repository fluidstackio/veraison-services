// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	// Registered so crypto.Hash.New() works for the signature's hash.
	_ "crypto/sha256"
	_ "crypto/sha512"

	tpm2 "github.com/google/go-tpm/tpm2"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/bundle"
	"github.com/veraison/services/scheme/tcg-tpm/events"
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// SPIRE node attestation: the SPIRE server's veraison plugin asks for a
// challenge on behalf of an agent that presented its enrolled per-node
// certificate, then relays the agent's quote here for appraisal. The contract
// is docs/node-bundle-and-spire.md §3.

// TPM2B_DATA bounds the quote's qualifying data; below the lower bound a value
// is too short to be a verifier nonce.
const (
	spireMinNonce = 8
	spireMaxNonce = 64
)

// pendingSPIREAttest is an open verifier session for one node. It lives in its
// own table, so a TPM or SPDM attest_id is never accepted here or the reverse.
type pendingSPIREAttest struct {
	sessionURL string
	nonce      []byte
	nodeID     string
	certSHA256 string // the pinned per-node certificate the challenge is for
	bindFP     string // sha-256 of the services client cert that asked
}

// spireV returns the verifier for the SPIRE routes.
func (c *collector) spireV() *admission.Verifier {
	if c.spireVerifier != nil {
		return c.spireVerifier
	}
	return c.verifier
}

// recordSPIREDetection records a detection raised on a SPIRE route.
func (c *collector) recordSPIREDetection(d admission.Detection) {
	action := events.ActionSPIREEvidence
	switch d.Kind {
	case admission.DetectUnpinnedClient, admission.DetectCredentialMismatch, admission.DetectHostKindMismatch,
		admission.DetectMalformedClientCert:
		action = events.ActionSPIREChallenge
	}
	c.record(events.Event{
		NodeID: d.NodeID, Phase: events.PhaseAttest, Action: action,
		Result: events.ResultRejected, Detail: string(d.Kind),
	})
}

// checkSPIREPin returns a detection unless certSHA256 is the credential pinned
// for nodeID and the node is a TPM device; otherwise it returns the pin.
func (c *collector) checkSPIREPin(nodeID, certSHA256 string) (admission.Entry, error) {
	v := c.spireV()
	pin, ok := c.reg.ByNodeID(nodeID)
	if !ok {
		return pin, v.Reject(admission.DetectUnpinnedClient, nodeID,
			"SPIRE agent presented a certificate for a node with no enrollment pin")
	}
	if pin.Kind != "" {
		return pin, v.Reject(admission.DetectHostKindMismatch, nodeID,
			"node is pinned as kind %s; SPIRE node attestation needs a TPM device", kindName(pin.Kind))
	}
	if !strings.EqualFold(certSHA256, pin.ClientCertSHA256) {
		return pin, v.Reject(admission.DetectCredentialMismatch, nodeID,
			"SPIRE agent presented certificate %s, not the pinned credential %s", certSHA256, pin.ClientCertSHA256)
	}
	return pin, nil
}

// handleSPIREChallenge opens a verifier session for one enrolled node whose
// pinned certificate the SPIRE server names, and returns its nonce.
func (c *collector) handleSPIREChallenge(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate) {
	var req wire.SPIREChallengeRequest
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, nil, err.Error())
		return
	}
	if !nodeIDRe.MatchString(req.NodeID) {
		writeErr(w, http.StatusBadRequest, nil, "node_id must be 1-128 of [A-Za-z0-9._-], starting alphanumeric")
		return
	}
	if !admission.IsSHA256Hex(req.CertSHA256) {
		writeErr(w, http.StatusBadRequest, nil, "cert_sha256 must be 64 hex characters")
		return
	}
	certSHA := strings.ToLower(req.CertSHA256)
	if _, err := c.checkSPIREPin(req.NodeID, certSHA); err != nil {
		writeDetectionErr(w, http.StatusForbidden, err)
		return
	}

	sessionURL, nonceB64, err := c.veraison.openSession()
	if err != nil {
		log.Printf("opening verifier session: %v", err)
		writeErr(w, http.StatusBadGateway, nil, "opening verifier session failed")
		return
	}
	nonce, err := decodeVerifierNonce(nonceB64)
	if err != nil || len(nonce) < spireMinNonce || len(nonce) > spireMaxNonce {
		log.Printf("verifier issued a nonce that is not %d-%d bytes of base64", spireMinNonce, spireMaxNonce)
		writeErr(w, http.StatusBadGateway, nil, "verifier issued an unusable nonce")
		return
	}
	id, err := randomID()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, nil, err.Error())
		return
	}
	expires := time.Now().Add(c.attestTTL).UTC().Truncate(time.Second)
	pa := &pendingSPIREAttest{
		sessionURL: sessionURL, nonce: nonce, nodeID: req.NodeID, certSHA256: certSHA,
		bindFP: admission.CertSHA256(leaf),
	}
	if err := c.spireAttests.put(id, pa, c.attestTTL); err != nil {
		writeErr(w, http.StatusServiceUnavailable, nil, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, wire.SPIREChallengeResponse{
		AttestID: id, NonceB64: base64.StdEncoding.EncodeToString(nonce), ExpiresAt: expires,
	})
}

// handleSPIREEvidence checks the node's evidence against its challenge and its
// pin, relays it to Veraison and returns the verdict with the pinned identity.
func (c *collector) handleSPIREEvidence(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate) {
	pa, ok, live := c.spireAttests.take(r.URL.Query().Get(wire.QueryAttestID))
	switch {
	case !ok:
		writeErr(w, http.StatusForbidden, nil, "unknown or already-used attest_id")
		return
	case !live:
		writeErr(w, http.StatusForbidden, nil, "attest_id has expired")
		return
	case pa.bindFP != admission.CertSHA256(leaf):
		writeErr(w, http.StatusForbidden, nil, "attest_id was issued to a different services client")
		return
	}
	// The pin may have moved (renewal, re-enrollment) since the challenge.
	pin, err := c.checkSPIREPin(pa.nodeID, pa.certSHA256)
	if err != nil {
		writeDetectionErr(w, http.StatusForbidden, err)
		return
	}

	var req wire.SPIREEvidenceRequest
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, nil, err.Error())
		return
	}
	evidence, err := base64.StdEncoding.DecodeString(req.EvidenceB64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("evidence_b64: %v", err))
		return
	}
	b, err := bundle.DecodeBundle(evidence)
	if err != nil {
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("evidence bundle: %v", err))
		return
	}
	v := c.spireV()
	if b.NodeID != pa.nodeID {
		writeDetectionErr(w, http.StatusConflict, v.Reject(admission.DetectSPIRENodeMismatch, pa.nodeID,
			"evidence for node %q relayed for a challenge issued to %q", b.NodeID, pa.nodeID))
		return
	}
	if err := c.checkSPIREQuote(pa, pin, b, req.AKPubPEM); err != nil {
		code := statusFor(err, http.StatusBadRequest)
		var d admission.Detection
		if errors.As(err, &d) && d.Kind == admission.DetectSPIRENonceMismatch {
			code = http.StatusConflict
		}
		writeDetectionErr(w, code, err)
		return
	}

	ear, err := c.veraison.submit(pa.sessionURL, evidence)
	if err != nil {
		log.Printf("submitting SPIRE evidence for %s to the verifier: %v", pa.nodeID, err)
		writeErr(w, http.StatusBadGateway, nil, "submitting to verifier failed")
		return
	}
	tier := events.TierFromEAR(ear)
	c.record(events.Event{
		NodeID: pa.nodeID, Phase: events.PhaseAttest, Action: events.ActionSPIREEvidence,
		Result: events.ResultOK, Tier: tier, Detail: tier, EAR: events.JWTFromEAR(ear),
	})
	rec := c.endorsements.put(pa.nodeID, tier, pin.Platform, time.Now(), ear)
	writeJSON(w, http.StatusOK, wire.SPIREEvidenceResponse{
		Tier: spdmTier(tier), EAR: rec.EAR, NodeID: pa.nodeID, EKSHA256: pin.EKSHA256, Platform: pin.Platform,
	})
}

// checkSPIREQuote checks that the bundle's quote carries the challenge nonce
// and is signed by the AK pinned for the node: the offered AK's SPKI
// fingerprint must equal the pin's, which enrollment recorded once credential
// activation proved that AK resides on the node's EK.
func (c *collector) checkSPIREQuote(pa *pendingSPIREAttest, pin admission.Entry, b *bundle.Bundle, akPubPEM string) error {
	v := c.spireV()
	att, err := tpm2.DecodeAttestationData(b.Quote)
	if err != nil {
		return fmt.Errorf("quote: %w", err)
	}
	if att.Type != tpm2.TagAttestQuote || att.AttestedQuoteInfo == nil {
		return fmt.Errorf("quote: TPMS_ATTEST is not a quote")
	}
	if subtle.ConstantTimeCompare(att.ExtraData, pa.nonce) != 1 {
		return v.Reject(admission.DetectSPIRENonceMismatch, pa.nodeID,
			"quote qualifying data is not the challenge's session nonce")
	}

	if !admission.IsSHA256Hex(pin.AKSHA256) {
		return v.Reject(admission.DetectSPIREAKMismatch, pa.nodeID,
			"no AK fingerprint is pinned for the node; it cannot be checked")
	}
	akPub, err := parsePubPEM(akPubPEM)
	if err != nil {
		return fmt.Errorf("ak_pub_pem: %w", err)
	}
	akSHA, err := admission.EKSHA256(akPub) // SPKI sha-256, as the pin records it
	if err != nil {
		return fmt.Errorf("ak_pub_pem: %w", err)
	}
	if !strings.EqualFold(akSHA, pin.AKSHA256) {
		return v.Reject(admission.DetectSPIREAKMismatch, pa.nodeID,
			"offered AK %s is not the AK %s pinned at enrollment", akSHA, pin.AKSHA256)
	}
	if err := verifyQuoteSignature(b.Quote, b.Signature, akPub); err != nil {
		return v.Reject(admission.DetectSPIREAKMismatch, pa.nodeID, "quote signature: %v", err)
	}
	return nil
}

// verifyQuoteSignature checks a TPMT_SIGNATURE over TPMS_ATTEST with an ECDSA
// AK, the only kind the attestor creates.
func verifyQuoteSignature(msg, sig []byte, akPub crypto.PublicKey) error {
	key, ok := akPub.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("AK is not an ECDSA key")
	}
	s, err := tpm2.DecodeSignature(bytes.NewBuffer(sig))
	if err != nil {
		return fmt.Errorf("decoding TPMT_SIGNATURE: %w", err)
	}
	if s.ECC == nil {
		return errors.New("signature is not ECDSA")
	}
	var h crypto.Hash
	switch s.ECC.HashAlg {
	case tpm2.AlgSHA256:
		h = crypto.SHA256
	case tpm2.AlgSHA384:
		h = crypto.SHA384
	case tpm2.AlgSHA512:
		h = crypto.SHA512
	default:
		return fmt.Errorf("unsupported signature hash %#x", s.ECC.HashAlg)
	}
	hasher := h.New()
	hasher.Write(msg)
	if !ecdsa.Verify(key, hasher.Sum(nil), s.ECC.R, s.ECC.S) {
		return errors.New("does not verify under the AK")
	}
	return nil
}
