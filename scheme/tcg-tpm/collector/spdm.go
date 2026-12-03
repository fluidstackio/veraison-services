// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"regexp"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/events"
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// fsattest connect-back: an SPDM host enrolls with a single-use host bootstrap
// credential, then relays SPDM evidence to Veraison over its per-host
// credential. The contract is docs/fsattest-callback.md.

// spdmNonceSize is the session nonce length the contract promises the host.
const spdmNonceSize = 32

// targetRe bounds an SPDM target id. It is logged and keys the endorsement
// store, so it is restricted to characters inert in both.
var targetRe = regexp.MustCompile(`^[A-Za-z0-9._:/+@-]{1,256}$`)

// pendingSPDMAttest is an open verifier session for one SPDM target. It lives
// in its own table, so a TPM attest_id is never accepted here or the reverse.
type pendingSPDMAttest struct {
	sessionURL string
	nonce      []byte
	bindFP     string // sha-256 of the client cert the challenge was issued to
}

// spdmHeader is the part of an fsattest bundle the collector checks before
// relaying; the verifier appraises the rest.
type spdmHeader struct {
	NodeID   string // key 3
	TargetID string // key 4
	Nonce    []byte // key 9
}

// spdmDecMode refuses duplicate map keys, so the collector and the verifier
// cannot read different node ids or nonces out of one bundle.
var spdmDecMode = func() cbor.DecMode {
	dm, err := cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF}.DecMode()
	if err != nil {
		panic(err)
	}
	return dm
}()

// decodeSPDMHeader reads node_id, target_id and nonce from an fsattest bundle:
// one CBOR map whose keys are untagged integers, no duplicate keys, nothing
// after it, all three present and untagged. The whole map is decoded, so a
// value the collector does not read is still checked to be valid CBOR (UTF-8
// text included), and a tagged key such as 17(4) is refused rather than read
// as 4 by one decoder and as something else by another.
func decodeSPDMHeader(data []byte) (spdmHeader, error) {
	var h spdmHeader
	if len(data) == 0 || data[0]>>5 != 5 { // major type 5: map
		return h, errors.New("bundle is not a CBOR map")
	}
	var m map[any]any
	if err := spdmDecMode.Unmarshal(data, &m); err != nil {
		return h, fmt.Errorf("decoding CBOR bundle: %w", err)
	}
	for k := range m {
		switch k.(type) {
		case uint64, int64:
		default:
			return h, fmt.Errorf("bundle has a key that is not an integer: %v", k)
		}
	}
	var ok bool
	if h.NodeID, ok = m[uint64(3)].(string); !ok || h.NodeID == "" {
		return h, errors.New("bundle has no node_id text string (key 3)")
	}
	if h.TargetID, ok = m[uint64(4)].(string); !ok || !targetRe.MatchString(h.TargetID) {
		return h, errors.New("bundle target_id (key 4) must be 1-256 of [A-Za-z0-9._:/+@-]")
	}
	if h.Nonce, ok = m[uint64(9)].([]byte); !ok || len(h.Nonce) == 0 {
		return h, errors.New("bundle has no nonce byte string (key 9)")
	}
	return h, nil
}

// handleEnrollHost signs a host's CSR into a per-host cert, consuming the
// single-use host bootstrap credential first.
func (c *collector) handleEnrollHost(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate) {
	nodeID, err := admission.NodeIDFromCert(leaf)
	if err == nil && !nodeIDRe.MatchString(nodeID) {
		err = fmt.Errorf("node-id %q is not a valid node id", nodeID)
		nodeID = ""
	}
	if err != nil {
		writeDetectionErr(w, http.StatusForbidden,
			c.hostVerifier.Reject(admission.DetectBootstrapCertInvalid, "", "host bootstrap cert: %v", err))
		return
	}
	// An hour of slack over the cap for issuers that backdate NotBefore.
	if life := leaf.NotAfter.Sub(leaf.NotBefore); life > admission.MaxBoundBootstrapValidity+time.Hour {
		writeDetectionErr(w, http.StatusForbidden, c.hostVerifier.Reject(admission.DetectBootstrapCertInvalid, nodeID,
			"host bootstrap credential is valid for %s, beyond the %s cap", life, admission.MaxBoundBootstrapValidity))
		return
	}

	var req wire.EnrollHostRequest
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, nil, err.Error())
		return
	}
	if req.Agent != "" && !platformRe.MatchString(req.Agent) {
		writeErr(w, http.StatusBadRequest, nil, "agent must be 1-128 of [A-Za-z0-9._:/+-], starting alphanumeric")
		return
	}

	// Single use: hold the credential for this request, refuse a spent or
	// revoked one, and spend it before the certificate leaves.
	bootFP := admission.CertSHA256(leaf)
	if err := c.creds.claim(bootFP); err != nil {
		writeDetectionErr(w, http.StatusForbidden, c.hostVerifier.Reject(admission.DetectBootstrapReused, nodeID,
			"host bootstrap credential %s: %v", short(bootFP), err))
		return
	}
	defer c.creds.release(bootFP)

	if old, ok := c.reg.ByNodeID(nodeID); ok && old.Kind != admission.KindSPDMHost {
		writeDetectionErr(w, http.StatusForbidden, c.hostVerifier.Reject(admission.DetectHostKindMismatch, nodeID,
			"node is enrolled as a TPM device; a host credential cannot enroll it"))
		return
	}

	csr, err := parseCSRPEM(req.CSRPEM)
	if err != nil {
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("csr_pem: %v", err))
		return
	}
	ic, err := admission.SignHostCSR(admission.HostIssueParams{
		NodeID: nodeID, CSR: csr, CACert: c.enrollmentCA, CAKey: c.enrollmentKey, Validity: c.certValidity,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("signing host cert: %v", err))
		return
	}
	if err := c.creds.consume(bootFP, nodeID, "", ic.Entry.ClientCertSHA256, time.Now().UTC()); err != nil {
		writeErr(w, http.StatusInternalServerError, nil, fmt.Sprintf("recording bootstrap credential use: %v", err))
		return
	}
	if err := c.pin(ic.Entry); err != nil {
		writeDetectionErr(w, statusFor(err, http.StatusInternalServerError), err)
		return
	}
	log.Printf("enrolled host %s (agent %q)", nodeID, req.Agent)
	c.record(events.Event{
		NodeID: nodeID, Phase: events.PhaseEnroll, Action: events.ActionEnrollHost,
		Result: events.ResultOK, Detail: "enrolled",
	})
	writeJSON(w, http.StatusOK, wire.HostCertResponse{ClientCertPEM: string(ic.CertPEM)})
}

// handleSPDMRenew re-signs a per-host cert from a fresh CSR; the pin moves to
// the new cert.
func (c *collector) handleSPDMRenew(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate) {
	nodeID, _ := admission.NodeIDFromCert(leaf) // spdmOnly verified it
	var req wire.SPDMRenewRequest
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, nil, err.Error())
		return
	}
	csr, err := parseCSRPEM(req.CSRPEM)
	if err != nil {
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("csr_pem: %v", err))
		return
	}
	ic, err := admission.SignHostCSR(admission.HostIssueParams{
		NodeID: nodeID, CSR: csr, CACert: c.enrollmentCA, CAKey: c.enrollmentKey, Validity: c.certValidity,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("signing renewal: %v", err))
		return
	}
	if err := c.pin(ic.Entry); err != nil {
		writeDetectionErr(w, statusFor(err, http.StatusInternalServerError), err)
		return
	}
	log.Printf("renewed host %s", nodeID)
	c.record(events.Event{
		NodeID: nodeID, Phase: events.PhaseRenew, Action: events.ActionSPDMRenew,
		Result: events.ResultOK, Detail: "renewed",
	})
	writeJSON(w, http.StatusOK, wire.HostCertResponse{ClientCertPEM: string(ic.CertPEM)})
}

// handleSPDMChallenge opens a verifier session for one SPDM target and hands
// back its nonce.
func (c *collector) handleSPDMChallenge(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate) {
	sessionURL, nonceB64, err := c.veraison.openSession()
	if err != nil {
		log.Printf("opening verifier session: %v", err)
		writeErr(w, http.StatusBadGateway, nil, "opening verifier session failed")
		return
	}
	nonce, err := decodeVerifierNonce(nonceB64)
	if err != nil || len(nonce) != spdmNonceSize {
		log.Printf("verifier issued a nonce that is not %d bytes of base64", spdmNonceSize)
		writeErr(w, http.StatusBadGateway, nil, "verifier issued an unusable nonce")
		return
	}
	id, err := randomID()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, nil, err.Error())
		return
	}
	expires := time.Now().Add(c.attestTTL).UTC().Truncate(time.Second)
	pa := &pendingSPDMAttest{sessionURL: sessionURL, nonce: nonce, bindFP: admission.CertSHA256(leaf)}
	if err := c.spdmAttests.put(id, pa, c.attestTTL); err != nil {
		writeErr(w, http.StatusServiceUnavailable, nil, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, wire.SPDMChallengeResponse{
		AttestID: id, NonceB64: base64.StdEncoding.EncodeToString(nonce), ExpiresAt: expires,
	})
}

// handleSPDMEvidence binds an fsattest bundle to the channel and the session,
// relays it to Veraison's SPDM scheme and returns the EAR.
func (c *collector) handleSPDMEvidence(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate) {
	pa, ok, live := c.spdmAttests.take(r.URL.Query().Get(wire.QueryAttestID))
	switch {
	case !ok:
		writeErr(w, http.StatusForbidden, nil, "unknown or already-used attest_id")
		return
	case !live:
		writeErr(w, http.StatusForbidden, nil, "attest_id has expired")
		return
	case pa.bindFP != admission.CertSHA256(leaf):
		writeErr(w, http.StatusForbidden, nil, "attest_id was issued on a different connection")
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != wire.SPDMEvidenceMediaType {
		writeErr(w, http.StatusUnsupportedMediaType, nil, "evidence must be "+wire.SPDMEvidenceMediaType)
		return
	}

	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		code := http.StatusBadRequest
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			code = http.StatusRequestEntityTooLarge
		}
		writeErr(w, code, nil, fmt.Sprintf("reading evidence: %v", err))
		return
	}
	h, err := decodeSPDMHeader(data)
	if err != nil {
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("evidence bundle: %v", err))
		return
	}
	nodeID, _ := admission.NodeIDFromCert(leaf) // spdmOnly verified it
	if h.NodeID != nodeID {
		writeDetectionErr(w, http.StatusConflict, c.hostVerifier.Reject(admission.DetectSPDMNodeMismatch, nodeID,
			"SPDM evidence for node %q submitted over a channel authenticated as %q", h.NodeID, nodeID))
		return
	}
	if subtle.ConstantTimeCompare(h.Nonce, pa.nonce) != 1 {
		writeDetectionErr(w, http.StatusConflict, c.hostVerifier.Reject(admission.DetectSPDMNonceMismatch, nodeID,
			"SPDM evidence for target %q carries a nonce other than its session's", h.TargetID))
		return
	}

	ear, err := c.veraison.submitAs(pa.sessionURL, wire.SPDMEvidenceMediaType, data)
	if err != nil {
		log.Printf("submitting SPDM evidence for %s/%s to the verifier: %v", nodeID, h.TargetID, err)
		writeErr(w, http.StatusBadGateway, nil, "submitting to verifier failed")
		return
	}
	tier := events.TierFromEAR(ear)
	c.record(events.Event{
		NodeID: nodeID, Phase: events.PhaseAttest, Action: events.ActionSPDMEvidence,
		Result: events.ResultOK, Tier: tier, Detail: tier, EAR: events.JWTFromEAR(ear), TargetID: h.TargetID,
	})
	rec := c.endorsements.putTarget(nodeID, h.TargetID, tier, "", time.Now(), ear)
	writeJSON(w, http.StatusOK, wire.SPDMEvidenceResponse{EAR: rec.EAR, Tier: spdmTier(tier), TargetID: h.TargetID})
}

// spdmTier names a tier as the contract does: an EAR with no readable verdict
// is "none".
func spdmTier(tier string) string {
	if tier == events.TierUnknown {
		return "none"
	}
	return tier
}

// decodeVerifierNonce decodes a Veraison session nonce. Veraison sends unpadded
// base64url; the other base64 forms are accepted too, and a string valid in
// more than one decodes to the same bytes in each.
func decodeVerifierNonce(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding, base64.URLEncoding, base64.StdEncoding, base64.RawStdEncoding,
	} {
		if b, err := enc.Strict().DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, fmt.Errorf("nonce is not base64")
}
