// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/bundle"
	"github.com/veraison/services/scheme/tcg-tpm/credactivation"
	"github.com/veraison/services/scheme/tcg-tpm/enrolllog"
	"github.com/veraison/services/scheme/tcg-tpm/events"
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// collector is the mTLS server: the enrollment authority that mints per-device
// credentials, and the relay that conveys evidence to Veraison. See
// docs/connect-back-protocol.md.
type collector struct {
	enrollmentCA  *x509.Certificate
	enrollmentKey crypto.Signer
	bootstrapPool *x509.CertPool // CAs accepted on enroll routes (bootstrap / IDevID)
	enrollPool    *x509.CertPool // CAs accepted on attest routes (our enrollment CA)
	stCAPool      *x509.CertPool // ST TPM CA, to chain EK certs

	// ekAllowlist is the expected-EK inventory (the ODM endorsement / foundry
	// ownership record). nil means endorsement checking is disabled (lab only).
	ekAllowlist map[string]bool

	certValidity time.Duration
	enrollTTL    time.Duration
	attestTTL    time.Duration

	reg       *admission.Registry
	regPath   string
	regMu     sync.Mutex
	verifier  *admission.Verifier
	veraison  *veraisonClient
	provision *provClient // nil = provisioning at enrollment disabled
	events    *events.Recorder

	// logDir is where signed per-enrollment transcripts are written (the server's
	// own, and the client's uploaded one). Empty disables transcript logging.
	logDir string

	// onboard issues EK-bound single-use bootstrap credentials (nil: disabled).
	onboard *onboardConfig
	// attestors are the attestor builds this collector ships, by architecture
	// (hashed at startup). Offered at activate/renew, served on PathAttestBinary.
	attestors map[string]attestorBuild
	// requireBoundBootstrap refuses legacy (unbound) bootstrap credentials.
	requireBoundBootstrap bool

	// anchorReplace keys a node's AK anchor deterministically so a re-enrollment
	// replaces the prior anchor rather than adding one. Requires a Veraison store
	// configured to replace duplicates (force); off by default.
	anchorReplace bool

	// endorsements is the latest-EAR store that backs the services API; always
	// set. servicesPool is the CA whose clients may read it; nil when the
	// services listener is disabled.
	endorsements *endorsementStore
	servicesPool *x509.CertPool

	pending sync.Map // enroll_id -> *pendingEnroll
	attests sync.Map // attest_id -> *pendingAttest
}

// pendingEnroll is a credential-activation challenge awaiting the device's reply,
// single-use and bound to the connection it was issued on.
type pendingEnroll struct {
	nodeID    string
	platform  string
	ekPub     crypto.PublicKey
	akPub     crypto.PublicKey
	challenge *credactivation.Challenge
	bindFP    string // sha-256 of the enroll-channel client cert
	expires   time.Time
	log       *enrolllog.Log // the server-side transcript spanning ek -> activate
}

// serverAgent labels the collector in the transcripts it signs.
const serverAgent = "fs-tpm-collector/0.1.0"

// pendingAttest is an open verifier session awaiting the device's evidence.
type pendingAttest struct {
	sessionURL string
	nodeID     string
	bindFP     string
	expires    time.Time
}

func (c *collector) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+wire.PathEnrollEK, c.enrollOnly(c.handleEnrollEK))
	mux.HandleFunc("POST "+wire.PathEnrollActivate, c.enrollOnly(c.handleEnrollActivate))
	mux.HandleFunc("POST "+wire.PathEnrollLog, c.enrollOnly(c.handleEnrollLog))
	mux.HandleFunc("GET "+wire.PathAttestChallenge, c.attestOnly(c.handleAttestChallenge))
	mux.HandleFunc("POST "+wire.PathAttestEvidence, c.attestOnly(c.handleAttestEvidence))
	mux.HandleFunc("POST "+wire.PathAttestRenew, c.attestOnly(c.handleAttestRenew))
	mux.HandleFunc("GET "+wire.PathAttestBinary, c.attestOnly(c.handleAttestBinary))
	return mux
}

// authedHandler is a route handler that has the verified client leaf in hand.
type authedHandler func(http.ResponseWriter, *http.Request, *x509.Certificate)

// enrollOnly authorizes an enroll route: the client cert must chain to a bootstrap
// (or IDevID) CA. No pin is required -- the device is not enrolled yet.
func (c *collector) enrollOnly(h authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		leaf := peerLeaf(r)
		if leaf == nil {
			writeErr(w, http.StatusForbidden, nil, "no client certificate")
			return
		}
		if !admission.ChainsTo(leaf, c.bootstrapPool) {
			writeDetectionErr(w, http.StatusForbidden,
				c.verifier.Reject(admission.DetectBootstrapCertInvalid, "",
					"client certificate is not a bootstrap credential"))
			return
		}
		h(w, r, leaf)
	}
}

// attestOnly authorizes an attest route: the client cert must chain to the
// enrollment CA and pass the pin / EK-binding checks (an enrolled device).
func (c *collector) attestOnly(h authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		leaf := peerLeaf(r)
		if leaf == nil {
			writeErr(w, http.StatusForbidden, nil, "no client certificate")
			return
		}
		if !admission.ChainsTo(leaf, c.enrollPool) {
			writeErr(w, http.StatusForbidden, nil, "client certificate is not an enrollment credential")
			return
		}
		if err := c.verifier.VerifyClient(leaf); err != nil {
			writeDetectionErr(w, http.StatusForbidden, err)
			return
		}
		h(w, r, leaf)
	}
}

// handleEnrollEK: validate the EK, build a credential-activation challenge.
func (c *collector) handleEnrollEK(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate) {
	lg := enrolllog.New(enrolllog.RoleServer, serverAgent)

	nodeID, err := admission.NodeIDFromCert(leaf)
	if err != nil {
		lg.Fail("authorize-bootstrap", err)
		c.finishServerLog(lg, enrolllog.OutcomeFailed, "")
		writeDetectionErr(w, http.StatusForbidden,
			c.verifier.Reject(admission.DetectBootstrapCertInvalid, "", "bootstrap cert has no node-id: %v", err))
		return
	}
	lg.Identify(nodeID, "", "")
	lg.OK("authorize-bootstrap", "bootstrap client cert accepted on the enroll route")

	var req wire.EnrollEKRequest
	if err := readJSON(r, &req); err != nil {
		c.finishServerLog(lg, enrolllog.OutcomeFailed, lg.Fail("read-request", err).Error())
		writeErr(w, http.StatusBadRequest, nil, err.Error())
		return
	}
	lg.Identify("", req.Platform, "")

	ekCert, err := parseCertPEM(req.EKCertPEM)
	if err != nil {
		lg.Fail("parse-ek-cert", err)
		c.finishServerLog(lg, enrolllog.OutcomeFailed, "")
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("ek_cert_pem: %v", err))
		return
	}
	// TPM EK certs carry a critical SAN (directoryName of TPM device attributes)
	// that Go's x509 leaves unhandled; accept it so the chain can verify.
	admission.AllowTPMEKCriticalExtensions(ekCert)
	if _, err := ekCert.Verify(x509.VerifyOptions{
		Roots:     c.stCAPool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		lg.Fail("verify-ek-chain", err)
		c.finishServerLog(lg, enrolllog.OutcomeFailed, "")
		writeDetectionErr(w, http.StatusForbidden,
			c.verifier.Reject(admission.DetectEKChainInvalid, nodeID, "EK cert does not chain to the ST TPM CA: %v", err))
		return
	}
	lg.OK("verify-ek-chain", "EK cert chains to the ST TPM CA")
	ekPub := ekCert.PublicKey

	// An EK-bound bootstrap credential must name this very EK, and must not
	// have been spent or revoked. Checked before endorsement so a moved
	// credential is reported as what it is, not as an inventory miss.
	offeredEK, err := admission.EKSHA256(ekPub)
	if err != nil {
		lg.Fail("check-bootstrap-binding", err)
		c.finishServerLog(lg, enrolllog.OutcomeFailed, "")
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("EK public key: %v", err))
		return
	}
	if err := c.checkBootstrapBinding(leaf, nodeID, offeredEK); err != nil {
		lg.Fail("check-bootstrap-binding", err)
		c.finishServerLog(lg, enrolllog.OutcomeFailed, "")
		writeDetectionErr(w, http.StatusForbidden, err)
		return
	}
	lg.OK("check-bootstrap-binding", "bootstrap credential is unbound or bound to the offered EK and unspent")

	if c.ekAllowlist != nil {
		ekSHA, err := admission.EKSHA256(ekPub)
		if err != nil {
			lg.Fail("check-ek-endorsement", err)
			c.finishServerLog(lg, enrolllog.OutcomeFailed, "")
			writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("EK public key: %v", err))
			return
		}
		if !c.ekAllowlist[ekSHA] {
			lg.Fail("check-ek-endorsement", fmt.Errorf("EK %s not in inventory", ekSHA))
			c.finishServerLog(lg, enrolllog.OutcomeFailed, "")
			writeDetectionErr(w, http.StatusForbidden,
				c.verifier.Reject(admission.DetectEKNotEndorsed, nodeID,
					"EK %s is not in the expected inventory for this device", ekSHA))
			return
		}
		lg.OK("check-ek-endorsement", "EK is in the endorsed inventory")
	} else {
		lg.OK("check-ek-endorsement", "skipped (endorsement checking disabled)")
	}

	akPub, err := parsePubPEM(req.AKPubPEM)
	if err != nil {
		lg.Fail("parse-ak", err)
		c.finishServerLog(lg, enrolllog.OutcomeFailed, "")
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("ak_pub_pem: %v", err))
		return
	}
	akName, err := base64.StdEncoding.DecodeString(req.AKNameB64)
	if err != nil {
		lg.Fail("parse-ak", err)
		c.finishServerLog(lg, enrolllog.OutcomeFailed, "")
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("ak_name_b64: %v", err))
		return
	}

	ch, err := credactivation.Make(ekPub, akName, 0)
	if err != nil {
		lg.Fail("build-credential-challenge", err)
		c.finishServerLog(lg, enrolllog.OutcomeFailed, "")
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("credential activation: %v", err))
		return
	}

	id, err := randomID()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, nil, err.Error())
		return
	}
	lg.Identify("", "", id)
	lg.OK("build-credential-challenge", "issued credential-activation challenge")
	c.pending.Store(id, &pendingEnroll{
		nodeID:    nodeID,
		platform:  req.Platform,
		ekPub:     ekPub,
		akPub:     akPub,
		challenge: ch,
		bindFP:    admission.CertSHA256(leaf),
		expires:   time.Now().Add(c.enrollTTL),
		log:       lg,
	})

	writeJSON(w, http.StatusOK, wire.EnrollEKResponse{
		EnrollID:      id,
		CredBlobB64:   base64.StdEncoding.EncodeToString(ch.CredBlob),
		SecretBlobB64: base64.StdEncoding.EncodeToString(ch.SecretBlob),
	})
}

// handleEnrollActivate: verify the recovered secret, sign the CSR, pin the device.
func (c *collector) handleEnrollActivate(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate) {
	var req wire.EnrollActivateRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, nil, err.Error())
		return
	}

	// Single-use: consume the pending challenge whatever the outcome.
	v, ok := c.pending.LoadAndDelete(req.EnrollID)
	if !ok {
		writeErr(w, http.StatusForbidden, nil, "unknown or already-used enroll_id")
		return
	}
	pe := v.(*pendingEnroll)
	lg := pe.log
	if lg == nil { // defensive: a pending without a log (should not happen)
		lg = enrolllog.New(enrolllog.RoleServer, serverAgent)
		lg.Identify(pe.nodeID, pe.platform, req.EnrollID)
	}
	if time.Now().After(pe.expires) {
		lg.Fail("activate-session", fmt.Errorf("enroll_id expired"))
		c.finishServerLog(lg, enrolllog.OutcomeFailed, pe.nodeID)
		writeErr(w, http.StatusForbidden, nil, "enroll_id has expired")
		return
	}
	if pe.bindFP != admission.CertSHA256(leaf) {
		lg.Fail("activate-session", fmt.Errorf("enroll_id used on a different connection"))
		c.finishServerLog(lg, enrolllog.OutcomeFailed, pe.nodeID)
		writeErr(w, http.StatusForbidden, nil, "enroll_id was issued on a different connection")
		return
	}
	lg.OK("activate-session", "activate arrived on the enroll channel the challenge was issued on")

	// Re-check single use at the moment of issue: a bound credential spent by a
	// parallel enrolment between ek and activate must not mint a second device.
	if ekSHA, err := admission.EKSHA256(pe.ekPub); err == nil {
		if err := c.checkBootstrapBinding(leaf, pe.nodeID, ekSHA); err != nil {
			lg.Fail("check-bootstrap-binding", err)
			c.finishServerLog(lg, enrolllog.OutcomeFailed, pe.nodeID)
			writeDetectionErr(w, http.StatusForbidden, err)
			return
		}
	}

	recovered, err := base64.StdEncoding.DecodeString(req.RecoveredSecretB64)
	if err != nil {
		lg.Fail("verify-recovered-secret", err)
		c.finishServerLog(lg, enrolllog.OutcomeFailed, pe.nodeID)
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("recovered_secret_b64: %v", err))
		return
	}
	if !pe.challenge.Verify(recovered) {
		lg.Fail("verify-recovered-secret", fmt.Errorf("secret does not match challenge"))
		c.finishServerLog(lg, enrolllog.OutcomeFailed, pe.nodeID)
		writeDetectionErr(w, http.StatusForbidden,
			c.verifier.Reject(admission.DetectCredentialActivationFailed, pe.nodeID,
				"recovered secret does not match the challenge: AK is not on this EK"))
		return
	}
	lg.OK("verify-recovered-secret", "recovered secret matches the challenge (AK is on the EK)")

	// Cross-check the bootstrap identity against the node we are binding the EK to.
	if nodeNow, err := admission.NodeIDFromCert(leaf); err != nil || nodeNow != pe.nodeID {
		lg.Fail("verify-node-id", fmt.Errorf("bootstrap node-id %q != enrolling node %q", nodeNow, pe.nodeID))
		c.finishServerLog(lg, enrolllog.OutcomeFailed, pe.nodeID)
		writeDetectionErr(w, http.StatusForbidden,
			c.verifier.Reject(admission.DetectNodeIDClaimMismatch, pe.nodeID,
				"bootstrap node-id %q does not match the enrolling node %q", nodeNow, pe.nodeID))
		return
	}
	lg.OK("verify-node-id", "bootstrap node-id matches the enrolling node")

	csr, err := parseCSRPEM(req.CSRPEM)
	if err != nil {
		lg.Fail("parse-csr", err)
		c.finishServerLog(lg, enrolllog.OutcomeFailed, pe.nodeID)
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("csr_pem: %v", err))
		return
	}

	// Provision the AK trust anchor to Veraison before issuing the credential, so
	// the device can be appraised on its first attestation. Fail closed: no anchor,
	// no cert.
	if c.provision != nil {
		if pe.platform == "" {
			lg.Fail("provision-ak-anchor", fmt.Errorf("no platform/class reported"))
			c.finishServerLog(lg, enrolllog.OutcomeFailed, pe.nodeID)
			writeErr(w, http.StatusBadRequest, nil,
				"provisioning is enabled but the device reported no platform/class; the AK trust anchor cannot be keyed")
			return
		}
		corimCBOR, err := buildAKAnchorCoRIM(pe.nodeID, pe.platform, pe.akPub, c.anchorReplace)
		if err != nil {
			lg.Fail("provision-ak-anchor", err)
			c.finishServerLog(lg, enrolllog.OutcomeFailed, pe.nodeID)
			writeErr(w, http.StatusInternalServerError, nil, fmt.Sprintf("building AK anchor: %v", err))
			return
		}
		if err := c.provision.submit(corimCBOR); err != nil {
			lg.Fail("provision-ak-anchor", err)
			c.finishServerLog(lg, enrolllog.OutcomeFailed, pe.nodeID)
			writeErr(w, http.StatusBadGateway, nil, fmt.Sprintf("provisioning AK anchor to Veraison: %v", err))
			return
		}
		log.Printf("provisioned AK anchor for %s (class %s)", pe.nodeID, pe.platform)
		lg.OK("provision-ak-anchor", "AK trust anchor provisioned to Veraison")
	} else {
		lg.OK("provision-ak-anchor", "skipped (provisioning disabled)")
	}

	ic, err := admission.SignClientCSR(admission.CSRIssueParams{
		NodeID:   pe.nodeID,
		CSR:      csr,
		EKPub:    pe.ekPub,
		AKPub:    pe.akPub,
		Platform: pe.platform,
		CACert:   c.enrollmentCA,
		CAKey:    c.enrollmentKey,
		Validity: c.certValidity,
	})
	if err != nil {
		lg.Fail("sign-client-cert", err)
		c.finishServerLog(lg, enrolllog.OutcomeFailed, pe.nodeID)
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("signing client cert: %v", err))
		return
	}
	lg.OK("sign-client-cert", "issued the per-device client certificate")

	if err := c.pin(ic.Entry); err != nil {
		lg.Fail("pin-device", err)
		c.finishServerLog(lg, enrolllog.OutcomeFailed, pe.nodeID)
		writeErr(w, http.StatusInternalServerError, nil, err.Error())
		return
	}
	lg.OK("pin-device", "device credential recorded in the pin registry")
	c.consumeBootstrap(leaf, pe.nodeID, ic.Entry.EKSHA256, ic.Entry.ClientCertSHA256)
	c.finishServerLog(lg, enrolllog.OutcomeEnrolled, pe.nodeID)
	log.Printf("enrolled %s (ek %s)", pe.nodeID, ic.Entry.EKSHA256)
	c.record(events.Event{
		NodeID: pe.nodeID, Phase: events.PhaseEnroll, Action: events.ActionEnrollActivate,
		Result: events.ResultOK, Detail: "enrolled",
	})
	writeJSON(w, http.StatusOK, wire.CertResponse{
		ClientCertPEM: string(ic.CertPEM),
		Attestor:      c.attestorOffer(pe.nodeID, req.Attestor),
	})
}

// handleAttestChallenge: open a verifier session and hand back its nonce.
func (c *collector) handleAttestChallenge(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate) {
	nodeID, _ := admission.NodeIDFromCert(leaf) // already verified by attestOnly
	sessionURL, nonce, err := c.veraison.openSession()
	if err != nil {
		writeErr(w, http.StatusBadGateway, nil, fmt.Sprintf("opening verifier session: %v", err))
		return
	}
	id, err := randomID()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, nil, err.Error())
		return
	}
	c.attests.Store(id, &pendingAttest{
		sessionURL: sessionURL,
		nodeID:     nodeID,
		bindFP:     admission.CertSHA256(leaf),
		expires:    time.Now().Add(c.attestTTL),
	})
	writeJSON(w, http.StatusOK, wire.ChallengeResponse{AttestID: id, NonceB64: nonce})
}

// handleAttestEvidence: bind the bundle to the channel, relay it to Veraison.
func (c *collector) handleAttestEvidence(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate) {
	id := r.URL.Query().Get(wire.QueryAttestID)
	v, ok := c.attests.LoadAndDelete(id)
	if !ok {
		writeErr(w, http.StatusForbidden, nil, "unknown or already-used attest_id")
		return
	}
	pa := v.(*pendingAttest)
	if time.Now().After(pa.expires) {
		writeErr(w, http.StatusForbidden, nil, "attest_id has expired")
		return
	}
	if pa.bindFP != admission.CertSHA256(leaf) {
		writeErr(w, http.StatusForbidden, nil, "attest_id was issued on a different connection")
		return
	}

	wireBytes, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("reading evidence: %v", err))
		return
	}
	b, err := bundle.DecodeBundle(wireBytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("evidence bundle: %v", err))
		return
	}
	if err := c.verifier.CheckEvidenceChannel(r.TLS, b.NodeID); err != nil {
		writeDetectionErr(w, http.StatusConflict, err)
		return
	}

	ear, err := c.veraison.submit(pa.sessionURL, wireBytes)
	if err != nil {
		writeErr(w, http.StatusBadGateway, nil, fmt.Sprintf("submitting to verifier: %v", err))
		return
	}
	tier := events.TierFromEAR(ear)
	// The signed EAR rides on the event verbatim so the exporter can hand it to a
	// consumer that verifies Veraison's signature itself; Tier is a convenience.
	c.record(events.Event{
		NodeID: b.NodeID, Phase: events.PhaseAttest, Action: events.ActionAttestEvidence,
		Result: events.ResultOK, Tier: tier, Detail: tier, EAR: events.JWTFromEAR(ear),
	})
	// Record the latest endorsement for the services API before the EAR bytes are
	// wrapped below, so the store keeps the signed EAR verbatim. Platform comes from
	// the pin, if the device is still enrolled.
	var platform string
	if entry, ok := c.reg.ByNodeID(b.NodeID); ok {
		platform = entry.Platform
	}
	c.endorsements.put(b.NodeID, tier, platform, time.Now(), ear)
	// The EAR is passed through verbatim. If the verifier returned something that is
	// not itself JSON (e.g. a bare JWT), wrap it as a JSON string so the response
	// stays well-formed.
	if !json.Valid(ear) {
		ear, _ = json.Marshal(string(ear))
	}
	writeJSON(w, http.StatusOK, wire.EvidenceResponse{EAR: ear, Tier: tier})
}

// handleAttestRenew: re-sign a per-device cert from a fresh CSR, reusing the EK
// binding from the pin. No credential activation -- the live mTLS channel already
// proved the device holds the current credential.
func (c *collector) handleAttestRenew(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate) {
	nodeID, _ := admission.NodeIDFromCert(leaf)
	entry, ok := c.reg.ByNodeID(nodeID)
	if !ok {
		writeErr(w, http.StatusForbidden, nil, "device is not enrolled")
		return
	}

	var req wire.RenewRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, nil, err.Error())
		return
	}
	csr, err := parseCSRPEM(req.CSRPEM)
	if err != nil {
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("csr_pem: %v", err))
		return
	}

	ic, err := admission.RenewClientCSR(admission.RenewParams{
		NodeID:   nodeID,
		CSR:      csr,
		EKSHA256: entry.EKSHA256,
		AKSHA256: entry.AKSHA256,
		Platform: entry.Platform,
		CACert:   c.enrollmentCA,
		CAKey:    c.enrollmentKey,
		Validity: c.certValidity,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("signing renewal: %v", err))
		return
	}
	if err := c.pin(ic.Entry); err != nil {
		writeErr(w, http.StatusInternalServerError, nil, err.Error())
		return
	}
	log.Printf("renewed %s", nodeID)
	c.record(events.Event{
		NodeID: nodeID, Phase: events.PhaseRenew, Action: events.ActionAttestRenew,
		Result: events.ResultOK, Detail: "renewed",
	})
	writeJSON(w, http.StatusOK, wire.CertResponse{Attestor: c.attestorOffer(nodeID, req.Attestor), ClientCertPEM: string(ic.CertPEM)})
}

// record appends an interaction event, if a recorder is configured.
func (c *collector) record(e events.Event) {
	if c.events != nil {
		c.events.Record(e)
	}
}

// recordDetection turns a security detection into an interaction event, mapping the
// detection kind to the phase and action it occurred in.
func (c *collector) recordDetection(d admission.Detection) {
	phase, action := events.PhaseAttest, events.ActionAttestEvidence
	switch d.Kind {
	case admission.DetectBootstrapCertInvalid, admission.DetectEKChainInvalid, admission.DetectEKNotEndorsed,
		admission.DetectBootstrapEKMismatch, admission.DetectBootstrapReused, admission.DetectBootstrapUnbound:
		phase, action = events.PhaseEnroll, events.ActionEnrollEK
	case admission.DetectCredentialActivationFailed, admission.DetectNodeIDClaimMismatch:
		phase, action = events.PhaseEnroll, events.ActionEnrollActivate
	}
	c.record(events.Event{
		NodeID: d.NodeID, Phase: phase, Action: action,
		Result: events.ResultRejected, Detail: string(d.Kind),
	})
}

// pin records a device's credential, serializing registry writes.
func (c *collector) pin(e admission.Entry) error {
	c.regMu.Lock()
	defer c.regMu.Unlock()
	if err := c.reg.Upsert(e); err != nil {
		return fmt.Errorf("recording pin: %w", err)
	}
	if err := c.reg.Save(c.regPath); err != nil {
		return fmt.Errorf("saving pin registry: %w", err)
	}
	return nil
}

// --- small helpers ---

func peerLeaf(r *http.Request) *x509.Certificate {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil
	}
	return r.TLS.PeerCertificates[0]
}

func randomID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating id: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("decoding request body: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, det *wire.Detection, msg string) {
	writeJSON(w, code, wire.ErrorResponse{Detection: det, Error: msg})
}

// writeDetectionErr renders a security Detection (if err is one) into the response.
func writeDetectionErr(w http.ResponseWriter, code int, err error) {
	var d admission.Detection
	if errors.As(err, &d) {
		writeErr(w, code, &wire.Detection{Kind: string(d.Kind), NodeID: d.NodeID, Detail: d.Detail, At: d.At}, d.Error())
		return
	}
	writeErr(w, code, nil, err.Error())
}

func parseCertPEM(s string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(s))
	if block == nil {
		return nil, fmt.Errorf("no PEM certificate found")
	}
	return x509.ParseCertificate(block.Bytes)
}

func parseCSRPEM(s string) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode([]byte(s))
	if block == nil {
		return nil, fmt.Errorf("no PEM certificate request found")
	}
	return x509.ParseCertificateRequest(block.Bytes)
}

func parsePubPEM(s string) (crypto.PublicKey, error) {
	block, _ := pem.Decode([]byte(s))
	if block == nil {
		return nil, fmt.Errorf("no PEM public key found")
	}
	return x509.ParsePKIXPublicKey(block.Bytes)
}
