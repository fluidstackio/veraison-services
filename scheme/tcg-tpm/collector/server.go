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
	"regexp"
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

	reg      *admission.Registry
	regPath  string
	regMu    sync.Mutex
	verifier *admission.Verifier
	// hostVerifier is verifier for the fsattest host routes; its detections
	// are recorded against those routes' actions.
	hostVerifier *admission.Verifier
	// spireVerifier is verifier for the SPIRE routes; its detections are
	// recorded against those routes' actions.
	spireVerifier *admission.Verifier
	veraison      *veraisonClient
	provision     *provClient // nil = provisioning at enrollment disabled
	events        *events.Recorder

	// logDir is where signed per-enrollment transcripts are written (the server's
	// own, and the client's uploaded one). Empty disables transcript logging.
	logDir string

	// creds tracks the use of EK-bound bootstrap credentials, so each enrols one
	// device. Always set, whether or not this collector issues them.
	creds *onboardStore
	// onboard issues EK-bound single-use bootstrap credentials (nil: disabled).
	onboard *onboardConfig
	// attestors are the attestor builds this collector ships, by architecture.
	// Offered at activate/renew, served on PathAttestBinary and put in bundles.
	attestors map[string]attestorBuild
	// requireBoundBootstrap refuses legacy (unbound) bootstrap credentials.
	requireBoundBootstrap bool
	// requireAKPublic refuses an enrolment whose AK name is not checked against
	// the AK's TPM public area (devices that do not send ak_public_b64).
	requireAKPublic bool

	// anchorReplace keys a node's AK anchor deterministically so a re-enrollment
	// replaces the prior anchor rather than adding one. Requires a Veraison store
	// configured to replace duplicates (force); off by default.
	anchorReplace bool

	// endorsements is the latest-EAR store that backs the services API; always
	// set. servicesPool is the CA whose clients may read it; nil when the
	// services listener is disabled.
	endorsements *endorsementStore
	servicesPool *x509.CertPool

	pending     ttlMap[*pendingEnroll]     // enroll_id -> challenge
	attests     ttlMap[*pendingAttest]     // attest_id -> verifier session
	spdmAttests ttlMap[*pendingSPDMAttest] // SPDM attest_id -> verifier session
	// spireAttests holds SPIRE attest_id -> verifier session for one node.
	spireAttests ttlMap[*pendingSPIREAttest]
}

// pendingEnroll is a credential-activation challenge awaiting the device's reply,
// single-use and bound to the connection it was issued on.
type pendingEnroll struct {
	nodeID    string
	platform  string
	ekPub     crypto.PublicKey
	akPub     crypto.PublicKey
	challenge *credactivation.Challenge
	bindFP    string         // sha-256 of the enroll-channel client cert
	log       *enrolllog.Log // the server-side transcript spanning ek -> activate
}

// pendingAttest is an open verifier session awaiting the device's evidence.
type pendingAttest struct {
	sessionURL string
	bindFP     string // sha-256 of the client cert the challenge was issued to
}

// serverAgent labels the collector in the transcripts it signs.
const serverAgent = "fs-tpm-collector/0.1.0"

// maxBody caps every JSON request body and the evidence bundle.
const maxBody = 1 << 20

// platformRe bounds the device-reported platform class. It is logged, pinned,
// keyed into the AK anchor and rendered into a shell-sourced config, so it is
// restricted to characters that are inert in all of those.
var platformRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}$`)

func (c *collector) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+wire.PathEnrollEK, c.enrollOnly(c.handleEnrollEK))
	mux.HandleFunc("POST "+wire.PathEnrollActivate, c.enrollOnly(c.handleEnrollActivate))
	mux.HandleFunc("POST "+wire.PathEnrollLog, c.enrollOnly(c.handleEnrollLog))
	mux.HandleFunc("GET "+wire.PathAttestChallenge, c.attestOnly(c.handleAttestChallenge))
	mux.HandleFunc("POST "+wire.PathAttestEvidence, c.attestOnly(c.handleAttestEvidence))
	mux.HandleFunc("POST "+wire.PathAttestRenew, c.attestOnly(c.handleAttestRenew))
	mux.HandleFunc("GET "+wire.PathAttestBinary, c.attestOnly(c.handleAttestBinary))
	mux.HandleFunc("POST "+wire.PathEnrollHost, c.enrollHostOnly(c.handleEnrollHost))
	mux.HandleFunc("POST "+wire.PathSPDMRenew, c.spdmOnly(c.handleSPDMRenew))
	mux.HandleFunc("GET "+wire.PathSPDMChallenge, c.spdmOnly(c.handleSPDMChallenge))
	mux.HandleFunc("POST "+wire.PathSPDMEvidence, c.spdmOnly(c.handleSPDMEvidence))
	return mux
}

// authedHandler is a route handler that has the verified client leaf in hand.
type authedHandler func(http.ResponseWriter, *http.Request, *x509.Certificate)

// enrollOnly authorizes a TPM enroll route: the client cert must chain to a
// bootstrap (or IDevID) CA and not be a host credential. No pin is required --
// the device is not enrolled yet.
func (c *collector) enrollOnly(h authedHandler) http.HandlerFunc {
	return c.bootstrapTier("", h)
}

// enrollHostOnly authorizes the host enroll route: a bootstrap credential of
// kind spdm-host.
func (c *collector) enrollHostOnly(h authedHandler) http.HandlerFunc {
	return c.bootstrapTier(admission.KindSPDMHost, h)
}

// bootstrapTier admits a client cert that chains to a bootstrap CA and is of
// the given kind ("" for TPM).
func (c *collector) bootstrapTier(kind string, h authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		leaf := peerLeaf(r)
		if leaf == nil {
			writeErr(w, http.StatusForbidden, nil, "no client certificate")
			return
		}
		if !admission.ChainsTo(leaf, c.bootstrapPool) {
			writeDetectionErr(w, http.StatusForbidden,
				c.verifierFor(kind).Reject(admission.DetectBootstrapCertInvalid, "",
					"client certificate is not a bootstrap credential"))
			return
		}
		if err := c.checkKind(leaf, kind, admission.DetectBootstrapCertInvalid); err != nil {
			writeDetectionErr(w, http.StatusForbidden, err)
			return
		}
		h(w, r, leaf)
	}
}

// attestOnly authorizes a TPM attest route: the client cert must chain to the
// enrollment CA, not be a host credential, and pass the pin / EK-binding checks
// (an enrolled device).
func (c *collector) attestOnly(h authedHandler) http.HandlerFunc {
	return c.enrolledTier("", h)
}

// spdmOnly authorizes a /v1/spdm route: a pinned per-host credential.
func (c *collector) spdmOnly(h authedHandler) http.HandlerFunc {
	return c.enrolledTier(admission.KindSPDMHost, h)
}

// enrolledTier admits a client cert that chains to the enrollment CA, is of
// the given kind ("" for TPM) and matches its pin.
func (c *collector) enrolledTier(kind string, h authedHandler) http.HandlerFunc {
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
		if err := c.checkKind(leaf, kind, admission.DetectMalformedClientCert); err != nil {
			writeDetectionErr(w, http.StatusForbidden, err)
			return
		}
		if err := c.verifierFor(kind).VerifyClient(leaf); err != nil {
			writeDetectionErr(w, http.StatusForbidden, err)
			return
		}
		h(w, r, leaf)
	}
}

// checkKind returns a detection unless leaf is a credential of kind want: a
// host credential on a TPM route, or the reverse, is host-kind-mismatch, and
// an unreadable kind is the malformed detection the route uses.
func (c *collector) checkKind(leaf *x509.Certificate, want string, malformed admission.DetectionKind) error {
	nodeID, _ := admission.NodeIDFromCert(leaf) // for attribution only
	v := c.verifierFor(want)
	got, err := admission.KindFromCert(leaf)
	if err != nil {
		return v.Reject(malformed, nodeID, "%v", err)
	}
	if got != want {
		return v.Reject(admission.DetectHostKindMismatch, nodeID,
			"a credential of kind %s on a route for kind %s", kindName(got), kindName(want))
	}
	return nil
}

// verifierFor returns the verifier for routes of the given credential kind.
func (c *collector) verifierFor(kind string) *admission.Verifier {
	if kind == admission.KindSPDMHost {
		return c.hostVerifier
	}
	return c.verifier
}

// kindName labels a credential kind for a detection.
func kindName(kind string) string {
	if kind == "" {
		return "tpm"
	}
	return kind
}

// failer returns the error path shared by the enrollment steps: record the
// failed step, seal the transcript, and answer with err (a Detection or not).
func (c *collector) failer(w http.ResponseWriter, lg *enrolllog.Log, nodeID *string) func(step string, code int, err error) {
	return func(step string, code int, err error) {
		lg.Fail(step, err)
		c.finishServerLog(lg, enrolllog.OutcomeFailed, *nodeID)
		writeDetectionErr(w, code, err)
	}
}

// handleEnrollEK: validate the EK, build a credential-activation challenge.
func (c *collector) handleEnrollEK(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate) {
	lg := enrolllog.New(enrolllog.RoleServer, serverAgent)
	var nodeID string
	fail := c.failer(w, lg, &nodeID)

	nodeID, err := admission.NodeIDFromCert(leaf)
	if err == nil && !nodeIDRe.MatchString(nodeID) {
		err = fmt.Errorf("node-id %q is not a valid node id", nodeID)
		nodeID = ""
	}
	if err != nil {
		fail("authorize-bootstrap", http.StatusForbidden,
			c.verifier.Reject(admission.DetectBootstrapCertInvalid, "", "bootstrap cert: %v", err))
		return
	}
	lg.Identify(nodeID, "", "")
	lg.OK("authorize-bootstrap", "bootstrap client cert accepted on the enroll route")

	var req wire.EnrollEKRequest
	if err := readJSON(w, r, &req); err != nil {
		fail("read-request", http.StatusBadRequest, err)
		return
	}
	if req.Platform != "" && !platformRe.MatchString(req.Platform) {
		fail("read-request", http.StatusBadRequest, fmt.Errorf("platform must be 1-128 of [A-Za-z0-9._:/+-], starting alphanumeric"))
		return
	}
	lg.Identify("", req.Platform, "")

	ekCert, err := parseCertPEM(req.EKCertPEM)
	if err != nil {
		fail("parse-ek-cert", http.StatusBadRequest, fmt.Errorf("ek_cert_pem: %w", err))
		return
	}
	// TPM EK certs carry a critical SAN (directoryName of TPM device attributes)
	// that Go's x509 leaves unhandled; accept it so the chain can verify.
	admission.AllowTPMEKCriticalExtensions(ekCert)
	if _, err := ekCert.Verify(x509.VerifyOptions{
		Roots:     c.stCAPool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		fail("verify-ek-chain", http.StatusForbidden,
			c.verifier.Reject(admission.DetectEKChainInvalid, nodeID, "EK cert does not chain to the ST TPM CA: %v", err))
		return
	}
	lg.OK("verify-ek-chain", "EK cert chains to the ST TPM CA")
	ek, err := admission.NewEKIdentity(ekCert)
	if err != nil {
		fail("parse-ek-cert", http.StatusBadRequest, fmt.Errorf("EK public key: %w", err))
		return
	}

	// An EK-bound bootstrap credential must name this very EK, and must not
	// have been spent or revoked. Checked before endorsement so a moved
	// credential is reported as what it is, not as an inventory miss.
	if err := c.checkBootstrapBinding(leaf, nodeID, ek); err != nil {
		fail("check-bootstrap-binding", http.StatusForbidden, err)
		return
	}
	lg.OK("check-bootstrap-binding", "bootstrap credential is unbound or bound to the offered EK and unspent")

	switch {
	case c.ekAllowlist == nil:
		lg.OK("check-ek-endorsement", "skipped (endorsement checking disabled)")
	case c.ekAllowlist[ek.SPKI] || c.ekAllowlist[ek.Cert]:
		lg.OK("check-ek-endorsement", "EK is in the endorsed inventory")
	default:
		fail("check-ek-endorsement", http.StatusForbidden,
			c.verifier.Reject(admission.DetectEKNotEndorsed, nodeID,
				"EK %s (certificate %s) is not in the expected inventory for this device", ek.SPKI, ek.Cert))
		return
	}

	akPub, akName, note, err := c.offeredAK(req, nodeID)
	if err != nil {
		fail("verify-ak", statusFor(err, http.StatusBadRequest), err)
		return
	}
	lg.OK("verify-ak", note)

	ch, err := credactivation.Make(ekCert.PublicKey, akName, 0)
	if err != nil {
		fail("build-credential-challenge", http.StatusBadRequest, fmt.Errorf("credential activation: %w", err))
		return
	}
	id, err := randomID()
	if err != nil {
		fail("build-credential-challenge", http.StatusInternalServerError, err)
		return
	}
	lg.Identify("", "", id)
	err = c.pending.put(id, &pendingEnroll{
		nodeID:    nodeID,
		platform:  req.Platform,
		ekPub:     ekCert.PublicKey,
		akPub:     akPub,
		challenge: ch,
		bindFP:    admission.CertSHA256(leaf),
		log:       lg,
	}, c.enrollTTL)
	if err != nil {
		fail("build-credential-challenge", http.StatusServiceUnavailable, err)
		return
	}
	lg.OK("build-credential-challenge", "issued credential-activation challenge")

	writeJSON(w, http.StatusOK, wire.EnrollEKResponse{
		EnrollID:      id,
		CredBlobB64:   base64.StdEncoding.EncodeToString(ch.CredBlob),
		SecretBlobB64: base64.StdEncoding.EncodeToString(ch.SecretBlob),
	})
}

// offeredAK parses the AK the device offers and the TPM name credential
// activation is bound to. When the device sends the AK's public area, the name
// must be that area's name and the area must hold the offered key; note says
// which of the two happened, for the transcript.
func (c *collector) offeredAK(req wire.EnrollEKRequest, nodeID string) (crypto.PublicKey, []byte, string, error) {
	akPub, err := parsePubPEM(req.AKPubPEM)
	if err != nil {
		return nil, nil, "", fmt.Errorf("ak_pub_pem: %w", err)
	}
	akName, err := base64.StdEncoding.DecodeString(req.AKNameB64)
	if err != nil {
		return nil, nil, "", fmt.Errorf("ak_name_b64: %w", err)
	}
	if req.AKPublicB64 == "" {
		if c.requireAKPublic {
			return nil, nil, "", c.verifier.Reject(admission.DetectAKNotBound, nodeID,
				"the device sent no AK public area (ak_public_b64), which this collector requires")
		}
		return akPub, akName, "AK parsed; name not checked (device sent no AK public area)", nil
	}
	public, err := base64.StdEncoding.DecodeString(req.AKPublicB64)
	if err != nil {
		return nil, nil, "", fmt.Errorf("ak_public_b64: %w", err)
	}
	tpmKey, err := credactivation.AKPublic(public, akName)
	if err != nil {
		return nil, nil, "", c.verifier.Reject(admission.DetectAKNotBound, nodeID, "%v", err)
	}
	if k, ok := tpmKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || !k.Equal(akPub) {
		return nil, nil, "", c.verifier.Reject(admission.DetectAKNotBound, nodeID,
			"ak_pub_pem is not the key in the AK public area")
	}
	return akPub, akName, "AK name matches its TPM public area, a restricted TPM-resident signing key", nil
}

// handleEnrollActivate: verify the recovered secret, sign the CSR, pin the device.
func (c *collector) handleEnrollActivate(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate) {
	var req wire.EnrollActivateRequest
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, nil, err.Error())
		return
	}

	// Single-use: the pending challenge is consumed whatever the outcome.
	pe, ok, live := c.pending.take(req.EnrollID)
	if !ok {
		writeErr(w, http.StatusForbidden, nil, "unknown or already-used enroll_id")
		return
	}
	lg := pe.log
	fail := c.failer(w, lg, &pe.nodeID)
	bootFP := admission.CertSHA256(leaf)
	switch {
	case !live:
		fail("activate-session", http.StatusForbidden, errors.New("enroll_id has expired"))
		return
	case pe.bindFP != bootFP:
		fail("activate-session", http.StatusForbidden, errors.New("enroll_id was issued on a different connection"))
		return
	}
	lg.OK("activate-session", "activate arrived on the enroll channel the challenge was issued on")

	// enroll/ek checked this same certificate's binding. Reserve a bound
	// credential for the rest of this request, so an enrolment opened in
	// parallel with the same credential cannot mint a second device.
	bound, _ := admission.BootstrapEKSHA256(leaf)
	if bound != "" {
		if err := c.creds.claim(bootFP); err != nil {
			fail("claim-bootstrap", http.StatusForbidden, c.verifier.Reject(admission.DetectBootstrapReused, pe.nodeID,
				"bootstrap credential %s: %v", short(bootFP), err))
			return
		}
		defer c.creds.release(bootFP)
		lg.OK("claim-bootstrap", "bound bootstrap credential reserved for this enrolment")
	}

	recovered, err := base64.StdEncoding.DecodeString(req.RecoveredSecretB64)
	if err != nil {
		fail("verify-recovered-secret", http.StatusBadRequest, fmt.Errorf("recovered_secret_b64: %w", err))
		return
	}
	if !pe.challenge.Verify(recovered) {
		fail("verify-recovered-secret", http.StatusForbidden,
			c.verifier.Reject(admission.DetectCredentialActivationFailed, pe.nodeID,
				"recovered secret does not match the challenge: AK is not on this EK"))
		return
	}
	lg.OK("verify-recovered-secret", "recovered secret matches the challenge (AK is on the EK)")

	csr, err := parseCSRPEM(req.CSRPEM)
	if err != nil {
		fail("parse-csr", http.StatusBadRequest, fmt.Errorf("csr_pem: %w", err))
		return
	}

	// Provision the AK trust anchor to Veraison before issuing the credential, so
	// the device can be appraised on its first attestation. Fail closed: no anchor,
	// no cert.
	if c.provision != nil {
		if pe.platform == "" {
			fail("provision-ak-anchor", http.StatusBadRequest, errors.New(
				"provisioning is enabled but the device reported no platform/class; the AK trust anchor cannot be keyed"))
			return
		}
		corimCBOR, err := buildAKAnchorCoRIM(pe.nodeID, pe.platform, pe.akPub, c.anchorReplace)
		if err != nil {
			fail("provision-ak-anchor", http.StatusInternalServerError, fmt.Errorf("building AK anchor: %w", err))
			return
		}
		if err := c.provision.submit(corimCBOR); err != nil {
			fail("provision-ak-anchor", http.StatusBadGateway, fmt.Errorf("provisioning AK anchor to Veraison: %w", err))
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
		fail("sign-client-cert", http.StatusBadRequest, fmt.Errorf("signing client cert: %w", err))
		return
	}
	lg.OK("sign-client-cert", "issued the per-device client certificate")

	// Spend the credential before the pin goes live: if recording fails the
	// device gets no certificate, rather than a credential that can enrol again.
	if bound != "" {
		if err := c.creds.consume(bootFP, pe.nodeID, ic.Entry.EKSHA256, ic.Entry.ClientCertSHA256, time.Now().UTC()); err != nil {
			fail("consume-bootstrap", http.StatusInternalServerError, fmt.Errorf("recording bootstrap credential use: %w", err))
			return
		}
		lg.OK("consume-bootstrap", "bound bootstrap credential consumed")
	}
	if err := c.pin(ic.Entry); err != nil {
		fail("pin-device", statusFor(err, http.StatusInternalServerError), err)
		return
	}
	lg.OK("pin-device", "device credential recorded in the pin registry")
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
	sessionURL, nonce, err := c.veraison.openSession()
	if err != nil {
		log.Printf("opening verifier session: %v", err)
		writeErr(w, http.StatusBadGateway, nil, "opening verifier session failed")
		return
	}
	id, err := randomID()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, nil, err.Error())
		return
	}
	if err := c.attests.put(id, &pendingAttest{sessionURL: sessionURL, bindFP: admission.CertSHA256(leaf)}, c.attestTTL); err != nil {
		writeErr(w, http.StatusServiceUnavailable, nil, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, wire.ChallengeResponse{AttestID: id, NonceB64: nonce})
}

// handleAttestEvidence: bind the bundle to the channel, relay it to Veraison.
func (c *collector) handleAttestEvidence(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate) {
	pa, ok, live := c.attests.take(r.URL.Query().Get(wire.QueryAttestID))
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

	wireBytes, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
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
		log.Printf("submitting evidence for %s to the verifier: %v", b.NodeID, err)
		writeErr(w, http.StatusBadGateway, nil, "submitting to verifier failed")
		return
	}
	tier := events.TierFromEAR(ear)
	// The signed EAR rides on the event verbatim so the exporter can hand it to a
	// consumer that verifies Veraison's signature itself; Tier is a convenience.
	c.record(events.Event{
		NodeID: b.NodeID, Phase: events.PhaseAttest, Action: events.ActionAttestEvidence,
		Result: events.ResultOK, Tier: tier, Detail: tier, EAR: events.JWTFromEAR(ear),
	})
	// Platform comes from the pin, if the device is still enrolled.
	var platform string
	if entry, ok := c.reg.ByNodeID(b.NodeID); ok {
		platform = entry.Platform
	}
	rec := c.endorsements.put(b.NodeID, tier, platform, time.Now(), ear)
	writeJSON(w, http.StatusOK, wire.EvidenceResponse{EAR: rec.EAR, Tier: tier})
}

// handleAttestRenew: re-sign a per-device cert from a fresh CSR, reusing the EK
// binding from the pin. No credential activation -- the live mTLS channel already
// proved the device holds the current credential.
func (c *collector) handleAttestRenew(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate) {
	nodeID, _ := admission.NodeIDFromCert(leaf) // attestOnly verified it
	entry, ok := c.reg.ByNodeID(nodeID)
	if !ok {
		writeErr(w, http.StatusForbidden, nil, "device is not enrolled")
		return
	}

	var req wire.RenewRequest
	if err := readJSON(w, r, &req); err != nil {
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
		writeDetectionErr(w, statusFor(err, http.StatusInternalServerError), err)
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
// detection kind to the phase and action it occurred in. host marks a detection
// on an fsattest host route.
func (c *collector) recordDetection(d admission.Detection, host bool) {
	phase, action := events.PhaseAttest, events.ActionAttestEvidence
	if host {
		action = events.ActionSPDMEvidence
	}
	switch d.Kind {
	case admission.DetectBootstrapCertInvalid, admission.DetectEKChainInvalid, admission.DetectEKNotEndorsed,
		admission.DetectBootstrapEKMismatch, admission.DetectBootstrapReused, admission.DetectBootstrapUnbound,
		admission.DetectAKNotBound:
		phase, action = events.PhaseEnroll, events.ActionEnrollEK
		if host {
			action = events.ActionEnrollHost
		}
	case admission.DetectCredentialActivationFailed, admission.DetectNodeIDClaimMismatch:
		phase, action = events.PhaseEnroll, events.ActionEnrollActivate
	case admission.DetectSPDMNodeMismatch, admission.DetectSPDMNonceMismatch:
		action = events.ActionSPDMEvidence
	}
	c.record(events.Event{
		NodeID: d.NodeID, Phase: phase, Action: action,
		Result: events.ResultRejected, Detail: string(d.Kind),
	})
}

// pin records a device's credential, serializing registry writes. A pin never
// changes kind: a host cannot take over a TPM device's node id, nor the
// reverse; that is a host-kind-mismatch detection.
func (c *collector) pin(e admission.Entry) error {
	c.regMu.Lock()
	defer c.regMu.Unlock()
	if old, ok := c.reg.ByNodeID(e.NodeID); ok && old.Kind != e.Kind {
		return c.verifier.Reject(admission.DetectHostKindMismatch, e.NodeID,
			"node is pinned as kind %s; refusing to re-pin it as kind %s", kindName(old.Kind), kindName(e.Kind))
	}
	if err := c.reg.Upsert(e); err != nil {
		return fmt.Errorf("recording pin: %w", err)
	}
	if err := c.reg.Save(c.regPath); err != nil {
		return fmt.Errorf("saving pin registry: %w", err)
	}
	return nil
}

// --- small helpers ---

// maxPending caps each table of open challenges, so a client that opens
// sessions and never finishes them cannot grow memory without bound.
const maxPending = 10000

// ttlMap holds single-use challenges by id until taken or expired. The zero
// value is ready to use.
type ttlMap[T any] struct {
	mu sync.Mutex
	m  map[string]ttlEntry[T]
}

type ttlEntry[T any] struct {
	v       T
	expires time.Time
}

// put stores v under id for ttl, first dropping expired entries. A full table
// is an error.
func (t *ttlMap[T]) put(id string, v T, ttl time.Duration) error {
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = map[string]ttlEntry[T]{}
	}
	for k, e := range t.m {
		if now.After(e.expires) {
			delete(t.m, k)
		}
	}
	if len(t.m) >= maxPending {
		return errors.New("too many open challenges; retry later")
	}
	t.m[id] = ttlEntry[T]{v: v, expires: now.Add(ttl)}
	return nil
}

// take removes the entry for id and returns it. ok is false if there is none;
// live is false if it had expired.
func (t *ttlMap[T]) take(id string) (v T, ok, live bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.m[id]
	if !ok {
		return v, false, false
	}
	delete(t.m, id)
	return e.v, true, time.Now().Before(e.expires)
}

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

// short abbreviates a fingerprint for a log line.
func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// readJSON decodes a request body of at most maxBody bytes into v.
func readJSON(w http.ResponseWriter, r *http.Request, v any) error {
	return decodeJSON(http.MaxBytesReader(w, r.Body, maxBody), v)
}

// decodeJSON decodes exactly one JSON value into v: unknown fields and
// anything after the value are errors.
func decodeJSON(rd io.Reader, v any) error {
	dec := json.NewDecoder(rd)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("decoding request body: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("decoding request body: trailing data after the JSON value")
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

// statusFor is 403 for a Detection and plain otherwise.
func statusFor(err error, plain int) int {
	var d admission.Detection
	if errors.As(err, &d) {
		return http.StatusForbidden
	}
	return plain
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
