// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package admission

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"strings"
	"time"
)

// oidSubjectAltName is the X.509 subjectAltName extension OID (RFC 5280 4.2.1.6).
var oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}

// AllowTPMEKCriticalExtensions clears the critical subjectAltName from a TPM EK
// certificate's unhandled-extension set so x509.Verify can chain it. The TCG EK
// Credential Profile mandates a *critical* SAN whose sole entry is a directoryName
// of TPM device attributes (tcg-tpm-manufacturer/model/version, 2.23.133.2.x) --
// a GeneralName type Go's x509 does not parse, so it lands in
// UnhandledCriticalExtensions and verification fails with "unhandled critical
// extension". Dropping just this OID lets the (fully checked) signature chain
// verify while still rejecting any other unexpected critical extension.
func AllowTPMEKCriticalExtensions(cert *x509.Certificate) {
	kept := cert.UnhandledCriticalExtensions[:0]
	for _, oid := range cert.UnhandledCriticalExtensions {
		if oid.Equal(oidSubjectAltName) {
			continue
		}
		kept = append(kept, oid)
	}
	cert.UnhandledCriticalExtensions = kept
}

// DetectionKind classifies a channel-control failure. Each value is a thing the
// public side treats as a security event, not a routine error.
type DetectionKind string

const (
	// DetectMalformedClientCert: the client cert lacks the node-id / EK SANs the
	// binding requires, so it cannot be a device credential this system minted.
	DetectMalformedClientCert DetectionKind = "malformed-client-cert"
	// DetectUnpinnedClient: the client presents a cert for a node id that was
	// never enrolled. A cert that chains to the CA but has no pin is still rogue.
	DetectUnpinnedClient DetectionKind = "unpinned-client"
	// DetectCredentialMismatch: the cert chains and names an enrolled device, but
	// is not the exact credential pinned for it (re-issued, copied, or swapped).
	DetectCredentialMismatch DetectionKind = "credential-mismatch"
	// DetectEKMismatch: the cert's bound EK is not the EK enrolled for this
	// device. This is the headline detection -- a client credential presented for
	// a TPM that is not the one it claims.
	DetectEKMismatch DetectionKind = "ek-mismatch"
	// DetectChannelIdentityMismatch: the evidence submitted over the channel is
	// for a different device than the channel's client certificate authenticates.
	DetectChannelIdentityMismatch DetectionKind = "channel-identity-mismatch"

	// Enrollment-phase detections. These occur before a device is pinned, so they
	// are reported by the collector's enrollment endpoints via Reject.

	// DetectBootstrapCertInvalid: the enrollment channel's client cert does not
	// chain to a bootstrap/IDevID CA accepted on the enroll routes.
	DetectBootstrapCertInvalid DetectionKind = "bootstrap-cert-invalid"
	// DetectEKChainInvalid: the offered EK certificate does not chain to the ST
	// TPM CA, so the TPM is not provably genuine.
	DetectEKChainInvalid DetectionKind = "ek-chain-invalid"
	// DetectEKNotEndorsed: the EK is genuine but is not in the expected inventory
	// (the ODM endorsement / foundry ownership record) for this device.
	DetectEKNotEndorsed DetectionKind = "ek-not-endorsed"
	// DetectCredentialActivationFailed: the device did not recover the challenge
	// secret, so the AK is not resident on the offered EK.
	DetectCredentialActivationFailed DetectionKind = "credential-activation-failed"
	// DetectNodeIDClaimMismatch: the node-id asserted by the bootstrap credential
	// does not match the node the EK is being bound to.
	DetectNodeIDClaimMismatch DetectionKind = "node-id-claim-mismatch"
	// DetectAKNotBound: the AK the device offered is not the object its AK name
	// names, or is not a restricted TPM-resident signing key, so credential
	// activation would not prove the offered key lives on the TPM.
	DetectAKNotBound DetectionKind = "ak-not-bound"
	// DetectBootstrapEKMismatch: the bootstrap credential is bound to one TPM's
	// EK and the device offered a different one -- the credential was moved to
	// another box, or the box is not the one it was issued for.
	DetectBootstrapEKMismatch DetectionKind = "bootstrap-ek-mismatch"
	// DetectBootstrapReused: a single-use bootstrap credential that already
	// enrolled a device (or was revoked) is being presented again.
	DetectBootstrapReused DetectionKind = "bootstrap-credential-reused"
	// DetectBootstrapUnbound: the collector requires EK-bound bootstrap
	// credentials and this one carries no EK binding.
	DetectBootstrapUnbound DetectionKind = "bootstrap-unbound"

	// SPDM host (fsattest) detections; see docs/fsattest-callback.md.

	// DetectHostKindMismatch: a host credential was presented on a TPM route, a
	// TPM credential on a host route, or a pin's kind differs from its
	// credential's.
	DetectHostKindMismatch DetectionKind = "host-kind-mismatch"
	// DetectSPDMNodeMismatch: an SPDM evidence bundle names a node other than
	// the one its channel authenticates.
	DetectSPDMNodeMismatch DetectionKind = "spdm-node-mismatch"
	// DetectSPDMNonceMismatch: an SPDM evidence bundle carries a nonce other
	// than the one its verifier session issued.
	DetectSPDMNonceMismatch DetectionKind = "spdm-nonce-mismatch"

	// SPIRE node attestation detections; see docs/node-bundle-and-spire.md.

	// DetectSPIRENodeMismatch: evidence relayed for a SPIRE challenge names a
	// node other than the one the challenge was issued for.
	DetectSPIRENodeMismatch DetectionKind = "spire-node-mismatch"
	// DetectSPIRENonceMismatch: the quote relayed for a SPIRE challenge is not
	// over the challenge's session nonce.
	DetectSPIRENonceMismatch DetectionKind = "spire-nonce-mismatch"
	// DetectSPIREAKMismatch: the AK offered for a SPIRE challenge is not the AK
	// pinned for the node at enrollment (the one credential activation bound to
	// its EK), or the quote does not verify under it.
	DetectSPIREAKMismatch DetectionKind = "spire-ak-mismatch"
)

// Detection is a reported channel-control event.
type Detection struct {
	Kind   DetectionKind `json:"kind"`
	NodeID string        `json:"node_id,omitempty"`
	Detail string        `json:"detail"`
	At     time.Time     `json:"at"`
}

func (d Detection) Error() string {
	if d.NodeID != "" {
		return fmt.Sprintf("%s (node %s): %s", d.Kind, d.NodeID, d.Detail)
	}
	return fmt.Sprintf("%s: %s", d.Kind, d.Detail)
}

// Verifier applies the public-side pin and EK-binding checks and reports any
// failure as a Detection before rejecting the connection.
type Verifier struct {
	reg      *Registry
	onDetect func(Detection)
	now      func() time.Time
}

// NewVerifier wires a registry to a detection sink. onDetect is called for every
// detection (log it, page on it, feed your SIEM); it may be nil.
func NewVerifier(reg *Registry, onDetect func(Detection)) *Verifier {
	return &Verifier{reg: reg, onDetect: onDetect, now: time.Now}
}

func (v *Verifier) fire(kind DetectionKind, nodeID, format string, args ...any) error {
	d := Detection{Kind: kind, NodeID: nodeID, Detail: fmt.Sprintf(format, args...), At: v.now().UTC()}
	if v.onDetect != nil {
		v.onDetect(d)
	}
	return d
}

// Reject fires a detection and returns it as an error. It is exported for the
// enrollment endpoints: their checks (EK chain, endorsement, credential activation)
// live outside this package but share the same detection sink, so a rejected
// enrollment is reported the same way as a rejected channel.
func (v *Verifier) Reject(kind DetectionKind, nodeID, format string, args ...any) error {
	return v.fire(kind, nodeID, format, args...)
}

// VerifyClient runs the pin and EK-binding checks against a client leaf that has
// already passed standard chain verification. It returns a Detection (which is
// an error) on any mismatch, after firing it.
//
// The order matters for the quality of the report: identify the device first, so
// an EK mismatch is attributed to the right node id rather than reported as an
// anonymous failure.
//
// A host credential (kind SAN, no EK SAN) passes only against a host pin, and
// a TPM credential only against a TPM pin whose EK it carries.
func (v *Verifier) VerifyClient(leaf *x509.Certificate) error {
	nodeID, err := NodeIDFromCert(leaf)
	if err != nil {
		return v.fire(DetectMalformedClientCert, "", "%v", err)
	}
	kind, err := KindFromCert(leaf)
	if err != nil {
		return v.fire(DetectMalformedClientCert, nodeID, "%v", err)
	}
	var ekFromCert string
	if kind == "" {
		if ekFromCert, err = EKSHA256FromCert(leaf); err != nil {
			return v.fire(DetectMalformedClientCert, nodeID, "%v", err)
		}
	}

	pin, ok := v.reg.ByNodeID(nodeID)
	if !ok {
		return v.fire(DetectUnpinnedClient, nodeID,
			"client cert names a device with no enrollment pin")
	}

	if !strings.EqualFold(CertSHA256(leaf), pin.ClientCertSHA256) {
		return v.fire(DetectCredentialMismatch, nodeID,
			"presented client cert %s is not the pinned credential %s",
			CertSHA256(leaf), pin.ClientCertSHA256)
	}

	if pin.Kind != kind {
		return v.fire(DetectHostKindMismatch, nodeID,
			"client cert is of kind %q but the device is pinned as kind %q", kind, pin.Kind)
	}
	if kind == KindSPDMHost {
		return nil
	}

	if !IsSHA256Hex(pin.EKSHA256) || !strings.EqualFold(ekFromCert, pin.EKSHA256) {
		return v.fire(DetectEKMismatch, nodeID,
			"client cert is bound to EK %s but device is enrolled with EK %s",
			ekFromCert, pin.EKSHA256)
	}

	return nil
}

// VerifyConnection is for tls.Config.VerifyConnection: it runs VerifyClient on
// the verified peer leaf. Standard verification (chain, validity, client-auth
// EKU) has already run, so a failure here is specifically a pin/EK violation.
func (v *Verifier) VerifyConnection(cs tls.ConnectionState) error {
	if len(cs.PeerCertificates) == 0 {
		return v.fire(DetectMalformedClientCert, "", "no client certificate presented")
	}
	return v.VerifyClient(cs.PeerCertificates[0])
}

// ServerTLSConfig builds an mTLS server config that requires a client cert
// chaining to clientCA and then applies the pin/EK checks. The device needs no
// trust beyond its own credential and the server's identity, exactly because
// everything else is endorsed by the TPM. TLS 1.3 only: the device and host
// clients speak nothing older, so an older handshake is not one of them.
func (v *Verifier) ServerTLSConfig(serverCert tls.Certificate, clientCA *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{serverCert},
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        clientCA,
		VerifyConnection: v.VerifyConnection,
	}
}

// ServerTLSConfigMultiCA builds an mTLS server config that requires a client cert
// chaining to any CA in clientCAs but runs no pin/EK checks -- authorization is
// deferred to per-route middleware. The enrollment endpoints need this: a device
// presents a bootstrap or IDevID credential that is not yet in the pin registry,
// so the pinning Verifier cannot gate the handshake. Attestation endpoints use
// ServerTLSConfig, which pins. TLS 1.3 only, as ServerTLSConfig.
func ServerTLSConfigMultiCA(serverCert tls.Certificate, clientCAs *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCAs,
	}
}

// ChainsTo reports whether leaf verifies as a client certificate to roots. It lets
// per-route middleware tell which CA issued a presented credential when the
// listener trusts more than one (enrollment vs bootstrap), so an enrollment-only
// route can refuse a bootstrap credential and vice versa.
func ChainsTo(leaf *x509.Certificate, roots *x509.CertPool) bool {
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return err == nil
}

// CheckEvidenceChannel confirms the evidence bundle was submitted over the
// channel authenticated for the same device. The TLS handshake proves the client
// holds a pinned credential; this proves the credential matches the evidence,
// closing the gap where a valid device replays another device's bundle.
func (v *Verifier) CheckEvidenceChannel(cs *tls.ConnectionState, bundleNodeID string) error {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		return v.fire(DetectMalformedClientCert, bundleNodeID,
			"evidence arrived over a channel with no client certificate")
	}
	channelNodeID, err := NodeIDFromCert(cs.PeerCertificates[0])
	if err != nil {
		return v.fire(DetectMalformedClientCert, bundleNodeID, "%v", err)
	}
	if channelNodeID != bundleNodeID {
		return v.fire(DetectChannelIdentityMismatch, channelNodeID,
			"evidence for node %q submitted over a channel authenticated as %q",
			bundleNodeID, channelNodeID)
	}
	return nil
}
