// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package wire is the control-message schema for the TCG-TPM connect-back
// protocol, shared by the device-side attestor and the collector.
//
// It is a leaf: only the standard library, so the attestor that runs on the
// Opengear CM8100 imports the exact request/response shapes the collector serves
// without dragging in the server stack. The evidence bundle itself is CBOR and
// lives in the bundle package; everything here is the JSON/PEM control plane.
//
// See docs/connect-back-protocol.md for the flow these messages implement.
package wire

import (
	"encoding/json"
	"time"
)

// Endpoint paths (one HTTPS server; routes authorized per client-cert CA tier).
const (
	// PathEnrollEK begins enrollment: the device offers its EK cert and AK.
	PathEnrollEK = "/v1/enroll/ek"
	// PathEnrollActivate completes enrollment: the device returns the recovered
	// credential-activation secret and a CSR, and receives its client cert.
	PathEnrollActivate = "/v1/enroll/activate"
	// PathAttestChallenge opens a verifier session and returns a fresh nonce.
	PathAttestChallenge = "/v1/attest/challenge"
	// PathAttestEvidence submits the CBOR evidence bundle for a challenge.
	PathAttestEvidence = "/v1/attest/evidence"
	// PathAttestRenew re-signs a per-device cert from a new CSR, no EK needed.
	PathAttestRenew = "/v1/attest/renew"
	// PathAttestBinary serves the attestor build for the device's architecture
	// (query QueryArch) over the per-device credential. GET.
	PathAttestBinary = "/v1/attest/binary"
	// PathEnrollLog uploads the device's signed enrollment transcript once
	// enrollment completes. "For now" the collector is the upload target; the
	// device may be pointed at any location instead.
	PathEnrollLog = "/v1/enroll/log"
)

// fsattest connect-back paths (docs/fsattest-callback.md): an SPDM host enrolls
// with a host bootstrap credential and then attests over its per-host one.
const (
	// PathEnrollHost signs a host CSR into a per-host cert; host bootstrap tier.
	PathEnrollHost = "/v1/enroll/host"
	// PathSPDMRenew re-signs a per-host cert from a new CSR.
	PathSPDMRenew = "/v1/spdm/renew"
	// PathSPDMChallenge opens a verifier session for one SPDM target. GET.
	PathSPDMChallenge = "/v1/spdm/challenge"
	// PathSPDMEvidence submits an fsattest CBOR bundle for a challenge
	// (query QueryAttestID).
	PathSPDMEvidence = "/v1/spdm/evidence"
)

// SPDMEvidenceMediaType is the Content-Type of an fsattest evidence bundle, on
// PathSPDMEvidence and on the relay to Veraison.
const SPDMEvidenceMediaType = "application/vnd.fluidstack.spdm-evidence+cbor"

// QueryAttestID is the query parameter naming the challenge an evidence POST
// answers.
const QueryAttestID = "attest_id"

// Baseline (TOFU golden-measurement ingestion) paths, served by fs-tpm-baseline.
// A device the collector already enrolled connects back here once to record its
// own measurements as the golden reference for its firmware class; see
// cmd/fs-tpm-baseline.
const (
	// PathBaselineChallenge issues a fresh nonce for the baseline quote.
	PathBaselineChallenge = "/v1/baseline/challenge"
	// PathBaselineMeasurements submits the signed quote whose PCRs become golden.
	PathBaselineMeasurements = "/v1/baseline/measurements"
)

// QueryBaselineID names the single-use baseline session the measurements belong to.
const QueryBaselineID = "baseline_id"

// EnrollEKRequest is the body of POST /v1/enroll/ek.
type EnrollEKRequest struct {
	// EKCertPEM is the device's EK certificate (chains to the ST TPM CA).
	EKCertPEM string `json:"ek_cert_pem"`
	// AKPubPEM is the device's attestation public key, PEM SPKI.
	AKPubPEM string `json:"ak_pub_pem"`
	// AKNameB64 is the AK's raw TPM name (alg||digest), standard base64.
	AKNameB64 string `json:"ak_name_b64"`
	// AKPublicB64 is the AK's TPM public area (TPM2B_PUBLIC or TPMT_PUBLIC),
	// standard base64. The collector checks that AKNameB64 is its name, that it
	// is a restricted TPM-resident signing key and that it holds AKPubPEM, which
	// is what ties the offered AK to the one credential activation proves.
	AKPublicB64 string `json:"ak_public_b64,omitempty"`
	// Platform is the device-reported platform / firmware class
	// (e.g. opengear-cm8100/25.11.2). Optional; informational, pinned at enrollment.
	Platform string `json:"platform,omitempty"`
}

// EnrollEKResponse is the 200 body of POST /v1/enroll/ek: the credential-
// activation challenge for the device to run tpm2_activatecredential against.
type EnrollEKResponse struct {
	EnrollID      string `json:"enroll_id"`
	CredBlobB64   string `json:"cred_blob_b64"`
	SecretBlobB64 string `json:"secret_blob_b64"`
}

// EnrollActivateRequest is the body of POST /v1/enroll/activate.
type EnrollActivateRequest struct {
	EnrollID string `json:"enroll_id"`
	// RecoveredSecretB64 is the secret the device recovered via
	// tpm2_activatecredential, standard base64. It proves the AK is on the EK.
	RecoveredSecretB64 string `json:"recovered_secret_b64"`
	// CSRPEM is the device-generated CSR; the collector signs it and sets the SANs.
	CSRPEM string `json:"csr_pem"`
	// Attestor describes the binary the device is running, so the collector
	// can say whether the build it ships for this architecture differs.
	Attestor *AttestorInfo `json:"attestor,omitempty"`
}

// AttestorInfo is what a device reports about its own attestor binary.
type AttestorInfo struct {
	Version string `json:"version"`
	Arch    string `json:"arch"`             // runtime.GOARCH
	SHA256  string `json:"sha256,omitempty"` // of the running executable
}

// AttestorOffer rides in CertResponse: the attestor build the collector holds
// for the device's architecture, and whether the device needs it. Required is
// true when the device's reported binary differs (by sha-256) from the
// collector's, or when the device reported none. The device fetches it from
// PathAttestBinary with the credential it was just issued.
type AttestorOffer struct {
	Version  string `json:"version"`
	Arch     string `json:"arch"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
	Required bool   `json:"required"`
	Path     string `json:"path"` // PathAttestBinary + "?arch=..."
}

// EnrollLogUpload is the body of POST /v1/enroll/log: the device's signed
// enrollment transcript (an enrolllog.Sealed, verbatim). The collector verifies the
// signature against the issued client cert the device embeds and stores it.
type EnrollLogUpload struct {
	// SealedJSON is the marshalled enrolllog.Sealed object.
	SealedJSON json.RawMessage `json:"sealed"`
}

// EnrollLogResponse acknowledges a stored enrollment log.
type EnrollLogResponse struct {
	Stored bool   `json:"stored"`
	Hash   string `json:"hash,omitempty"`
}

// RenewRequest is the body of POST /v1/attest/renew.
type RenewRequest struct {
	// CSRPEM is a fresh device-generated CSR for the replacement credential.
	CSRPEM string `json:"csr_pem"`
	// Attestor, as on activate, lets a renewal carry a binary update offer.
	Attestor *AttestorInfo `json:"attestor,omitempty"`
}

// CertResponse returns a newly signed per-device client certificate (shared by the
// activate and renew endpoints).
type CertResponse struct {
	ClientCertPEM string `json:"client_cert_pem"`
	// Attestor is set when the collector ships an attestor build for the
	// device's architecture; see AttestorOffer.Required.
	Attestor *AttestorOffer `json:"attestor,omitempty"`
}

// ChallengeResponse is the body of GET /v1/attest/challenge.
type ChallengeResponse struct {
	AttestID string `json:"attest_id"`
	// NonceB64 is the verifier's session nonce, carried verbatim to the attestor.
	NonceB64 string `json:"nonce_b64"`
}

// EvidenceResponse is the 200 body of POST /v1/attest/evidence: the verifier's
// attestation result.
type EvidenceResponse struct {
	// EAR is the EAT attestation result the verifier returned, verbatim.
	EAR json.RawMessage `json:"ear"`
	// Tier is an optional coarse verdict derived from the EAR, if the collector
	// computes one.
	Tier string `json:"tier,omitempty"`
}

// EnrollHostRequest is the body of POST /v1/enroll/host.
type EnrollHostRequest struct {
	// CSRPEM is the host-generated CSR; the collector signs it and sets the SANs.
	CSRPEM string `json:"csr_pem"`
	// Agent names the client build, e.g. fsattest/<version>. Logged only.
	Agent string `json:"agent,omitempty"`
}

// SPDMRenewRequest is the body of POST /v1/spdm/renew.
type SPDMRenewRequest struct {
	// CSRPEM is a fresh host-generated CSR for the replacement credential.
	CSRPEM string `json:"csr_pem"`
}

// HostCertResponse is the 200 body of POST /v1/enroll/host and /v1/spdm/renew.
type HostCertResponse struct {
	ClientCertPEM string `json:"client_cert_pem"`
}

// SPDMChallengeResponse is the body of GET /v1/spdm/challenge.
type SPDMChallengeResponse struct {
	AttestID string `json:"attest_id"`
	// NonceB64 is the verifier's 32-byte session nonce, standard base64.
	NonceB64 string `json:"nonce_b64"`
	// ExpiresAt is when AttestID stops being accepted.
	ExpiresAt time.Time `json:"expires_at"`
}

// SPDMEvidenceResponse is the 200 body of POST /v1/spdm/evidence.
type SPDMEvidenceResponse struct {
	// EAR is the attestation result the verifier returned, verbatim.
	EAR json.RawMessage `json:"ear"`
	// Tier is affirming, warning, contraindicated or none.
	Tier string `json:"tier"`
	// TargetID is the bundle's target_id, echoed.
	TargetID string `json:"target_id"`
}

// Detection mirrors admission.Detection on the wire, kept here so the device can
// decode a rejection without importing the server-side admission package. The JSON
// tags match, so the collector can marshal an admission.Detection straight into
// this shape.
type Detection struct {
	Kind   string    `json:"kind"`
	NodeID string    `json:"node_id,omitempty"`
	Detail string    `json:"detail"`
	At     time.Time `json:"at,omitempty"`
}

// ErrorResponse is the body of any non-2xx response: a security Detection where one
// applies, and/or a plain error message.
type ErrorResponse struct {
	Detection *Detection `json:"detection,omitempty"`
	Error     string     `json:"error,omitempty"`
}

// BaselineChallengeResponse is the body of GET /v1/baseline/challenge: a fresh
// nonce the device quotes over so the baseline server can prove the measurements
// are a live TPM signature, not a replay.
type BaselineChallengeResponse struct {
	BaselineID string `json:"baseline_id"`
	NonceB64   string `json:"nonce_b64"`
}

// BaselineMeasurementsRequest is the body of POST /v1/baseline/measurements: the
// signed quote bundle whose PCRs are to be recorded as golden, plus the AK public
// key the quote is verified against (cross-checked to the AK pinned at enrollment).
type BaselineMeasurementsRequest struct {
	// BundleB64 is the CBOR evidence bundle (bundle.Bundle), standard base64.
	BundleB64 string `json:"bundle_b64"`
	// AKPubPEM is the device's attestation public key, PEM SPKI.
	AKPubPEM string `json:"ak_pub_pem"`
}

// BaselineResponse is the 200 body of POST /v1/baseline/measurements: what was
// recorded as the firmware class's golden PCRs.
type BaselineResponse struct {
	Class       string `json:"class"`
	PCRs        []int  `json:"pcrs"`
	Provisioned bool   `json:"provisioned"`
}

// AttestorVersion is the version string the attestor stamps into its evidence
// and reports at enrolment. It lives here, not in the attestor, so the
// collector built from the same tree knows the version of the binaries it
// ships (deploy/Dockerfile.collector builds both).
const AttestorVersion = "fs-tpm-attestor/0.2.0"

// QueryArch is the query parameter selecting the attestor build on PathAttestBinary.
const QueryArch = "arch"

// SPIRE node attestation paths, on the collector's services listener
// (docs/node-bundle-and-spire.md §3). The SPIRE server's veraison plugin calls
// them with a services client certificate on behalf of an agent.
const (
	// PathSPIREChallenge opens a verifier session for one enrolled node,
	// refused unless the named certificate is the one pinned for the node.
	PathSPIREChallenge = "/v1/spire/challenge"
	// PathSPIREEvidence submits the node's evidence for a challenge (query
	// QueryAttestID).
	PathSPIREEvidence = "/v1/spire/evidence"
)

// SPIREChallengeRequest is the body of POST /v1/spire/challenge.
type SPIREChallengeRequest struct {
	// NodeID is the node-id SAN of the agent's per-node certificate.
	NodeID string `json:"node_id"`
	// CertSHA256 is the hex sha-256 of that certificate's DER; it must be the
	// certificate pinned for NodeID.
	CertSHA256 string `json:"cert_sha256"`
}

// SPIREChallengeResponse is the 200 body of POST /v1/spire/challenge.
type SPIREChallengeResponse struct {
	// AttestID names the challenge: single use, bound to the node and
	// certificate it was issued for and to the services client that asked.
	AttestID string `json:"attest_id"`
	// NonceB64 is the verifier's session nonce, standard base64. The node
	// quotes over it as ExtraData.
	NonceB64 string `json:"nonce_b64"`
	// ExpiresAt is when AttestID stops being accepted.
	ExpiresAt time.Time `json:"expires_at"`
}

// SPIREEvidenceRequest is the body of POST /v1/spire/evidence.
type SPIREEvidenceRequest struct {
	// EvidenceB64 is the TCG-TPM CBOR evidence bundle, standard base64.
	EvidenceB64 string `json:"evidence_b64"`
	// AKPubPEM is the node's attestation public key, PEM SPKI. Its sha-256
	// must be the AK fingerprint pinned for the node at enrollment, and the
	// quote must verify under it.
	AKPubPEM string `json:"ak_pub_pem"`
}

// SPIREEvidenceResponse is the 200 body of POST /v1/spire/evidence.
type SPIREEvidenceResponse struct {
	// Tier is affirming, warning, contraindicated or none.
	Tier string `json:"tier"`
	// EAR is the attestation result the verifier returned, verbatim.
	EAR json.RawMessage `json:"ear"`
	// NodeID is the node the evidence was appraised for.
	NodeID string `json:"node_id"`
	// EKSHA256 is the EK fingerprint pinned for the node.
	EKSHA256 string `json:"ek_sha256"`
	// Platform is the platform class pinned for the node; may be empty.
	Platform string `json:"platform,omitempty"`
}

// SPIRESignatureContext prefixes the message the agent signs with its per-node
// key, so the signature cannot be taken for one in any other protocol.
const SPIRESignatureContext = "fluidstack-spire-v1"

// SPIRESignedMessage is the message the SPIRE agent signs with its per-node
// key to prove it holds the key of the certificate it presented:
// SPIRESignatureContext || 0x00 || attestID || 0x00 || nonce.
func SPIRESignedMessage(attestID string, nonce []byte) []byte {
	m := make([]byte, 0, len(SPIRESignatureContext)+len(attestID)+len(nonce)+2)
	m = append(m, SPIRESignatureContext...)
	m = append(m, 0)
	m = append(m, attestID...)
	m = append(m, 0)
	return append(m, nonce...)
}
