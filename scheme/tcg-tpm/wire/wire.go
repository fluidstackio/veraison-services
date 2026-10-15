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
)

// QueryAttestID is the query parameter naming the challenge an evidence POST
// answers.
const QueryAttestID = "attest_id"

// EnrollEKRequest is the body of POST /v1/enroll/ek.
type EnrollEKRequest struct {
	// EKCertPEM is the device's EK certificate (chains to the ST TPM CA).
	EKCertPEM string `json:"ek_cert_pem"`
	// AKPubPEM is the device's attestation public key, PEM SPKI.
	AKPubPEM string `json:"ak_pub_pem"`
	// AKNameB64 is the AK's raw TPM name (alg||digest), standard base64.
	AKNameB64 string `json:"ak_name_b64"`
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
}

// RenewRequest is the body of POST /v1/attest/renew.
type RenewRequest struct {
	// CSRPEM is a fresh device-generated CSR for the replacement credential.
	CSRPEM string `json:"csr_pem"`
}

// CertResponse returns a newly signed per-device client certificate (shared by the
// activate and renew endpoints).
type CertResponse struct {
	ClientCertPEM string `json:"client_cert_pem"`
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
