// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package admission is the public-side channel control for TCG-TPM attestation.
//
// The attestation evidence is endorsed end to end by the TPM; the one thing the
// TPM cannot speak for is the network channel the evidence arrives over. So the
// channel is mutual TLS, and the device's client certificate is minted at
// enrollment, bound to that specific device's TPM endorsement key (EK). The
// public side pins each device's client credential and its EK, and refuses --
// and reports -- any connection whose certificate does not match the pin or
// whose bound EK is not the one enrolled for that device.
//
// The binding travels in the client certificate as two URI SANs rather than a
// private-OID extension, so any X.509 tool can read it and nothing needs a PEN
// allocation:
//
//	urn:fluidstack:tpm:node-id:<device id>
//	urn:fluidstack:tpm:ek-sha256:<hex sha-256 of the EK SubjectPublicKeyInfo>
//
// A node with no TPM proof (an fsattest SPDM host) carries the node-id SAN and
// a kind SAN instead of the EK SAN; see docs/fsattest-callback.md:
//
//	urn:fluidstack:kind:spdm-host
package admission

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
)

const (
	// URNNodeID prefixes the device-identity SAN.
	URNNodeID = "urn:fluidstack:tpm:node-id:"
	// URNEKSHA256 prefixes the EK-binding SAN.
	URNEKSHA256 = "urn:fluidstack:tpm:ek-sha256:"
	// URNKind prefixes the credential-kind SAN.
	URNKind = "urn:fluidstack:kind:"
	// KindSPDMHost marks an fsattest host credential: node-id and kind SANs, no
	// EK SAN, accepted only on the host enrollment and /v1/spdm/* routes.
	KindSPDMHost = "spdm-host"
)

// EKSHA256 is the device-identity fingerprint used throughout: the hex SHA-256
// over the EK's DER SubjectPublicKeyInfo. The same value appears in the client
// certificate's EK SAN and in the pin registry, so a cert and an enrollment can
// be compared without parsing the key twice.
func EKSHA256(ekPub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(ekPub)
	if err != nil {
		return "", fmt.Errorf("marshalling EK public key: %w", err)
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// EKIdentity names one TPM by the two fingerprints of its EK. SPKI (EKSHA256)
// is what client certificates and pins carry. Cert is the SHA-256 over the EK
// certificate DER, which foundry records as ek_cert_hash. An inventory entry or
// a bootstrap binding may give either.
type EKIdentity struct {
	SPKI string
	Cert string
}

// NewEKIdentity computes both fingerprints of an EK certificate.
func NewEKIdentity(ekCert *x509.Certificate) (EKIdentity, error) {
	spki, err := EKSHA256(ekCert.PublicKey)
	if err != nil {
		return EKIdentity{}, err
	}
	return EKIdentity{SPKI: spki, Cert: CertSHA256(ekCert)}, nil
}

// Is reports whether fp, lowercase hex, is either fingerprint of this EK.
func (id EKIdentity) Is(fp string) bool {
	return fp != "" && (fp == id.SPKI || fp == id.Cert)
}

// CertSHA256 is the hex SHA-256 over a certificate's DER, used to pin the exact
// client credential (not merely something that chains to the CA).
func CertSHA256(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// ClientSANs builds the URI SANs that bind a client certificate to a device.
func ClientSANs(nodeID, ekSHA256 string) ([]*url.URL, error) {
	if nodeID == "" {
		return nil, fmt.Errorf("node id is empty")
	}
	if !IsSHA256Hex(ekSHA256) {
		return nil, fmt.Errorf("ek-sha256 must be 64 lowercase hex chars")
	}
	nu, err := url.Parse(URNNodeID + nodeID)
	if err != nil {
		return nil, fmt.Errorf("building node-id SAN: %w", err)
	}
	eu, err := url.Parse(URNEKSHA256 + ekSHA256)
	if err != nil {
		return nil, fmt.Errorf("building ek SAN: %w", err)
	}
	return []*url.URL{nu, eu}, nil
}

// HostSANs builds the URI SANs of an SPDM host credential: node-id and kind.
func HostSANs(nodeID string) ([]*url.URL, error) {
	if nodeID == "" {
		return nil, fmt.Errorf("node id is empty")
	}
	nu, err := url.Parse(URNNodeID + nodeID)
	if err != nil {
		return nil, fmt.Errorf("building node-id SAN: %w", err)
	}
	ku, err := url.Parse(URNKind + KindSPDMHost)
	if err != nil {
		return nil, fmt.Errorf("building kind SAN: %w", err)
	}
	return []*url.URL{nu, ku}, nil
}

// KindFromCert returns the credential kind a certificate carries: "" for a TPM
// credential (no kind SAN) or KindSPDMHost. An unknown kind, more than one kind
// SAN, or a kind SAN alongside an EK SAN is an error, so no certificate can be
// read as both a host and a TPM credential.
func KindFromCert(cert *x509.Certificate) (string, error) {
	var kinds []string
	hasEK := false
	for _, u := range cert.URIs {
		s := u.String()
		switch {
		case strings.HasPrefix(s, URNKind):
			kinds = append(kinds, strings.TrimPrefix(s, URNKind))
		case strings.HasPrefix(s, URNEKSHA256):
			hasEK = true
		}
	}
	switch {
	case len(kinds) == 0:
		return "", nil
	case len(kinds) > 1:
		return "", fmt.Errorf("certificate carries more than one kind SAN")
	case kinds[0] != KindSPDMHost:
		return "", fmt.Errorf("certificate carries unknown kind %q", kinds[0])
	case hasEK:
		return "", fmt.Errorf("certificate carries both a kind SAN and an ek-sha256 SAN")
	}
	return KindSPDMHost, nil
}

// NodeIDFromCert extracts the device identity bound into a client certificate.
func NodeIDFromCert(cert *x509.Certificate) (string, error) {
	return extractURN(cert, URNNodeID, "node-id")
}

// EKSHA256FromCert extracts the EK fingerprint bound into a client certificate.
func EKSHA256FromCert(cert *x509.Certificate) (string, error) {
	v, err := extractURN(cert, URNEKSHA256, "ek-sha256")
	if err != nil {
		return "", err
	}
	if !IsSHA256Hex(v) {
		return "", fmt.Errorf("ek-sha256 SAN is not 64 lowercase hex chars")
	}
	return v, nil
}

// IsSHA256Hex reports whether s is a SHA-256 fingerprint in the canonical form
// used throughout: 64 lowercase hex characters.
func IsSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// extractURN returns the value of the one SAN starting with prefix. Zero or
// several such SANs, or an empty value, is an error.
func extractURN(cert *x509.Certificate, prefix, what string) (string, error) {
	var found []string
	for _, u := range cert.URIs {
		if s := u.String(); strings.HasPrefix(s, prefix) {
			found = append(found, strings.TrimPrefix(s, prefix))
		}
	}
	switch {
	case len(found) == 0:
		return "", fmt.Errorf("certificate carries no %s SAN (%s...)", what, prefix)
	case len(found) > 1:
		return "", fmt.Errorf("certificate carries more than one %s SAN", what)
	case found[0] == "":
		return "", fmt.Errorf("certificate carries an empty %s SAN", what)
	}
	return found[0], nil
}
