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
	if _, err := hex.DecodeString(ekSHA256); err != nil || len(ekSHA256) != 64 {
		return nil, fmt.Errorf("ek-sha256 must be 64 hex chars")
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
	if _, err := hex.DecodeString(v); err != nil || len(v) != 64 {
		return "", fmt.Errorf("ek-sha256 SAN is not 64 hex chars")
	}
	return v, nil
}

func extractURN(cert *x509.Certificate, prefix, what string) (string, error) {
	var found string
	for _, u := range cert.URIs {
		s := u.String()
		if !strings.HasPrefix(s, prefix) {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("certificate carries more than one %s SAN", what)
		}
		found = strings.TrimPrefix(s, prefix)
	}
	if found == "" {
		return "", fmt.Errorf("certificate carries no %s SAN (%s...)", what, prefix)
	}
	return found, nil
}
