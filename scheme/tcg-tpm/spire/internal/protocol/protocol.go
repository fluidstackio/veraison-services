// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package protocol is the message set of the veraison SPIRE node attestor:
// what the agent and server plugins exchange over one SPIRE attestation
// stream, and the proof that the agent holds its per-node key. See
// docs/node-bundle-and-spire.md §3.
package protocol

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// PluginName is the name both plugins are configured under; it is the
// agent-ID path segment and the selector type.
const PluginName = "veraison"

// Payload is the agent's first message.
type Payload struct {
	// CertChainPEM is the enrolled per-node certificate, leaf first, with any
	// intermediates after it.
	CertChainPEM string `json:"cert_chain_pem"`
}

// Challenge is the server's challenge, relayed from the collector.
type Challenge struct {
	AttestID string `json:"attest_id"`
	NonceB64 string `json:"nonce_b64"`
}

// Response is the agent's answer to a Challenge.
type Response struct {
	// EvidenceB64 is the TCG-TPM CBOR evidence bundle: a quote over the
	// challenge nonce, standard base64.
	EvidenceB64 string `json:"evidence_b64"`
	// SignatureB64 is the per-node key's signature over
	// wire.SPIRESignedMessage(attest_id, nonce), standard base64.
	SignatureB64 string `json:"signature_b64"`
	// AKPubPEM is the AK the quote is signed with, PEM SPKI.
	AKPubPEM string `json:"ak_pub_pem"`
}

// MaxMessage caps every message either side decodes.
const MaxMessage = 1 << 20

// Decode decodes exactly one JSON value of at most MaxMessage bytes into v;
// unknown fields and trailing data are errors.
func Decode(data []byte, v any) error {
	if len(data) > MaxMessage {
		return fmt.Errorf("message is %d bytes, over the %d limit", len(data), MaxMessage)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after the JSON value")
	}
	return nil
}

// Encode marshals a message.
func Encode(v any) ([]byte, error) { return json.Marshal(v) }

// Sign signs wire.SPIRESignedMessage(attestID, nonce) with key: ECDSA over its
// SHA-256 (ASN.1), RSA-PSS over its SHA-256, or Ed25519 over the message.
func Sign(key crypto.Signer, attestID string, nonce []byte) ([]byte, error) {
	msg := wire.SPIRESignedMessage(attestID, nonce)
	switch key.Public().(type) {
	case *ecdsa.PublicKey:
		d := sha256.Sum256(msg)
		return key.Sign(rand.Reader, d[:], crypto.SHA256)
	case *rsa.PublicKey:
		d := sha256.Sum256(msg)
		return key.Sign(rand.Reader, d[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	case ed25519.PublicKey:
		return key.Sign(rand.Reader, msg, crypto.Hash(0))
	}
	return nil, fmt.Errorf("unsupported key type %T", key.Public())
}

// Verify checks a Sign signature under pub.
func Verify(pub crypto.PublicKey, attestID string, nonce, sig []byte) error {
	msg := wire.SPIRESignedMessage(attestID, nonce)
	d := sha256.Sum256(msg)
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if ecdsa.VerifyASN1(k, d[:], sig) {
			return nil
		}
	case *rsa.PublicKey:
		if rsa.VerifyPSS(k, crypto.SHA256, d[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil {
			return nil
		}
	case ed25519.PublicKey:
		if ed25519.Verify(k, msg, sig) {
			return nil
		}
	default:
		return fmt.Errorf("unsupported key type %T", pub)
	}
	return errors.New("signature does not verify under the certificate's key")
}
