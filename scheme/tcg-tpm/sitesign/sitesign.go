// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package sitesign signs a site-export record the way the site export contract
// (bare-metal-dashboard/docs/site-export-contract.md) wants: Ed25519 over the
// exact body bytes that go on the wire, nothing canonicalised, nothing hashed
// first. The producer serialises once, signs those bytes, sends those bytes;
// the site stores them verbatim and central verifies the same bytes against
// the public key it has pinned for the key id.
//
// Keys are the contract's: a PKCS#8 PEM Ed25519 private key (path in
// $SITE_COLLECTOR_KEY, mode 600) with its key id either given explicitly or
// read from the "<path>.kid" sidecar; the public half travels as base64 of the
// raw 32 bytes.
package sitesign

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
)

const (
	// HeaderKeyID and HeaderSignature are the ingest request headers.
	HeaderKeyID     = "X-Site-Key-Id"
	HeaderSignature = "X-Site-Signature"
	// Alg is the only algorithm in contract v1.
	Alg = "ed25519"
	// EnvKeyPath names the private key file when no flag does.
	EnvKeyPath = "SITE_COLLECTOR_KEY"
)

// Signer holds a loaded collector key and its id.
type Signer struct {
	KeyID string
	priv  ed25519.PrivateKey
}

// Load reads the PKCS#8 PEM Ed25519 private key at keyPath. kid is used as the
// key id when non-empty; otherwise the "<keyPath>.kid" sidecar is read (first
// line, trimmed). Any other key type, a file with more than one PEM block, or a
// missing kid is an error: a wrong key must fail here, not as a 403 at the site.
func Load(keyPath, kid string) (*Signer, error) {
	if keyPath == "" {
		return nil, fmt.Errorf("no site collector key: give --site-key or set $%s", EnvKeyPath)
	}
	data, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("site key: %w", err)
	}
	priv, err := ParsePrivateKeyPEM(data)
	if err != nil {
		return nil, fmt.Errorf("site key %s: %w", keyPath, err)
	}
	if kid == "" {
		b, err := os.ReadFile(keyPath + ".kid")
		if err != nil {
			return nil, fmt.Errorf("site key id: give --site-kid or write %s.kid: %w", keyPath, err)
		}
		kid = strings.TrimSpace(strings.SplitN(string(b), "\n", 2)[0])
	}
	if kid == "" {
		return nil, fmt.Errorf("site key id is empty")
	}
	return &Signer{KeyID: kid, priv: priv}, nil
}

// ParsePrivateKeyPEM decodes one PKCS#8 PEM block holding an Ed25519 key.
func ParsePrivateKeyPEM(data []byte) (ed25519.PrivateKey, error) {
	blk, rest := pem.Decode(data)
	if blk == nil {
		return nil, fmt.Errorf("not PEM")
	}
	if len(strings.TrimSpace(string(rest))) != 0 {
		return nil, fmt.Errorf("more than one PEM block; want exactly the private key")
	}
	if blk.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("PEM block is %q, want PKCS#8 \"PRIVATE KEY\"", blk.Type)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing PKCS#8: %w", err)
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key is %T, want Ed25519", k)
	}
	return priv, nil
}

// Sign returns the base64 (standard, padded) Ed25519 signature over body, the
// exact bytes the caller will send.
func (s *Signer) Sign(body []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(s.priv, body))
}

// PublicKeyBase64 is the public half as it appears in a manifest or central's
// site_keys table: base64 of the raw 32 bytes.
func (s *Signer) PublicKeyBase64() string {
	return base64.StdEncoding.EncodeToString(s.priv.Public().(ed25519.PublicKey))
}

// Verify is what the site service and central do: decode the base64 signature
// and check it against the public key over the body bytes as received. pubB64
// is the raw-32-byte form from the manifest.
func Verify(pubB64 string, body []byte, sigB64 string) error {
	pub, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		return fmt.Errorf("public key: %w", err)
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("public key is %d bytes, want %d", len(pub), ed25519.PublicKeySize)
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return fmt.Errorf("signature: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("signature is %d bytes, want %d", len(sig), ed25519.SignatureSize)
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), body, sig) {
		return fmt.Errorf("signature does not verify")
	}
	return nil
}
