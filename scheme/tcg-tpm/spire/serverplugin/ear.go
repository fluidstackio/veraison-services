// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package serverplugin

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/veraison/ear"

	"github.com/veraison/services/scheme/tcg-tpm/events"
)

// earKey is the pinned Veraison EAR verification key and the JWS algorithm
// it signs with.
type earKey struct {
	pub crypto.PublicKey
	alg jwa.SignatureAlgorithm
}

// wellKnownEARKey is the member of Veraison's
// /.well-known/veraison/verification document that holds the EAR key.
const wellKnownEARKey = "ear-verification-key"

// loadEARKey reads ear_key: an inline JWK, or the path of a file holding a
// JWK, a copy of /.well-known/veraison/verification, or a PEM public key.
func loadEARKey(v string) (*earKey, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil, errors.New("ear_key is required")
	}
	data := []byte(v)
	if !strings.HasPrefix(v, "{") {
		b, err := os.ReadFile(v)
		if err != nil {
			return nil, fmt.Errorf("ear_key: %w", err)
		}
		data = bytes.TrimSpace(b)
	}
	pub, err := parseEARKey(data)
	if err != nil {
		return nil, fmt.Errorf("ear_key: %w", err)
	}
	return newEARKey(pub)
}

func parseEARKey(data []byte) (crypto.PublicKey, error) {
	if block, _ := pem.Decode(data); block != nil {
		if block.Type != "PUBLIC KEY" {
			return nil, fmt.Errorf("PEM block is %q, not PUBLIC KEY", block.Type)
		}
		return x509.ParsePKIXPublicKey(block.Bytes)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, errors.New("neither a JWK, a well-known document nor a PEM public key")
	}
	if k, ok := doc[wellKnownEARKey]; ok {
		data = k
	}
	key, err := jwk.ParseKey(data)
	if err != nil {
		return nil, fmt.Errorf("parsing JWK: %w", err)
	}
	if _, private := key.(jwk.ECDSAPrivateKey); private {
		return nil, errors.New("is a private key; give the public EAR key")
	}
	var raw any
	if err := jwk.Export(key, &raw); err != nil {
		return nil, fmt.Errorf("exporting JWK: %w", err)
	}
	return raw, nil
}

func newEARKey(pub crypto.PublicKey) (*earKey, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return &earKey{pub: k, alg: jwa.ES256()}, nil
		case elliptic.P384():
			return &earKey{pub: k, alg: jwa.ES384()}, nil
		case elliptic.P521():
			return &earKey{pub: k, alg: jwa.ES512()}, nil
		}
		return nil, fmt.Errorf("unsupported EC curve %s", k.Curve.Params().Name)
	case ed25519.PublicKey:
		return &earKey{pub: k, alg: jwa.EdDSA()}, nil
	}
	return nil, fmt.Errorf("unsupported EAR key type %T (EC P-256/384/521 or Ed25519)", pub)
}

// submod is one appraisal of the EAR.
type submod struct {
	name string
	tier string
}

// verdict is what a checked EAR says.
type verdict struct {
	// tier is the lowest tier of any submodule.
	tier    string
	submods []submod
}

// checkEAR verifies the EAR's signature against the pinned key, that it was
// issued for this attestation's nonce, and that it carries at least one
// submodule, each with a status. body is the collector's ear member: the
// verifier's session object or the bare JWT.
func (k *earKey) checkEAR(body []byte, nonce []byte) (*verdict, error) {
	token := events.JWTFromEAR(body)
	if token == "" {
		return nil, errors.New("the collector returned no signed EAR")
	}
	var ar ear.AttestationResult
	if err := ar.Verify([]byte(token), k.alg, k.pub); err != nil {
		return nil, fmt.Errorf("EAR signature: %w", err)
	}
	if ar.Nonce == nil {
		return nil, errors.New("EAR carries no nonce")
	}
	got, err := decodeB64(*ar.Nonce)
	if err != nil || !bytes.Equal(got, nonce) {
		return nil, errors.New("EAR nonce does not match this attestation's")
	}
	if len(ar.Submods) == 0 {
		return nil, errors.New("EAR has no submodules")
	}
	v := &verdict{tier: "affirming"}
	for name, a := range ar.Submods {
		if a == nil || a.Status == nil {
			return nil, fmt.Errorf("EAR submodule %q has no status", name)
		}
		t := a.Status.String()
		if _, known := tierRank[t]; !known {
			return nil, fmt.Errorf("EAR submodule %q has unknown status %d", name, *a.Status)
		}
		if !selectorSafe(name) {
			return nil, fmt.Errorf("EAR submodule name %q is not usable in a selector", name)
		}
		v.submods = append(v.submods, submod{name: name, tier: t})
		if tierRank[t] < tierRank[v.tier] {
			v.tier = t
		}
	}
	sort.Slice(v.submods, func(i, j int) bool { return v.submods[i].name < v.submods[j].name })
	return v, nil
}

// selectorSafe reports whether a submodule name can sit inside a
// submod:<name>:<tier> selector without making it ambiguous.
func selectorSafe(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for _, r := range name {
		if r == ':' || r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

// decodeB64 decodes a nonce in any base64 form; Veraison writes eat_nonce
// as unpadded base64url.
func decodeB64(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding, base64.URLEncoding, base64.StdEncoding, base64.RawStdEncoding,
	} {
		if b, err := enc.Strict().DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("not base64")
}
