// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package earsign issues EARs the way Veraison does, for the tests and the
// fake verifier of the end-to-end harness.
package earsign

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/veraison/ear"
)

// Sign returns a compact JWS EAR over nonce whose submodules carry the given
// tiers (affirming, warning, contraindicated or none). A nil nonce leaves
// eat_nonce out.
func Sign(key *ecdsa.PrivateKey, nonce []byte, submods map[string]string) ([]byte, error) {
	profile := "tag:github.com,2023:veraison/ear"
	build, dev := "fake", "fluidstack"
	iat := time.Now().Unix()
	ar := ear.AttestationResult{
		Profile:    &profile,
		IssuedAt:   &iat,
		VerifierID: &ear.VerifierIdentity{Build: &build, Developer: &dev},
		Submods:    map[string]*ear.Appraisal{},
	}
	if nonce != nil {
		n := base64.RawURLEncoding.EncodeToString(nonce)
		ar.Nonce = &n
	}
	for name, tier := range submods {
		t, ok := ear.StringToTrustTier[tier]
		if !ok {
			return nil, fmt.Errorf("unknown tier %q", tier)
		}
		ar.Submods[name] = &ear.Appraisal{Status: &t}
	}
	return ar.Sign(jwa.ES256(), key)
}

// Session wraps an EAR in the session object Veraison answers evidence with.
func Session(nonce, token []byte) []byte {
	b, _ := json.Marshal(map[string]string{
		"status": "complete",
		"nonce":  base64.RawURLEncoding.EncodeToString(nonce),
		"result": string(token),
	})
	return b
}

// PublicPEM is key's public half as a PEM PUBLIC KEY.
func PublicPEM(key *ecdsa.PrivateKey) []byte {
	der, _ := x509.MarshalPKIXPublicKey(key.Public())
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}
