// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package events

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
)

// Tier values, the AR4SI trustworthiness tiers the EAR reports.
const (
	TierAffirming       = "affirming"
	TierWarning         = "warning"
	TierContraindicated = "contraindicated"
	TierUnknown         = "unknown"
)

// TierFromEAR extracts the overall verdict tier from a Veraison attestation result.
//
// It is deliberately tolerant of shape: the body may be the EAR as a signed JWT, a
// JWT wrapped as a JSON string, an object carrying the JWT under ear/result/token,
// or the decoded EAR claims as JSON. It reads the top-level `ear.status`, falling
// back to the worst status across `submods`. Anything it cannot parse is
// TierUnknown -- a best-effort read to confirm against real Veraison output, never
// a trust decision (the EAR itself is what a policy engine verifies).
func TierFromEAR(body []byte) string {
	claims := earClaims(body)
	if claims == nil {
		return TierUnknown
	}
	if t := statusTier(claims["ear.status"]); t != TierUnknown {
		return t
	}
	// Fall back to the worst tier across submodules.
	worst := TierUnknown
	if submods, ok := claims["submods"].(map[string]any); ok {
		for _, v := range submods {
			if m, ok := v.(map[string]any); ok {
				worst = worseTier(worst, statusTier(m["ear.status"]))
			}
		}
	}
	return worst
}

// JWTFromEAR returns the EAR as a compact JWS (header.payload.signature) from
// whatever shape the verifier returned it in: a bare token, a JSON string holding
// one, or a session/wrapper object carrying it under ear/result/token/jwt. It
// returns "" when no signed token can be found (a decoded claim set, for
// instance), because an unsigned EAR is worth nothing to a verifier that pins
// Veraison's key. The token's signature is not checked here; that is the
// consumer's job and the point of carrying it verbatim.
func JWTFromEAR(body []byte) string {
	b := bytes.TrimSpace(body)
	if len(b) == 0 {
		return ""
	}
	var s string
	if b[0] == '"' && json.Unmarshal(b, &s) == nil {
		return JWTFromEAR([]byte(s))
	}
	if b[0] == '{' {
		var obj map[string]any
		if json.Unmarshal(b, &obj) == nil {
			for _, k := range []string{"ear", "result", "token", "jwt"} {
				if tok, ok := obj[k].(string); ok {
					if t := compactJWS(tok); t != "" {
						return t
					}
				}
			}
		}
		return ""
	}
	return compactJWS(string(b))
}

// compactJWS returns tok trimmed if it has the three base64url segments of a
// compact JWS and a decodable payload, else "".
func compactJWS(tok string) string {
	tok = strings.TrimSpace(tok)
	if jwtClaims(tok) == nil {
		return ""
	}
	return tok
}

// earClaims returns the EAR claim set from whatever shape body arrived in.
func earClaims(body []byte) map[string]any {
	b := bytes.TrimSpace(body)
	if len(b) == 0 {
		return nil
	}

	// A JSON string: unwrap, then re-dispatch on its contents.
	var s string
	if b[0] == '"' && json.Unmarshal(b, &s) == nil {
		return earClaims([]byte(s))
	}

	// A JSON object: either the decoded EAR, or a wrapper carrying the JWT.
	if b[0] == '{' {
		var obj map[string]any
		if json.Unmarshal(b, &obj) == nil {
			if _, ok := obj["ear.status"]; ok {
				return obj
			}
			if _, ok := obj["submods"]; ok {
				return obj
			}
			for _, k := range []string{"ear", "result", "token", "jwt"} {
				if jwt, ok := obj[k].(string); ok {
					if c := jwtClaims(jwt); c != nil {
						return c
					}
				}
			}
		}
		return nil
	}

	// Otherwise treat it as a bare JWT.
	return jwtClaims(string(b))
}

// jwtClaims decodes the payload of a compact JWS without verifying it (the tier is
// a convenience for the dashboard, not a trust input).
func jwtClaims(tok string) map[string]any {
	parts := strings.Split(strings.TrimSpace(tok), ".")
	if len(parts) != 3 {
		return nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var claims map[string]any
	if json.Unmarshal(payload, &claims) != nil {
		return nil
	}
	return claims
}

// statusTier maps an `ear.status` value to a tier. EAR reports it as a string; some
// encoders use the AR4SI numeric tier, handled too.
func statusTier(v any) string {
	switch x := v.(type) {
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "affirming":
			return TierAffirming
		case "warning":
			return TierWarning
		case "contraindicated":
			return TierContraindicated
		}
	case float64:
		// AR4SI: affirming 0-31, warning 32-95, contraindicated 96-127.
		switch {
		case x >= 96:
			return TierContraindicated
		case x >= 32:
			return TierWarning
		case x >= 0:
			return TierAffirming
		}
	}
	return TierUnknown
}

// worseTier returns the less-trustworthy of two tiers (unknown is the weakest
// signal, so a real tier always wins over it).
func worseTier(a, b string) string {
	rank := map[string]int{TierAffirming: 1, TierWarning: 2, TierContraindicated: 3}
	if a == TierUnknown {
		return b
	}
	if b == TierUnknown {
		return a
	}
	if rank[b] > rank[a] {
		return b
	}
	return a
}
