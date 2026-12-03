// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package serverplugin_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/veraison/services/scheme/tcg-tpm/spire/internal/earsign"
	"github.com/veraison/services/scheme/tcg-tpm/spire/internal/testpki"
)

func TestAttest_EARChecks(t *testing.T) {
	e := newEnv(t)
	n := testpki.NewNode(t, e.enrollCA, "node-1", e.dir, time.Time{})
	e.collector.PinNode(n)
	na, err := load(t, e.hcl(""))
	if err != nil {
		t.Fatal(err)
	}
	forger, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sign := func(key *ecdsa.PrivateKey, nonce []byte, submods map[string]string) json.RawMessage {
		tok, err := earsign.Sign(key, nonce, submods)
		if err != nil {
			t.Fatal(err)
		}
		return earsign.Session(testpki.Nonce, tok)
	}
	affirming := map[string]string{"TCG_TPM": "affirming"}
	for name, tc := range map[string]struct {
		ear  func(nonce []byte) json.RawMessage
		want string
	}{
		"signed by another key": {func(n []byte) json.RawMessage { return sign(forger, n, affirming) }, "EAR signature"},
		"another nonce": {func([]byte) json.RawMessage {
			return sign(e.collector.EARKey, []byte("another-nonce-0123456789"), affirming)
		}, "EAR nonce does not match"},
		"no nonce": {func([]byte) json.RawMessage { return sign(e.collector.EARKey, nil, affirming) }, "EAR carries no nonce"},
		"no EAR": {func([]byte) json.RawMessage {
			return json.RawMessage(`{"ear.status":"affirming"}`)
		}, "no signed EAR"},
		"tampered EAR": {func(n []byte) json.RawMessage {
			return tamper(t, sign(e.collector.EARKey, n, map[string]string{"TCG_TPM": "warning"}))
		}, "EAR signature"},
		"bad submod name": {func(n []byte) json.RawMessage {
			return sign(e.collector.EARKey, n, map[string]string{"a:b": "affirming"})
		}, "not usable in a selector"},
	} {
		t.Run(name, func(t *testing.T) {
			e.collector.SetEAR(tc.ear)
			_, err := agent{chainPEM: n.ChainPEM(), key: n.Key}.attest(t, na)
			wantDenied(t, err, tc.want)
		})
	}
}

// tamper raises a warning verdict inside a signed EAR session object to
// affirming, keeping the signature.
func tamper(t *testing.T, session json.RawMessage) json.RawMessage {
	t.Helper()
	var s map[string]string
	if err := json.Unmarshal(session, &s); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(s["result"], ".")
	claims, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	raised := strings.Replace(string(claims), `"ear.status":"warning"`, `"ear.status":"affirming"`, 1)
	if raised == string(claims) {
		t.Fatalf("no warning status in %s", claims)
	}
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(raised))
	s["result"] = strings.Join(parts, ".")
	b, _ := json.Marshal(s)
	return b
}

func TestAttest_EverySubmodMeetsMinTier(t *testing.T) {
	e := newEnv(t)
	n := testpki.NewNode(t, e.enrollCA, "node-1", e.dir, time.Time{})
	e.collector.PinNode(n)
	for i, tc := range []struct {
		minTier string
		submods map[string]string
		// want is the selectors after node_id and ek_sha256; nil means refused
		// with refusal.
		want    []string
		refusal string
	}{
		{"", map[string]string{"TCG_TPM": "affirming", "FIRMWARE": "affirming"},
			[]string{"tier:affirming", "platform:lab/swtpm", "submod:FIRMWARE:affirming", "submod:TCG_TPM:affirming"}, ""},
		{"", map[string]string{"TCG_TPM": "affirming", "FIRMWARE": "warning"}, nil, `"FIRMWARE" verdict "warning" is below min_tier`},
		{`min_tier = "warning"`, map[string]string{"TCG_TPM": "affirming", "FIRMWARE": "warning"},
			[]string{"tier:warning", "platform:lab/swtpm", "submod:FIRMWARE:warning", "submod:TCG_TPM:affirming"}, ""},
		{`min_tier = "warning"`, map[string]string{"TCG_TPM": "contraindicated", "FIRMWARE": "affirming"}, nil, "below min_tier"},
		{"", map[string]string{}, nil, "EAR"},
	} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			// The collector's own tier stays affirming; the EAR decides.
			e.collector.SetSubmods(tc.submods)
			na, err := load(t, e.hcl(tc.minTier))
			if err != nil {
				t.Fatal(err)
			}
			attrs, err := agent{chainPEM: n.ChainPEM(), key: n.Key}.attest(t, na)
			if tc.want == nil {
				wantDenied(t, err, tc.refusal)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := fmt.Sprint(attrs.SelectorValues[2:]); got != fmt.Sprint(tc.want) {
				t.Fatalf("selectors %s, want %v", got, tc.want)
			}
		})
	}
}

func TestConfigure_EARKeyForms(t *testing.T) {
	e := newEnv(t)
	n := testpki.NewNode(t, e.enrollCA, "node-1", e.dir, time.Time{})
	e.collector.PinNode(n)

	key, err := jwk.Import(e.collector.EARKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	jwkJSON, _ := json.Marshal(key)
	wellKnown, _ := json.Marshal(map[string]any{"ear-verification-key": json.RawMessage(jwkJSON), "media-types": []string{}})
	jwkPath := filepath.Join(e.dir, "ear.jwk")
	wkPath := filepath.Join(e.dir, "well-known.json")
	if err := os.WriteFile(jwkPath, jwkJSON, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wkPath, wellKnown, 0o644); err != nil {
		t.Fatal(err)
	}

	for name, v := range map[string]string{
		"inline JWK":        string(jwkJSON),
		"inline well-known": string(wellKnown),
		"JWK file":          jwkPath,
		"well-known file":   wkPath,
		"PEM public key":    e.earKeyPath,
	} {
		t.Run(name, func(t *testing.T) {
			na, err := load(t, e.hcl(fmt.Sprintf("ear_key = %q", v)))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := (agent{chainPEM: n.ChainPEM(), key: n.Key}).attest(t, na); err != nil {
				t.Fatal(err)
			}
		})
	}

	priv, err := jwk.Import(e.collector.EARKey)
	if err != nil {
		t.Fatal(err)
	}
	privJSON, _ := json.Marshal(priv)
	if _, err := load(t, e.hcl(fmt.Sprintf("ear_key = %q", privJSON))); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("a private JWK was accepted: %v", err)
	}
}
