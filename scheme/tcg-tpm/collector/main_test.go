// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/services/scheme/tcg-tpm/bundle"
)

func TestFlagsValidate(t *testing.T) {
	ok := &flags{veraisonURL: "https://v:8443", clientCert: "c", clientKey: "k",
		attestorCmd: "true", serverPin: "ab"}
	require.NoError(t, ok.validate())

	for _, bad := range []*flags{
		{clientCert: "c", clientKey: "k", attestorCmd: "x", serverPin: "p"},   // no url
		{veraisonURL: "u", clientKey: "k", attestorCmd: "x", serverPin: "p"},  // no cert
		{veraisonURL: "u", clientCert: "c", clientKey: "k", serverPin: "p"},   // no attestor-cmd
		{veraisonURL: "u", clientCert: "c", clientKey: "k", attestorCmd: "x"}, // no server trust
	} {
		assert.Error(t, bad.validate())
	}
}

func TestResolveRef(t *testing.T) {
	base := "https://v:8443"
	for ref, want := range map[string]string{
		"/challenge-response/v1/session/42":               "https://v:8443/challenge-response/v1/session/42",
		"https://v:8443/challenge-response/v1/session/42": "https://v:8443/challenge-response/v1/session/42",
		"challenge-response/v1/session/42":                "https://v:8443/challenge-response/v1/session/42",
	} {
		got, err := resolveRef(base, ref)
		require.NoError(t, err)
		assert.Equal(t, want, got, ref)
	}
}

// TestRunAttestor proves the nonce reaches the attestor via $FS_NONCE and its
// stdout is captured as the bundle.
func TestRunAttestor(t *testing.T) {
	out, err := runAttestor(`printf 'bundle-for-%s' "$FS_NONCE"`, "NONCE123")
	require.NoError(t, err)
	assert.Equal(t, "bundle-for-NONCE123", string(out))

	_, err = runAttestor(`true`, "x") // no stdout
	assert.Error(t, err)
}

// TestOpenSessionAndSubmit drives the collector's HTTP logic against a stand-in
// Veraison: Location + nonce parsing on newSession, media type on submit, EAR
// passthrough. TLS is covered by the admission suite; this is the plain-HTTP core.
func TestOpenSessionAndSubmit(t *testing.T) {
	nonce := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	var gotCT string
	var gotBody []byte

	mux := http.NewServeMux()
	mux.HandleFunc("/challenge-response/v1/newSession", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/challenge-response/v1/session/42")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"nonce":"`+nonce+`"}`)
	})
	mux.HandleFunc("/challenge-response/v1/session/42", func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		gotBody, _ = io.ReadAll(r.Body)
		_, _ = io.WriteString(w, "EAR.JWT.VALUE")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	sessionURL, gotNonce, err := openSession(srv.Client(), srv.URL)
	require.NoError(t, err)
	assert.Equal(t, srv.URL+"/challenge-response/v1/session/42", sessionURL)
	assert.Equal(t, nonce, gotNonce)

	ear, err := submitEvidence(srv.Client(), sessionURL, []byte("EVIDENCE"))
	require.NoError(t, err)
	assert.Equal(t, "EAR.JWT.VALUE", string(ear))
	assert.Equal(t, bundle.EvidenceMediaType, gotCT)
	assert.Equal(t, []byte("EVIDENCE"), gotBody)
}
