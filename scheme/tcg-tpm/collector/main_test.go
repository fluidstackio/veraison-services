// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/services/scheme/tcg-tpm/bundle"
)

func TestFlagsValidate(t *testing.T) {
	ok := &flags{
		serverCert: "s", serverKey: "sk",
		enrollmentCACert: "ec", enrollmentCAKey: "ek",
		bootstrapCACert: "bc", stCACert: "st",
		veraisonURL: "https://v:8443", veraisonClientCert: "c", veraisonClientKey: "k",
		veraisonPin: "ab",
	}
	require.NoError(t, ok.validate())

	for name, mutate := range map[string]func(*flags){
		"no server cert":    func(f *flags) { f.serverCert = "" },
		"no enrollment CA":  func(f *flags) { f.enrollmentCAKey = "" },
		"no bootstrap CA":   func(f *flags) { f.bootstrapCACert = "" },
		"no ST CA":          func(f *flags) { f.stCACert = "" },
		"no veraison url":   func(f *flags) { f.veraisonURL = "" },
		"no veraison cred":  func(f *flags) { f.veraisonClientCert = "" },
		"no veraison trust": func(f *flags) { f.veraisonPin = "" },
	} {
		bad := *ok
		mutate(&bad)
		assert.Errorf(t, bad.validate(), "expected error: %s", name)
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

// TestVeraisonClient drives the collector's Veraison-facing logic against a stand-in
// verifier: Location + nonce parsing on newSession, media type on submit, EAR
// passthrough. mTLS to Veraison is exercised elsewhere; this is the plain-HTTP core.
func TestVeraisonClient(t *testing.T) {
	var gotCT string
	var gotBody []byte

	mux := http.NewServeMux()
	mux.HandleFunc("/challenge-response/v1/newSession", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/challenge-response/v1/session/42")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"nonce":"bm9uY2U="}`)
	})
	mux.HandleFunc("/challenge-response/v1/session/42", func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		gotBody, _ = io.ReadAll(r.Body)
		_, _ = io.WriteString(w, "EAR.JWT.VALUE")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	vc := &veraisonClient{http: srv.Client(), base: srv.URL}

	sessionURL, nonce, err := vc.openSession()
	require.NoError(t, err)
	assert.Equal(t, srv.URL+"/challenge-response/v1/session/42", sessionURL)
	assert.Equal(t, "bm9uY2U=", nonce)

	ear, err := vc.submit(sessionURL, []byte("EVIDENCE"))
	require.NoError(t, err)
	assert.Equal(t, "EAR.JWT.VALUE", string(ear))
	assert.Equal(t, bundle.EvidenceMediaType, gotCT)
	assert.Equal(t, []byte("EVIDENCE"), gotBody)
}
