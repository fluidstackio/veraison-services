// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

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
		veraisonPin:  "ab",
		certValidity: 72 * time.Hour, enrollTTL: 2 * time.Minute, attestTTL: 2 * time.Minute,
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
		"http veraison":     func(f *flags) { f.veraisonURL = "http://v:8443" },
		"http provisioning": func(f *flags) { f.provisionURL = "http://v:9443" },
		"zero validity":     func(f *flags) { f.certValidity = 0 },
		"long validity":     func(f *flags) { f.certValidity = 91 * 24 * time.Hour },
		"zero enroll ttl":   func(f *flags) { f.enrollTTL = 0 },
		"long attest ttl":   func(f *flags) { f.attestTTL = 2 * time.Hour },
		"shell in url":      func(f *flags) { f.publicURL = `https://x/$(reboot)` },
		"provisioning neither signed nor unsigned": func(f *flags) { f.provisionURL = "https://v:9443" },
		"signing key without cert": func(f *flags) {
			f.provisionURL, f.provisionSigningKey = "https://v:9443", "k"
		},
		"signed and unsigned": func(f *flags) {
			f.provisionURL, f.provisionSigningKey, f.provisionSigningCert, f.provisionUnsigned = "https://v:9443", "k", "c", true
		},
		"user without password": func(f *flags) {
			f.provisionURL, f.provisionUnsigned, f.provisionUser = "https://v:9443", true, "provisioner"
		},
	} {
		bad := *ok
		mutate(&bad)
		assert.Errorf(t, bad.validate(), "expected error: %s", name)
	}

	for name, mutate := range map[string]func(*flags){
		"signed provisioning": func(f *flags) {
			f.provisionURL, f.provisionSigningKey, f.provisionSigningCert = "https://v:9443", "k", "c"
		},
		"unsigned provisioning with basic auth": func(f *flags) {
			f.provisionURL, f.provisionUnsigned, f.provisionUser, f.provisionPasswordFile = "https://v:9443", true, "p", "pw"
		},
	} {
		good := *ok
		mutate(&good)
		assert.NoErrorf(t, good.validate(), "expected no error: %s", name)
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
