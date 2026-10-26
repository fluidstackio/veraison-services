// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/veraison/services/scheme/tcg-tpm/bundle"
)

func newTestClient(t *testing.T, h http.Handler) (*Client, *httptest.Server) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	return New(srv.Client(), srv.URL, srv.URL), srv
}

func TestOpenSession_RelativeLocation(t *testing.T) {
	nonce := []byte("0123456789abcdef0123456789abcdef")
	var gotPath, gotQuery string
	c, srv := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotQuery = r.URL.Path, r.URL.RawQuery
		w.Header().Set("Location", "session/abc-123")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"nonce":"`+base64.StdEncoding.EncodeToString(nonce)+`"}`)
	}))

	url, got, err := c.OpenSession(context.Background())
	require.NoError(t, err)
	require.Equal(t, "/challenge-response/v1/newSession", gotPath)
	require.Equal(t, "nonceSize=32", gotQuery)
	require.Equal(t, srv.URL+"/challenge-response/v1/session/abc-123", url)
	require.Equal(t, nonce, got)
}

func TestOpenSession_AbsoluteLocationAndRawURLNonce(t *testing.T) {
	nonce := []byte{0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8}
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://elsewhere.example/challenge-response/v1/session/xyz")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"nonce":"`+base64.RawURLEncoding.EncodeToString(nonce)+`"}`)
	}))

	url, got, err := c.OpenSession(context.Background())
	require.NoError(t, err)
	require.Equal(t, "https://elsewhere.example/challenge-response/v1/session/xyz", url)
	require.Equal(t, nonce, got)
}

func TestOpenSession_Errors(t *testing.T) {
	t.Run("non-2xx includes body", func(t *testing.T) {
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "verifier is sulking", http.StatusServiceUnavailable)
		}))
		_, _, err := c.OpenSession(context.Background())
		require.Error(t, err)
		require.Contains(t, err.Error(), "503")
		require.Contains(t, err.Error(), "verifier is sulking")
	})
	t.Run("missing Location", func(t *testing.T) {
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"nonce":"AAAA"}`)
		}))
		_, _, err := c.OpenSession(context.Background())
		require.ErrorContains(t, err, "Location")
	})
	t.Run("bad nonce", func(t *testing.T) {
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "session/1")
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"nonce":"!!not base64!!"}`)
		}))
		_, _, err := c.OpenSession(context.Background())
		require.ErrorContains(t, err, "nonce")
	})
	t.Run("no verify base", func(t *testing.T) {
		_, _, err := New(nil, "", "").OpenSession(context.Background())
		require.Error(t, err)
	})
}

func TestSubmitEvidence(t *testing.T) {
	wire := []byte{0xa1, 0x01, 0x61, 0x31}
	ear := `{"ear.status":"affirming"}`
	var gotCT string
	var gotBody []byte
	c, srv := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		gotBody, _ = io.ReadAll(r.Body)
		if r.URL.Path != "/challenge-response/v1/session/s1" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, ear)
	}))

	got, err := c.SubmitEvidence(context.Background(), srv.URL+"/challenge-response/v1/session/s1", wire)
	require.NoError(t, err)
	require.Equal(t, bundle.EvidenceMediaType, gotCT)
	require.Equal(t, wire, gotBody)
	require.Equal(t, ear, string(got))

	_, err = c.SubmitEvidence(context.Background(), srv.URL+"/challenge-response/v1/session/nope", wire)
	require.Error(t, err)
	require.Contains(t, err.Error(), "404")
}

func TestSubmitCoRIM(t *testing.T) {
	var gotCT, gotPath string
	status := `{"status":"success"}`
	code := http.StatusOK
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT, gotPath = r.Header.Get("Content-Type"), r.URL.Path
		w.WriteHeader(code)
		_, _ = io.WriteString(w, status)
	}))

	require.NoError(t, c.SubmitCoRIM(context.Background(), []byte{0xd9, 0x01, 0xf5}))
	require.Equal(t, "/endorsement-provisioning/v1/submit", gotPath)
	require.True(t, strings.HasPrefix(gotCT, `application/rim+cbor; profile="`+Profile+`"`), gotCT)

	status = `{"status":"failed","failure-reason":"profile unknown"}`
	err := c.SubmitCoRIM(context.Background(), []byte{0xd9})
	require.ErrorContains(t, err, "failed")
	require.ErrorContains(t, err, "profile unknown")

	status, code = "nope", http.StatusBadRequest
	err = c.SubmitCoRIM(context.Background(), []byte{0xd9})
	require.ErrorContains(t, err, "400")
	require.ErrorContains(t, err, "nope")

	err = New(nil, "https://v.example", "").SubmitCoRIM(context.Background(), []byte{0xd9})
	require.ErrorContains(t, err, "provisioning")
}

func TestMTLSHTTPClient_RequiresTrustSource(t *testing.T) {
	_, err := MTLSHTTPClient("x.crt", "x.key", "", "")
	require.Error(t, err)
}

func TestDecodeNonce_Variants(t *testing.T) {
	raw := []byte("nonce-bytes!")
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	} {
		got, err := decodeNonce(enc.EncodeToString(raw))
		require.NoError(t, err)
		require.Equal(t, raw, got)
	}
	_, err := decodeNonce("")
	require.Error(t, err)
}
