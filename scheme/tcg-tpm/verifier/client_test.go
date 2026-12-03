// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/veraison/corim/corim"
	"github.com/veraison/services/scheme/tcg-tpm/bundle"
	"github.com/veraison/services/scheme/tcg-tpm/corimsign"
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

	require.ErrorContains(t, c.SubmitCoRIM(context.Background(), []byte{0xd9, 0x01, 0xf5}), "no CoRIM signer")
	c.WithUnsignedCoRIMs()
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

func TestSubmitCoRIM_SignedWithBasicAuth(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Lab CoRIM Signer"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	cert, _ := x509.ParseCertificate(der)
	signer, err := corimsign.New(key, []*x509.Certificate{cert})
	require.NoError(t, err)

	var gotCT, gotUser, gotPW string
	var gotBody []byte
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		gotUser, gotPW, _ = r.BasicAuth()
		gotBody, _ = io.ReadAll(r.Body)
		_, _ = io.WriteString(w, `{"status":"success"}`)
	}))
	c.WithCoRIMSigner(signer).WithProvisioningBasicAuth("provisioner", "s3cret")

	ak, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	anchor, err := BuildAKAnchorCoRIM("node-1", "lab/swtpm", ak.Public(), false)
	require.NoError(t, err)
	require.NoError(t, c.SubmitCoRIM(context.Background(), anchor))
	require.Equal(t, `application/rim+cose; profile="`+Profile+`"`, gotCT)
	require.Equal(t, "provisioner", gotUser)
	require.Equal(t, "s3cret", gotPW)
	sc, err := corim.UnmarshalAndValidateSignedCorimFromCBOR(gotBody)
	require.NoError(t, err)
	require.NoError(t, sc.Verify(key.Public()))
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
