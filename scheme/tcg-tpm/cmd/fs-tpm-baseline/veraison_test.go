// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/veraison/corim/corim"

	"github.com/veraison/services/scheme/tcg-tpm/bundle"
)

func TestParseConfig_Provisioning(t *testing.T) {
	base := []string{
		"--server-cert=s", "--server-key=k", "--enrollment-ca-cert=e", "--pin-file=p",
		"--provision-url=https://v:9443", "--veraison-client-cert=c", "--veraison-client-key=ck", "--veraison-pin=ab",
	}
	for name, tc := range map[string]struct {
		extra []string
		ok    bool
	}{
		"neither signed nor unsigned": {nil, false},
		"unsigned":                    {[]string{"--provision-unsigned"}, true},
		"signed":                      {[]string{"--provision-signing-key=k", "--provision-signing-cert=c"}, true},
		"key without cert":            {[]string{"--provision-signing-key=k"}, false},
		"signed and unsigned":         {[]string{"--provision-signing-key=k", "--provision-signing-cert=c", "--provision-unsigned"}, false},
		"user without password":       {[]string{"--provision-unsigned", "--provision-user=provisioner"}, false},
		"basic auth":                  {[]string{"--provision-unsigned", "--provision-user=p", "--provision-password-file=f"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseConfig(append(append([]string{}, base...), tc.extra...))
			if (err == nil) != tc.ok {
				t.Fatalf("ok=%v, err=%v", tc.ok, err)
			}
		})
	}
}

func TestProvClient_SignsWithBasicAuth(t *testing.T) {
	dir := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "signer"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	kder, _ := x509.MarshalECPrivateKey(key)
	cfg := config{
		signingKey: filepath.Join(dir, "k.pem"), signingCert: filepath.Join(dir, "c.pem"),
		provUser: "provisioner", provPassword: filepath.Join(dir, "pw"),
	}
	_ = os.WriteFile(cfg.signingKey, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600)
	_ = os.WriteFile(cfg.signingCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	_ = os.WriteFile(cfg.provPassword, []byte("s3cret\n"), 0o600)

	var gotCT, gotUser, gotPW string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		gotUser, gotPW, _ = r.BasicAuth()
		gotBody, _ = io.ReadAll(r.Body)
		_, _ = io.WriteString(w, `{"status":"success"}`)
	}))
	defer srv.Close()

	p := &provClient{http: srv.Client(), url: srv.URL}
	refvals, err := buildRefValCoRIM("lab/swtpm", []bundle.PCR{{Index: 0, Value: make([]byte, 32)}})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.submit(refvals); err == nil || !strings.Contains(err.Error(), "no CoRIM signing key") {
		t.Fatalf("submitted with no signer and no --provision-unsigned: %v", err)
	}
	if err := p.configure(cfg); err != nil {
		t.Fatal(err)
	}
	if err := p.submit(refvals); err != nil {
		t.Fatal(err)
	}
	if gotCT != `application/rim+cose; profile="tag:fluidstack.io,2026:veraison/tcg-tpm"` {
		t.Fatalf("content type %q", gotCT)
	}
	if gotUser != "provisioner" || gotPW != "s3cret" {
		t.Fatalf("basic auth %q", gotUser)
	}
	sc, err := corim.UnmarshalAndValidateSignedCorimFromCBOR(gotBody)
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.Verify(key.Public()); err != nil {
		t.Fatalf("signature: %v", err)
	}
}
