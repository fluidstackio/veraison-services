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
	"fmt"
	"io"
	"math/big"
	"mime"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/veraison/corim/corim"

	"github.com/veraison/services/scheme/tcg-tpm/corimsign"
)

func unsignedProvClient(httpc *http.Client, base string) *provClient {
	p := newProvClient(httpc, base)
	p.unsigned = true
	return p
}

// corimSigner mints a CoRIM CA and a signer under it, as files.
func corimSigner(t *testing.T) (root *x509.Certificate, keyPath, certPath string) {
	t.Helper()
	mk := func(tmpl, parent *x509.Certificate, pub any, signer any) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CoRIM CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	root = mk(caTmpl, caTmpl, caKey.Public(), caKey)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := mk(&x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Lab CoRIM Signer"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}, root, key.Public(), caKey)
	dir := t.TempDir()
	der, _ := x509.MarshalECPrivateKey(key)
	keyPath, certPath = filepath.Join(dir, "signer.key"), filepath.Join(dir, "signer.crt")
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600)
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}), 0o644)
	return root, keyPath, certPath
}

// fakeProvisioning stands in for Veraison's provisioning service with
// require-signed-corim on and basic auth: it takes only rim+cose whose signer
// chains to root, and, as its CoRIM store does without force, refuses a second
// CoRIM under a manifest ID with HTTP 200 and status failed.
type fakeProvisioning struct {
	t        *testing.T
	root     *x509.Certificate
	user, pw string
	mu       sync.Mutex
	ids      map[string]bool
}

func (f *fakeProvisioning) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	fail := func(code int, reason string) {
		w.WriteHeader(code)
		_, _ = fmt.Fprintf(w, `{"status":"failed","failure-reason":%q}`, reason)
	}
	if u, p, ok := r.BasicAuth(); f.user != "" && (!ok || u != f.user || p != f.pw) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || params["profile"] != provProfile {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	if mt != corimsign.MediaTypeSigned {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	body, _ := io.ReadAll(r.Body)
	sc, err := corim.UnmarshalAndValidateSignedCorimFromCBOR(body)
	if err != nil {
		fail(http.StatusOK, err.Error())
		return
	}
	roots := x509.NewCertPool()
	roots.AddCert(f.root)
	if _, err := sc.SigningCert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		fail(http.StatusOK, err.Error())
		return
	}
	if err := sc.Verify(sc.SigningCert.PublicKey); err != nil {
		fail(http.StatusOK, err.Error())
		return
	}
	id := sc.UnsignedCorim.GetID()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ids[id] {
		fail(http.StatusOK, fmt.Sprintf(`submit endorsement returned error: submit endorsements failed: different token with manifest ID %q already in store`, id))
		return
	}
	f.ids[id] = true
	_, _ = io.WriteString(w, `{"status":"success"}`)
}

func newFakeProvisioning(t *testing.T, root *x509.Certificate) (*fakeProvisioning, *httptest.Server) {
	f := &fakeProvisioning{t: t, root: root, user: "provisioner", pw: "s3cret", ids: map[string]bool{}}
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func TestProvClient_SignedCoRIMAndBasicAuth(t *testing.T) {
	root, keyPath, certPath := corimSigner(t)
	_, srv := newFakeProvisioning(t, root)
	signer, err := corimsign.LoadFiles(keyPath, certPath)
	if err != nil {
		t.Fatal(err)
	}
	ak, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	anchor, err := buildAKAnchorCoRIM("node-1", "lab/swtpm", ak.Public(), false)
	if err != nil {
		t.Fatal(err)
	}

	p := newProvClient(srv.Client(), srv.URL)
	if err := p.submit(anchor); err == nil || !strings.Contains(err.Error(), "no CoRIM signing key") {
		t.Fatalf("submitted without a signer or --provision-unsigned: %v", err)
	}
	p.unsigned = true
	if err := p.submit(anchor); err == nil {
		t.Fatal("an unsigned CoRIM was accepted by a require-signed store")
	}
	p.unsigned, p.signer = false, signer
	if err := p.submit(anchor); err == nil {
		t.Fatal("submitted without basic auth")
	}
	p.user, p.password = "provisioner", "s3cret"
	if err := p.submit(anchor); err != nil {
		t.Fatalf("signed submit: %v", err)
	}

	// A signer from another CA is refused.
	_, otherKey, otherCert := corimSigner(t)
	other, _ := corimsign.LoadFiles(otherKey, otherCert)
	p.signer = other
	again, _ := buildAKAnchorCoRIM("node-1", "lab/swtpm", ak.Public(), false)
	if err := p.submit(again); err == nil {
		t.Fatal("a CoRIM signed under an untrusted CA was accepted")
	}
}

// TestProvClient_ReEnroll: against a store that keeps the first CoRIM under a
// manifest ID, re-enrolling a node succeeds with per-enrollment anchor IDs
// (the default), even with the same AK, and fails with an explanation under
// --replace-anchor-on-reenroll.
func TestProvClient_ReEnroll(t *testing.T) {
	root, keyPath, certPath := corimSigner(t)
	_, srv := newFakeProvisioning(t, root)
	signer, _ := corimsign.LoadFiles(keyPath, certPath)
	p := newProvClient(srv.Client(), srv.URL)
	p.signer, p.user, p.password = signer, "provisioner", "s3cret"

	ak, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	newAK, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for i, key := range []*ecdsa.PrivateKey{ak, ak, newAK} {
		anchor, err := buildAKAnchorCoRIM("node-re", "lab/swtpm", key.Public(), false)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.submit(anchor); err != nil {
			t.Fatalf("enrollment %d: %v", i+1, err)
		}
	}

	first, _ := buildAKAnchorCoRIM("node-replace", "lab/swtpm", ak.Public(), true)
	if err := p.submit(first); err != nil {
		t.Fatal(err)
	}
	second, _ := buildAKAnchorCoRIM("node-replace", "lab/swtpm", newAK.Public(), true)
	err := p.submit(second)
	if err == nil || !strings.Contains(err.Error(), "already in store") || !strings.Contains(err.Error(), "force option") {
		t.Fatalf("replace-mode re-enroll against a store without force: %v", err)
	}
}

func TestNewProvClientFromFlags(t *testing.T) {
	_, keyPath, certPath := corimSigner(t)
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	_ = os.WriteFile(pw, []byte("s3cret\n"), 0o600)
	cred := filepath.Join(dir, "client")
	clientKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "c"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, clientKey.Public(), clientKey)
	kder, _ := x509.MarshalECPrivateKey(clientKey)
	_ = os.WriteFile(cred+".crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	_ = os.WriteFile(cred+".key", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600)

	f := &flags{
		veraisonClientCert: cred + ".crt", veraisonClientKey: cred + ".key", veraisonPin: strings.Repeat("ab", 32),
		provisionURL: "https://v:9443", provisionPin: strings.Repeat("cd", 32),
		provisionSigningKey: keyPath, provisionSigningCert: certPath,
		provisionUser: "provisioner", provisionPasswordFile: pw,
	}
	p, err := newProvClientFromFlags(f)
	if err != nil {
		t.Fatal(err)
	}
	if p.signer == nil || p.unsigned || p.user != "provisioner" || p.password != "s3cret" {
		t.Fatalf("client %+v", p)
	}
	_ = os.WriteFile(pw, []byte("\n"), 0o600)
	if _, err := newProvClientFromFlags(f); err == nil {
		t.Fatal("an empty password file was accepted")
	}
}
