// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package normalize

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/veraison/corim/corim"

	"github.com/veraison/services/ingest/verify"
)

const td = "../testdata/nvidia/"

func nvidiaPayload(t *testing.T) []byte {
	t.Helper()
	roots, _ := verify.LoadPEMCerts(td + "nvidia-rim-root.pem")
	extra, _ := verify.LoadPEMCerts(td+"nvidia-corim-signing-cx8-ica.pem", td+"nvidia-corim-signer-cx8-id-1.pem")
	pool := x509.NewCertPool()
	pool.AddCert(roots[0])
	pol := &verify.Policy{Roots: pool, Extra: extra, Now: time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)}
	nv, _ := os.ReadFile(td + "NV_NIC_FIRMWARE_CX8_40.47.2682-LTS_900-9X81E-00EX-DT0.cbor")
	r, err := pol.Verify(mustCandidate(t, nv))
	if err != nil {
		t.Fatal(err)
	}
	return r.Payload
}

// testCA writes a self-signed P-256 CA (cert + key PEM) like the lab corimCA.
func testCA(t *testing.T) (certPath, keyPath string, cert *x509.Certificate) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CoRIM CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cert, _ = x509.ParseCertificate(der)
	dir := t.TempDir()
	certPath = filepath.Join(dir, "ca.crt")
	keyPath = filepath.Join(dir, "ca.key")
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	kder, _ := x509.MarshalECPrivateKey(key)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600)
	return
}

func TestCanonicalFromNVIDIAPayload(t *testing.T) {
	uc, n, err := Canonical(nvidiaPayload(t), "tag:example.com,2026:test")
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 || len(uc.Tags) != n {
		t.Fatalf("comids: %d / tags %d", n, len(uc.Tags))
	}
	if uc.Profile == nil || uc.Profile.String() != "tag:example.com,2026:test" {
		t.Fatalf("profile: %v", uc.Profile)
	}
	if IDString(uc) == "" {
		t.Fatal("id lost")
	}
	// The vendor's own bytes are rejected by Veraison's parser (no #6.501, bare
	// bstr tags); the canonical form must parse with it.
	out, err := Unsigned(uc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := corim.UnmarshalUnsignedCorimFromCBOR(nvidiaPayload(t)); err == nil {
		t.Fatal("test premise broken: NVIDIA payload now parses as-is")
	}
	back, err := corim.UnmarshalUnsignedCorimFromCBOR(out)
	if err != nil {
		t.Fatalf("canonical output does not parse: %v", err)
	}
	if len(back.Tags) != n {
		t.Fatalf("round trip lost tags: %d", len(back.Tags))
	}
}

func TestSignedOutputPassesVTSChecks(t *testing.T) {
	uc, _, err := Canonical(nvidiaPayload(t), "tag:example.com,2026:test")
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath, ca := testCA(t)
	s, err := LoadSigner(certPath, keyPath, "")
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.Sign(uc)
	if err != nil {
		t.Fatal(err)
	}
	// Exactly what vts/trustedservices does on application/rim+cose.
	sc, err := corim.UnmarshalAndValidateSignedCorimFromCBOR(out)
	if err != nil {
		t.Fatalf("VTS-style parse: %v", err)
	}
	if sc.SigningCert == nil {
		t.Fatal("no x5chain signing cert")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := sc.SigningCert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		t.Fatalf("chain to CA: %v", err)
	}
	if err := sc.Verify(sc.SigningCert.PublicKey); err != nil {
		t.Fatalf("signature: %v", err)
	}
	if sc.UnsignedCorim.Profile.String() != "tag:example.com,2026:test" {
		t.Fatal("profile not carried into the signed CoRIM")
	}
}

func TestCanonicalRefusesEmpty(t *testing.T) {
	if _, _, err := Canonical([]byte{0xa1, 0x00, 0x61, 0x78}, ""); err == nil {
		t.Fatal("CoRIM without CoMIDs accepted")
	}
}
