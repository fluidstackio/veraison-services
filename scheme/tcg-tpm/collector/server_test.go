// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/bundle"
	"github.com/veraison/services/scheme/tcg-tpm/events"
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// --- CA / cert helpers ---

func mkCA(t testing.TB, cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func mkServerCert(t testing.TB, ca *x509.Certificate, caKey *ecdsa.PrivateKey) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "collector"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// mkClientCert signs a client cert carrying a node-id SAN (a bootstrap credential).
func mkClientCert(t testing.TB, ca *x509.Certificate, caKey *ecdsa.PrivateKey, nodeID string) tls.Certificate {
	return mkClientCertEK(t, ca, caKey, nodeID, "")
}

// mkClientCertEK mints a client cert with the node-id SAN and, when ekSHA is
// set, the ek-sha256 SAN (an EK-bound bootstrap credential, or an enrolled
// credential). Empty ekSHA is the legacy unbound bootstrap form.
func mkClientCertEK(t testing.TB, ca *x509.Certificate, caKey *ecdsa.PrivateKey, nodeID, ekSHA string) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var sans []*url.URL
	if ekSHA != "" {
		var err error
		if sans, err = admission.ClientSANs(nodeID, ekSHA); err != nil {
			t.Fatal(err)
		}
	} else {
		u, _ := url.Parse(admission.URNNodeID + nodeID)
		sans = []*url.URL{u}
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: nodeID},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         sans,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func mkEKCert(t testing.TB, ca *x509.Certificate, caKey *ecdsa.PrivateKey) string {
	t.Helper()
	ekKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "ek"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &ekKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func mkAK(t testing.TB) (pubPEM, nameB64 string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(k.Public())
	pubPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	name := make([]byte, 2+32)
	binary.BigEndian.PutUint16(name[:2], 0x000b) // TPM_ALG_SHA256
	_, _ = rand.Read(name[2:])
	return pubPEM, base64.StdEncoding.EncodeToString(name)
}

func mkCSR(t testing.TB) string {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "device"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// --- fake Veraison ---

func fakeVeraison(t testing.TB) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/challenge-response/v1/newSession", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/challenge-response/v1/session/1")
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"nonce":"bm9uY2U="}`)
	})
	mux.HandleFunc("/challenge-response/v1/session/1", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, `{"ear":"demo"}`)
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts
}

// --- test environment ---

type testEnv struct {
	c            *collector
	srv          *httptest.Server
	serverCAPool *x509.CertPool
	bootstrapCA  *x509.Certificate
	bootstrapKey *ecdsa.PrivateKey
	enrollCA     *x509.Certificate
	enrollKey    *ecdsa.PrivateKey
	stCA         *x509.Certificate
	stKey        *ecdsa.PrivateKey
	rec          *events.Recorder
}

func setup(t testing.TB) *testEnv {
	t.Helper()
	bootstrapCA, bootstrapKey := mkCA(t, "bootstrap")
	enrollCA, enrollKey := mkCA(t, "enrollment")
	stCA, stKey := mkCA(t, "st")
	serverCA, serverCAKey := mkCA(t, "server-ca")
	serverCert := mkServerCert(t, serverCA, serverCAKey)

	reg := admission.NewRegistry()
	fv := fakeVeraison(t)
	rec, _ := events.NewRecorder("", 100)
	endorsements, _ := newEndorsementStore("")
	creds, _ := newOnboardStore("")

	enrollPool := x509.NewCertPool()
	enrollPool.AddCert(enrollCA)
	bootstrapPool := x509.NewCertPool()
	bootstrapPool.AddCert(bootstrapCA)
	stPool := x509.NewCertPool()
	stPool.AddCert(stCA)

	c := &collector{
		enrollmentCA:    enrollCA,
		enrollmentKey:   enrollKey,
		bootstrapPool:   bootstrapPool,
		enrollPool:      enrollPool,
		stCAPool:        stPool,
		certValidity:    time.Hour,
		requireAKPublic: true,
		enrollTTL:       time.Minute,
		attestTTL:       time.Minute,
		reg:             reg,
		regPath:         filepath.Join(t.TempDir(), "pins.json"),
		veraison:        &veraisonClient{http: fv.Client(), base: fv.URL},
		events:          rec,
		endorsements:    endorsements,
		creds:           creds,
	}

	c.verifier = admission.NewVerifier(reg, func(d admission.Detection) { c.recordDetection(d, false) })
	c.hostVerifier = admission.NewVerifier(reg, func(d admission.Detection) { c.recordDetection(d, true) })

	srv := httptest.NewUnstartedServer(c.handler())
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(enrollCA)
	clientCAs.AddCert(bootstrapCA)
	srv.TLS = admission.ServerTLSConfigMultiCA(serverCert, clientCAs)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	serverCAPool := x509.NewCertPool()
	serverCAPool.AddCert(serverCA)
	return &testEnv{c, srv, serverCAPool, bootstrapCA, bootstrapKey, enrollCA, enrollKey, stCA, stKey, rec}
}

func (e *testEnv) client(cert tls.Certificate) *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      e.serverCAPool,
	}}}
}

// enrollPinnedDevice mints and pins an enrollment-tier client cert directly, so the
// attest/renew tests have an enrolled device without the TPM-bound activate step.
func (e *testEnv) enrollPinnedDevice(t testing.TB, nodeID string) tls.Certificate {
	t.Helper()
	ekKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ic, err := admission.IssueClientCert(admission.IssueParams{
		NodeID:   nodeID,
		EKPub:    ekKey.Public(),
		CACert:   e.enrollCA,
		CAKey:    e.enrollKey,
		Validity: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.c.reg.Upsert(ic.Entry); err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(ic.CertPEM, ic.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// load reads a pending entry without taking it, as the TPM-side test of a
// challenge needs its secret.
func (t *ttlMap[T]) load(id string) (T, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.m[id]
	return e.v, ok
}

func decode[T any](t testing.TB, resp *http.Response) T {
	t.Helper()
	var v T
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatalf("decoding %T from %s: %v (%s)", v, resp.Status, err, body)
	}
	return v
}

// --- tests ---

func TestEnrollEK_IssuesChallenge(t *testing.T) {
	e := setup(t)
	boot := mkClientCert(t, e.bootstrapCA, e.bootstrapKey, "og-1")
	akPEM, akName, akPublic := mkAKReq(t)
	body, _ := json.Marshal(wire.EnrollEKRequest{
		EKCertPEM: mkEKCert(t, e.stCA, e.stKey), AKPubPEM: akPEM, AKNameB64: akName, AKPublicB64: akPublic,
	})

	resp, err := e.client(boot).Post(e.srv.URL+wire.PathEnrollEK, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %s", resp.Status)
	}
	got := decode[wire.EnrollEKResponse](t, resp)
	if got.EnrollID == "" || got.CredBlobB64 == "" || got.SecretBlobB64 == "" {
		t.Fatalf("incomplete challenge: %+v", got)
	}
}

func TestEnrollEK_RejectsUnchainedEK(t *testing.T) {
	e := setup(t)
	boot := mkClientCert(t, e.bootstrapCA, e.bootstrapKey, "og-2")
	akPEM, akName, akPublic := mkAKReq(t)
	// EK signed by the bootstrap CA, which is not the ST TPM CA.
	body, _ := json.Marshal(wire.EnrollEKRequest{
		EKCertPEM: mkEKCert(t, e.bootstrapCA, e.bootstrapKey), AKPubPEM: akPEM, AKNameB64: akName, AKPublicB64: akPublic,
	})

	resp, err := e.client(boot).Post(e.srv.URL+wire.PathEnrollEK, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %s, want 403", resp.Status)
	}
	er := decode[wire.ErrorResponse](t, resp)
	if er.Detection == nil || er.Detection.Kind != string(admission.DetectEKChainInvalid) {
		t.Fatalf("want ek-chain-invalid detection, got %+v", er)
	}
}

func TestEnrollActivate_WrongSecretFails(t *testing.T) {
	e := setup(t)
	boot := mkClientCert(t, e.bootstrapCA, e.bootstrapKey, "og-3")
	client := e.client(boot)

	akPEM, akName, akPublic := mkAKReq(t)
	ekBody, _ := json.Marshal(wire.EnrollEKRequest{EKCertPEM: mkEKCert(t, e.stCA, e.stKey), AKPubPEM: akPEM, AKNameB64: akName, AKPublicB64: akPublic})
	resp, err := client.Post(e.srv.URL+wire.PathEnrollEK, "application/json", bytes.NewReader(ekBody))
	if err != nil {
		t.Fatal(err)
	}
	ch := decode[wire.EnrollEKResponse](t, resp)

	actBody, _ := json.Marshal(wire.EnrollActivateRequest{
		EnrollID:           ch.EnrollID,
		RecoveredSecretB64: base64.StdEncoding.EncodeToString([]byte("not the secret")),
		CSRPEM:             mkCSR(t),
	})
	resp2, err := client.Post(e.srv.URL+wire.PathEnrollActivate, "application/json", bytes.NewReader(actBody))
	if err != nil {
		t.Fatal(err)
	}
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("status %s, want 403", resp2.Status)
	}
	er := decode[wire.ErrorResponse](t, resp2)
	if er.Detection == nil || er.Detection.Kind != string(admission.DetectCredentialActivationFailed) {
		t.Fatalf("want credential-activation-failed, got %+v", er)
	}
}

func TestTierEnforcement(t *testing.T) {
	e := setup(t)

	// An enrollment-tier cert is refused on an enroll route.
	dev := e.enrollPinnedDevice(t, "og-tier")
	resp, err := e.client(dev).Post(e.srv.URL+wire.PathEnrollEK, "application/json", bytes.NewReader([]byte("{}")))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("enrollment cert on enroll route: status %s, want 403", resp.Status)
	}
	resp.Body.Close()

	// A bootstrap cert is refused on an attest route.
	boot := mkClientCert(t, e.bootstrapCA, e.bootstrapKey, "og-tier")
	resp2, err := e.client(boot).Get(e.srv.URL + wire.PathAttestChallenge)
	if err != nil {
		t.Fatal(err)
	}
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("bootstrap cert on attest route: status %s, want 403", resp2.Status)
	}
	resp2.Body.Close()
}

func TestAttest_Flow(t *testing.T) {
	e := setup(t)
	dev := e.enrollPinnedDevice(t, "og-att")
	client := e.client(dev)

	resp, err := client.Get(e.srv.URL + wire.PathAttestChallenge)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("challenge status %s", resp.Status)
	}
	ch := decode[wire.ChallengeResponse](t, resp)
	if ch.AttestID == "" || ch.NonceB64 == "" {
		t.Fatalf("incomplete challenge: %+v", ch)
	}

	b := &bundle.Bundle{
		SchemaVersion: bundle.SchemaVersion,
		NodeID:        "og-att",
		Quote:         []byte{1, 2, 3},
		Signature:     []byte{4, 5, 6},
		PCRs:          []bundle.PCR{{Index: 0, Value: []byte{7, 8}}},
	}
	wireBytes, err := b.Encode()
	if err != nil {
		t.Fatal(err)
	}
	resp2, err := client.Post(e.srv.URL+wire.PathAttestEvidence+"?"+wire.QueryAttestID+"="+ch.AttestID,
		bundle.EvidenceMediaType, bytes.NewReader(wireBytes))
	if err != nil {
		t.Fatal(err)
	}
	if resp2.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp2.Body)
		t.Fatalf("evidence status %s: %s", resp2.Status, body)
	}
	er := decode[wire.EvidenceResponse](t, resp2)
	if len(er.EAR) == 0 {
		t.Fatalf("empty EAR")
	}

	// The interaction was recorded for the dashboard.
	rec := e.rec.Recent(10)
	if len(rec) == 0 || rec[0].Action != events.ActionAttestEvidence || rec[0].NodeID != "og-att" {
		t.Fatalf("attestation not recorded: %+v", rec)
	}
}

func TestAttest_EvidenceForWrongNodeRejected(t *testing.T) {
	e := setup(t)
	dev := e.enrollPinnedDevice(t, "og-chan")
	client := e.client(dev)

	resp, _ := client.Get(e.srv.URL + wire.PathAttestChallenge)
	ch := decode[wire.ChallengeResponse](t, resp)

	// Bundle claims a different node than the channel authenticates.
	b := &bundle.Bundle{
		SchemaVersion: bundle.SchemaVersion, NodeID: "someone-else",
		Quote: []byte{1}, Signature: []byte{2}, PCRs: []bundle.PCR{{Index: 0, Value: []byte{3}}},
	}
	wireBytes, _ := b.Encode()
	resp2, err := client.Post(e.srv.URL+wire.PathAttestEvidence+"?"+wire.QueryAttestID+"="+ch.AttestID,
		bundle.EvidenceMediaType, bytes.NewReader(wireBytes))
	if err != nil {
		t.Fatal(err)
	}
	if resp2.StatusCode != http.StatusConflict {
		t.Fatalf("status %s, want 409", resp2.Status)
	}
	er := decode[wire.ErrorResponse](t, resp2)
	if er.Detection == nil || er.Detection.Kind != string(admission.DetectChannelIdentityMismatch) {
		t.Fatalf("want channel-identity-mismatch, got %+v", er)
	}
}

func TestRenew_Flow(t *testing.T) {
	e := setup(t)
	dev := e.enrollPinnedDevice(t, "og-renew")

	body, _ := json.Marshal(wire.RenewRequest{CSRPEM: mkCSR(t)})
	resp, err := e.client(dev).Post(e.srv.URL+wire.PathAttestRenew, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("renew status %s: %s", resp.Status, b)
	}
	cr := decode[wire.CertResponse](t, resp)

	block, _ := pem.Decode([]byte(cr.ClientCertPEM))
	if block == nil {
		t.Fatal("renew returned no PEM cert")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	node, err := admission.NodeIDFromCert(cert)
	if err != nil || node != "og-renew" {
		t.Fatalf("renewed cert node = %q (%v), want og-renew", node, err)
	}
	enrollPool := x509.NewCertPool()
	enrollPool.AddCert(e.enrollCA)
	if !admission.ChainsTo(cert, enrollPool) {
		t.Fatalf("renewed cert does not chain to the enrollment CA")
	}
}
