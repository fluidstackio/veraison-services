// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	tpm2 "github.com/google/go-tpm/tpm2"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/bundle"
	"github.com/veraison/services/scheme/tcg-tpm/events"
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// spireNonce is the session nonce the SPIRE fake Veraison issues.
var spireNonce = bytes.Repeat([]byte{0x5a, 0xa5}, 16)

// spireFake is a Veraison that issues spireNonce and answers every submission
// with an EAR of the configured tier.
type spireFake struct {
	mu        sync.Mutex
	tier      string
	submitted int
}

func (f *spireFake) setTier(t string) { f.mu.Lock(); f.tier = t; f.mu.Unlock() }
func (f *spireFake) count() int       { f.mu.Lock(); defer f.mu.Unlock(); return f.submitted }

// spireEnv is a collector with its services listener up, one services client
// and a pinned node with a known AK.
type spireEnv struct {
	*testEnv
	fake     *spireFake
	svcURL   string
	svc      *http.Client // a services client
	otherSvc *http.Client // a second services client
	node     string
	nodeCert tls.Certificate
	ak       *ecdsa.PrivateKey
	pin      admission.Entry
}

func setupSPIRE(t testing.TB) *spireEnv {
	t.Helper()
	e := setup(t)
	e.c.spireVerifier = admission.NewVerifier(e.c.reg, e.c.recordSPIREDetection)

	f := &spireFake{tier: "affirming"}
	mux := http.NewServeMux()
	mux.HandleFunc("/challenge-response/v1/newSession", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "session/1")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"nonce": base64.RawURLEncoding.EncodeToString(spireNonce)})
	})
	mux.HandleFunc("/challenge-response/v1/session/1", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.submitted++
		tier := f.tier
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]string{"ear.status": tier})
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	e.c.veraison = &veraisonClient{http: ts.Client(), base: ts.URL}

	servicesCA, servicesKey := mkCA(t, "services")
	e.c.servicesPool = x509.NewCertPool()
	e.c.servicesPool.AddCert(servicesCA)
	serverCA, serverCAKey := mkCA(t, "svc-server-ca")
	srv := httptest.NewUnstartedServer(e.c.servicesHandler())
	srv.TLS = admission.ServerTLSConfigMultiCA(mkServerCert(t, serverCA, serverCAKey), e.c.servicesPool)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(serverCA)
	client := func(cert tls.Certificate) *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, RootCAs: roots,
		}}}
	}

	se := &spireEnv{
		testEnv: e, fake: f, svcURL: srv.URL,
		svc:      client(mkClientCert(t, servicesCA, servicesKey, "spire-server")),
		otherSvc: client(mkClientCert(t, servicesCA, servicesKey, "spire-server-2")),
		node:     "node-1",
	}
	se.ak, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	se.nodeCert, se.pin = se.pinNode(t, se.node, se.ak)
	return se
}

// pinNode mints and pins a per-node credential recording ak as the node's AK.
func (se *spireEnv) pinNode(t testing.TB, nodeID string, ak *ecdsa.PrivateKey) (tls.Certificate, admission.Entry) {
	t.Helper()
	ekKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ic, err := admission.IssueClientCert(admission.IssueParams{
		NodeID: nodeID, EKPub: ekKey.Public(), AKPub: ak.Public(), Platform: "lab/swtpm",
		CACert: se.enrollCA, CAKey: se.enrollKey, Validity: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := se.c.reg.Upsert(ic.Entry); err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(ic.CertPEM, ic.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert, ic.Entry
}

// leafSHA is the hex sha-256 of a credential's leaf DER.
func leafSHA(t testing.TB, c tls.Certificate) string {
	t.Helper()
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return admission.CertSHA256(leaf)
}

func (se *spireEnv) post(t testing.TB, client *http.Client, path string, v any) *http.Response {
	t.Helper()
	body, _ := json.Marshal(v)
	resp, err := client.Post(se.svcURL+path, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func (se *spireEnv) challenge(t testing.TB, nodeID, certSHA256 string) (*http.Response, wire.SPIREChallengeResponse) {
	t.Helper()
	resp := se.post(t, se.svc, wire.PathSPIREChallenge, wire.SPIREChallengeRequest{NodeID: nodeID, CertSHA256: certSHA256})
	if resp.StatusCode != http.StatusOK {
		return resp, wire.SPIREChallengeResponse{}
	}
	return resp, decode[wire.SPIREChallengeResponse](t, resp)
}

// quoteBundle forges an ak-signed quote over nonce in a CBOR bundle for nodeID.
func quoteBundle(t testing.TB, ak *ecdsa.PrivateKey, nodeID string, nonce []byte) []byte {
	t.Helper()
	pcr := bytes.Repeat([]byte{1}, 32)
	digest := sha256.Sum256(pcr)
	att := tpm2.AttestationData{
		Magic: 0xff544347, Type: tpm2.TagAttestQuote, ExtraData: nonce,
		AttestedQuoteInfo: &tpm2.QuoteInfo{
			PCRSelection: tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: []int{0}},
			PCRDigest:    digest[:],
		},
	}
	msg, err := att.Encode()
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, ak, h[:])
	if err != nil {
		t.Fatal(err)
	}
	sig, err := tpm2.Signature{Alg: tpm2.AlgECDSA, ECC: &tpm2.SignatureECC{HashAlg: tpm2.AlgSHA256, R: r, S: s}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	b := &bundle.Bundle{
		SchemaVersion: bundle.SchemaVersion, NodeID: nodeID, Quote: msg, Signature: sig,
		PCRs: []bundle.PCR{{Index: 0, Value: pcr}},
	}
	out, err := b.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func akPEM(t testing.TB, k *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func (se *spireEnv) evidence(t testing.TB, client *http.Client, attestID string, ev []byte, ak string) *http.Response {
	t.Helper()
	return se.post(t, client, wire.PathSPIREEvidence+"?"+wire.QueryAttestID+"="+attestID,
		wire.SPIREEvidenceRequest{EvidenceB64: base64.StdEncoding.EncodeToString(ev), AKPubPEM: ak})
}

func detectionKind(t testing.TB, resp *http.Response) string {
	t.Helper()
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var er wire.ErrorResponse
	if err := json.Unmarshal(body, &er); err != nil {
		t.Fatalf("error body %s: %v", body, err)
	}
	if er.Detection == nil {
		return ""
	}
	return er.Detection.Kind
}

func TestSPIRE_EnrolledNodeAttests(t *testing.T) {
	se := setupSPIRE(t)
	resp, ch := se.challenge(t, se.node, leafSHA(t, se.nodeCert))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("challenge: %s", resp.Status)
	}
	nonce, err := base64.StdEncoding.DecodeString(ch.NonceB64)
	if err != nil || !bytes.Equal(nonce, spireNonce) {
		t.Fatalf("nonce %q is not the session nonce", ch.NonceB64)
	}
	if time.Until(ch.ExpiresAt) <= 0 || time.Until(ch.ExpiresAt) > time.Minute+time.Second {
		t.Fatalf("expires_at %s is not within the attest TTL", ch.ExpiresAt)
	}

	resp = se.evidence(t, se.svc, ch.AttestID, quoteBundle(t, se.ak, se.node, nonce), akPEM(t, se.ak))
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("evidence: %s %s", resp.Status, body)
	}
	got := decode[wire.SPIREEvidenceResponse](t, resp)
	if got.Tier != "affirming" || got.NodeID != se.node || got.EKSHA256 != se.pin.EKSHA256 || got.Platform != "lab/swtpm" {
		t.Fatalf("response %+v", got)
	}
	if rec, ok := se.c.endorsements.get(se.node); !ok || rec.Tier != "affirming" {
		t.Fatalf("endorsement not recorded: %+v", rec)
	}
	if ev := se.rec.Recent(1)[0]; ev.Action != events.ActionSPIREEvidence || ev.Result != events.ResultOK {
		t.Fatalf("event %+v", ev)
	}

	// Single use.
	resp = se.evidence(t, se.svc, ch.AttestID, quoteBundle(t, se.ak, se.node, nonce), akPEM(t, se.ak))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("reused attest_id: %s", resp.Status)
	}
}

func TestSPIRE_TierIsReported(t *testing.T) {
	se := setupSPIRE(t)
	se.fake.setTier("warning")
	_, ch := se.challenge(t, se.node, leafSHA(t, se.nodeCert))
	resp := se.evidence(t, se.svc, ch.AttestID, quoteBundle(t, se.ak, se.node, spireNonce), akPEM(t, se.ak))
	if got := decode[wire.SPIREEvidenceResponse](t, resp); got.Tier != "warning" {
		t.Fatalf("tier %q", got.Tier)
	}
}

func TestSPIRE_ChallengeRefusals(t *testing.T) {
	se := setupSPIRE(t)

	// A second credential for the same node, chaining to the enrollment CA but
	// not the one pinned.
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ic, err := admission.IssueClientCert(admission.IssueParams{
		NodeID: se.node, EKPub: other.Public(), CACert: se.enrollCA, CAKey: se.enrollKey, Validity: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	host := se.pinnedHost(t, "host-1")

	cases := []struct {
		name, node, sha string
		code            int
		kind            admission.DetectionKind
	}{
		{"unpinned node", "node-unknown", leafSHA(t, se.nodeCert), http.StatusForbidden, admission.DetectUnpinnedClient},
		{"not the pinned cert", se.node, admission.CertSHA256(ic.Cert), http.StatusForbidden, admission.DetectCredentialMismatch},
		{"host pin", "host-1", leafSHA(t, host), http.StatusForbidden, admission.DetectHostKindMismatch},
		{"bad node id", "../x", leafSHA(t, se.nodeCert), http.StatusBadRequest, ""},
		{"bad sha", se.node, "abc", http.StatusBadRequest, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, _ := se.challenge(t, tc.node, tc.sha)
			if resp.StatusCode != tc.code {
				t.Fatalf("status %s, want %d", resp.Status, tc.code)
			}
			if got := detectionKind(t, resp); got != string(tc.kind) {
				t.Fatalf("detection %q, want %q", got, tc.kind)
			}
		})
	}
	if ev := se.rec.Recent(1)[0]; ev.Action != events.ActionSPIREChallenge || ev.Result != events.ResultRejected {
		t.Fatalf("refusal not recorded as a SPIRE challenge event: %+v", ev)
	}
	if se.fake.count() != 0 {
		t.Fatal("a refused challenge reached the verifier")
	}
}

func TestSPIRE_EvidenceRefusals(t *testing.T) {
	wrongAK, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cases := []struct {
		name string
		mk   func(se *spireEnv) ([]byte, string)
		code int
		kind admission.DetectionKind
	}{
		{"other node's evidence", func(se *spireEnv) ([]byte, string) {
			return quoteBundle(t, se.ak, "node-2", spireNonce), akPEM(t, se.ak)
		}, http.StatusConflict, admission.DetectSPIRENodeMismatch},
		{"stale nonce", func(se *spireEnv) ([]byte, string) {
			return quoteBundle(t, se.ak, se.node, bytes.Repeat([]byte{7}, 32)), akPEM(t, se.ak)
		}, http.StatusConflict, admission.DetectSPIRENonceMismatch},
		{"AK not the pinned one", func(se *spireEnv) ([]byte, string) {
			return quoteBundle(t, wrongAK, se.node, spireNonce), akPEM(t, wrongAK)
		}, http.StatusForbidden, admission.DetectSPIREAKMismatch},
		{"pinned AK, quote signed by another key", func(se *spireEnv) ([]byte, string) {
			return quoteBundle(t, wrongAK, se.node, spireNonce), akPEM(t, se.ak)
		}, http.StatusForbidden, admission.DetectSPIREAKMismatch},
		{"not a bundle", func(se *spireEnv) ([]byte, string) {
			return []byte("junk"), akPEM(t, se.ak)
		}, http.StatusBadRequest, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			se := setupSPIRE(t)
			_, ch := se.challenge(t, se.node, leafSHA(t, se.nodeCert))
			ev, ak := tc.mk(se)
			resp := se.evidence(t, se.svc, ch.AttestID, ev, ak)
			if resp.StatusCode != tc.code {
				t.Fatalf("status %s, want %d", resp.Status, tc.code)
			}
			if got := detectionKind(t, resp); got != string(tc.kind) {
				t.Fatalf("detection %q, want %q", got, tc.kind)
			}
			if se.fake.count() != 0 {
				t.Fatal("refused evidence reached the verifier")
			}
			if tc.kind != "" {
				if ev := se.rec.Recent(1)[0]; ev.Action != events.ActionSPIREEvidence || ev.Detail != string(tc.kind) {
					t.Fatalf("event %+v", ev)
				}
			}
		})
	}
}

func TestSPIRE_AttestIDBinding(t *testing.T) {
	t.Run("other services client", func(t *testing.T) {
		se := setupSPIRE(t)
		_, ch := se.challenge(t, se.node, leafSHA(t, se.nodeCert))
		resp := se.evidence(t, se.otherSvc, ch.AttestID, quoteBundle(t, se.ak, se.node, spireNonce), akPEM(t, se.ak))
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status %s", resp.Status)
		}
		// Taken: the rightful client cannot use it afterwards either.
		resp = se.evidence(t, se.svc, ch.AttestID, quoteBundle(t, se.ak, se.node, spireNonce), akPEM(t, se.ak))
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status %s", resp.Status)
		}
	})
	t.Run("expired", func(t *testing.T) {
		se := setupSPIRE(t)
		se.c.attestTTL = time.Millisecond
		_, ch := se.challenge(t, se.node, leafSHA(t, se.nodeCert))
		time.Sleep(5 * time.Millisecond)
		resp := se.evidence(t, se.svc, ch.AttestID, quoteBundle(t, se.ak, se.node, spireNonce), akPEM(t, se.ak))
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status %s", resp.Status)
		}
	})
	t.Run("pin moved since the challenge", func(t *testing.T) {
		se := setupSPIRE(t)
		_, ch := se.challenge(t, se.node, leafSHA(t, se.nodeCert))
		se.pinNode(t, se.node, se.ak) // re-enrolled: a new pinned cert
		resp := se.evidence(t, se.svc, ch.AttestID, quoteBundle(t, se.ak, se.node, spireNonce), akPEM(t, se.ak))
		if resp.StatusCode != http.StatusForbidden || detectionKind(t, resp) != string(admission.DetectCredentialMismatch) {
			t.Fatalf("status %s", resp.Status)
		}
	})
	t.Run("TPM attest_id is not a SPIRE one", func(t *testing.T) {
		se := setupSPIRE(t)
		resp, err := se.client(se.nodeCert).Get(se.srv.URL + wire.PathAttestChallenge)
		if err != nil {
			t.Fatal(err)
		}
		tpmCh := decode[wire.ChallengeResponse](t, resp)
		resp = se.evidence(t, se.svc, tpmCh.AttestID, quoteBundle(t, se.ak, se.node, spireNonce), akPEM(t, se.ak))
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status %s", resp.Status)
		}
	})
}

func TestSPIRE_RoutesAreServicesOnly(t *testing.T) {
	se := setupSPIRE(t)
	// The device listener does not serve the SPIRE routes at all.
	body, _ := json.Marshal(wire.SPIREChallengeRequest{NodeID: se.node, CertSHA256: leafSHA(t, se.nodeCert)})
	resp, err := se.client(se.nodeCert).Post(se.srv.URL+wire.PathSPIREChallenge, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("device listener: %s", resp.Status)
	}
	// servicesOnly refuses a client that does not chain to the services CA.
	w := serveAs(se.c.servicesOnly(se.c.handleSPIREChallenge), leafOf(t, se.nodeCert), http.MethodPost, wire.PathSPIREChallenge, body)
	if w.Code != http.StatusForbidden {
		t.Fatalf("node cert on the services route: %d", w.Code)
	}
}

func TestSPIRESignedMessage(t *testing.T) {
	got := wire.SPIRESignedMessage("ab", []byte{1, 2})
	want := append([]byte("fluidstack-spire-v1\x00ab\x00"), 1, 2)
	if !bytes.Equal(got, want) {
		t.Fatalf("%q", got)
	}
}
