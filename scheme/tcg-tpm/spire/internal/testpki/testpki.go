// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package testpki mints the CAs and credentials the plugin tests use, and a
// fake collector services listener.
package testpki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/spire/internal/earsign"
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// CA is a test certificate authority.
type CA struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

// NewCA mints a self-signed CA.
func NewCA(t testing.TB, cn string) *CA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &CA{Cert: cert, Key: key}
}

// PEM is the CA certificate as PEM.
func (ca *CA) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw})
}

// Leaf mints a certificate for key with the given template fields filled in.
func (ca *CA) Leaf(t testing.TB, tmpl *x509.Certificate, pub any) *x509.Certificate {
	t.Helper()
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore = time.Now().Add(-time.Hour)
	}
	if tmpl.NotAfter.IsZero() {
		tmpl.NotAfter = time.Now().Add(time.Hour)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, pub, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

// Node is an enrolled node's per-node credential.
type Node struct {
	ID       string
	Cert     *x509.Certificate
	Key      *ecdsa.PrivateKey
	EKSHA256 string
	CertPath string
	KeyPath  string
}

// ChainPEM is the node certificate as PEM.
func (n *Node) ChainPEM() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: n.Cert.Raw}))
}

// NewNode mints a TPM per-node credential (node-id and EK SANs) on ca and
// writes it to dir.
func NewNode(t testing.TB, ca *CA, nodeID, dir string, notAfter time.Time) *Node {
	t.Helper()
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ekSHA, _ := admission.EKSHA256(ek.Public())
	sans, err := admission.ClientSANs(nodeID, ekSHA)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert := ca.Leaf(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: nodeID}, URIs: sans, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, key.Public())
	n := &Node{ID: nodeID, Cert: cert, Key: key, EKSHA256: ekSHA}
	n.CertPath, n.KeyPath = WriteCredential(t, dir, nodeID, cert, key)
	return n
}

// NewHostNode mints an SPDM host credential (node-id and kind SANs).
func NewHostNode(t testing.TB, ca *CA, nodeID string) *Node {
	t.Helper()
	sans, err := admission.HostSANs(nodeID)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert := ca.Leaf(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: nodeID}, URIs: sans,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, key.Public())
	return &Node{ID: nodeID, Cert: cert, Key: key}
}

// WriteCredential writes cert and key as PEM files into dir.
func WriteCredential(t testing.TB, dir, name string, cert *x509.Certificate, key *ecdsa.PrivateKey) (certPath, keyPath string) {
	t.Helper()
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	certPath, keyPath = filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

// Collector is a fake collector services listener: it pins one certificate
// per node and answers evidence with a configured verdict.
type Collector struct {
	URL string
	Pin string // SPKI pin of its server certificate

	mu         sync.Mutex
	pins       map[string]string // node -> cert sha256
	eks        map[string]string // node -> EK sha256
	tier       string
	nonce      []byte
	issued     map[string]string // attest_id -> node
	submods    map[string]string
	earFunc    func(nonce []byte) json.RawMessage
	Challenges int
	Evidence   []wire.SPIREEvidenceRequest
	// EARKey signs the EARs the fake collector returns.
	EARKey *ecdsa.PrivateKey
}

// Nonce is the session nonce the fake collector hands out.
var Nonce = []byte("0123456789abcdef0123456789abcdef")

// NewCollector starts a fake collector that accepts clients of servicesCA.
func NewCollector(t testing.TB, servicesCA *CA) *Collector {
	t.Helper()
	earKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &Collector{pins: map[string]string{}, eks: map[string]string{}, issued: map[string]string{}, tier: "affirming", nonce: Nonce, EARKey: earKey}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+wire.PathSPIREChallenge, c.challenge)
	mux.HandleFunc("POST "+wire.PathSPIREEvidence, c.evidence)
	srv := httptest.NewUnstartedServer(mux)

	serverCA := NewCA(t, "collector-ca")
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert := serverCA.Leaf(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: "collector"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, key.Public())
	pool := x509.NewCertPool()
	pool.AddCert(servicesCA.Cert)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{cert.Raw}, PrivateKey: key}},
		ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: pool,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	c.URL, c.Pin = srv.URL, admission.SPKISHA256(cert)
	return c
}

// PinNode pins n's certificate in the fake collector.
func (c *Collector) PinNode(n *Node) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pins[n.ID], c.eks[n.ID] = admission.CertSHA256(n.Cert), n.EKSHA256
}

// SetTier sets the verdict the fake collector returns.
func (c *Collector) SetTier(tier string) { c.mu.Lock(); c.tier = tier; c.mu.Unlock() }

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func refuse(w http.ResponseWriter, code int, kind, detail string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(wire.ErrorResponse{Detection: &wire.Detection{Kind: kind, Detail: detail}, Error: detail})
}

func (c *Collector) challenge(w http.ResponseWriter, r *http.Request) {
	var req wire.SPIREChallengeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		refuse(w, http.StatusBadRequest, "", err.Error())
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Challenges++
	pin, ok := c.pins[req.NodeID]
	switch {
	case !ok:
		refuse(w, http.StatusForbidden, string(admission.DetectUnpinnedClient), "no pin")
		return
	case !strings.EqualFold(pin, req.CertSHA256):
		refuse(w, http.StatusForbidden, string(admission.DetectCredentialMismatch), "not the pinned cert")
		return
	}
	id := "attest-" + req.NodeID
	c.issued[id] = req.NodeID
	_ = json.NewEncoder(w).Encode(wire.SPIREChallengeResponse{
		AttestID: id, NonceB64: b64(c.nonce), ExpiresAt: time.Now().Add(time.Minute),
	})
}

func (c *Collector) evidence(w http.ResponseWriter, r *http.Request) {
	var req wire.SPIREEvidenceRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		refuse(w, http.StatusBadRequest, "", err.Error())
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Evidence = append(c.Evidence, req)
	id := r.URL.Query().Get(wire.QueryAttestID)
	node, ok := c.issued[id]
	if !ok {
		refuse(w, http.StatusForbidden, "", "unknown or already-used attest_id")
		return
	}
	delete(c.issued, id)
	_ = json.NewEncoder(w).Encode(wire.SPIREEvidenceResponse{
		Tier: c.tier, EAR: c.earBody(), NodeID: node, EKSHA256: c.eks[node],
		Platform: "lab/swtpm",
	})
}

// earBody is the ear member of an evidence reply: a Veraison session object
// whose EAR the collector's EAR key signed over the nonce, unless SetEAR
// replaced it.
func (c *Collector) earBody() json.RawMessage {
	if c.earFunc != nil {
		return c.earFunc(c.nonce)
	}
	submods := c.submods
	if submods == nil {
		submods = map[string]string{"TCG_TPM": c.tier}
	}
	tok, err := earsign.Sign(c.EARKey, c.nonce, submods)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return earsign.Session(c.nonce, tok)
}

// SetSubmods sets the EAR submodules and their tiers; nil returns to one
// TCG_TPM submodule at the collector's tier.
func (c *Collector) SetSubmods(m map[string]string) { c.mu.Lock(); c.submods = m; c.mu.Unlock() }

// SetEAR replaces the ear member of evidence replies; f gets the nonce.
func (c *Collector) SetEAR(f func(nonce []byte) json.RawMessage) {
	c.mu.Lock()
	c.earFunc = f
	c.mu.Unlock()
}

// EARPublicPEM is the PEM public key of the collector's EAR key.
func (c *Collector) EARPublicPEM() []byte { return earsign.PublicPEM(c.EARKey) }
