// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package admission

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- helpers ---------------------------------------------------------------

func newCA(t *testing.T) (*x509.Certificate, crypto.Signer, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fs-enrollment-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return cert, key, pool
}

func newEK(t *testing.T) crypto.PublicKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key.Public()
}

func issue(t *testing.T, ca *x509.Certificate, caKey crypto.Signer, nodeID string, ek crypto.PublicKey) *IssuedClient {
	t.Helper()
	ic, err := IssueClientCert(IssueParams{
		NodeID: nodeID, EKPub: ek, CACert: ca, CAKey: caKey, Validity: time.Hour,
	})
	require.NoError(t, err)
	return ic
}

func serverTLSCert(t *testing.T, ca *x509.Certificate, caKey crypto.Signer) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "veraison"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), caKey)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

type sink struct {
	mu sync.Mutex
	d  []Detection
}

func (s *sink) fn() func(Detection) {
	return func(d Detection) { s.mu.Lock(); s.d = append(s.d, d); s.mu.Unlock() }
}
func (s *sink) kinds() []DetectionKind {
	s.mu.Lock()
	defer s.mu.Unlock()
	var k []DetectionKind
	for _, d := range s.d {
		k = append(k, d.Kind)
	}
	return k
}

// --- binding + issuance ----------------------------------------------------

func TestEKBindRoundTrip(t *testing.T) {
	ca, caKey, _ := newCA(t)
	ek := newEK(t)
	ic := issue(t, ca, caKey, "og-cm8100-0001", ek)

	gotNode, err := NodeIDFromCert(ic.Cert)
	require.NoError(t, err)
	assert.Equal(t, "og-cm8100-0001", gotNode)

	wantEK, _ := EKSHA256(ek)
	gotEK, err := EKSHA256FromCert(ic.Cert)
	require.NoError(t, err)
	assert.Equal(t, wantEK, gotEK)
	assert.Equal(t, wantEK, ic.Entry.EKSHA256)
}

func TestVerifyClient_AcceptsPinned(t *testing.T) {
	ca, caKey, _ := newCA(t)
	ic := issue(t, ca, caKey, "og-cm8100-0001", newEK(t))

	reg := NewRegistry()
	require.NoError(t, reg.Upsert(ic.Entry))

	s := &sink{}
	require.NoError(t, NewVerifier(reg, s.fn()).VerifyClient(ic.Cert))
	assert.Empty(t, s.kinds(), "no detection on a matching credential")
}

func TestVerifyClient_UnpinnedFires(t *testing.T) {
	ca, caKey, _ := newCA(t)
	ic := issue(t, ca, caKey, "og-cm8100-0001", newEK(t))

	s := &sink{}
	err := NewVerifier(NewRegistry(), s.fn()).VerifyClient(ic.Cert)
	require.Error(t, err)
	assert.Equal(t, []DetectionKind{DetectUnpinnedClient}, s.kinds())
}

func TestVerifyClient_CredentialMismatchFires(t *testing.T) {
	ca, caKey, _ := newCA(t)
	ic := issue(t, ca, caKey, "og-cm8100-0001", newEK(t))

	// Pin names the device and the right EK, but a different credential.
	e := ic.Entry
	e.ClientCertSHA256 = "00" + e.ClientCertSHA256[2:]
	reg := NewRegistry()
	require.NoError(t, reg.Upsert(e))

	s := &sink{}
	err := NewVerifier(reg, s.fn()).VerifyClient(ic.Cert)
	require.Error(t, err)
	assert.Equal(t, []DetectionKind{DetectCredentialMismatch}, s.kinds())
}

// TestVerifyClient_EKMismatchFires is the headline case: a client credential
// that chains and is pinned, but is bound to a TPM EK other than the one the
// device enrolled with.
func TestVerifyClient_EKMismatchFires(t *testing.T) {
	ca, caKey, _ := newCA(t)
	ic := issue(t, ca, caKey, "og-cm8100-0001", newEK(t))

	// The pin records a different device EK than the cert is bound to.
	e := ic.Entry
	otherEK, _ := EKSHA256(newEK(t))
	e.EKSHA256 = otherEK
	reg := NewRegistry()
	require.NoError(t, reg.Upsert(e))

	s := &sink{}
	err := NewVerifier(reg, s.fn()).VerifyClient(ic.Cert)
	require.Error(t, err)
	assert.Equal(t, []DetectionKind{DetectEKMismatch}, s.kinds())
	assert.Contains(t, err.Error(), "ek-mismatch")
}

func TestVerifyClient_MalformedFires(t *testing.T) {
	ca, caKey, _ := newCA(t)
	// A cert with no binding SANs: chains fine, but is not a device credential.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), caKey)
	cert, _ := x509.ParseCertificate(der)

	s := &sink{}
	err := NewVerifier(NewRegistry(), s.fn()).VerifyClient(cert)
	require.Error(t, err)
	assert.Equal(t, []DetectionKind{DetectMalformedClientCert}, s.kinds())
}

// --- evidence channel binding ----------------------------------------------

func TestCheckEvidenceChannel(t *testing.T) {
	ca, caKey, _ := newCA(t)
	ic := issue(t, ca, caKey, "og-cm8100-0001", newEK(t))
	cs := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{ic.Cert}}

	v := NewVerifier(NewRegistry(), nil)
	require.NoError(t, v.CheckEvidenceChannel(cs, "og-cm8100-0001"))

	s := &sink{}
	v2 := NewVerifier(NewRegistry(), s.fn())
	err := v2.CheckEvidenceChannel(cs, "og-cm8100-0002")
	require.Error(t, err)
	assert.Equal(t, []DetectionKind{DetectChannelIdentityMismatch}, s.kinds())
}

// --- real mTLS handshake ---------------------------------------------------

func TestMTLS_AcceptsPinnedRejectsMismatch(t *testing.T) {
	ca, caKey, caPool := newCA(t)

	good := issue(t, ca, caKey, "og-cm8100-0001", newEK(t))
	reg := NewRegistry()
	require.NoError(t, reg.Upsert(good.Entry))

	s := &sink{}
	v := NewVerifier(reg, s.fn())

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "admitted")
	}))
	srv.TLS = v.ServerTLSConfig(serverTLSCert(t, ca, caKey), caPool)
	srv.StartTLS()
	defer srv.Close()

	call := func(ic *IssuedClient) (int, error) {
		cc, err := tls.X509KeyPair(ic.CertPEM, ic.KeyPEM)
		require.NoError(t, err)
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
			Certificates: []tls.Certificate{cc}, RootCAs: caPool, MinVersion: tls.VersionTLS12,
		}}}
		resp, err := client.Get(srv.URL)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		_, _ = io.ReadAll(resp.Body)
		return resp.StatusCode, nil
	}

	// Pinned credential: handshake succeeds.
	code, err := call(good)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, code)

	// A credential for a device that was never enrolled: handshake must fail, and
	// a detection must fire on the public side.
	rogue := issue(t, ca, caKey, "og-cm8100-9999", newEK(t))
	_, err = call(rogue)
	require.Error(t, err, "unpinned client must be rejected at the TLS layer")
	assert.Contains(t, s.kinds(), DetectUnpinnedClient)
}

// --- pin registry ----------------------------------------------------------

func TestRegistryRoundTrip(t *testing.T) {
	ca, caKey, _ := newCA(t)
	ic := issue(t, ca, caKey, "og-cm8100-0001", newEK(t))

	reg := NewRegistry()
	require.NoError(t, reg.Upsert(ic.Entry))

	path := filepath.Join(t.TempDir(), "pins.json")
	require.NoError(t, reg.Save(path))

	loaded, err := LoadRegistry(path)
	require.NoError(t, err)
	got, ok := loaded.ByNodeID("og-cm8100-0001")
	require.True(t, ok)
	assert.Equal(t, ic.Entry.EKSHA256, got.EKSHA256)
	assert.Equal(t, ic.Entry.ClientCertSHA256, got.ClientCertSHA256)
}

func TestLoadRegistry_MissingFileIsEmpty(t *testing.T) {
	reg, err := LoadRegistry(filepath.Join(t.TempDir(), "nope.json"))
	require.NoError(t, err)
	assert.Empty(t, reg.NodeIDs())
}
