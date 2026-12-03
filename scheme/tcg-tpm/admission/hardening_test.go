// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package admission

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func certWithURIs(t testing.TB, uris ...string) *x509.Certificate {
	t.Helper()
	c := &x509.Certificate{}
	for _, s := range uris {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		c.URIs = append(c.URIs, u)
	}
	return c
}

// An ek-sha256 SAN with an empty value read as "unbound", so the credential
// fell back to the bearer form instead of being refused.
func TestBootstrapEKSHA256_EmptyBindingIsAnError(t *testing.T) {
	c := certWithURIs(t, URNNodeID+"og-1", URNEKSHA256)
	if got, err := BootstrapEKSHA256(c); err == nil {
		t.Fatalf("empty binding read as %q", got)
	}
}

// An empty first SAN hid a second one from the duplicate check.
func TestExtractURN_EmptyThenValueIsAmbiguous(t *testing.T) {
	c := certWithURIs(t, URNNodeID, URNNodeID+"og-1")
	if got, err := NodeIDFromCert(c); err == nil {
		t.Fatalf("read node id %q from two SANs", got)
	}
}

// An uppercase EK SAN was returned as-is and then never matched the lowercase
// fingerprints it is compared with.
func TestEKSHA256FromCert_Canonical(t *testing.T) {
	c := certWithURIs(t, URNNodeID+"og-1", URNEKSHA256+strings.Repeat("AB", 32))
	if _, err := EKSHA256FromCert(c); err == nil {
		t.Fatal("non-canonical EK SAN accepted")
	}
	ca, key := testCA(t)
	bs, err := MintBootstrap(BootstrapParams{NodeID: "og-1", EKSHA256: " " + strings.Repeat("AB", 32), Validity: time.Hour, CACert: ca, CAKey: key})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := BootstrapEKSHA256(bs.Cert); got != strings.Repeat("ab", 32) {
		t.Fatalf("minted binding %q", got)
	}
}

// Upsert trimmed the node id, so a credential for "og-1 " overwrote og-1's pin.
func TestRegistry_NoNodeIDNormalisation(t *testing.T) {
	r := NewRegistry()
	e := Entry{NodeID: "og-1 ", ClientCertSHA256: strings.Repeat("a", 64), EKSHA256: strings.Repeat("b", 64)}
	if err := r.Upsert(e); err == nil {
		t.Fatal("padded node id accepted")
	}
	e.NodeID = "og-1"
	_ = r.Upsert(e)
	if _, ok := r.ByNodeID("og-1 "); ok {
		t.Fatal("lookup normalised the node id")
	}
	e.EKSHA256 = strings.Repeat("z", 64)
	if err := r.Upsert(e); err == nil {
		t.Fatal("non-hex fingerprint accepted")
	}
}

// LoadRegistry took the file as-is: misfiled or malformed pins loaded and a
// Save wrote a fixed temp name that concurrent writers shared.
func TestRegistry_LoadValidatesAndSaveIsPrivate(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	ok := Entry{NodeID: "og-2", ClientCertSHA256: strings.Repeat("a", 64), EKSHA256: strings.Repeat("b", 64)}
	for _, devs := range []map[string]Entry{
		{"og-1": ok},
		{"og-2": {NodeID: "og-2", ClientCertSHA256: "short", EKSHA256: strings.Repeat("b", 64)}},
	} {
		data, _ := json.Marshal(map[string]any{"devices": devs})
		_ = os.WriteFile(bad, data, 0o600)
		if _, err := LoadRegistry(bad); err == nil {
			t.Errorf("loaded %v", devs)
		}
	}
	r := NewRegistry()
	_ = r.Upsert(ok)
	good := filepath.Join(dir, "pins.json")
	if err := r.Save(good); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(good); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	back, err := LoadRegistry(good)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := back.ByNodeID("og-2"); got.ClientCertSHA256 != ok.ClientCertSHA256 {
		t.Fatalf("round trip: %+v", got)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".pins.json.tmp-*")); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}

// A negative validity minted an already-expired certificate.
func TestSignClient_NegativeValidity(t *testing.T) {
	ca, key := testCA(t)
	if _, err := IssueClientCert(IssueParams{NodeID: "og-1", EKPub: newEK(t), CACert: ca, CAKey: key, Validity: -time.Hour}); err == nil {
		t.Fatal("negative validity accepted")
	}
}

// Both server configs refuse a client that offers nothing newer than TLS 1.2,
// and accept the same client at TLS 1.3.
func TestServerTLSConfigs_TLS13Only(t *testing.T) {
	ca, caKey, caPool := newCA(t)
	good := issue(t, ca, caKey, "og-tls", newEK(t))
	reg := NewRegistry()
	if err := reg.Upsert(good.Entry); err != nil {
		t.Fatal(err)
	}
	cc, err := tls.X509KeyPair(good.CertPEM, good.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]*tls.Config{
		"pinning":  NewVerifier(reg, nil).ServerTLSConfig(serverTLSCert(t, ca, caKey), caPool),
		"multi-CA": ServerTLSConfigMultiCA(serverTLSCert(t, ca, caKey), caPool),
	} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		srv.TLS = cfg
		srv.StartTLS()
		for _, maxV := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
				Certificates: []tls.Certificate{cc}, RootCAs: caPool, MaxVersion: maxV,
			}}}
			resp, err := client.Get(srv.URL)
			if err == nil {
				resp.Body.Close()
			}
			if (err == nil) != (maxV == tls.VersionTLS13) {
				t.Errorf("%s: client max %x: err=%v", name, maxV, err)
			}
		}
		srv.Close()
	}
}
