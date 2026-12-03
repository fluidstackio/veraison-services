// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package admission

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestKindFromCert(t *testing.T) {
	ek := URNEKSHA256 + strings.Repeat("ab", 32)
	host := URNKind + KindSPDMHost
	for name, c := range map[string]struct {
		uris    []string
		want    string
		wantErr bool
	}{
		"tpm":           {[]string{URNNodeID + "n", ek}, "", false},
		"host":          {[]string{URNNodeID + "n", host}, KindSPDMHost, false},
		"host and ek":   {[]string{URNNodeID + "n", host, ek}, "", true},
		"two kinds":     {[]string{URNNodeID + "n", host, host}, "", true},
		"unknown kind":  {[]string{URNNodeID + "n", URNKind + "bmc"}, "", true},
		"empty kind":    {[]string{URNNodeID + "n", URNKind}, "", true},
		"bootstrap tpm": {[]string{URNNodeID + "n"}, "", false},
	} {
		got, err := KindFromCert(certWithURIs(t, c.uris...))
		if got != c.want || (err != nil) != c.wantErr {
			t.Errorf("%s: kind %q, err %v", name, got, err)
		}
	}
}

func TestMintBootstrap_Host(t *testing.T) {
	ca, key := testCA(t)
	bs, err := MintBootstrap(BootstrapParams{NodeID: "h-1", Kind: KindSPDMHost, Validity: 7 * 24 * time.Hour, CACert: ca, CAKey: key})
	if err != nil {
		t.Fatal(err)
	}
	if k, err := KindFromCert(bs.Cert); err != nil || k != KindSPDMHost {
		t.Fatalf("kind %q %v", k, err)
	}
	if n, _ := NodeIDFromCert(bs.Cert); n != "h-1" {
		t.Fatalf("node %q", n)
	}
	if ek, err := BootstrapEKSHA256(bs.Cert); ek != "" || err != nil {
		t.Fatalf("host credential carries an EK: %q %v", ek, err)
	}
	for name, p := range map[string]BootstrapParams{
		"over 7 days":  {NodeID: "h", Kind: KindSPDMHost, Validity: 8 * 24 * time.Hour},
		"with an EK":   {NodeID: "h", Kind: KindSPDMHost, EKSHA256: strings.Repeat("ab", 32), Validity: time.Hour},
		"unknown kind": {NodeID: "h", Kind: "bmc", Validity: time.Hour},
	} {
		p.CACert, p.CAKey = ca, key
		if _, err := MintBootstrap(p); err == nil {
			t.Errorf("%s: minted", name)
		}
	}
}

func TestSignHostCSR(t *testing.T) {
	ca, caKey, pool := newCA(t)
	csr, _ := deviceCSR(t)
	ic, err := SignHostCSR(HostIssueParams{NodeID: "h-1", CSR: csr, CACert: ca, CAKey: caKey, Validity: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := NodeIDFromCert(ic.Cert); n != "h-1" {
		t.Fatalf("node %q: the CSR's SAN was used", n)
	}
	if k, _ := KindFromCert(ic.Cert); k != KindSPDMHost {
		t.Fatalf("kind %q", k)
	}
	if _, err := EKSHA256FromCert(ic.Cert); err == nil {
		t.Fatal("host cert carries an EK SAN")
	}
	if ic.Entry.Kind != KindSPDMHost || ic.Entry.EKSHA256 != "" || ic.Entry.ClientCertSHA256 != CertSHA256(ic.Cert) {
		t.Fatalf("entry %+v", ic.Entry)
	}
	if !ChainsTo(ic.Cert, pool) {
		t.Fatal("does not chain")
	}
	csr.Signature[len(csr.Signature)-1] ^= 1
	if _, err := SignHostCSR(HostIssueParams{NodeID: "h-1", CSR: csr, CACert: ca, CAKey: caKey}); err == nil {
		t.Fatal("tampered CSR signed")
	}
}

func TestRegistry_KindsAreExclusive(t *testing.T) {
	fp, ek := strings.Repeat("cd", 32), strings.Repeat("ab", 32)
	r := NewRegistry()
	for name, e := range map[string]Entry{
		"host with ek":  {NodeID: "h", Kind: KindSPDMHost, ClientCertSHA256: fp, EKSHA256: ek},
		"host with ak":  {NodeID: "h", Kind: KindSPDMHost, ClientCertSHA256: fp, AKSHA256: ek},
		"tpm without":   {NodeID: "h", ClientCertSHA256: fp},
		"unknown kind":  {NodeID: "h", Kind: "bmc", ClientCertSHA256: fp},
		"host bad cert": {NodeID: "h", Kind: KindSPDMHost, ClientCertSHA256: "x"},
	} {
		if err := r.Upsert(e); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := r.Upsert(Entry{NodeID: "h", Kind: KindSPDMHost, ClientCertSHA256: fp}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "pins.json")
	if err := r.Save(path); err != nil {
		t.Fatal(err)
	}
	back, err := LoadRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	if e, ok := back.ByNodeID("h"); !ok || e.Kind != KindSPDMHost || e.EKSHA256 != "" {
		t.Fatalf("reloaded %+v", e)
	}
}

func TestVerifyClient_HostKinds(t *testing.T) {
	ca, caKey, _ := newCA(t)
	csr, _ := deviceCSR(t)
	host, err := SignHostCSR(HostIssueParams{NodeID: "h-1", CSR: csr, CACert: ca, CAKey: caKey})
	if err != nil {
		t.Fatal(err)
	}
	tpm := issue(t, ca, caKey, "og-1", newEK(t))
	kindOf := func(err error) DetectionKind {
		var d Detection
		if !errors.As(err, &d) {
			return ""
		}
		return d.Kind
	}

	reg := NewRegistry()
	v := NewVerifier(reg, nil)
	if err := reg.Upsert(host.Entry); err != nil {
		t.Fatal(err)
	}
	if err := v.VerifyClient(host.Cert); err != nil {
		t.Fatalf("pinned host refused: %v", err)
	}

	// A host credential pinned as a TPM device, and the reverse.
	reg.Devices["h-1"] = Entry{NodeID: "h-1", ClientCertSHA256: host.Entry.ClientCertSHA256, EKSHA256: strings.Repeat("ab", 32)}
	if k := kindOf(v.VerifyClient(host.Cert)); k != DetectHostKindMismatch {
		t.Fatalf("host cert on a TPM pin: %q", k)
	}
	reg.Devices["og-1"] = Entry{NodeID: "og-1", Kind: KindSPDMHost, ClientCertSHA256: tpm.Entry.ClientCertSHA256}
	if k := kindOf(v.VerifyClient(tpm.Cert)); k != DetectHostKindMismatch {
		t.Fatalf("TPM cert on a host pin: %q", k)
	}
	// A TPM pin with no EK, written around Upsert, never passes.
	reg.Devices["og-1"] = Entry{NodeID: "og-1", ClientCertSHA256: tpm.Entry.ClientCertSHA256}
	if k := kindOf(v.VerifyClient(tpm.Cert)); k != DetectEKMismatch {
		t.Fatalf("TPM cert on a pin with no EK: %q", k)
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
