// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package admission

import (
	"crypto/x509"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// FuzzSANExtraction feeds arbitrary URI SANs to the extractors. Whatever they
// accept must be exactly one SAN of the right kind, and an EK fingerprint must
// be canonical.
func FuzzSANExtraction(f *testing.F) {
	ek := strings.Repeat("ab", 32)
	f.Add(URNNodeID+"og-1", URNEKSHA256+ek, "")
	f.Add(URNNodeID, URNNodeID+"og-1", URNEKSHA256)
	f.Add(URNEKSHA256+strings.ToUpper(ek), "urn:other", URNNodeID+"a%20b")
	f.Add(URNNodeID+"h-1", URNKind+KindSPDMHost, "")
	f.Add(URNKind+KindSPDMHost, URNEKSHA256+ek, URNNodeID+"h-1")
	f.Fuzz(func(t *testing.T, a, b, c string) {
		cert := &x509.Certificate{}
		for _, s := range []string{a, b, c} {
			if u, err := url.Parse(s); err == nil && s != "" {
				cert.URIs = append(cert.URIs, u)
			}
		}
		count := func(prefix string) int {
			n := 0
			for _, u := range cert.URIs {
				if strings.HasPrefix(u.String(), prefix) {
					n++
				}
			}
			return n
		}
		if id, err := NodeIDFromCert(cert); err == nil && (id == "" || count(URNNodeID) != 1) {
			t.Fatalf("node id %q from %d SANs", id, count(URNNodeID))
		}
		if fp, err := EKSHA256FromCert(cert); err == nil && (!IsSHA256Hex(fp) || count(URNEKSHA256) != 1) {
			t.Fatalf("ek %q from %d SANs", fp, count(URNEKSHA256))
		}
		bound, err := BootstrapEKSHA256(cert)
		if (count(URNEKSHA256) == 0) != (bound == "" && err == nil) {
			t.Fatalf("binding %q, %v with %d EK SANs", bound, err, count(URNEKSHA256))
		}
		// A certificate reads as a host credential only with exactly one kind
		// SAN and no EK SAN, and as a TPM one only with no kind SAN.
		switch kind, err := KindFromCert(cert); {
		case err != nil:
		case kind == KindSPDMHost && (count(URNKind) != 1 || count(URNEKSHA256) != 0):
			t.Fatalf("host kind from %d kind and %d EK SANs", count(URNKind), count(URNEKSHA256))
		case kind == "" && count(URNKind) != 0:
			t.Fatalf("TPM kind with %d kind SANs", count(URNKind))
		case kind != "" && kind != KindSPDMHost:
			t.Fatalf("unknown kind %q accepted", kind)
		}
	})
}

// FuzzCertificateDER parses arbitrary DER as an EK or client certificate and
// runs every check the collector applies to one. None may panic, and the EK
// extension filter may drop only the subjectAltName OID.
func FuzzCertificateDER(f *testing.F) {
	ca, key := testCA(f)
	bs, err := MintBootstrap(BootstrapParams{NodeID: "og-1", EKSHA256: strings.Repeat("ab", 32), Validity: time.Hour, CACert: ca, CAKey: key})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(bs.Cert.Raw)
	f.Add(ca.Raw)
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x00})
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	reg := NewRegistry()
	v := NewVerifier(reg, nil)
	f.Fuzz(func(t *testing.T, der []byte) {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return
		}
		before := len(cert.UnhandledCriticalExtensions)
		sans := 0
		for _, oid := range cert.UnhandledCriticalExtensions {
			if oid.Equal(oidSubjectAltName) {
				sans++
			}
		}
		AllowTPMEKCriticalExtensions(cert)
		if len(cert.UnhandledCriticalExtensions) != before-sans {
			t.Fatal("filter dropped an extension other than subjectAltName")
		}
		if id, err := NewEKIdentity(cert); err == nil && (!IsSHA256Hex(id.SPKI) || !IsSHA256Hex(id.Cert)) {
			t.Fatalf("identity %+v", id)
		}
		_ = ChainsTo(cert, pool)
		_ = v.VerifyClient(cert)
		_, _ = BootstrapEKSHA256(cert)
		_ = SPKISHA256(cert)
	})
}

// FuzzLoadRegistry loads arbitrary pin files. Anything loaded holds only
// entries Upsert would accept, keyed by their own node id, and survives a
// save and reload unchanged.
func FuzzLoadRegistry(f *testing.F) {
	fp := strings.Repeat("a", 64)
	f.Add([]byte(`{"devices":{"og-1":{"node_id":"og-1","client_cert_sha256":"` + fp + `","ek_sha256":"` + fp + `"}}}`))
	f.Add([]byte(`{"devices":{"og-1":{"node_id":"og-2"}}}`))
	f.Add([]byte(`{"devices":null}`))
	f.Add([]byte(`[]`))
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(dir, "pins.json")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		r, err := LoadRegistry(path)
		if err != nil {
			return
		}
		for id, e := range r.Devices {
			if id != e.NodeID || !IsSHA256Hex(e.ClientCertSHA256) || !IsSHA256Hex(e.EKSHA256) {
				t.Fatalf("loaded %q: %+v", id, e)
			}
		}
		if err := r.Save(path); err != nil {
			t.Fatal(err)
		}
		back, err := LoadRegistry(path)
		if err != nil || !reflect.DeepEqual(back.Devices, r.Devices) {
			t.Fatalf("round trip: %v", err)
		}
	})
}
