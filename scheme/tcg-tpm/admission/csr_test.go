// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package admission

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/url"
	"testing"
)

// deviceCSR generates a key on the "device" and a CSR carrying a deliberately
// wrong subject and SANs, to prove the issuer ignores them.
func deviceCSR(t *testing.T) (*x509.CertificateRequest, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("device key: %v", err)
	}
	spoof, _ := url.Parse(URNNodeID + "some-other-node")
	tmpl := &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "attacker-chosen"},
		URIs:    []*url.URL{spoof},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		t.Fatalf("create CSR: %v", err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatalf("parse CSR: %v", err)
	}
	return csr, key
}

func TestSignClientCSR_BindsOurIdentityNotTheCSRs(t *testing.T) {
	caCert, caKey, pool := newCA(t)
	ek := newEK(t)
	csr, _ := deviceCSR(t)

	ic, err := SignClientCSR(CSRIssueParams{
		NodeID: "og-cm8100-0001",
		CSR:    csr,
		EKPub:  ek,
		CACert: caCert,
		CAKey:  caKey,
	})
	if err != nil {
		t.Fatalf("SignClientCSR: %v", err)
	}

	// The node-id is the one we set, never the CSR's spoofed SAN.
	gotNode, err := NodeIDFromCert(ic.Cert)
	if err != nil {
		t.Fatalf("NodeIDFromCert: %v", err)
	}
	if gotNode != "og-cm8100-0001" {
		t.Fatalf("node-id = %q, want the issuer-set id (CSR SAN must be ignored)", gotNode)
	}

	// The EK binding is the EK we proved, carried in the cert and the pin.
	wantEK, _ := EKSHA256(ek)
	gotEK, err := EKSHA256FromCert(ic.Cert)
	if err != nil {
		t.Fatalf("EKSHA256FromCert: %v", err)
	}
	if gotEK != wantEK {
		t.Fatalf("EK SAN = %q, want %q", gotEK, wantEK)
	}
	if ic.Entry.NodeID != "og-cm8100-0001" || ic.Entry.EKSHA256 != wantEK {
		t.Fatalf("pin entry not derived from issued cert: %+v", ic.Entry)
	}
	if ic.Entry.ClientCertSHA256 != CertSHA256(ic.Cert) {
		t.Fatalf("pin cert fingerprint does not match issued cert")
	}

	// The issued cert is a usable client credential chaining to the CA.
	if !ChainsTo(ic.Cert, pool) {
		t.Fatalf("issued cert does not chain to the enrollment CA")
	}
}

func TestSignClientCSR_RejectsTamperedCSR(t *testing.T) {
	caCert, caKey, _ := newCA(t)
	ek := newEK(t)
	csr, _ := deviceCSR(t)
	csr.Signature = append([]byte(nil), csr.Signature...)
	csr.Signature[0] ^= 0xff // break the CSR self-signature

	_, err := SignClientCSR(CSRIssueParams{
		NodeID: "og-cm8100-0002",
		CSR:    csr,
		EKPub:  ek,
		CACert: caCert,
		CAKey:  caKey,
	})
	if err == nil {
		t.Fatalf("expected an error for a CSR with a broken signature")
	}
}

func TestRenewClientCSR_KeepsNodeAndEKBinding(t *testing.T) {
	caCert, caKey, _ := newCA(t)
	ek := newEK(t)
	wantEK, _ := EKSHA256(ek)

	// Enroll once.
	csr1, _ := deviceCSR(t)
	first, err := SignClientCSR(CSRIssueParams{
		NodeID: "og-cm8100-0007", CSR: csr1, EKPub: ek, CACert: caCert, CAKey: caKey,
	})
	if err != nil {
		t.Fatalf("SignClientCSR: %v", err)
	}

	// Renew from a fresh device CSR, with only the pinned EK fingerprint on hand.
	csr2, _ := deviceCSR(t)
	renewed, err := RenewClientCSR(RenewParams{
		NodeID:   first.Entry.NodeID,
		CSR:      csr2,
		EKSHA256: first.Entry.EKSHA256,
		CACert:   caCert,
		CAKey:    caKey,
	})
	if err != nil {
		t.Fatalf("RenewClientCSR: %v", err)
	}

	gotNode, _ := NodeIDFromCert(renewed.Cert)
	gotEK, _ := EKSHA256FromCert(renewed.Cert)
	if gotNode != "og-cm8100-0007" || gotEK != wantEK {
		t.Fatalf("renewed cert lost its binding: node=%q ek=%q", gotNode, gotEK)
	}
	if renewed.Entry.ClientCertSHA256 == first.Entry.ClientCertSHA256 {
		t.Fatalf("renewed cert should be a distinct credential (new fingerprint)")
	}
	if renewed.Entry.EKSHA256 != wantEK {
		t.Fatalf("renewed pin EK = %q, want %q", renewed.Entry.EKSHA256, wantEK)
	}
}

func TestChainsTo_RejectsForeignCA(t *testing.T) {
	caCert, caKey, pool := newCA(t)
	_, _, otherPool := newCA(t)
	ek := newEK(t)
	csr, _ := deviceCSR(t)

	ic, err := SignClientCSR(CSRIssueParams{
		NodeID: "og-cm8100-0003", CSR: csr, EKPub: ek, CACert: caCert, CAKey: caKey,
	})
	if err != nil {
		t.Fatalf("SignClientCSR: %v", err)
	}
	if !ChainsTo(ic.Cert, pool) {
		t.Fatalf("cert should chain to its own CA")
	}
	if ChainsTo(ic.Cert, otherPool) {
		t.Fatalf("cert must not chain to an unrelated CA")
	}
}
