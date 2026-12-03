// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// FuzzDecodeSPDMHeader: whatever decodes is a single CBOR map without
// duplicate keys whose keys 3, 4 and 9 are exactly the fields returned.
func FuzzDecodeSPDMHeader(f *testing.F) {
	f.Add(spdmBundle(f, "h", "GPU_0", spdmNonce))
	f.Add([]byte{0xa1, 0x03, 0x61, 'h'})
	f.Add([]byte{0xa2, 0x03, 0x61, 'h', 0x03, 0x61, 'i'})
	f.Add([]byte{0xbf, 0x03, 0x61, 'h', 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		h, err := decodeSPDMHeader(data)
		if err != nil {
			return
		}
		var m map[any]any
		if err := spdmDecMode.Unmarshal(data, &m); err != nil {
			t.Fatalf("accepted %x that is not one map: %v", data, err)
		}
		if m[uint64(3)] != h.NodeID || m[uint64(4)] != h.TargetID {
			t.Fatalf("header %+v differs from map %v", h, m)
		}
		if n, ok := m[uint64(9)].([]byte); !ok || !bytes.Equal(n, h.Nonce) {
			t.Fatalf("nonce %x differs from map %v", h.Nonce, m[uint64(9)])
		}
	})
}

// FuzzSPDMEvidence drives POST /v1/spdm/evidence with arbitrary bodies. Only a
// bundle for the channel's own node carrying the session nonce reaches the
// verifier.
func FuzzSPDMEvidence(f *testing.F) {
	e := setup(f)
	e.useSPDMVeraison(f)
	leaf := leafOf(f, e.pinnedHost(f, "h-fz"))
	sessionURL, _, err := e.c.veraison.openSession()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(spdmBundle(f, "h-fz", "GPU_0", spdmNonce))
	f.Add(spdmBundle(f, "h-other", "GPU_0", spdmNonce))
	f.Add(spdmBundle(f, "h-fz", "GPU_0", []byte{1}))
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, body []byte) {
		pa := &pendingSPDMAttest{sessionURL: sessionURL, nonce: spdmNonce, bindFP: admission.CertSHA256(leaf)}
		if err := e.c.spdmAttests.put("fz", pa, time.Minute); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, wire.PathSPDMEvidence+"?"+wire.QueryAttestID+"=fz", bytes.NewReader(body))
		r.Header.Set("Content-Type", wire.SPDMEvidenceMediaType)
		w := httptest.NewRecorder()
		e.c.handleSPDMEvidence(w, r, leaf)
		checkErrorBody(t, w)
		if w.Code != http.StatusOK {
			return
		}
		h, err := decodeSPDMHeader(body)
		if err != nil || h.NodeID != "h-fz" || !bytes.Equal(h.Nonce, spdmNonce) {
			t.Fatalf("relayed %+v: %v", h, err)
		}
	})
}

// FuzzEnrollHost drives POST /v1/enroll/host. An issued certificate names the
// bootstrap credential's node, is of kind spdm-host and carries no EK.
func FuzzEnrollHost(f *testing.F) {
	e := setup(f)
	leaf := leafOf(f, e.mkHostBootstrap(f, "h-fz"))
	good, _ := json.Marshal(wire.EnrollHostRequest{CSRPEM: mkCSR(f), Agent: "fsattest/0.1.0"})
	f.Add(good)
	f.Add([]byte(`{"csr_pem":"","agent":""}`))
	f.Add([]byte(`{"csr_pem":"x"} {}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		e.c.creds, _ = newOnboardStore("") // a fresh credential each run
		w := serveAs(func(w http.ResponseWriter, r *http.Request) { e.c.handleEnrollHost(w, r, leaf) }, leaf,
			http.MethodPost, wire.PathEnrollHost, body)
		checkErrorBody(t, w)
		if w.Code != http.StatusOK {
			return
		}
		checkHostCert(t, w, "h-fz")
	})
}

// FuzzSPDMRenew drives POST /v1/spdm/renew. A renewed certificate keeps the
// host's node and kind, whatever the CSR asks for.
func FuzzSPDMRenew(f *testing.F) {
	e := setup(f)
	leaf := leafOf(f, e.pinnedHost(f, "h-fz"))
	good, _ := json.Marshal(wire.SPDMRenewRequest{CSRPEM: mkCSR(f)})
	f.Add(good)
	f.Add([]byte(`{"csr_pem":"-----BEGIN CERTIFICATE REQUEST-----\nAA==\n-----END CERTIFICATE REQUEST-----\n"}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		w := serveAs(func(w http.ResponseWriter, r *http.Request) { e.c.handleSPDMRenew(w, r, leaf) }, leaf,
			http.MethodPost, wire.PathSPDMRenew, body)
		checkErrorBody(t, w)
		if w.Code != http.StatusOK {
			return
		}
		checkHostCert(t, w, "h-fz")
	})
}

// checkHostCert asserts a HostCertResponse holds a host cert for node.
func checkHostCert(t *testing.T, w *httptest.ResponseRecorder, node string) {
	t.Helper()
	var resp wire.HostCertResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	cert, err := parseCertPEM(resp.ClientCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := admission.NodeIDFromCert(cert)
	k, _ := admission.KindFromCert(cert)
	if _, err := admission.EKSHA256FromCert(cert); n != node || k != admission.KindSPDMHost || err == nil {
		t.Fatalf("issued node %q kind %q, EK SAN present: %v", n, k, err == nil)
	}
}
