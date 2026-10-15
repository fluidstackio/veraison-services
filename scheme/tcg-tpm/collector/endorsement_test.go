// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/events"
)

// setupServices starts the services API on an httptest listener. The listener
// trusts both the services CA and an unrelated CA, so a non-services client can
// complete the handshake and be refused by the servicesOnly middleware (a 403),
// exercising the application-layer check that also guards the route-group
// deployment. The production separate listener trusts the services CA alone.
func setupServices(t *testing.T) (*endorsementStore, *httptest.Server, func(tls.Certificate) *http.Client, tls.Certificate, tls.Certificate) {
	t.Helper()
	servicesCA, servicesKey := mkCA(t, "services")
	otherCA, otherKey := mkCA(t, "other")
	serverCA, serverCAKey := mkCA(t, "server-ca")
	serverCert := mkServerCert(t, serverCA, serverCAKey)

	store, _ := newEndorsementStore("")
	servicesPool := x509.NewCertPool()
	servicesPool.AddCert(servicesCA)

	c := &collector{endorsements: store, servicesPool: servicesPool}

	srv := httptest.NewUnstartedServer(c.servicesHandler())
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(servicesCA)
	clientCAs.AddCert(otherCA)
	srv.TLS = admission.ServerTLSConfigMultiCA(serverCert, clientCAs)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	serverCAPool := x509.NewCertPool()
	serverCAPool.AddCert(serverCA)
	client := func(cert tls.Certificate) *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			RootCAs:      serverCAPool,
		}}}
	}

	svc := mkClientCert(t, servicesCA, servicesKey, "svc-consumer")
	other := mkClientCert(t, otherCA, otherKey, "intruder")
	return store, srv, client, svc, other
}

func TestServices_StoreThenServe(t *testing.T) {
	store, srv, client, svc, _ := setupServices(t)
	raw := []byte(`{"ear.status":"affirming","iss":"veraison"}`)
	store.put("og-svc", events.TierAffirming, "opengear-cm8100/25.11.2", time.Now(), raw)

	resp, err := client(svc).Get(srv.URL + "/v1/devices/og-svc/endorsement")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %s, want 200", resp.Status)
	}
	rec := decode[endorsementRecord](t, resp)
	if rec.NodeID != "og-svc" || rec.Tier != events.TierAffirming || rec.Platform != "opengear-cm8100/25.11.2" {
		t.Fatalf("unexpected envelope: %+v", rec)
	}
	if string(rec.EAR) != string(raw) {
		t.Fatalf("EAR not verbatim: got %s, want %s", rec.EAR, raw)
	}
	if rec.At.IsZero() {
		t.Fatalf("missing timestamp")
	}
}

func TestServices_WrapsNonJSONEAR(t *testing.T) {
	store, srv, client, svc, _ := setupServices(t)
	// A bare JWT is not JSON; it must come back embedded as a JSON string.
	store.put("og-jwt", events.TierWarning, "", time.Now(), []byte("aaa.bbb.ccc"))

	resp, err := client(svc).Get(srv.URL + "/v1/devices/og-jwt/endorsement")
	if err != nil {
		t.Fatal(err)
	}
	rec := decode[endorsementRecord](t, resp)
	if string(rec.EAR) != `"aaa.bbb.ccc"` {
		t.Fatalf("non-JSON EAR not wrapped: %s", rec.EAR)
	}
}

func TestServices_ListDevices(t *testing.T) {
	store, srv, client, svc, _ := setupServices(t)
	store.put("og-b", events.TierAffirming, "", time.Now(), []byte(`{"ear.status":"affirming"}`))
	store.put("og-a", events.TierWarning, "", time.Now(), []byte(`{"ear.status":"warning"}`))

	resp, err := client(svc).Get(srv.URL + "/v1/devices")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %s, want 200", resp.Status)
	}
	list := decode[endorsementList](t, resp)
	if len(list.Devices) != 2 || list.Devices[0].NodeID != "og-a" || list.Devices[1].NodeID != "og-b" {
		t.Fatalf("unexpected (unsorted?) list: %+v", list.Devices)
	}
	if list.Devices[0].Tier != events.TierWarning {
		t.Fatalf("summary tier wrong: %+v", list.Devices[0])
	}
}

func TestServices_UnknownDevice404(t *testing.T) {
	_, srv, client, svc, _ := setupServices(t)
	resp, err := client(svc).Get(srv.URL + "/v1/devices/nope/endorsement")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status %s, want 404", resp.Status)
	}
	resp.Body.Close()
}

func TestServices_NonServicesCertRefused(t *testing.T) {
	store, srv, client, _, other := setupServices(t)
	store.put("og-svc", events.TierAffirming, "", time.Now(), []byte(`{"ear.status":"affirming"}`))

	resp, err := client(other).Get(srv.URL + "/v1/devices/og-svc/endorsement")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-services cert: status %s, want 403", resp.Status)
	}
	resp.Body.Close()
}
