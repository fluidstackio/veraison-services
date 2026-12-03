// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package serverplugin_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spiffe/spire-plugin-sdk/pluginsdk"
	"github.com/spiffe/spire-plugin-sdk/plugintest"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/veraison/services/scheme/tcg-tpm/spire/internal/protocol"
	"github.com/veraison/services/scheme/tcg-tpm/spire/internal/testpki"
	"github.com/veraison/services/scheme/tcg-tpm/spire/serverplugin"
)

type env struct {
	dir        string
	enrollCA   *testpki.CA
	servicesCA *testpki.CA
	collector  *testpki.Collector
	svcCert    string
	svcKey     string
	caPath     string
	earKeyPath string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{dir: t.TempDir(), enrollCA: testpki.NewCA(t, "enrollment"), servicesCA: testpki.NewCA(t, "services")}
	e.collector = testpki.NewCollector(t, e.servicesCA)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert := e.servicesCA.Leaf(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: "spire-server"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, key.Public())
	e.svcCert, e.svcKey = testpki.WriteCredential(t, e.dir, "services", cert, key)
	e.caPath = filepath.Join(e.dir, "enrollment-ca.crt")
	if err := os.WriteFile(e.caPath, e.enrollCA.PEM(), 0o644); err != nil {
		t.Fatal(err)
	}
	e.earKeyPath = filepath.Join(e.dir, "ear.pub.pem")
	if err := os.WriteFile(e.earKeyPath, e.collector.EARPublicPEM(), 0o644); err != nil {
		t.Fatal(err)
	}
	return e
}

// hcl is a working plugin_data with extra lines appended; an extra ear_key
// line replaces the default one.
func (e *env) hcl(extra string) string {
	earKey := fmt.Sprintf("ear_key = %q", e.earKeyPath)
	if strings.Contains(extra, "ear_key") {
		earKey = ""
	}
	return fmt.Sprintf(`
collector_url = %q
collector_pins = [%q]
services_cert = %q
services_key = %q
enrollment_ca = %q
%s
%s`, e.collector.URL, e.collector.Pin, e.svcCert, e.svcKey, e.caPath, earKey, extra)
}

// load serves a configured server plugin and returns its client.
func load(t *testing.T, hcl string) (*nodeattestorv1.NodeAttestorPluginClient, error) {
	t.Helper()
	na := new(nodeattestorv1.NodeAttestorPluginClient)
	cc := new(configv1.ConfigServiceClient)
	p := serverplugin.New()
	plugintest.ServeInBackground(t, plugintest.Config{
		PluginServer:   nodeattestorv1.NodeAttestorPluginServer(p),
		PluginClient:   na,
		ServiceServers: []pluginsdk.ServiceServer{configv1.ConfigServiceServer(p)},
		ServiceClients: []pluginsdk.ServiceClient{cc},
	})
	_, err := cc.Configure(context.Background(), &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: "fluidsec"},
		HclConfiguration:  hcl,
	})
	return na, err
}

// agent plays the agent side of one attestation: it sends chainPEM, then signs
// the challenge with key (sign may tamper with the response).
type agent struct {
	chainPEM string
	key      *ecdsa.PrivateKey
	tamper   func(*protocol.Response)
}

func (a agent) attest(t *testing.T, na *nodeattestorv1.NodeAttestorPluginClient) (*nodeattestorv1.AgentAttributes, error) {
	t.Helper()
	stream, err := na.Attest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	pl, _ := protocol.Encode(protocol.Payload{CertChainPEM: a.chainPEM})
	if err := stream.Send(&nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_Payload{Payload: pl}}); err != nil {
		t.Fatal(err)
	}
	msg, err := stream.Recv()
	if err != nil {
		return nil, err
	}
	var ch protocol.Challenge
	if err := protocol.Decode(msg.GetChallenge(), &ch); err != nil {
		t.Fatalf("challenge: %v", err)
	}
	nonce, _ := base64.StdEncoding.DecodeString(ch.NonceB64)
	sig, err := protocol.Sign(a.key, ch.AttestID, nonce)
	if err != nil {
		t.Fatal(err)
	}
	resp := protocol.Response{
		EvidenceB64:  base64.StdEncoding.EncodeToString([]byte("bundle")),
		SignatureB64: base64.StdEncoding.EncodeToString(sig),
		AKPubPEM:     "ak",
	}
	if a.tamper != nil {
		a.tamper(&resp)
	}
	body, _ := protocol.Encode(resp)
	if err := stream.Send(&nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_ChallengeResponse{ChallengeResponse: body}}); err != nil {
		t.Fatal(err)
	}
	msg, err = stream.Recv()
	if err != nil {
		return nil, err
	}
	return msg.GetAgentAttributes(), nil
}

func wantDenied(t *testing.T, err error, substr string) {
	t.Helper()
	if status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), substr) {
		t.Fatalf("want PermissionDenied containing %q, got %v", substr, err)
	}
}

func TestAttest_EnrolledNodeGetsAgentID(t *testing.T) {
	e := newEnv(t)
	n := testpki.NewNode(t, e.enrollCA, "node-1", e.dir, time.Time{})
	e.collector.PinNode(n)
	na, err := load(t, e.hcl(""))
	if err != nil {
		t.Fatal(err)
	}

	attrs, err := agent{chainPEM: n.ChainPEM(), key: n.Key}.attest(t, na)
	if err != nil {
		t.Fatal(err)
	}
	if attrs.SpiffeId != "spiffe://fluidsec/spire/agent/veraison/node-1" {
		t.Fatalf("agent ID %q", attrs.SpiffeId)
	}
	want := []string{"node_id:node-1", "ek_sha256:" + n.EKSHA256, "tier:affirming", "platform:lab/swtpm", "submod:TCG_TPM:affirming"}
	if fmt.Sprint(attrs.SelectorValues) != fmt.Sprint(want) {
		t.Fatalf("selectors %v, want %v", attrs.SelectorValues, want)
	}
	if !attrs.CanReattest {
		t.Fatal("reattestation not allowed")
	}
	if len(e.collector.Evidence) != 1 || e.collector.Evidence[0].AKPubPEM != "ak" {
		t.Fatalf("evidence relayed: %+v", e.collector.Evidence)
	}

	// Reattestation repeats the whole exchange.
	if _, err := (agent{chainPEM: n.ChainPEM(), key: n.Key}).attest(t, na); err != nil {
		t.Fatalf("reattest: %v", err)
	}
	if e.collector.Challenges != 2 {
		t.Fatalf("challenges %d", e.collector.Challenges)
	}
}

func TestAttest_UnpinnedCertRefused(t *testing.T) {
	e := newEnv(t)
	pinned := testpki.NewNode(t, e.enrollCA, "node-1", e.dir, time.Time{})
	e.collector.PinNode(pinned)
	stale := testpki.NewNode(t, e.enrollCA, "node-1", t.TempDir(), time.Time{}) // same node, not the pinned cert
	never := testpki.NewNode(t, e.enrollCA, "node-2", e.dir, time.Time{})
	na, err := load(t, e.hcl(""))
	if err != nil {
		t.Fatal(err)
	}
	_, err = agent{chainPEM: stale.ChainPEM(), key: stale.Key}.attest(t, na)
	wantDenied(t, err, "credential-mismatch")
	_, err = agent{chainPEM: never.ChainPEM(), key: never.Key}.attest(t, na)
	wantDenied(t, err, "unpinned-client")
	if len(e.collector.Evidence) != 0 {
		t.Fatal("evidence was relayed for a refused challenge")
	}
}

func TestAttest_MinTier(t *testing.T) {
	e := newEnv(t)
	n := testpki.NewNode(t, e.enrollCA, "node-1", e.dir, time.Time{})
	e.collector.PinNode(n)

	for _, tc := range []struct {
		minTier, tier string
		ok            bool
	}{
		{"", "warning", false}, // default affirming
		{"", "contraindicated", false},
		{"", "none", false},
		{"", "affirming", true},
		{`min_tier = "warning"`, "warning", true},
		{`min_tier = "warning"`, "contraindicated", false},
	} {
		t.Run(tc.minTier+"/"+tc.tier, func(t *testing.T) {
			e.collector.SetTier(tc.tier)
			na, err := load(t, e.hcl(tc.minTier))
			if err != nil {
				t.Fatal(err)
			}
			attrs, err := agent{chainPEM: n.ChainPEM(), key: n.Key}.attest(t, na)
			if tc.ok {
				if err != nil || !strings.Contains(fmt.Sprint(attrs.SelectorValues), "tier:"+tc.tier) {
					t.Fatalf("%v %v", attrs, err)
				}
				return
			}
			wantDenied(t, err, "below min_tier")
		})
	}
}

func TestAttest_CertificateChecks(t *testing.T) {
	e := newEnv(t)
	otherCA := testpki.NewCA(t, "other")
	foreign := testpki.NewNode(t, otherCA, "node-1", t.TempDir(), time.Time{})
	expired := testpki.NewNode(t, e.enrollCA, "node-2", e.dir, time.Now().Add(-time.Minute))
	host := testpki.NewHostNode(t, e.enrollCA, "host-1")
	e.collector.PinNode(foreign)
	e.collector.PinNode(expired)
	na, err := load(t, e.hcl(""))
	if err != nil {
		t.Fatal(err)
	}
	for name, a := range map[string]agent{
		"other CA": {chainPEM: foreign.ChainPEM(), key: foreign.Key},
		"expired":  {chainPEM: expired.ChainPEM(), key: expired.Key},
		"host":     {chainPEM: host.ChainPEM(), key: host.Key},
		"no cert":  {chainPEM: "nothing"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := a.attest(t, na)
			wantDenied(t, err, "per-node certificate")
		})
	}
	if e.collector.Challenges != 0 {
		t.Fatal("the collector was asked about a certificate the plugin refuses")
	}
}

func TestAttest_ProofOfKey(t *testing.T) {
	e := newEnv(t)
	n := testpki.NewNode(t, e.enrollCA, "node-1", e.dir, time.Time{})
	e.collector.PinNode(n)
	na, err := load(t, e.hcl(""))
	if err != nil {
		t.Fatal(err)
	}
	thief, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, err = agent{chainPEM: n.ChainPEM(), key: thief}.attest(t, na)
	wantDenied(t, err, "proof of the per-node key")
	if len(e.collector.Evidence) != 0 {
		t.Fatal("evidence relayed without proof of the per-node key")
	}
}

func TestAttest_CollectorPinEnforced(t *testing.T) {
	e := newEnv(t)
	n := testpki.NewNode(t, e.enrollCA, "node-1", e.dir, time.Time{})
	e.collector.PinNode(n)
	hcl := strings.Replace(e.hcl(""), e.collector.Pin, strings.Repeat("ab", 32), 1)
	na, err := load(t, hcl)
	if err != nil {
		t.Fatal(err)
	}
	_, err = agent{chainPEM: n.ChainPEM(), key: n.Key}.attest(t, na)
	wantDenied(t, err, "matches no collector_pins entry")
}

func TestConfigure_Validation(t *testing.T) {
	e := newEnv(t)
	for name, hcl := range map[string]string{
		"min_tier contraindicated": e.hcl(`min_tier = "contraindicated"`),
		"http collector":           strings.Replace(e.hcl(""), "https://", "http://", 1),
		"bad pin":                  strings.Replace(e.hcl(""), e.collector.Pin, "xyz", 1),
		"missing CA":               strings.Replace(e.hcl(""), e.caPath, "/nonexistent", 1),
		"bad timeout":              e.hcl(`timeout = "soon"`),
		"no ear_key":               strings.Replace(e.hcl(""), "ear_key", "# ear_key", 1),
		"missing ear_key file":     e.hcl(`ear_key = "/nonexistent"`),
		"ear_key not a key":        e.hcl(`ear_key = "{\"kty\":\"nope\"}"`),
		"ear_key a cert":           e.hcl(fmt.Sprintf("ear_key = %q", e.caPath)),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := load(t, hcl); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("got %v", err)
			}
		})
	}
}
