// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package agentplugin_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spiffe/spire-plugin-sdk/pluginsdk"
	"github.com/spiffe/spire-plugin-sdk/plugintest"
	agentnav1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/agent/nodeattestor/v1"
	servernav1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/veraison/services/scheme/tcg-tpm/spire/agentplugin"
	"github.com/veraison/services/scheme/tcg-tpm/spire/internal/protocol"
	"github.com/veraison/services/scheme/tcg-tpm/spire/internal/testpki"
	"github.com/veraison/services/scheme/tcg-tpm/spire/serverplugin"
)

// fakeTPM records what it was asked to quote.
type fakeTPM struct {
	node  string
	nonce []byte
	err   error
}

func (f *fakeTPM) Quote(_ context.Context, nodeID string, nonce []byte) ([]byte, error) {
	f.node, f.nonce = nodeID, nonce
	if f.err != nil {
		return nil, f.err
	}
	return append([]byte("bundle:"), nonce...), nil
}

func (f *fakeTPM) AKPublicPEM(context.Context) (string, error) { return "AK PEM", nil }

func loadAgent(t *testing.T, tpm agentplugin.TPM, hcl string) (*agentnav1.NodeAttestorPluginClient, error) {
	t.Helper()
	p := agentplugin.New()
	if tpm != nil {
		p.NewTPM = func(*agentplugin.Config) agentplugin.TPM { return tpm }
	}
	na := new(agentnav1.NodeAttestorPluginClient)
	cc := new(configv1.ConfigServiceClient)
	plugintest.ServeInBackground(t, plugintest.Config{
		PluginServer:   agentnav1.NodeAttestorPluginServer(p),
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

func credHCL(n *testpki.Node, extra string) string {
	return fmt.Sprintf("client_cert = %q\nclient_key = %q\n%s", n.CertPath, n.KeyPath, extra)
}

func challenge(t *testing.T, id string, nonce []byte) []byte {
	t.Helper()
	b, _ := protocol.Encode(protocol.Challenge{AttestID: id, NonceB64: base64.StdEncoding.EncodeToString(nonce)})
	return b
}

func TestAidAttestation_AnswersWithQuoteAndProof(t *testing.T) {
	ca := testpki.NewCA(t, "enrollment")
	n := testpki.NewNode(t, ca, "node-1", t.TempDir(), time.Time{})
	tpm := &fakeTPM{}
	na, err := loadAgent(t, tpm, credHCL(n, ""))
	if err != nil {
		t.Fatal(err)
	}

	stream, err := na.AidAttestation(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	msg, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	var pl protocol.Payload
	if err := protocol.Decode(msg.GetPayload(), &pl); err != nil {
		t.Fatal(err)
	}
	if pl.CertChainPEM != n.ChainPEM() {
		t.Fatal("payload is not the per-node certificate")
	}

	nonce := bytes.Repeat([]byte{9}, 32)
	if err := stream.Send(&agentnav1.Challenge{Challenge: challenge(t, "id-1", nonce)}); err != nil {
		t.Fatal(err)
	}
	msg, err = stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	var resp protocol.Response
	if err := protocol.Decode(msg.GetChallengeResponse(), &resp); err != nil {
		t.Fatal(err)
	}
	if tpm.node != "node-1" || !bytes.Equal(tpm.nonce, nonce) {
		t.Fatalf("quoted for %q over %x", tpm.node, tpm.nonce)
	}
	ev, _ := base64.StdEncoding.DecodeString(resp.EvidenceB64)
	if !bytes.Equal(ev, append([]byte("bundle:"), nonce...)) || resp.AKPubPEM != "AK PEM" {
		t.Fatalf("response %+v", resp)
	}
	sig, _ := base64.StdEncoding.DecodeString(resp.SignatureB64)
	if err := protocol.Verify(n.Cert.PublicKey, "id-1", nonce, sig); err != nil {
		t.Fatalf("proof: %v", err)
	}
}

func TestAidAttestation_RefusesBadChallenges(t *testing.T) {
	ca := testpki.NewCA(t, "enrollment")
	n := testpki.NewNode(t, ca, "node-1", t.TempDir(), time.Time{})
	for name, ch := range map[string][]byte{
		"short nonce":    challenge(t, "id", []byte("1234567")),
		"long nonce":     challenge(t, "id", bytes.Repeat([]byte{1}, 65)),
		"no attest id":   challenge(t, "", bytes.Repeat([]byte{1}, 32)),
		"not json":       []byte("nonce"),
		"unknown fields": []byte(`{"attest_id":"a","nonce_b64":"AAAAAAAAAAA=","x":1}`),
	} {
		t.Run(name, func(t *testing.T) {
			tpm := &fakeTPM{}
			na, err := loadAgent(t, tpm, credHCL(n, ""))
			if err != nil {
				t.Fatal(err)
			}
			stream, _ := na.AidAttestation(context.Background())
			if _, err := stream.Recv(); err != nil {
				t.Fatal(err)
			}
			_ = stream.Send(&agentnav1.Challenge{Challenge: ch})
			if _, err := stream.Recv(); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("got %v", err)
			}
			if tpm.nonce != nil {
				t.Fatal("the TPM was quoted for a bad challenge")
			}
		})
	}
}

func TestAidAttestation_TPMFailure(t *testing.T) {
	ca := testpki.NewCA(t, "enrollment")
	n := testpki.NewNode(t, ca, "node-1", t.TempDir(), time.Time{})
	na, err := loadAgent(t, &fakeTPM{err: errors.New("TPM busy")}, credHCL(n, ""))
	if err != nil {
		t.Fatal(err)
	}
	stream, _ := na.AidAttestation(context.Background())
	_, _ = stream.Recv()
	_ = stream.Send(&agentnav1.Challenge{Challenge: challenge(t, "id", bytes.Repeat([]byte{1}, 32))})
	if _, err := stream.Recv(); status.Code(err) != codes.Internal || !strings.Contains(err.Error(), "TPM busy") {
		t.Fatalf("got %v", err)
	}
}

func TestConfigure_Validation(t *testing.T) {
	ca := testpki.NewCA(t, "enrollment")
	n := testpki.NewNode(t, ca, "node-1", t.TempDir(), time.Time{})
	other := testpki.NewNode(t, ca, "node-2", t.TempDir(), time.Time{})
	for name, hcl := range map[string]string{
		"no credential": `tpm = "device:/dev/tpmrm0"`,
		"key mismatch":  fmt.Sprintf("client_cert = %q\nclient_key = %q", n.CertPath, other.KeyPath),
		"missing file":  fmt.Sprintf("client_cert = %q\nclient_key = %q", "/nonexistent", n.KeyPath),
		"malformed hcl": "client_cert = ",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := loadAgent(t, &fakeTPM{}, hcl); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("got %v", err)
			}
		})
	}
}

// TestExecTPM runs the exec path against stand-ins for fs-tpm-attestor and
// tpm2_readpublic that record their argv.
func TestExecTPM(t *testing.T) {
	dir := t.TempDir()
	ak, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(ak.Public())
	akPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if err := os.WriteFile(filepath.Join(dir, "ak.pem"), akPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	attestor := filepath.Join(dir, "fs-tpm-attestor")
	readpublic := filepath.Join(dir, "tpm2_readpublic")
	script := func(path, body string) {
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script(attestor, `echo "$@" > `+dir+`/attestor.args; printf 'CBOR'`)
	// -o is the 8th argument: -T tpm -c ctx -f pem -o out
	script(readpublic, `echo "$@" > `+dir+`/readpublic.args; cp `+dir+`/ak.pem "$8"`)

	ca := testpki.NewCA(t, "enrollment")
	n := testpki.NewNode(t, ca, "node-1", dir, time.Time{})
	na, err := loadAgent(t, nil, credHCL(n, fmt.Sprintf(
		"attestor = %q\nreadpublic = %q\ntpm = \"swtpm:host=127.0.0.1,port=2321\"\nak_ctx = \"0x81010002\"\npcrs = \"sha256:0,1,4,7\"",
		attestor, readpublic)))
	if err != nil {
		t.Fatal(err)
	}
	stream, _ := na.AidAttestation(context.Background())
	_, _ = stream.Recv()
	nonce := bytes.Repeat([]byte{0xab}, 32)
	_ = stream.Send(&agentnav1.Challenge{Challenge: challenge(t, "id", nonce)})
	msg, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	var resp protocol.Response
	_ = protocol.Decode(msg.GetChallengeResponse(), &resp)
	if ev, _ := base64.StdEncoding.DecodeString(resp.EvidenceB64); string(ev) != "CBOR" || resp.AKPubPEM != string(akPEM) {
		t.Fatalf("response %+v", resp)
	}
	args, _ := os.ReadFile(filepath.Join(dir, "attestor.args"))
	want := "quote --node-id node-1 --nonce " + base64.StdEncoding.EncodeToString(nonce) +
		" --tpm swtpm:host=127.0.0.1,port=2321 --ak-ctx 0x81010002 --pcrs sha256:0,1,4,7 --out -"
	if strings.TrimSpace(string(args)) != want {
		t.Fatalf("attestor argv %q", args)
	}
	args, _ = os.ReadFile(filepath.Join(dir, "readpublic.args"))
	if !strings.HasPrefix(string(args), "-T swtpm:host=127.0.0.1,port=2321 -c 0x81010002 -f pem -o ") {
		t.Fatalf("readpublic argv %q", args)
	}
}

// TestAgentAndServer runs one attestation between the two plugins, as SPIRE
// pumps the agent's stream into the server's, against a fake collector.
func TestAgentAndServer(t *testing.T) {
	dir := t.TempDir()
	enrollCA, servicesCA := testpki.NewCA(t, "enrollment"), testpki.NewCA(t, "services")
	collector := testpki.NewCollector(t, servicesCA)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	svc := servicesCA.Leaf(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: "spire-server"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, key.Public())
	svcCert, svcKey := testpki.WriteCredential(t, dir, "services", svc, key)
	caPath := filepath.Join(dir, "enrollment-ca.crt")
	_ = os.WriteFile(caPath, enrollCA.PEM(), 0o644)
	earPath := filepath.Join(dir, "ear.pem")
	_ = os.WriteFile(earPath, collector.EARPublicPEM(), 0o644)

	sp := serverplugin.New()
	server := new(servernav1.NodeAttestorPluginClient)
	scc := new(configv1.ConfigServiceClient)
	plugintest.ServeInBackground(t, plugintest.Config{
		PluginServer: servernav1.NodeAttestorPluginServer(sp), PluginClient: server,
		ServiceServers: []pluginsdk.ServiceServer{configv1.ConfigServiceServer(sp)},
		ServiceClients: []pluginsdk.ServiceClient{scc},
	})
	if _, err := scc.Configure(context.Background(), &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: "fluidsec"},
		HclConfiguration: fmt.Sprintf("collector_url = %q\ncollector_pins = [%q]\nservices_cert = %q\nservices_key = %q\nenrollment_ca = %q\near_key = %q",
			collector.URL, collector.Pin, svcCert, svcKey, caPath, earPath),
	}); err != nil {
		t.Fatal(err)
	}

	run := func(n *testpki.Node) (*servernav1.AgentAttributes, error) {
		tpm := &fakeTPM{}
		agent, err := loadAgent(t, tpm, credHCL(n, ""))
		if err != nil {
			t.Fatal(err)
		}
		as, _ := agent.AidAttestation(context.Background())
		ss, _ := server.Attest(context.Background())
		msg, err := as.Recv()
		if err != nil {
			return nil, err
		}
		_ = ss.Send(&servernav1.AttestRequest{Request: &servernav1.AttestRequest_Payload{Payload: msg.GetPayload()}})
		sr, err := ss.Recv()
		if err != nil {
			return nil, err
		}
		_ = as.Send(&agentnav1.Challenge{Challenge: sr.GetChallenge()})
		msg, err = as.Recv()
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(tpm.nonce, testpki.Nonce) {
			t.Fatalf("agent quoted over %x, not the collector's nonce", tpm.nonce)
		}
		_ = ss.Send(&servernav1.AttestRequest{Request: &servernav1.AttestRequest_ChallengeResponse{ChallengeResponse: msg.GetChallengeResponse()}})
		sr, err = ss.Recv()
		if err != nil {
			return nil, err
		}
		return sr.GetAgentAttributes(), nil
	}

	n := testpki.NewNode(t, enrollCA, "node-1", dir, time.Time{})
	collector.PinNode(n)
	attrs, err := run(n)
	if err != nil {
		t.Fatal(err)
	}
	if attrs.SpiffeId != "spiffe://fluidsec/spire/agent/veraison/node-1" {
		t.Fatalf("agent ID %q", attrs.SpiffeId)
	}
	ev, _ := base64.StdEncoding.DecodeString(collector.Evidence[0].EvidenceB64)
	if !bytes.Equal(ev, append([]byte("bundle:"), testpki.Nonce...)) || collector.Evidence[0].AKPubPEM != "AK PEM" {
		t.Fatalf("relayed evidence %+v", collector.Evidence[0])
	}

	unpinned := testpki.NewNode(t, enrollCA, "node-2", dir, time.Time{})
	if _, err := run(unpinned); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("unpinned node: %v", err)
	}
	collector.PinNode(unpinned)
	collector.SetTier("warning")
	if _, err := run(unpinned); status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), "below min_tier") {
		t.Fatalf("warning tier: %v", err)
	}
}
