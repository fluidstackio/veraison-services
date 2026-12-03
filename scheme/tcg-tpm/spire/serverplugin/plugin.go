// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package serverplugin is the server half of the veraison SPIRE node attestor.
// It decides nothing about the TPM itself: it checks the agent's per-node
// certificate, asks the TCG-TPM collector for a challenge for that pinned
// certificate, checks the agent's proof of key possession, and has the
// collector appraise the agent's quote through Veraison. The verdict is read
// from the EAR Veraison signed, checked against a pinned key and this
// attestation's nonce; an agent ID is issued only when every EAR submodule is
// at or above min_tier.
package serverplugin

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/hcl"
	"github.com/spiffe/spire-plugin-sdk/pluginsdk"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/spire/internal/protocol"
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// Config is the plugin_data block.
type Config struct {
	// CollectorURL is the collector's services listener, https://host:port.
	CollectorURL string `hcl:"collector_url"`
	// CollectorPins are hex sha-256 SPKI fingerprints; the collector's server
	// certificate must match one of them.
	CollectorPins []string `hcl:"collector_pins"`
	// ServicesCert and ServicesKey are the services client credential, PEM.
	ServicesCert string `hcl:"services_cert"`
	ServicesKey  string `hcl:"services_key"`
	// EnrollmentCA is the PEM bundle of the CA that signs per-node certificates.
	EnrollmentCA string `hcl:"enrollment_ca"`
	// MinTier is the lowest verdict that earns an agent ID: affirming (the
	// default) or warning.
	MinTier string `hcl:"min_tier"`
	// Timeout bounds one attestation, collector and Veraison round trips
	// included. Default 60s.
	Timeout string `hcl:"timeout"`
	// EARKey is Veraison's EAR verification key: an inline JWK on one line, or
	// the path of a file holding a JWK, a copy of
	// /.well-known/veraison/verification, or a PEM public key. Every verdict
	// is taken from an EAR this key signed.
	EARKey string `hcl:"ear_key"`
}

// tierRank orders verdicts; a higher rank is more trustworthy.
var tierRank = map[string]int{"affirming": 3, "warning": 2, "contraindicated": 1, "none": 0}

// nodeIDRe is the collector's node id shape. It becomes a path segment of the
// agent ID and a selector value.
var nodeIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

type state struct {
	trustDomain string
	base        string
	http        *http.Client
	roots       *x509.CertPool
	minTier     string
	timeout     time.Duration
	ear         *earKey
}

// Plugin implements the server-side NodeAttestor.
type Plugin struct {
	nodeattestorv1.UnimplementedNodeAttestorServer
	configv1.UnimplementedConfigServer

	mu     sync.RWMutex
	st     *state
	logger hclog.Logger
	now    func() time.Time
}

var (
	_ pluginsdk.NeedsLogger             = (*Plugin)(nil)
	_ nodeattestorv1.NodeAttestorServer = (*Plugin)(nil)
	_ configv1.ConfigServer             = (*Plugin)(nil)
)

// New returns an unconfigured plugin.
func New() *Plugin { return &Plugin{logger: hclog.NewNullLogger(), now: time.Now} }

// SetLogger is called by the plugin framework.
func (p *Plugin) SetLogger(l hclog.Logger) { p.logger = l }

// Configure reads plugin_data and the trust domain.
func (p *Plugin) Configure(_ context.Context, req *configv1.ConfigureRequest) (*configv1.ConfigureResponse, error) {
	cfg := &Config{MinTier: "affirming", Timeout: "60s"}
	if err := hcl.Decode(cfg, req.HclConfiguration); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "decoding plugin_data: %v", err)
	}
	st, err := newState(req.GetCoreConfiguration().GetTrustDomain(), cfg)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "%v", err)
	}
	p.mu.Lock()
	p.st = st
	p.mu.Unlock()
	return &configv1.ConfigureResponse{}, nil
}

func newState(trustDomain string, cfg *Config) (*state, error) {
	switch {
	case trustDomain == "":
		return nil, fmt.Errorf("trust domain is required")
	case !strings.HasPrefix(cfg.CollectorURL, "https://"):
		return nil, fmt.Errorf("collector_url is required and must be https://")
	case len(cfg.CollectorPins) == 0:
		return nil, fmt.Errorf("collector_pins is required")
	case cfg.ServicesCert == "" || cfg.ServicesKey == "":
		return nil, fmt.Errorf("services_cert and services_key are required")
	case cfg.EnrollmentCA == "":
		return nil, fmt.Errorf("enrollment_ca is required")
	case cfg.MinTier != "affirming" && cfg.MinTier != "warning":
		return nil, fmt.Errorf("min_tier must be affirming or warning, not %q", cfg.MinTier)
	}
	ek, err := loadEARKey(cfg.EARKey)
	if err != nil {
		return nil, err
	}
	timeout, err := time.ParseDuration(cfg.Timeout)
	if err != nil || timeout <= 0 {
		return nil, fmt.Errorf("timeout must be a positive duration")
	}
	pins := map[string]bool{}
	for _, pin := range cfg.CollectorPins {
		pin = strings.ToLower(strings.TrimSpace(pin))
		if !admission.IsSHA256Hex(pin) {
			return nil, fmt.Errorf("collector_pins: %q is not a hex sha-256", pin)
		}
		pins[pin] = true
	}
	cert, err := tls.LoadX509KeyPair(cfg.ServicesCert, cfg.ServicesKey)
	if err != nil {
		return nil, fmt.Errorf("services credential: %w", err)
	}
	caPEM, err := os.ReadFile(cfg.EnrollmentCA)
	if err != nil {
		return nil, fmt.Errorf("enrollment_ca: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("enrollment_ca holds no certificates")
	}
	return &state{
		trustDomain: trustDomain,
		base:        strings.TrimRight(cfg.CollectorURL, "/"),
		http:        pinnedClient(cert, pins),
		roots:       roots,
		minTier:     cfg.MinTier,
		timeout:     timeout,
		ear:         ek,
	}, nil
}

// pinnedClient is an mTLS client that trusts the collector by SPKI pin alone.
// TLS 1.3 only; redirects are not followed.
func pinnedClient(cert tls.Certificate, pins map[string]bool) *http.Client {
	tc := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		// The pin below replaces chain and name verification.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("collector presented no certificate")
			}
			if got := admission.SPKISHA256(cs.PeerCertificates[0]); !pins[got] {
				return fmt.Errorf("collector SPKI %s matches no collector_pins entry", got)
			}
			return nil
		},
	}
	return &http.Client{
		Transport:     &http.Transport{TLSClientConfig: tc},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (p *Plugin) state() (*state, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.st == nil {
		return nil, status.Error(codes.FailedPrecondition, "not configured")
	}
	return p.st, nil
}

// node is what the agent's certificate says about it.
type node struct {
	leaf     *x509.Certificate
	nodeID   string
	ekSHA256 string
}

// Attest runs one exchange: certificate, challenge, quote, verdict.
func (p *Plugin) Attest(stream nodeattestorv1.NodeAttestor_AttestServer) error {
	st, err := p.state()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(stream.Context(), st.timeout)
	defer cancel()

	req, err := stream.Recv()
	if err != nil {
		return err
	}
	var pl protocol.Payload
	if err := protocol.Decode(req.GetPayload(), &pl); err != nil {
		return status.Errorf(codes.InvalidArgument, "payload: %v", err)
	}
	n, err := p.checkCert(st, pl.CertChainPEM)
	if err != nil {
		return status.Errorf(codes.PermissionDenied, "per-node certificate: %v", err)
	}

	var ch wire.SPIREChallengeResponse
	if err := st.call(ctx, wire.PathSPIREChallenge, wire.SPIREChallengeRequest{
		NodeID: n.nodeID, CertSHA256: admission.CertSHA256(n.leaf),
	}, &ch); err != nil {
		p.logger.Warn("collector refused the challenge", "node_id", n.nodeID, "error", err.Error())
		return status.Errorf(codes.PermissionDenied, "node %s: challenge: %v", n.nodeID, err)
	}
	nonce, err := base64.StdEncoding.DecodeString(ch.NonceB64)
	if err != nil || len(nonce) == 0 || ch.AttestID == "" {
		return status.Error(codes.Internal, "collector returned an unusable challenge")
	}
	challenge, err := protocol.Encode(protocol.Challenge{AttestID: ch.AttestID, NonceB64: ch.NonceB64})
	if err != nil {
		return status.Errorf(codes.Internal, "%v", err)
	}
	if err := stream.Send(&nodeattestorv1.AttestResponse{
		Response: &nodeattestorv1.AttestResponse_Challenge{Challenge: challenge},
	}); err != nil {
		return err
	}

	req, err = stream.Recv()
	if err != nil {
		return err
	}
	var resp protocol.Response
	if err := protocol.Decode(req.GetChallengeResponse(), &resp); err != nil {
		return status.Errorf(codes.InvalidArgument, "challenge response: %v", err)
	}
	sig, err := base64.StdEncoding.DecodeString(resp.SignatureB64)
	if err != nil {
		return status.Errorf(codes.InvalidArgument, "signature_b64: %v", err)
	}
	if err := protocol.Verify(n.leaf.PublicKey, ch.AttestID, nonce, sig); err != nil {
		return status.Errorf(codes.PermissionDenied, "node %s: proof of the per-node key: %v", n.nodeID, err)
	}

	var verdict wire.SPIREEvidenceResponse
	if err := st.call(ctx, wire.PathSPIREEvidence+"?"+wire.QueryAttestID+"="+url.QueryEscape(ch.AttestID), wire.SPIREEvidenceRequest{
		EvidenceB64: resp.EvidenceB64, AKPubPEM: resp.AKPubPEM,
	}, &verdict); err != nil {
		p.logger.Warn("collector refused the evidence", "node_id", n.nodeID, "error", err.Error())
		return status.Errorf(codes.PermissionDenied, "node %s: evidence: %v", n.nodeID, err)
	}
	if verdict.NodeID != n.nodeID || !strings.EqualFold(verdict.EKSHA256, n.ekSHA256) {
		return status.Errorf(codes.PermissionDenied, "node %s: collector appraised node %q with EK %s, not this certificate's",
			n.nodeID, verdict.NodeID, verdict.EKSHA256)
	}
	v, err := st.ear.checkEAR(verdict.EAR, nonce)
	if err != nil {
		p.logger.Warn("node refused: EAR", "node_id", n.nodeID, "error", err.Error())
		return status.Errorf(codes.PermissionDenied, "node %s: %v", n.nodeID, err)
	}
	if v.tier != verdict.Tier {
		p.logger.Warn("collector tier differs from the EAR; the EAR decides",
			"node_id", n.nodeID, "collector_tier", verdict.Tier, "ear_tier", v.tier)
	}
	for _, sm := range v.submods {
		if tierRank[sm.tier] < tierRank[st.minTier] {
			p.logger.Warn("node refused below min_tier", "node_id", n.nodeID, "submod", sm.name, "tier", sm.tier, "min_tier", st.minTier)
			return status.Errorf(codes.PermissionDenied, "node %s: EAR submodule %q verdict %q is below min_tier %q",
				n.nodeID, sm.name, sm.tier, st.minTier)
		}
	}

	selectors := []string{
		"node_id:" + n.nodeID,
		"ek_sha256:" + strings.ToLower(n.ekSHA256),
		"tier:" + v.tier,
	}
	if verdict.Platform != "" {
		selectors = append(selectors, "platform:"+verdict.Platform)
	}
	for _, sm := range v.submods {
		selectors = append(selectors, "submod:"+sm.name+":"+sm.tier)
	}
	agentID := fmt.Sprintf("spiffe://%s/spire/agent/%s/%s", st.trustDomain, protocol.PluginName, n.nodeID)
	p.logger.Info("node attested", "node_id", n.nodeID, "agent_id", agentID, "tier", v.tier)
	return stream.Send(&nodeattestorv1.AttestResponse{
		Response: &nodeattestorv1.AttestResponse_AgentAttributes{AgentAttributes: &nodeattestorv1.AgentAttributes{
			SpiffeId:       agentID,
			SelectorValues: selectors,
			CanReattest:    true,
		}},
	})
}

// checkCert parses the agent's chain and checks the leaf: it chains to the
// enrollment CA as a client certificate and is valid now, and it is a TPM
// credential (node-id and EK SANs, no kind SAN).
func (p *Plugin) checkCert(st *state, chainPEM string) (*node, error) {
	var certs []*x509.Certificate
	rest := []byte(chainPEM)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("cert_chain_pem holds no certificate")
	}
	leaf := certs[0]
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: st.roots, Intermediates: inter, CurrentTime: p.now(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return nil, fmt.Errorf("does not chain to enrollment_ca: %w", err)
	}
	kind, err := admission.KindFromCert(leaf)
	if err != nil {
		return nil, err
	}
	if kind != "" {
		return nil, fmt.Errorf("is a %s credential, not a TPM node's", kind)
	}
	nodeID, err := admission.NodeIDFromCert(leaf)
	if err != nil {
		return nil, err
	}
	if !nodeIDRe.MatchString(nodeID) {
		return nil, fmt.Errorf("node id %q is not a valid node id", nodeID)
	}
	ek, err := admission.EKSHA256FromCert(leaf)
	if err != nil {
		return nil, err
	}
	return &node{leaf: leaf, nodeID: nodeID, ekSHA256: ek}, nil
}

// maxCollectorResponse caps what is read back from the collector.
const maxCollectorResponse = 4 << 20

// call POSTs a JSON body to the collector and decodes a 200 reply into out.
// A refusal is returned with the collector's detection kind and message.
func (st *state) call(ctx context.Context, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, st.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := st.http.Do(req)
	if err != nil {
		return fmt.Errorf("calling the collector: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxCollectorResponse+1))
	if err != nil {
		return fmt.Errorf("reading the collector's reply: %w", err)
	}
	if len(data) > maxCollectorResponse {
		return fmt.Errorf("collector reply exceeds %d bytes", maxCollectorResponse)
	}
	if resp.StatusCode != http.StatusOK {
		var er wire.ErrorResponse
		if json.Unmarshal(data, &er) == nil && er.Detection != nil {
			return fmt.Errorf("collector refused (%s): %s", er.Detection.Kind, er.Detection.Detail)
		}
		if er.Error != "" {
			return fmt.Errorf("collector refused (%s): %s", resp.Status, er.Error)
		}
		return fmt.Errorf("collector refused (%s)", resp.Status)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decoding the collector's reply: %w", err)
	}
	return nil
}
