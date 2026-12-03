// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package agentplugin is the agent half of the veraison SPIRE node attestor.
// It presents the node's enrolled per-node certificate, then answers the
// server's challenge with a fresh TPM quote over the challenge nonce, made by
// fs-tpm-attestor with the node's persisted AK, and a signature by the per-node
// key that binds the answer to the challenge.
package agentplugin

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/hcl"
	"github.com/spiffe/spire-plugin-sdk/pluginsdk"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/agent/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/spire/internal/protocol"
)

// Config is the plugin_data block.
type Config struct {
	// ClientCert and ClientKey are the enrolled per-node credential, PEM. They
	// are read on every attestation, so a renewed credential is picked up.
	ClientCert string `hcl:"client_cert"`
	ClientKey  string `hcl:"client_key"`
	// TPM is the tpm2-tools TCTI, e.g. device:/dev/tpmrm0.
	TPM string `hcl:"tpm"`
	// AKCtx is the persisted AK: a persistent handle or a context file.
	AKCtx string `hcl:"ak_ctx"`
	// PCRs is the selection to quote, bank:csv, as the node's class was
	// baselined on.
	PCRs string `hcl:"pcrs"`
	// Attestor is the fs-tpm-attestor binary that makes the quote.
	Attestor string `hcl:"attestor"`
	// ReadPublic is the tpm2_readpublic binary that reads the AK public key.
	ReadPublic string `hcl:"readpublic"`
}

// Defaults match fs-tpm-attestor's.
const (
	defaultTPM        = "device:/dev/tpmrm0"
	defaultAKCtx      = "0x81010002"
	defaultPCRs       = "sha256:0,1,4,15"
	defaultAttestor   = "/usr/local/bin/fs-tpm-attestor"
	defaultReadPublic = "tpm2_readpublic"
)

// TPM is what the plugin needs from the node's TPM.
type TPM interface {
	// Quote returns a TCG-TPM CBOR evidence bundle for nodeID: a quote over
	// nonce with the AK.
	Quote(ctx context.Context, nodeID string, nonce []byte) ([]byte, error)
	// AKPublicPEM returns the AK public key, PEM SPKI.
	AKPublicPEM(ctx context.Context) (string, error)
}

// Plugin implements the agent-side NodeAttestor.
type Plugin struct {
	nodeattestorv1.UnimplementedNodeAttestorServer
	configv1.UnimplementedConfigServer

	// NewTPM builds the TPM from the configuration; nil uses fs-tpm-attestor
	// and tpm2-tools.
	NewTPM func(*Config) TPM

	mu     sync.RWMutex
	cfg    *Config
	tpm    TPM
	logger hclog.Logger
}

var (
	_ pluginsdk.NeedsLogger             = (*Plugin)(nil)
	_ nodeattestorv1.NodeAttestorServer = (*Plugin)(nil)
	_ configv1.ConfigServer             = (*Plugin)(nil)
)

// New returns an unconfigured plugin.
func New() *Plugin { return &Plugin{logger: hclog.NewNullLogger()} }

// SetLogger is called by the plugin framework.
func (p *Plugin) SetLogger(l hclog.Logger) { p.logger = l }

// Configure reads plugin_data.
func (p *Plugin) Configure(_ context.Context, req *configv1.ConfigureRequest) (*configv1.ConfigureResponse, error) {
	cfg := &Config{
		TPM: defaultTPM, AKCtx: defaultAKCtx, PCRs: defaultPCRs,
		Attestor: defaultAttestor, ReadPublic: defaultReadPublic,
	}
	if err := hcl.Decode(cfg, req.HclConfiguration); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "decoding plugin_data: %v", err)
	}
	if cfg.ClientCert == "" || cfg.ClientKey == "" {
		return nil, status.Error(codes.InvalidArgument, "client_cert and client_key are required")
	}
	if _, _, err := loadCredential(cfg); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "%v", err)
	}
	newTPM := p.NewTPM
	if newTPM == nil {
		newTPM = func(c *Config) TPM { return &execTPM{cfg: c} }
	}
	p.mu.Lock()
	p.cfg, p.tpm = cfg, newTPM(cfg)
	p.mu.Unlock()
	return &configv1.ConfigureResponse{}, nil
}

// loadCredential reads the per-node credential: the chain as PEM, and the key.
func loadCredential(cfg *Config) (string, crypto.Signer, error) {
	pair, err := tls.LoadX509KeyPair(cfg.ClientCert, cfg.ClientKey)
	if err != nil {
		return "", nil, fmt.Errorf("loading the per-node credential: %w", err)
	}
	key, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return "", nil, fmt.Errorf("per-node key is not a signing key")
	}
	var chain bytes.Buffer
	for _, der := range pair.Certificate {
		_ = pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	return chain.String(), key, nil
}

// Nonce bounds: TPM2B_DATA holds at most 64 bytes, and anything under 8 is too
// short to be a verifier nonce.
const (
	minNonce    = 8
	maxNonce    = 64
	maxAttestID = 128
)

// AidAttestation sends the per-node certificate, then answers the challenge.
func (p *Plugin) AidAttestation(stream nodeattestorv1.NodeAttestor_AidAttestationServer) error {
	p.mu.RLock()
	cfg, tpm := p.cfg, p.tpm
	p.mu.RUnlock()
	if cfg == nil {
		return status.Error(codes.FailedPrecondition, "not configured")
	}

	chainPEM, key, err := loadCredential(cfg)
	if err != nil {
		return status.Errorf(codes.FailedPrecondition, "%v", err)
	}
	block, _ := pem.Decode([]byte(chainPEM))
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return status.Errorf(codes.FailedPrecondition, "per-node certificate: %v", err)
	}
	nodeID, err := admission.NodeIDFromCert(leaf)
	if err != nil {
		return status.Errorf(codes.FailedPrecondition, "per-node certificate: %v", err)
	}

	payload, err := protocol.Encode(protocol.Payload{CertChainPEM: chainPEM})
	if err != nil {
		return status.Errorf(codes.Internal, "%v", err)
	}
	if err := stream.Send(&nodeattestorv1.PayloadOrChallengeResponse{
		Data: &nodeattestorv1.PayloadOrChallengeResponse_Payload{Payload: payload},
	}); err != nil {
		return err
	}

	msg, err := stream.Recv()
	if err != nil {
		return err
	}
	var ch protocol.Challenge
	if err := protocol.Decode(msg.GetChallenge(), &ch); err != nil {
		return status.Errorf(codes.InvalidArgument, "challenge: %v", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(ch.NonceB64)
	if err != nil || len(nonce) < minNonce || len(nonce) > maxNonce {
		return status.Errorf(codes.InvalidArgument, "challenge nonce must be %d-%d bytes of base64", minNonce, maxNonce)
	}
	if ch.AttestID == "" || len(ch.AttestID) > maxAttestID {
		return status.Error(codes.InvalidArgument, "challenge has no usable attest_id")
	}

	ctx, cancel := context.WithTimeout(stream.Context(), 2*time.Minute)
	defer cancel()
	evidence, err := tpm.Quote(ctx, nodeID, nonce)
	if err != nil {
		return status.Errorf(codes.Internal, "quoting the TPM: %v", err)
	}
	akPEM, err := tpm.AKPublicPEM(ctx)
	if err != nil {
		return status.Errorf(codes.Internal, "reading the AK: %v", err)
	}
	sig, err := protocol.Sign(key, ch.AttestID, nonce)
	if err != nil {
		return status.Errorf(codes.Internal, "signing the challenge: %v", err)
	}
	resp, err := protocol.Encode(protocol.Response{
		EvidenceB64:  base64.StdEncoding.EncodeToString(evidence),
		SignatureB64: base64.StdEncoding.EncodeToString(sig),
		AKPubPEM:     akPEM,
	})
	if err != nil {
		return status.Errorf(codes.Internal, "%v", err)
	}
	p.logger.Info("answered the challenge with a TPM quote", "node_id", nodeID, "bundle_bytes", len(evidence))
	return stream.Send(&nodeattestorv1.PayloadOrChallengeResponse{
		Data: &nodeattestorv1.PayloadOrChallengeResponse_ChallengeResponse{ChallengeResponse: resp},
	})
}

// execTPM quotes with fs-tpm-attestor and reads the AK with tpm2_readpublic.
type execTPM struct{ cfg *Config }

// Quote runs `fs-tpm-attestor quote`, which refuses a quote whose qualifying
// data is not the nonce, and returns the bundle it writes to stdout.
func (e *execTPM) Quote(ctx context.Context, nodeID string, nonce []byte) ([]byte, error) {
	cmd := exec.CommandContext(ctx, e.cfg.Attestor, "quote",
		"--node-id", nodeID,
		"--nonce", base64.StdEncoding.EncodeToString(nonce),
		"--tpm", e.cfg.TPM, "--ak-ctx", e.cfg.AKCtx, "--pcrs", e.cfg.PCRs,
		"--out", "-")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("fs-tpm-attestor quote: %v: %s", err, bytes.TrimSpace(errb.Bytes()))
	}
	return out.Bytes(), nil
}

// AKPublicPEM runs tpm2_readpublic on the AK and returns the key as PEM.
func (e *execTPM) AKPublicPEM(ctx context.Context) (string, error) {
	dir, err := os.MkdirTemp("", "veraison-agent-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	out := filepath.Join(dir, "ak.pem")
	cmd := exec.CommandContext(ctx, e.cfg.ReadPublic, "-T", e.cfg.TPM, "-c", e.cfg.AKCtx, "-f", "pem", "-o", out)
	var errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = nil, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("tpm2_readpublic: %v: %s", err, bytes.TrimSpace(errb.Bytes()))
	}
	data, err := os.ReadFile(out)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return "", fmt.Errorf("tpm2_readpublic wrote no PEM")
	}
	if _, err := x509.ParsePKIXPublicKey(block.Bytes); err != nil {
		return "", fmt.Errorf("AK public key: %w", err)
	}
	return string(pem.EncodeToMemory(block)), nil
}
