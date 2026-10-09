// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Command fs-tpm-agent runs on the Opengear CM8100 and turns a verifier-issued
// nonce into a TCG-TPM evidence bundle, optionally submitting it over mutual TLS.
//
// Two modes:
//
//   - offline (--nonce): quote with the given nonce and write the CBOR bundle for
//     something else to submit. Lean enough to live in the unmeasured config
//     overlay with nothing but tpm2-tools and a persisted AK.
//   - online (--veraison-url): open a challenge-response session, quote over its
//     nonce, and submit the evidence -- all over a mutual-TLS channel the device
//     authenticates with its own per-device client certificate. The device needs
//     no other trust: the TPM endorses the evidence end to end, and the only thing
//     the channel must establish is that this is the enrolled device talking.
//
// Freshness is the whole point: the agent quotes with the nonce it is given or the
// one the session minted, never one it invents. The scheme re-binds the raw PCR
// values to the quote's signed digest, so a quote and a PCR read that disagree
// fail closed rather than producing a plausible-looking bundle.
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/bundle"
)

// Version is stamped into the bundle's agent_version.
var Version = "fs-tpm-agent/0.1.0"

// quoteConfig is everything needed to produce one evidence bundle.
type quoteConfig struct {
	nodeID, pcrs, akCtx, tpm, akNamePath, agentVer string
	quoteCmd, pcrreadCmd, work                     string
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "fs-tpm-agent: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		nodeID     = flag.String("node-id", "", "stable device identity the AK trust anchor was provisioned against (required)")
		nonceB64   = flag.String("nonce", "", "verifier session nonce, base64 (offline mode)")
		pcrs       = flag.String("pcrs", "sha256:0,1,4,15", "PCR selection to quote, as bank:csv")
		akCtx      = flag.String("ak-ctx", "0x81010002", "AK context: a persistent handle or a context file")
		tpm        = flag.String("tpm", "device:/dev/tpmrm0", "TPM device for tpm2-tools -T")
		akNamePath = flag.String("ak-name", "", "optional path to ak.name, carried through for reference")
		out        = flag.String("out", "evidence.cbor", "output path for the CBOR evidence bundle")
		workDir    = flag.String("work", "", "working directory for intermediate files (default: a temp dir)")
		quoteCmd   = flag.String("quote-cmd", "tpm2_quote", "tpm2_quote binary")
		pcrreadCmd = flag.String("pcrread-cmd", "tpm2_pcrread", "tpm2_pcrread binary")
		agentVer   = flag.String("agent-version", Version, "agent version recorded in the bundle")

		// Online mode: the device is the mutual-TLS client.
		veraisonURL = flag.String("veraison-url", "", "Veraison verification base URL; enables online mTLS submit")
		clientCert  = flag.String("client-cert", "", "per-device client certificate PEM (online mode)")
		clientKey   = flag.String("client-key", "", "per-device client key PEM (online mode)")
		serverCA    = flag.String("server-ca", "", "PEM bundle to verify the server (online mode)")
		serverPin   = flag.String("server-pin", "", "hex sha-256 of the server cert SubjectPublicKeyInfo to pin (online mode)")
		earOut      = flag.String("ear-out", "", "write the attestation result (EAR) here (online mode)")
	)
	flag.Parse()

	if *nodeID == "" {
		return fmt.Errorf("--node-id is required")
	}
	online := *veraisonURL != ""
	if !online && *nonceB64 == "" {
		return fmt.Errorf("offline mode needs --nonce; online mode needs --veraison-url")
	}

	cfg := quoteConfig{
		nodeID: *nodeID, pcrs: *pcrs, akCtx: *akCtx, tpm: *tpm,
		akNamePath: *akNamePath, agentVer: *agentVer,
		quoteCmd: *quoteCmd, pcrreadCmd: *pcrreadCmd, work: *workDir,
	}

	// Obtain the nonce: offline from the flag, online from a fresh session.
	var (
		nonce      []byte
		sessionURL string
		client     *http.Client
		err        error
	)
	if online {
		client, err = mtlsClient(*clientCert, *clientKey, *serverCA, *serverPin)
		if err != nil {
			return err
		}
		sessionURL, nonce, err = openSession(client, *veraisonURL)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "opened session %s\n", sessionURL)
	} else {
		if nonce, err = decodeNonce(*nonceB64); err != nil {
			return fmt.Errorf("decoding --nonce: %w", err)
		}
	}

	wire, err := quoteBundle(cfg, nonce)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, wire, 0o600); err != nil {
		return fmt.Errorf("writing %s: %w", *out, err)
	}
	fmt.Fprintf(os.Stderr, "wrote %s (%d bytes, node %s)\n", *out, len(wire), *nodeID)

	if !online {
		fmt.Println(*out)
		return nil
	}

	ear, err := submitEvidence(client, sessionURL, wire)
	if err != nil {
		return err
	}
	if *earOut != "" {
		if err := os.WriteFile(*earOut, ear, 0o600); err != nil {
			return fmt.Errorf("writing --ear-out: %w", err)
		}
		fmt.Fprintf(os.Stderr, "wrote attestation result to %s\n", *earOut)
	}
	fmt.Println(string(ear))
	return nil
}

// quoteBundle runs the TPM quote and PCR read and assembles the CBOR bundle.
func quoteBundle(cfg quoteConfig, nonce []byte) ([]byte, error) {
	bank, indices, err := parsePCRSelection(cfg.pcrs)
	if err != nil {
		return nil, fmt.Errorf("--pcrs: %w", err)
	}

	work := cfg.work
	if work == "" {
		work, err = os.MkdirTemp("", "fs-tpm-agent-")
		if err != nil {
			return nil, fmt.Errorf("creating work dir: %w", err)
		}
		defer os.RemoveAll(work)
	}
	quoteMsg := filepath.Join(work, "quote.msg")
	quoteSig := filepath.Join(work, "quote.sig")

	// 1. Quote over the nonce. tpm2_quote -q takes qualifying data as hex.
	if err := runCmd(cfg.quoteCmd,
		"-T", cfg.tpm, "-c", cfg.akCtx, "-l", cfg.pcrs,
		"-q", hex.EncodeToString(nonce),
		"-m", quoteMsg, "-s", quoteSig, "-g", "sha256",
	); err != nil {
		return nil, fmt.Errorf("tpm2_quote: %w", err)
	}

	// 2. Read the raw per-register values. Order with the quote does not matter:
	//    the scheme re-derives the composite digest from these and fails closed
	//    if they are not the values the quote signed.
	pcrOut, err := output(cfg.pcrreadCmd, cfg.pcrs)
	if err != nil {
		return nil, fmt.Errorf("tpm2_pcrread: %w", err)
	}
	values, err := parsePCRRead(pcrOut, bank, indices)
	if err != nil {
		return nil, fmt.Errorf("parsing tpm2_pcrread output: %w", err)
	}

	quoteBytes, err := os.ReadFile(quoteMsg)
	if err != nil {
		return nil, fmt.Errorf("reading quote.msg: %w", err)
	}
	sigBytes, err := os.ReadFile(quoteSig)
	if err != nil {
		return nil, fmt.Errorf("reading quote.sig: %w", err)
	}

	b := &bundle.Bundle{
		SchemaVersion: bundle.SchemaVersion,
		AgentVersion:  cfg.agentVer,
		NodeID:        cfg.nodeID,
		Quote:         quoteBytes,
		Signature:     sigBytes,
		PCRs:          values,
	}
	if cfg.akNamePath != "" {
		name, err := os.ReadFile(cfg.akNamePath)
		if err != nil {
			return nil, fmt.Errorf("reading --ak-name: %w", err)
		}
		b.AKName = name
	}
	return b.Encode()
}

// mtlsClient builds an HTTP client that presents the device's per-device
// certificate and trusts the server either by CA bundle or by a pinned SPKI
// fingerprint. Pinning is the "no other trust" path: the device carries one
// expected server identity rather than a whole trust store.
func mtlsClient(certPath, keyPath, caPath, serverPin string) (*http.Client, error) {
	if certPath == "" || keyPath == "" {
		return nil, fmt.Errorf("online mode needs --client-cert and --client-key")
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("loading client credential: %w", err)
	}

	tc := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}

	switch {
	case serverPin != "":
		pin := strings.ToLower(strings.TrimSpace(serverPin))
		if _, err := hex.DecodeString(pin); err != nil || len(pin) != 64 {
			return nil, fmt.Errorf("--server-pin must be 64 hex chars")
		}
		// Pin the server's SPKI; skip name verification since the pin is the
		// identity. Any CA material, if also supplied, still populates RootCAs.
		tc.InsecureSkipVerify = true
		tc.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("server presented no certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if got := hex.EncodeToString(sum[:]); got != pin {
				return fmt.Errorf("server SPKI %s does not match pin %s", got, pin)
			}
			return nil
		}
		fallthrough
	case caPath != "":
		if caPath != "" {
			pem, err := os.ReadFile(caPath)
			if err != nil {
				return nil, fmt.Errorf("reading --server-ca: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("--server-ca contained no certificates")
			}
			tc.RootCAs = pool
		}
	default:
		return nil, fmt.Errorf("online mode needs --server-ca or --server-pin")
	}

	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tc},
	}, nil
}

// openSession opens a challenge-response session and returns its URL and nonce.
func openSession(client *http.Client, base string) (string, []byte, error) {
	base = strings.TrimRight(base, "/")
	u := base + "/challenge-response/v1/newSession?nonceSize=32"
	resp, err := client.Post(u, "application/json", nil)
	if err != nil {
		return "", nil, fmt.Errorf("newSession: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return "", nil, fmt.Errorf("newSession: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}

	loc := resp.Header.Get("Location")
	if loc == "" {
		return "", nil, fmt.Errorf("newSession returned no Location header")
	}
	sessionURL, err := resolveRef(base, loc)
	if err != nil {
		return "", nil, err
	}

	var parsed struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || parsed.Nonce == "" {
		return "", nil, fmt.Errorf("could not read nonce from session body")
	}
	nonce, err := decodeNonce(parsed.Nonce)
	if err != nil {
		return "", nil, fmt.Errorf("decoding session nonce: %w", err)
	}
	return sessionURL, nonce, nil
}

// submitEvidence posts the bundle to the session and returns the EAR.
func submitEvidence(client *http.Client, sessionURL string, wire []byte) ([]byte, error) {
	req, err := http.NewRequest(http.MethodPost, sessionURL, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", bundle.EvidenceMediaType)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("submitting evidence: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("evidence rejected: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	return body, nil
}

func resolveRef(base, ref string) (string, error) {
	b, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("parsing base URL: %w", err)
	}
	r, err := url.Parse(ref)
	if err != nil {
		return "", fmt.Errorf("parsing Location %q: %w", ref, err)
	}
	return b.ResolveReference(r).String(), nil
}

// decodeNonce accepts padded or unpadded, standard or URL-safe base64, matching
// whatever the verifier session emitted.
func decodeNonce(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, fmt.Errorf("not valid base64")
}

// parsePCRSelection splits "sha256:0,1,4,15" into its bank and indices.
func parsePCRSelection(sel string) (bank string, indices []int, err error) {
	parts := strings.SplitN(sel, ":", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", nil, fmt.Errorf("expected bank:csv, e.g. sha256:0,1,4,15")
	}
	bank = parts[0]
	for _, tok := range strings.Split(parts[1], ",") {
		n, err := strconv.Atoi(strings.TrimSpace(tok))
		if err != nil || n < 0 || n > 255 {
			return "", nil, fmt.Errorf("bad PCR index %q", tok)
		}
		indices = append(indices, n)
	}
	return bank, indices, nil
}

var pcrLineRE = regexp.MustCompile(`^\s*(\d+)\s*:\s*0x([0-9A-Fa-f]+)\s*$`)

// parsePCRRead extracts the requested registers from tpm2_pcrread's text output,
// which lists "<index> : 0x<hex>" under a bank header. Every requested index must
// be present, or the bundle would be incomplete.
func parsePCRRead(out, bank string, indices []int) ([]bundle.PCR, error) {
	found := map[int][]byte{}
	for _, line := range strings.Split(out, "\n") {
		m := pcrLineRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		idx, _ := strconv.Atoi(m[1])
		raw, err := hex.DecodeString(m[2])
		if err != nil {
			return nil, fmt.Errorf("PCR %d: bad hex", idx)
		}
		found[idx] = raw
	}

	var pcrs []bundle.PCR
	for _, idx := range indices {
		val, ok := found[idx]
		if !ok {
			return nil, fmt.Errorf("PCR %d (%s) not present in pcrread output", idx, bank)
		}
		pcrs = append(pcrs, bundle.PCR{Index: idx, Value: val})
	}
	return pcrs, nil
}

func runCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func output(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	return string(out), err
}
