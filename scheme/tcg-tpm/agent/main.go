// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Command fs-tpm-agent runs on the Opengear CM8100 and turns a verifier-issued
// nonce into a TCG-TPM evidence bundle.
//
// It is deliberately small and does one thing: quote the TPM over the session
// nonce and write the CBOR bundle the TCG-TPM scheme appraises. It does not talk
// to Veraison itself -- the orchestrator (attest.sh) opens the session, hands the
// nonce in, and submits the bundle it copies back -- so the agent can live in the
// unmeasured config overlay and needs nothing but tpm2-tools and a persisted AK.
//
// Freshness is the whole point: the agent quotes with the nonce it is given and
// never invents its own. The scheme re-binds the raw PCR values to the quote's
// signed digest, so a quote and a PCR read that disagree fail closed rather than
// producing a plausible-looking bundle.
package main

import (
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/veraison/services/scheme/tcg-tpm/bundle"
)

// Version is stamped into the bundle's agent_version.
var Version = "fs-tpm-agent/0.1.0"

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "fs-tpm-agent: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		nodeID     = flag.String("node-id", "", "stable device identity the AK trust anchor was provisioned against (required)")
		nonceB64   = flag.String("nonce", "", "verifier session nonce, standard base64 (required)")
		pcrs       = flag.String("pcrs", "sha256:0,1,4,15", "PCR selection to quote, as bank:csv")
		akCtx      = flag.String("ak-ctx", "0x81010002", "AK context: a persistent handle or a context file")
		tpm        = flag.String("tpm", "device:/dev/tpmrm0", "TPM device for tpm2-tools -T")
		akNamePath = flag.String("ak-name", "", "optional path to ak.name, carried through for reference")
		out        = flag.String("out", "evidence.cbor", "output path for the CBOR evidence bundle")
		workDir    = flag.String("work", "", "working directory for intermediate files (default: a temp dir)")
		quoteCmd   = flag.String("quote-cmd", "tpm2_quote", "tpm2_quote binary")
		pcrreadCmd = flag.String("pcrread-cmd", "tpm2_pcrread", "tpm2_pcrread binary")
		agentVer   = flag.String("agent-version", Version, "agent version recorded in the bundle")
	)
	flag.Parse()

	if *nodeID == "" || *nonceB64 == "" {
		return fmt.Errorf("--node-id and --nonce are required")
	}

	nonce, err := decodeNonce(*nonceB64)
	if err != nil {
		return fmt.Errorf("decoding --nonce: %w", err)
	}

	bank, indices, err := parsePCRSelection(*pcrs)
	if err != nil {
		return fmt.Errorf("--pcrs: %w", err)
	}

	work := *workDir
	if work == "" {
		work, err = os.MkdirTemp("", "fs-tpm-agent-")
		if err != nil {
			return fmt.Errorf("creating work dir: %w", err)
		}
		defer os.RemoveAll(work)
	}

	quoteMsg := filepath.Join(work, "quote.msg")
	quoteSig := filepath.Join(work, "quote.sig")

	// 1. Quote over the session nonce. tpm2_quote -q takes qualifying data as hex.
	if err := runCmd(*quoteCmd,
		"-T", *tpm,
		"-c", *akCtx,
		"-l", *pcrs,
		"-q", hex.EncodeToString(nonce),
		"-m", quoteMsg,
		"-s", quoteSig,
		"-g", "sha256",
	); err != nil {
		return fmt.Errorf("tpm2_quote: %w", err)
	}

	// 2. Read the raw per-register values. Order with the quote does not matter:
	//    the scheme re-derives the composite digest from these and fails closed
	//    if they are not the values the quote signed.
	pcrOut, err := output(*pcrreadCmd, *pcrs)
	if err != nil {
		return fmt.Errorf("tpm2_pcrread: %w", err)
	}
	values, err := parsePCRRead(pcrOut, bank, indices)
	if err != nil {
		return fmt.Errorf("parsing tpm2_pcrread output: %w", err)
	}

	quoteBytes, err := os.ReadFile(quoteMsg)
	if err != nil {
		return fmt.Errorf("reading quote.msg: %w", err)
	}
	sigBytes, err := os.ReadFile(quoteSig)
	if err != nil {
		return fmt.Errorf("reading quote.sig: %w", err)
	}

	b := &bundle.Bundle{
		SchemaVersion: bundle.SchemaVersion,
		AgentVersion:  *agentVer,
		NodeID:        *nodeID,
		Quote:         quoteBytes,
		Signature:     sigBytes,
		PCRs:          values,
	}
	if *akNamePath != "" {
		name, err := os.ReadFile(*akNamePath)
		if err != nil {
			return fmt.Errorf("reading --ak-name: %w", err)
		}
		b.AKName = name
	}

	wire, err := b.Encode()
	if err != nil {
		return fmt.Errorf("encoding bundle: %w", err)
	}
	if err := os.WriteFile(*out, wire, 0o600); err != nil {
		return fmt.Errorf("writing %s: %w", *out, err)
	}

	fmt.Fprintf(os.Stderr, "wrote %s (%d bytes, %d PCRs, node %s)\n",
		*out, len(wire), len(values), *nodeID)
	fmt.Println(*out)
	return nil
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
