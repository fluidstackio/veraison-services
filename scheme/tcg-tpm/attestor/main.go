// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Command fs-tpm-attestor runs on the Opengear CM8100 and produces a TCG-TPM
// evidence bundle from a verifier-issued nonce.
//
// It is only the Attester role: quote the TPM over the nonce and emit the CBOR
// bundle. It does not open sessions, talk to Veraison, or hold any network
// credential -- that is the collector's job (../collector), kept separate so the
// attestor can live in the unmeasured config overlay with nothing but tpm2-tools
// and a persisted AK, and so the party that conveys evidence is never the party
// that produces it.
//
// Freshness is the whole point: the attestor quotes with the nonce it is given
// and never invents one. The scheme re-binds the raw PCR values to the quote's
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
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// Version is stamped into the bundle's agent_version and reported at enrolment.
var Version = wire.AttestorVersion

func main() {
	if err := dispatch(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "fs-tpm-attestor: %v\n", err)
		os.Exit(1)
	}
}

// dispatch routes to a subcommand. provision does the one-time device-side TPM
// setup (create/persist the EK and AK, extract the EK cert) that the others take
// as a precondition; the connect-back daemon uses enroll/attest/renew against the
// collector; quote is the standalone evidence producer, kept for lab use and
// because the other commands build on the same TPM quote.
func dispatch(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: fs-tpm-attestor <provision|quote|enroll|attest|renew|baseline|schedule|version> [flags]")
	}
	switch args[0] {
	case "provision":
		return runProvision(args[1:])
	case "quote":
		return runQuote(args[1:])
	case "enroll":
		return runEnroll(args[1:])
	case "attest":
		return runAttest(args[1:])
	case "renew":
		return runRenew(args[1:])
	case "baseline":
		return runBaseline(args[1:])
	case "schedule":
		return runSchedule(args[1:])
	case "version":
		fmt.Println(Version)
		return nil
	default:
		return fmt.Errorf("unknown command %q (want provision|quote|enroll|attest|renew|baseline|schedule|version)", args[0])
	}
}

// runQuote produces one evidence bundle over a nonce. It is the standalone Attester
// path; the connect-back attest command drives the same quote over the collector's
// nonce.
func runQuote(args []string) error {
	fs := flag.NewFlagSet("quote", flag.ExitOnError)
	var (
		nodeID     = fs.String("node-id", "", "stable device identity the AK trust anchor was provisioned against (required)")
		nonceB64   = fs.String("nonce", "", "verifier session nonce, base64 (required)")
		pcrs       = fs.String("pcrs", "sha256:0,1,4,15", "PCR selection to quote, as bank:csv")
		akCtx      = fs.String("ak-ctx", "0x81010002", "AK context: a persistent handle or a context file")
		tpm        = fs.String("tpm", "device:/dev/tpmrm0", "TPM device for tpm2-tools -T")
		akNamePath = fs.String("ak-name", "", "optional path to ak.name, carried through for reference")
		out        = fs.String("out", "evidence.cbor", `output path for the CBOR bundle, or "-" for stdout`)
		workDir    = fs.String("work", "", "working directory for intermediate files (default: a temp dir)")
		quoteCmd   = fs.String("quote-cmd", "tpm2_quote", "tpm2_quote binary")
		pcrreadCmd = fs.String("pcrread-cmd", "tpm2_pcrread", "tpm2_pcrread binary")
		agentVer   = fs.String("agent-version", Version, "attestor version recorded in the bundle")
	)
	_ = fs.Parse(args)

	if *nodeID == "" || *nonceB64 == "" {
		return fmt.Errorf("--node-id and --nonce are required")
	}
	nonce, err := decodeNonce(*nonceB64)
	if err != nil {
		return fmt.Errorf("decoding --nonce: %w", err)
	}

	cfg := quoteConfig{
		nodeID: *nodeID, pcrs: *pcrs, akCtx: *akCtx, tpm: *tpm,
		akNamePath: *akNamePath, agentVer: *agentVer,
		quoteCmd: *quoteCmd, pcrreadCmd: *pcrreadCmd, work: *workDir,
	}
	wire, err := quoteBundle(cfg, nonce)
	if err != nil {
		return err
	}

	if *out == "-" {
		if _, err := os.Stdout.Write(wire); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "emitted %d-byte bundle (node %s) to stdout\n", len(wire), *nodeID)
		return nil
	}
	if err := os.WriteFile(*out, wire, 0o600); err != nil {
		return fmt.Errorf("writing %s: %w", *out, err)
	}
	fmt.Fprintf(os.Stderr, "wrote %s (%d bytes, node %s)\n", *out, len(wire), *nodeID)
	fmt.Println(*out)
	return nil
}

// quoteConfig is everything needed to produce one evidence bundle.
type quoteConfig struct {
	nodeID, pcrs, akCtx, tpm, akNamePath, agentVer string
	quoteCmd, pcrreadCmd, work                     string
}

// quoteBundle runs the TPM quote and PCR read and assembles the CBOR bundle.
func quoteBundle(cfg quoteConfig, nonce []byte) ([]byte, error) {
	bank, indices, err := parsePCRSelection(cfg.pcrs)
	if err != nil {
		return nil, fmt.Errorf("--pcrs: %w", err)
	}

	work := cfg.work
	if work == "" {
		work, err = os.MkdirTemp("", "fs-tpm-attestor-")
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
	pcrOut, err := output(cfg.pcrreadCmd, "-T", cfg.tpm, cfg.pcrs)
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
