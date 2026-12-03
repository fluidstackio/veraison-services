// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Command fs-tpm-attestor runs on the Opengear CM8100. It provisions the TPM,
// enrolls with the collector over mTLS to earn a per-device credential, and then
// attests by quoting the TPM over the verifier's nonce.
//
// Freshness is the whole point: the attestor quotes only the nonce it is given,
// never one it invents, and checks the TPM's quote carries that nonce before
// sending it. The scheme re-binds the raw PCR values to the quote's signed
// digest, so a quote and a PCR read that disagree fail closed.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/go-tpm/tpm2"

	"github.com/veraison/services/scheme/tcg-tpm/bundle"
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// Version is stamped into the bundle's agent_version and reported at enrolment.
var Version = wire.AttestorVersion

const usage = "usage: fs-tpm-attestor <provision|quote|enroll|attest|renew|baseline|schedule|version> [flags]"

func main() {
	if err := dispatch(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "fs-tpm-attestor: %v\n", err)
		os.Exit(1)
	}
}

// dispatch routes to a subcommand. provision is the one-time TPM setup the
// others assume; enroll, attest, renew and baseline talk to the collector;
// quote is the standalone evidence producer for lab use.
func dispatch(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%s", usage)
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
	}
	return fmt.Errorf("unknown command %q; %s", args[0], usage)
}

// runQuote produces one evidence bundle over an operator-supplied nonce.
func runQuote(args []string) error {
	fs := flag.NewFlagSet("quote", flag.ExitOnError)
	var (
		nodeID     = fs.String("node-id", "", "stable device identity the AK trust anchor was provisioned against (required)")
		nonceB64   = fs.String("nonce", "", "verifier session nonce, base64 (required)")
		pcrs       = fs.String("pcrs", defaultPCRs, "PCR selection to quote, as bank:csv")
		akCtx      = fs.String("ak-ctx", defaultAKCtx, "AK context: a persistent handle or a context file")
		tpm        = fs.String("tpm", defaultTPM, "TPM device for tpm2-tools -T")
		akNamePath = fs.String("ak-name", "", "optional path to ak.name, carried in the bundle for reference")
		out        = fs.String("out", "evidence.cbor", `output path for the CBOR bundle, or "-" for stdout`)
		workDir    = fs.String("work", "", "parent directory for the per-run temp dir (default: the system temp dir)")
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
		return fmt.Errorf("--nonce: %w", err)
	}
	ev, err := quoteBundle(quoteConfig{
		nodeID: *nodeID, pcrs: *pcrs, akCtx: *akCtx, tpm: *tpm,
		akNamePath: *akNamePath, agentVer: *agentVer,
		quoteCmd: *quoteCmd, pcrreadCmd: *pcrreadCmd, work: *workDir,
	}, nonce)
	if err != nil {
		return err
	}

	if *out == "-" {
		if _, err := os.Stdout.Write(ev); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "emitted %d-byte bundle (node %s) to stdout\n", len(ev), *nodeID)
		return nil
	}
	if err := writeFileAtomic(*out, ev, 0o600); err != nil {
		return fmt.Errorf("writing %s: %w", *out, err)
	}
	fmt.Fprintf(os.Stderr, "wrote %s (%d bytes, node %s)\n", *out, len(ev), *nodeID)
	fmt.Println(*out)
	return nil
}

// Defaults shared by the flag and config-file paths.
const (
	defaultTPM   = "device:/dev/tpmrm0"
	defaultAKCtx = "0x81010002"
	defaultEKCtx = "0x81010001"
	defaultPCRs  = "sha256:0,1,4,15"
)

// quoteConfig is everything needed to produce one evidence bundle.
type quoteConfig struct {
	nodeID, pcrs, akCtx, tpm, akNamePath, agentVer string
	quoteCmd, pcrreadCmd, work                     string
}

// quoteBundle quotes the TPM over nonce, reads the selected PCRs and assembles
// the CBOR bundle. It refuses a quote whose qualifying data is not the nonce.
func quoteBundle(cfg quoteConfig, nonce []byte) ([]byte, error) {
	if err := checkNonceLen(nonce); err != nil {
		return nil, err
	}
	sel, err := parsePCRSelection(cfg.pcrs)
	if err != nil {
		return nil, fmt.Errorf("--pcrs: %w", err)
	}
	work, cleanup, err := tempWorkDir(cfg.work)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	quoteMsg := filepath.Join(work, "quote.msg")
	quoteSig := filepath.Join(work, "quote.sig")

	if err := runCmd(cfg.quoteCmd, quoteArgs(cfg.tpm, cfg.akCtx, sel, nonce, quoteMsg, quoteSig)...); err != nil {
		return nil, fmt.Errorf("tpm2_quote: %w", err)
	}
	// Reading after quoting is safe: the scheme re-derives the quoted digest from
	// these values and fails closed if a PCR moved in between.
	pcrOut, err := output(cfg.pcrreadCmd, "-T", cfg.tpm, sel.String())
	if err != nil {
		return nil, fmt.Errorf("tpm2_pcrread: %w", err)
	}
	values, err := parsePCRRead(pcrOut, sel)
	if err != nil {
		return nil, fmt.Errorf("parsing tpm2_pcrread output: %w", err)
	}

	quoteBytes, err := os.ReadFile(quoteMsg)
	if err != nil {
		return nil, fmt.Errorf("reading quote.msg: %w", err)
	}
	if err := checkQuoteNonce(quoteBytes, nonce); err != nil {
		return nil, err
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
		if b.AKName, err = os.ReadFile(cfg.akNamePath); err != nil {
			return nil, fmt.Errorf("reading --ak-name: %w", err)
		}
	}
	return b.Encode()
}

// quoteArgs builds the tpm2_quote argv. -q takes the qualifying data as hex.
func quoteArgs(tpm, akCtx string, sel pcrSelection, nonce []byte, msg, sig string) []string {
	return []string{
		"-T", tpm, "-c", akCtx, "-l", sel.String(),
		"-q", hex.EncodeToString(nonce),
		"-m", msg, "-s", sig, "-g", "sha256",
	}
}

// Nonce bounds: TPM2B_DATA holds at most 64 bytes, and anything under 8 is too
// short to be a verifier nonce.
const (
	minNonceLen = 8
	maxNonceLen = 64
)

func checkNonceLen(nonce []byte) error {
	if len(nonce) < minNonceLen || len(nonce) > maxNonceLen {
		return fmt.Errorf("nonce is %d bytes, want %d-%d", len(nonce), minNonceLen, maxNonceLen)
	}
	return nil
}

// decodeNonce accepts padded or unpadded, standard or URL-safe base64, as the
// verifier session may emit any of them.
func decodeNonce(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := enc.Strict().DecodeString(s); err == nil {
			return b, checkNonceLen(b)
		}
	}
	return nil, fmt.Errorf("nonce is not valid base64")
}

// checkQuoteNonce confirms msg is a TPMS_ATTEST quote whose qualifying data is
// exactly nonce, so a bundle never leaves the device over any other nonce.
func checkQuoteNonce(msg, nonce []byte) error {
	att, err := tpm2.DecodeAttestationData(msg)
	if err != nil {
		return fmt.Errorf("quote.msg: %w", err)
	}
	if att.Type != tpm2.TagAttestQuote {
		return fmt.Errorf("quote.msg is attestation type 0x%04x, not a quote", uint16(att.Type))
	}
	if !bytes.Equal(att.ExtraData, nonce) {
		return fmt.Errorf("quote qualifying data %x is not the verifier nonce %x", []byte(att.ExtraData), nonce)
	}
	return nil
}

// pcrBanks maps the PCR banks the attestor accepts to their digest size.
var pcrBanks = map[string]int{"sha1": 20, "sha256": 32, "sha384": 48, "sha512": 64}

// maxPCR is the highest PCR index a TPM 2.0 PC-client platform implements.
const maxPCR = 23

// pcrSelection is a parsed --pcrs value: one bank and distinct indices.
type pcrSelection struct {
	bank    string
	indices []int
}

// String renders the selection as tpm2-tools reads it, e.g. "sha256:0,1,4,15".
func (s pcrSelection) String() string {
	idx := make([]string, len(s.indices))
	for i, n := range s.indices {
		idx[i] = strconv.Itoa(n)
	}
	return s.bank + ":" + strings.Join(idx, ",")
}

// parsePCRSelection parses "sha256:0,1,4,15". The result is what is passed to
// tpm2-tools, so an unvalidated string never reaches their argv.
func parsePCRSelection(s string) (pcrSelection, error) {
	bank, list, ok := strings.Cut(s, ":")
	if !ok || list == "" {
		return pcrSelection{}, fmt.Errorf("expected bank:csv, e.g. %s", defaultPCRs)
	}
	if _, ok := pcrBanks[bank]; !ok {
		return pcrSelection{}, fmt.Errorf("unsupported PCR bank %q", bank)
	}
	sel := pcrSelection{bank: bank}
	for _, tok := range strings.Split(list, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(tok))
		if err != nil || n < 0 || n > maxPCR {
			return pcrSelection{}, fmt.Errorf("bad PCR index %q (want 0-%d)", tok, maxPCR)
		}
		if slices.Contains(sel.indices, n) {
			return pcrSelection{}, fmt.Errorf("PCR %d selected twice", n)
		}
		sel.indices = append(sel.indices, n)
	}
	return sel, nil
}

var (
	pcrBankRE = regexp.MustCompile(`^\s*([a-z0-9_]+)\s*:\s*$`)
	pcrLineRE = regexp.MustCompile(`^\s*(\d{1,3})\s*:\s*0x([0-9A-Fa-f]+)\s*$`)
)

// parsePCRRead extracts the selected registers from tpm2_pcrread's text output:
// "<index> : 0x<hex>" lines under a "<bank>:" header. Only lines under the
// selected bank count; each value must be that bank's digest size, appear once,
// and every selected index must be present.
func parsePCRRead(out string, sel pcrSelection) ([]bundle.PCR, error) {
	size := pcrBanks[sel.bank]
	found := map[int][]byte{}
	bank := ""
	for _, line := range strings.Split(out, "\n") {
		if m := pcrBankRE.FindStringSubmatch(line); m != nil {
			bank = m[1]
			continue
		}
		m := pcrLineRE.FindStringSubmatch(line)
		if m == nil || bank != sel.bank {
			continue
		}
		idx, _ := strconv.Atoi(m[1]) // at most three digits
		raw, err := hex.DecodeString(m[2])
		if err != nil || len(raw) != size {
			return nil, fmt.Errorf("PCR %d: want a %d-byte %s value", idx, size, sel.bank)
		}
		if _, dup := found[idx]; dup {
			return nil, fmt.Errorf("PCR %d listed twice", idx)
		}
		found[idx] = raw
	}

	pcrs := make([]bundle.PCR, 0, len(sel.indices))
	for _, idx := range sel.indices {
		val, ok := found[idx]
		if !ok {
			return nil, fmt.Errorf("PCR %d (%s) not present in pcrread output", idx, sel.bank)
		}
		pcrs = append(pcrs, bundle.PCR{Index: idx, Value: val})
	}
	return pcrs, nil
}

// toolTimeout bounds one tpm2-tools invocation, so a wedged TPM cannot hang a
// scheduled run forever.
const toolTimeout = 2 * time.Minute

func runCmd(name string, args ...string) error {
	_, err := execTool(name, args, false)
	return err
}

func output(name string, args ...string) (string, error) {
	return execTool(name, args, true)
}

func execTool(name string, args []string, capture bool) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stderr = os.Stderr
	if !capture {
		return "", cmd.Run()
	}
	out, err := cmd.Output()
	return string(out), err
}

// tempWorkDir makes a fresh directory for one run's intermediate files under
// parent (the system temp dir if empty), so no run reads another's leftovers.
func tempWorkDir(parent string) (string, func(), error) {
	d, err := os.MkdirTemp(parent, "fs-tpm-attestor-")
	if err != nil {
		return "", nil, fmt.Errorf("creating work dir: %w", err)
	}
	return d, func() { _ = os.RemoveAll(d) }, nil
}
