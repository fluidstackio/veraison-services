// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package device

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Tpm2ToolsConfig locates the TPM and the attestation key for Tpm2ToolsSigner.
type Tpm2ToolsConfig struct {
	TCTI      string // e.g. device:/dev/tpmrm0, swtpm:host=127.0.0.1,port=2321
	AKContext string // persistent handle (0x8101xxxx) or context file of the IAK
	WorkDir   string // scratch dir for quote.msg/quote.sig; temp if empty

	QuoteCmd, PCRReadCmd, ReadPublicCmd string // default tpm2_quote, tpm2_pcrread, tpm2_readpublic
}

// Tpm2ToolsSigner drives a real TPM (or swtpm) through tpm2-tools, exactly as
// the existing fs-tpm-attestor does. tpm2_quote already puts the nonce in the
// qualifying data and returns TPMS_ATTEST / TPMT_SIGNATURE byte for byte.
type Tpm2ToolsSigner struct {
	cfg Tpm2ToolsConfig
	pub *ecdsa.PublicKey
}

// NewTpm2ToolsSigner reads the IAK public key once and refuses a non-ECDSA key.
func NewTpm2ToolsSigner(cfg Tpm2ToolsConfig) (*Tpm2ToolsSigner, error) {
	if cfg.TCTI == "" || cfg.AKContext == "" {
		return nil, errors.New("tpm2-tools signer: TCTI and AKContext are required")
	}
	if cfg.QuoteCmd == "" {
		cfg.QuoteCmd = "tpm2_quote"
	}
	if cfg.PCRReadCmd == "" {
		cfg.PCRReadCmd = "tpm2_pcrread"
	}
	if cfg.ReadPublicCmd == "" {
		cfg.ReadPublicCmd = "tpm2_readpublic"
	}
	s := &Tpm2ToolsSigner{cfg: cfg}
	work, cleanup, err := s.workDir()
	if err != nil {
		return nil, err
	}
	defer cleanup()
	akPem := filepath.Join(work, "ak.pem")
	if err := runCmd(cfg.ReadPublicCmd, "-T", cfg.TCTI, "-c", cfg.AKContext, "-f", "pem", "-o", akPem); err != nil {
		return nil, fmt.Errorf("tpm2_readpublic: %w", err)
	}
	data, err := os.ReadFile(akPem)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("tpm2_readpublic produced no PEM")
	}
	pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing AK public key: %w", err)
	}
	pub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("IAK is %T, not ECDSA; attestz wants an ECC P-384 IAK", pubAny)
	}
	s.pub = pub
	return s, nil
}

// IAKPublic implements Signer.
func (s *Tpm2ToolsSigner) IAKPublic() crypto.PublicKey { return s.pub }

// Quote implements Signer.
func (s *Tpm2ToolsSigner) Quote(_ context.Context, nonce []byte, alg crypto.Hash, pcrs []int) (*Quote, error) {
	if len(nonce) == 0 {
		return nil, errors.New("nonce is required")
	}
	bank, err := BankName(alg)
	if err != nil {
		return nil, err
	}
	sel := selection(bank, pcrs)

	work, cleanup, err := s.workDir()
	if err != nil {
		return nil, err
	}
	defer cleanup()
	msg := filepath.Join(work, "quote.msg")
	sig := filepath.Join(work, "quote.sig")

	if err := runCmd(s.cfg.QuoteCmd,
		"-T", s.cfg.TCTI, "-c", s.cfg.AKContext, "-l", sel,
		"-q", hex.EncodeToString(nonce), "-g", bank, "-m", msg, "-s", sig,
	); err != nil {
		return nil, fmt.Errorf("tpm2_quote: %w", err)
	}
	// Read the PCRs after the quote; a value that changed in between fails the
	// verifier's composite check, which is the honest outcome.
	out, err := output(s.cfg.PCRReadCmd, "-T", s.cfg.TCTI, sel)
	if err != nil {
		return nil, fmt.Errorf("tpm2_pcrread: %w", err)
	}
	values, err := ParsePCRRead(out, pcrs)
	if err != nil {
		return nil, err
	}
	attest, err := os.ReadFile(msg)
	if err != nil {
		return nil, err
	}
	signature, err := os.ReadFile(sig)
	if err != nil {
		return nil, err
	}
	return &Quote{Attest: attest, Signature: signature, PCRs: values}, nil
}

// ReadPCRs reads the current PCR values without quoting (for baselines).
func (s *Tpm2ToolsSigner) ReadPCRs(alg crypto.Hash, pcrs []int) (map[int][]byte, error) {
	bank, err := BankName(alg)
	if err != nil {
		return nil, err
	}
	out, err := output(s.cfg.PCRReadCmd, "-T", s.cfg.TCTI, selection(bank, pcrs))
	if err != nil {
		return nil, fmt.Errorf("tpm2_pcrread: %w", err)
	}
	return ParsePCRRead(out, pcrs)
}

func selection(bank string, pcrs []int) string {
	parts := make([]string, len(pcrs))
	for i, p := range pcrs {
		parts[i] = strconv.Itoa(p)
	}
	return bank + ":" + strings.Join(parts, ",")
}

var pcrLineRE = regexp.MustCompile(`^\s*(\d+)\s*:\s*0x([0-9A-Fa-f]+)\s*$`)

// ParsePCRRead parses tpm2_pcrread output ("  7 : 0xABCD...") for the wanted indices.
func ParsePCRRead(out string, want []int) (map[int][]byte, error) {
	found := map[int][]byte{}
	for _, line := range strings.Split(out, "\n") {
		m := pcrLineRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		idx, _ := strconv.Atoi(m[1])
		raw, err := hex.DecodeString(m[2])
		if err != nil {
			return nil, fmt.Errorf("PCR %d: bad hex in pcrread output", idx)
		}
		found[idx] = raw
	}
	values := make(map[int][]byte, len(want))
	for _, idx := range want {
		v, ok := found[idx]
		if !ok {
			return nil, fmt.Errorf("PCR %d not present in pcrread output", idx)
		}
		values[idx] = v
	}
	return values, nil
}

func (s *Tpm2ToolsSigner) workDir() (string, func(), error) {
	if s.cfg.WorkDir != "" {
		return s.cfg.WorkDir, func() {}, nil
	}
	d, err := os.MkdirTemp("", "fs-attestz-device-")
	if err != nil {
		return "", nil, fmt.Errorf("creating work dir: %w", err)
	}
	return d, func() { _ = os.RemoveAll(d) }, nil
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
