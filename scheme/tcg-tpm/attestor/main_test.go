// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpmutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/veraison/services/scheme/tcg-tpm/bundle"
)

func TestParsePCRSelection(t *testing.T) {
	sel, err := parsePCRSelection("sha256:0, 1,4,15")
	require.NoError(t, err)
	assert.Equal(t, "sha256", sel.bank)
	assert.Equal(t, []int{0, 1, 4, 15}, sel.indices)
	// The normalised form, not the raw flag, is what reaches tpm2-tools.
	assert.Equal(t, "sha256:0,1,4,15", sel.String())

	for _, bad := range []string{
		"", "sha256", "sha256:", ":0,1", "sha256:0,x", "sha256:0,999",
		"sha256:0,0",   // duplicate
		"sha256:24",    // beyond the PC-client PCR range
		"md5:0",        // unknown bank
		"-T:0",         // would read as a tpm2-tools option
		"sha256:0,1,,", // empty index
	} {
		_, err := parsePCRSelection(bad)
		assert.Error(t, err, "expected %q to be rejected", bad)
	}
}

func TestDecodeNonce(t *testing.T) {
	raw := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0xfb, 0xff, 0x10}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		s := enc.EncodeToString(raw)
		got, err := decodeNonce(s)
		require.NoError(t, err, s)
		assert.Equal(t, raw, got, s)
	}
	_, err := decodeNonce("not valid base64 !!!")
	assert.Error(t, err)
}

// Regression: an empty or out-of-range nonce was quoted, giving a bundle with no
// freshness (empty) or one tpm2_quote cannot carry (over 64 bytes).
func TestDecodeNonce_RejectsBadLength(t *testing.T) {
	for _, n := range []int{0, 1, minNonceLen - 1, maxNonceLen + 1} {
		_, err := decodeNonce(base64.StdEncoding.EncodeToString(make([]byte, n)))
		assert.Error(t, err, "%d-byte nonce accepted", n)
	}
	for _, n := range []int{minNonceLen, 32, maxNonceLen} {
		_, err := decodeNonce(base64.StdEncoding.EncodeToString(make([]byte, n)))
		assert.NoError(t, err, "%d-byte nonce rejected", n)
	}
	_, err := quoteBundle(quoteConfig{pcrs: defaultPCRs}, nil)
	assert.ErrorContains(t, err, "nonce")
}

// samplePCRRead mimics tpm2_pcrread's text output for sha256:0,1,4,15.
const samplePCRRead = `  sha256:
    0 : 0xA0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0
    1 : 0xB1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1B1
    4 : 0xC4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4C4
    15: 0xDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDFDF
`

func mustSel(t testing.TB, s string) pcrSelection {
	t.Helper()
	sel, err := parsePCRSelection(s)
	require.NoError(t, err)
	return sel
}

func TestParsePCRRead(t *testing.T) {
	pcrs, err := parsePCRRead(samplePCRRead, mustSel(t, "sha256:0,1,4,15"))
	require.NoError(t, err)
	require.Len(t, pcrs, 4)

	// Returned in the requested order, with the raw 32-byte values decoded.
	assert.Equal(t, 0, pcrs[0].Index)
	assert.Equal(t, 15, pcrs[3].Index)
	want, _ := hex.DecodeString("A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0")
	assert.Equal(t, want, pcrs[0].Value)
	assert.Len(t, pcrs[3].Value, 32)
}

func TestParsePCRRead_MissingRegisterFails(t *testing.T) {
	_, err := parsePCRRead(samplePCRRead, mustSel(t, "sha256:0,7"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "PCR 7")
}

// Regression: values from another bank's section were taken as the selected
// bank's, and a later bank overwrote an earlier one.
func TestParsePCRRead_OnlySelectedBank(t *testing.T) {
	out := "  sha1:\n    0 : 0x" + strings.Repeat("11", 20) + "\n" + samplePCRRead
	pcrs, err := parsePCRRead(out, mustSel(t, "sha256:0"))
	require.NoError(t, err)
	assert.Equal(t, bytes.Repeat([]byte{0xA0}, 32), pcrs[0].Value)

	_, err = parsePCRRead(samplePCRRead, mustSel(t, "sha1:0"))
	assert.ErrorContains(t, err, "not present")
}

// Regression: a short value or a repeated index was accepted.
func TestParsePCRRead_RejectsBadValues(t *testing.T) {
	_, err := parsePCRRead("sha256:\n  0 : 0xABCD\n", mustSel(t, "sha256:0"))
	assert.ErrorContains(t, err, "32-byte")
	v := strings.Repeat("ab", 32)
	_, err = parsePCRRead("sha256:\n  0 : 0x"+v+"\n  0 : 0x"+v+"\n", mustSel(t, "sha256:0"))
	assert.ErrorContains(t, err, "twice")
}

// quoteMsg is a TPMS_ATTEST quote over extra, as tpm2_quote -m writes it.
func quoteMsg(t testing.TB, typ tpmutil.Tag, extra []byte) []byte {
	t.Helper()
	ad := tpm2.AttestationData{
		Magic:           0xff544347,
		Type:            typ,
		QualifiedSigner: tpm2.Name{Digest: &tpm2.HashValue{Alg: tpm2.AlgSHA256, Value: make([]byte, 32)}},
		ExtraData:       extra,
		AttestedQuoteInfo: &tpm2.QuoteInfo{
			PCRSelection: tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: []int{0, 1, 4, 15}},
			PCRDigest:    make([]byte, 32),
		},
	}
	b, err := ad.Encode()
	require.NoError(t, err)
	return b
}

func TestCheckQuoteNonce(t *testing.T) {
	nonce := bytes.Repeat([]byte{7}, 32)
	require.NoError(t, checkQuoteNonce(quoteMsg(t, tpm2.TagAttestQuote, nonce), nonce))
	assert.Error(t, checkQuoteNonce(quoteMsg(t, tpm2.TagAttestQuote, nonce[:31]), nonce))
	assert.Error(t, checkQuoteNonce([]byte("garbage"), nonce))
	assert.Error(t, checkQuoteNonce(nil, nonce))
}

// fakeTools writes stand-in tpm2_quote and tpm2_pcrread scripts: the quote
// copies msg to -m and writes a signature to -s; pcrread prints samplePCRRead.
func fakeTools(t *testing.T, msg []byte) (quoteCmd, pcrreadCmd string) {
	t.Helper()
	dir := t.TempDir()
	msgPath := filepath.Join(dir, "msg")
	require.NoError(t, os.WriteFile(msgPath, msg, 0o600))
	quoteCmd = filepath.Join(dir, "tpm2_quote")
	require.NoError(t, os.WriteFile(quoteCmd, []byte(fmt.Sprintf(`#!/bin/sh
while [ $# -gt 0 ]; do
  case "$1" in
    -m) cp %q "$2"; shift ;;
    -s) printf sig > "$2"; shift ;;
  esac
  shift
done
`, msgPath)), 0o700))
	pcrreadCmd = filepath.Join(dir, "tpm2_pcrread")
	require.NoError(t, os.WriteFile(pcrreadCmd, []byte("#!/bin/sh\ncat <<'EOF'\n"+samplePCRRead+"EOF\n"), 0o700))
	return quoteCmd, pcrreadCmd
}

// Regression: the attestor shipped whatever tpm2_quote produced without checking
// it was a quote over the nonce it was asked to quote.
func TestQuoteBundle_RefusesQuoteOverOtherNonce(t *testing.T) {
	nonce := bytes.Repeat([]byte{7}, 32)
	cfg := quoteConfig{nodeID: "og", pcrs: defaultPCRs, akCtx: defaultAKCtx, tpm: "x", agentVer: "t", work: t.TempDir()}

	cfg.quoteCmd, cfg.pcrreadCmd = fakeTools(t, quoteMsg(t, tpm2.TagAttestQuote, nonce))
	ev, err := quoteBundle(cfg, nonce)
	require.NoError(t, err)
	b, err := bundle.DecodeBundle(ev)
	require.NoError(t, err)
	assert.Len(t, b.PCRs, 4)

	cfg.quoteCmd, cfg.pcrreadCmd = fakeTools(t, quoteMsg(t, tpm2.TagAttestQuote, bytes.Repeat([]byte{8}, 32)))
	_, err = quoteBundle(cfg, nonce)
	assert.ErrorContains(t, err, "not the verifier nonce")

	// Each run gets its own temp dir under --work, removed afterwards.
	left, _ := os.ReadDir(cfg.work)
	assert.Empty(t, left)
}

func TestQuoteArgs(t *testing.T) {
	got := quoteArgs("device:/dev/tpmrm0", "0x81010002", mustSel(t, "sha256:0, 4"), []byte{0xab, 0xcd}, "/w/m", "/w/s")
	assert.Equal(t, []string{
		"-T", "device:/dev/tpmrm0", "-c", "0x81010002", "-l", "sha256:0,4",
		"-q", "abcd", "-m", "/w/m", "-s", "/w/s", "-g", "sha256",
	}, got)
}
