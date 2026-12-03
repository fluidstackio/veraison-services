// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package device

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sort"
	"sync"

	_ "crypto/sha256" // hash banks
	_ "crypto/sha512"

	tpm2 "github.com/google/go-tpm/tpm2"
)

const (
	tpmGeneratedMagic uint32 = 0xff544347
	softFirmwareVer   uint64 = 0x0436020f // "EOS 4.36.2F"-shaped, informational only
	pcrCount                 = 24
)

// SoftSigner is an in-process stand-in for a TPM: an ECDSA P-384 IAK and
// deterministic PCR banks (sha256 and sha384) derived from a seed, so tests
// and the lab sim get stable values. Quote builds a genuine TPMS_ATTEST and a
// genuine TPMT_SIGNATURE, so everything downstream parses it exactly as it
// would a hardware quote.
type SoftSigner struct {
	mu    sync.Mutex
	key   *ecdsa.PrivateKey
	seed  []byte
	banks map[crypto.Hash][][]byte
	clock uint64
}

// NewSoftSigner derives the IAK and the PCR banks from seed. An empty seed is
// refused: a stable identity is the point of this signer.
func NewSoftSigner(seed []byte) (*SoftSigner, error) {
	if len(seed) == 0 {
		return nil, errors.New("soft signer: seed is required")
	}
	// The key is derived from the seed too, so the same seed is the same device.
	// ecdsa.GenerateKey is deliberately non-deterministic even with a fixed
	// reader, so the scalar is derived directly.
	key, err := deriveP384(newDRBG(seed, "iak"))
	if err != nil {
		return nil, fmt.Errorf("soft signer: deriving IAK: %w", err)
	}
	s := &SoftSigner{key: key, seed: append([]byte(nil), seed...)}
	s.Reset()
	return s, nil
}

// Reset returns the banks to the seed-derived values (a reboot to a known image).
func (s *SoftSigner) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.banks = map[crypto.Hash][][]byte{}
	for _, h := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		bank := make([][]byte, pcrCount)
		for i := range bank {
			// A PCR's "boot" value is a seeded digest; 16-23 start at zero like a
			// resettable/debug register, so a bank also looks like a real one.
			if i >= 16 {
				bank[i] = make([]byte, h.Size())
				continue
			}
			m := hmac.New(h.New, s.seed)
			fmt.Fprintf(m, "pcr/%d", i)
			bank[i] = m.Sum(nil)
		}
		s.banks[h] = bank
	}
	s.clock++
}

// Extend simulates a measured-boot extension in one bank:
// pcr[idx] = H(pcr[idx] || H(data)).
func (s *SoftSigner) Extend(idx int, alg crypto.Hash, data []byte) error {
	if idx < 0 || idx >= pcrCount {
		return fmt.Errorf("soft signer: PCR %d out of range 0-%d", idx, pcrCount-1)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	bank, ok := s.banks[alg]
	if !ok {
		return fmt.Errorf("soft signer: no %v bank", alg)
	}
	hd := alg.New()
	hd.Write(data)
	h := alg.New()
	h.Write(bank[idx])
	h.Write(hd.Sum(nil))
	bank[idx] = h.Sum(nil)
	return nil
}

// PrivateKey exposes the IAK for tests that need to sign as the device.
func (s *SoftSigner) PrivateKey() *ecdsa.PrivateKey { return s.key }

// IAKPublic implements Signer.
func (s *SoftSigner) IAKPublic() crypto.PublicKey { return &s.key.PublicKey }

// PCRs returns a copy of the current values of the selected PCRs in one bank.
func (s *SoftSigner) PCRs(alg crypto.Hash, idx []int) (map[int][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	bank, ok := s.banks[alg]
	if !ok {
		return nil, fmt.Errorf("soft signer: no %v bank", alg)
	}
	out := make(map[int][]byte, len(idx))
	for _, i := range idx {
		if i < 0 || i >= pcrCount {
			return nil, fmt.Errorf("soft signer: PCR %d out of range", i)
		}
		out[i] = append([]byte(nil), bank[i]...)
	}
	return out, nil
}

// Quote implements Signer.
func (s *SoftSigner) Quote(_ context.Context, nonce []byte, alg crypto.Hash, pcrs []int) (*Quote, error) {
	if len(nonce) == 0 {
		return nil, errors.New("soft signer: nonce is required")
	}
	if len(pcrs) == 0 {
		return nil, errors.New("soft signer: no PCRs selected")
	}
	tpmAlg, err := tpmAlgFor(alg)
	if err != nil {
		return nil, err
	}
	// A TPM selects PCRs by bitmap and hashes them in ascending index order,
	// whatever order the caller listed them in. Do the same, so the composite
	// matches what a verifier recomputes from the decoded selection.
	sel := append([]int(nil), pcrs...)
	sort.Ints(sel)
	values, err := s.PCRs(alg, sel)
	if err != nil {
		return nil, err
	}

	composite := alg.New()
	for _, i := range sel {
		composite.Write(values[i])
	}

	pubDER, err := x509.MarshalPKIXPublicKey(&s.key.PublicKey)
	if err != nil {
		return nil, err
	}
	nameDigest := sha256.Sum256(pubDER)

	s.mu.Lock()
	clock := s.clock
	s.mu.Unlock()

	attest := tpm2.AttestationData{
		Magic:           tpmGeneratedMagic,
		Type:            tpm2.TagAttestQuote,
		QualifiedSigner: tpm2.Name{Digest: &tpm2.HashValue{Alg: tpm2.AlgSHA256, Value: nameDigest[:]}},
		ExtraData:       nonce,
		ClockInfo:       tpm2.ClockInfo{Clock: clock * 1000, ResetCount: uint32(clock), Safe: 1},
		FirmwareVersion: softFirmwareVer,
		AttestedQuoteInfo: &tpm2.QuoteInfo{
			PCRSelection: tpm2.PCRSelection{Hash: tpmAlg, PCRs: sel},
			PCRDigest:    composite.Sum(nil),
		},
	}
	attestBytes, err := attest.Encode()
	if err != nil {
		return nil, fmt.Errorf("soft signer: encoding TPMS_ATTEST: %w", err)
	}

	d := alg.New()
	d.Write(attestBytes)
	r, sv, err := ecdsa.Sign(rand.Reader, s.key, d.Sum(nil))
	if err != nil {
		return nil, fmt.Errorf("soft signer: signing: %w", err)
	}
	sig := tpm2.Signature{Alg: tpm2.AlgECDSA, ECC: &tpm2.SignatureECC{HashAlg: tpmAlg, R: r, S: sv}}
	sigBytes, err := sig.Encode()
	if err != nil {
		return nil, fmt.Errorf("soft signer: encoding TPMT_SIGNATURE: %w", err)
	}
	return &Quote{Attest: attestBytes, Signature: sigBytes, PCRs: values}, nil
}

// deriveP384 turns a deterministic byte stream into a P-384 key: d in [1, N-1],
// Q = d*G.
func deriveP384(r io.Reader) (*ecdsa.PrivateKey, error) {
	curve := elliptic.P384()
	buf := make([]byte, 64) // 512 bits for a 384-bit order: bias is negligible
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	nMinus1 := new(big.Int).Sub(curve.Params().N, big.NewInt(1))
	d := new(big.Int).SetBytes(buf)
	d.Mod(d, nMinus1)
	d.Add(d, big.NewInt(1))
	x, y := curve.ScalarBaseMult(d.FillBytes(make([]byte, 48))) //nolint:staticcheck // deterministic derivation, lab signer only
	return &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: curve, X: x, Y: y}, D: d}, nil
}

func tpmAlgFor(h crypto.Hash) (tpm2.Algorithm, error) {
	switch h {
	case crypto.SHA256:
		return tpm2.AlgSHA256, nil
	case crypto.SHA384:
		return tpm2.AlgSHA384, nil
	case crypto.SHA512:
		return tpm2.AlgSHA512, nil
	default:
		return 0, fmt.Errorf("unsupported hash %v", h)
	}
}

// drbg is a tiny deterministic byte stream (HMAC-SHA512 counter mode) used
// only to derive the soft IAK from the seed. Not for production keys.
type drbg struct {
	key   []byte
	label string
	ctr   uint64
	buf   []byte
}

func newDRBG(seed []byte, label string) *drbg { return &drbg{key: seed, label: label} }

func (d *drbg) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		if len(d.buf) == 0 {
			m := hmac.New(sha512.New, d.key)
			fmt.Fprintf(m, "%s/%d", d.label, d.ctr)
			d.ctr++
			d.buf = m.Sum(nil)
		}
		c := copy(p[n:], d.buf)
		d.buf = d.buf[c:]
		n += c
	}
	return n, nil
}
