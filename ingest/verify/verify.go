// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package verify authenticates a candidate CoRIM against a trust policy before
// anything is read from it. The order never changes: chain first, then
// signature, then payload. An unsigned CoRIM is refused unless the policy says
// otherwise, and then it is reported as unsigned, never as verified.
package verify

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/fxamacker/cbor/v2"
	cose "github.com/veraison/go-cose"

	"github.com/veraison/services/ingest"
)

// Policy is what the operator trusts.
type Policy struct {
	// Roots are the vendor CoRIM-signing roots, obtained out of band (NVIDIA
	// publishes its CoRIM root in nvtrust; it is never taken from the CoRIM).
	Roots *x509.CertPool
	// Extra are intermediates and leaves obtained out of band, for CoRIMs
	// that carry no x5chain (NVIDIA's NIC CoRIMs carry only a kid).
	Extra []*x509.Certificate
	// AllowUnsigned lets an untagged or #6.501 CoRIM through, marked unsigned.
	AllowUnsigned bool
	// Now is the time chains are validated at; zero means time.Now().
	Now time.Time
}

// LoadPEMCerts reads every CERTIFICATE block in the files.
func LoadPEMCerts(paths ...string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		n := 0
		for {
			var b *pem.Block
			b, raw = pem.Decode(raw)
			if b == nil {
				break
			}
			if b.Type != "CERTIFICATE" {
				continue
			}
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", p, err)
			}
			out = append(out, c)
			n++
		}
		if n == 0 {
			return nil, fmt.Errorf("%s: no certificate", p)
		}
	}
	return out, nil
}

// Result is a verified (or policy-admitted unsigned) CoRIM payload.
type Result struct {
	// Payload is the CoRIM bytes the signature covered (tagged or bare map),
	// or the candidate itself when unsigned.
	Payload   []byte
	Signature ingest.SignatureInfo
}

// Verify applies the policy to one candidate.
func (p *Policy) Verify(c ingest.Candidate) (*Result, error) {
	switch c.Form {
	case "cose":
		return p.verifyCOSE(c.Data)
	case "tagged", "bare":
		if !p.AllowUnsigned {
			return nil, errors.New("unsigned CoRIM refused by policy (no COSE signature to verify)")
		}
		return &Result{Payload: c.Data, Signature: ingest.SignatureInfo{
			Verified: false, Scheme: "unsigned", Detail: "admitted by policy; not authenticated",
		}}, nil
	default:
		return nil, fmt.Errorf("unknown candidate form %q", c.Form)
	}
}

// unwrap peels the older 500/502 outer tags down to the tag-18 COSE_Sign1.
func unwrap(blob []byte) (*cose.Sign1Message, error) {
	inner := blob
	for i := 0; i < 4; i++ {
		var rt cbor.RawTag
		if err := cbor.Unmarshal(inner, &rt); err != nil {
			return nil, fmt.Errorf("not a tagged CBOR item: %w", err)
		}
		if rt.Number == 18 {
			break
		}
		inner = []byte(rt.Content)
	}
	var msg cose.Sign1Message
	if err := msg.UnmarshalCBOR(inner); err != nil {
		return nil, fmt.Errorf("COSE_Sign1: %w", err)
	}
	return &msg, nil
}

func (p *Policy) verifyCOSE(blob []byte) (*Result, error) {
	msg, err := unwrap(blob)
	if err != nil {
		return nil, err
	}
	alg, err := msg.Headers.Protected.Algorithm()
	if err != nil {
		return nil, fmt.Errorf("COSE protected header has no alg: %w", err)
	}
	if p.Roots == nil {
		return nil, errors.New("no vendor roots configured; cannot verify a signed CoRIM")
	}
	now := p.Now
	if now.IsZero() {
		now = time.Now()
	}

	// Candidate leaves: the x5chain in the message if present, else the
	// out-of-band certificates. Intermediates pool from both.
	inter := x509.NewCertPool()
	var leaves []*x509.Certificate
	scheme := "cose-oob-chain"
	if v, ok := msg.Headers.Protected[cose.HeaderLabelX5Chain]; ok {
		chain, err := decodeX5Chain(v)
		if err != nil {
			return nil, err
		}
		if len(chain) > 0 {
			leaves = append(leaves, chain[0])
			for _, c := range chain[1:] {
				inter.AddCert(c)
			}
			scheme = "cose-x5chain"
		}
	}
	for _, c := range p.Extra {
		if c.IsCA {
			inter.AddCert(c)
		} else if scheme == "cose-oob-chain" {
			leaves = append(leaves, c)
		}
	}
	if len(leaves) == 0 {
		return nil, errors.New("signed CoRIM carries no x5chain and no out-of-band signer certificate was given")
	}

	var lastErr error
	for _, leaf := range leaves {
		chains, err := leaf.Verify(x509.VerifyOptions{
			Roots: p.Roots, Intermediates: inter, CurrentTime: now,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		})
		if err != nil {
			lastErr = fmt.Errorf("signer %q does not chain to a trusted root: %w", leaf.Subject.CommonName, err)
			continue
		}
		if err := checkAlgMatchesKey(alg, leaf.PublicKey); err != nil {
			lastErr = err
			continue
		}
		ver, err := cose.NewVerifier(alg, leaf.PublicKey)
		if err != nil {
			lastErr = err
			continue
		}
		if err := msg.Verify(nil, ver); err != nil {
			lastErr = fmt.Errorf("signature does not verify under %q: %w", leaf.Subject.CommonName, err)
			continue
		}
		var names []string
		for _, c := range chains[0] {
			names = append(names, c.Subject.CommonName)
		}
		return &Result{
			Payload: msg.Payload,
			Signature: ingest.SignatureInfo{
				Verified: true, Scheme: scheme, Signer: leaf.Subject.CommonName,
				Chain: names, Detail: alg.String(),
			},
		}, nil
	}
	return nil, lastErr
}

// checkAlgMatchesKey refuses an alg/key mismatch rather than letting go-cose
// pick: a P-256 key must not verify an ES384 header and vice versa.
func checkAlgMatchesKey(alg cose.Algorithm, pk crypto.PublicKey) error {
	switch k := pk.(type) {
	case *ecdsa.PublicKey:
		want := map[cose.Algorithm]elliptic.Curve{
			cose.AlgorithmES256: elliptic.P256(), cose.AlgorithmES384: elliptic.P384(), cose.AlgorithmES512: elliptic.P521(),
		}[alg]
		if want == nil || k.Curve != want {
			return fmt.Errorf("alg %s does not match an ECDSA %s key", alg, k.Curve.Params().Name)
		}
	case *rsa.PublicKey:
		switch alg {
		case cose.AlgorithmPS256, cose.AlgorithmPS384, cose.AlgorithmPS512:
		default:
			return fmt.Errorf("alg %s does not match an RSA key", alg)
		}
	default:
		return fmt.Errorf("unsupported signer key type %T", pk)
	}
	return nil
}

func decodeX5Chain(v any) ([]*x509.Certificate, error) {
	var ders [][]byte
	switch t := v.(type) {
	case []byte:
		ders = [][]byte{t}
	case []any:
		for _, e := range t {
			b, ok := e.([]byte)
			if !ok {
				return nil, errors.New("x5chain element is not a byte string")
			}
			ders = append(ders, b)
		}
	default:
		return nil, fmt.Errorf("x5chain has type %T", v)
	}
	var out []*x509.Certificate
	for _, d := range ders {
		c, err := x509.ParseCertificate(d)
		if err != nil {
			return nil, fmt.Errorf("x5chain: %w", err)
		}
		out = append(out, c)
	}
	return out, nil
}
