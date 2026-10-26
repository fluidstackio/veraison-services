// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package normalize rewrites a vendor CoRIM into the one shape Veraison's
// provisioning path parses -- #6.501 with each CoMID under #6.506 and the
// profile the consuming scheme registered -- and signs it under the
// deployment's CoRIM CA. Vendors differ in the details (NVIDIA's RIM service
// omits the 501 tag and stores CoMIDs as bare byte strings), and Veraison's
// VTS refuses anything but the canonical form, so this is the adapter.
package normalize

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
	cose "github.com/veraison/go-cose"
)

var prefixUnsigned = []byte{0xd9, 0x01, 0xf5}

// Canonical parses payload (tagged or bare corim-map) and returns an
// UnsignedCorim carrying the same CoMIDs, with profile set when given. CoSWID
// and CoTS tags are not carried: nothing downstream consumes them yet, and
// silently passing an unparsed tag on would be worse than dropping it loudly.
func Canonical(payload []byte, profile string) (*corim.UnsignedCorim, int, error) {
	if len(payload) >= 3 && payload[0] == 0xd9 && payload[1] == 0x01 && (payload[2] == 0xf5 || payload[2] == 0xf4) {
		payload = payload[3:]
	}
	var m struct {
		ID   cbor.RawMessage   `cbor:"0,keyasint"`
		Tags []cbor.RawMessage `cbor:"1,keyasint"`
	}
	if err := cbor.Unmarshal(payload, &m); err != nil {
		return nil, 0, fmt.Errorf("corim-map: %w", err)
	}
	uc := corim.NewUnsignedCorim()
	id, err := decodeID(m.ID)
	if err != nil {
		return nil, 0, err
	}
	uc.SetID(id)
	n, skipped := 0, 0
	for i, raw := range m.Tags {
		// Each tag is either #6.506(bstr) or, in NVIDIA's encoding, a bare bstr.
		var content []byte
		var rt cbor.RawTag
		if err := cbor.Unmarshal(raw, &rt); err == nil && rt.Number == corim.ComidTag {
			if err := cbor.Unmarshal(rt.Content, &content); err != nil {
				return nil, 0, fmt.Errorf("tag %d: %w", i, err)
			}
		} else if err := cbor.Unmarshal(raw, &content); err != nil {
			skipped++
			continue
		}
		c := comid.NewComid()
		if err := c.FromCBOR(content); err != nil {
			skipped++
			continue
		}
		if err := c.Valid(); err != nil {
			return nil, 0, fmt.Errorf("CoMID %d invalid: %w", i, err)
		}
		uc.AddComid(c)
		n++
	}
	if n == 0 {
		return nil, 0, errors.New("CoRIM carries no CoMID")
	}
	if profile != "" {
		uc.SetProfile(profile)
	}
	if err := uc.Valid(); err != nil {
		return nil, 0, fmt.Errorf("canonical CoRIM invalid: %w", err)
	}
	_ = skipped
	return uc, n, nil
}

func decodeID(raw cbor.RawMessage) (any, error) {
	if len(raw) == 0 {
		return nil, errors.New("CoRIM has no id")
	}
	var s string
	if err := cbor.Unmarshal(raw, &s); err == nil {
		return s, nil
	}
	var b []byte
	if err := cbor.Unmarshal(raw, &b); err == nil {
		return b, nil // uuid bytes
	}
	var rt cbor.RawTag
	if err := cbor.Unmarshal(raw, &rt); err == nil {
		if err := cbor.Unmarshal(rt.Content, &b); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("CoRIM id is neither text nor bytes")
}

// Signer is the deployment's CoRIM signing identity (the corimCA, or a leaf
// it issued with the chain to it).
type Signer struct {
	Cert          *x509.Certificate
	Intermediates []*x509.Certificate
	Key           crypto.Signer
	Name          string
}

// LoadSigner reads a PEM certificate (first block = signer, rest = chain)
// and a PEM private key (PKCS#8, EC or RSA PKCS#1).
func LoadSigner(certPath, keyPath, name string) (*Signer, error) {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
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
			return nil, fmt.Errorf("%s: %w", certPath, err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("%s: no certificate", certPath)
	}
	kraw, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	kb, _ := pem.Decode(kraw)
	if kb == nil {
		return nil, fmt.Errorf("%s: not PEM", keyPath)
	}
	var key crypto.Signer
	switch kb.Type {
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(kb.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(kb.Bytes)
	default:
		var k any
		k, err = x509.ParsePKCS8PrivateKey(kb.Bytes)
		if err == nil {
			var ok bool
			if key, ok = k.(crypto.Signer); !ok {
				err = fmt.Errorf("%T cannot sign", k)
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", keyPath, err)
	}
	if name == "" {
		name = certs[0].Subject.CommonName
	}
	return &Signer{Cert: certs[0], Intermediates: certs[1:], Key: key, Name: name}, nil
}

func (s *Signer) alg() (cose.Algorithm, error) {
	switch k := s.Key.Public().(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return cose.AlgorithmES256, nil
		case elliptic.P384():
			return cose.AlgorithmES384, nil
		case elliptic.P521():
			return cose.AlgorithmES512, nil
		}
		return 0, fmt.Errorf("unsupported curve %s", k.Curve.Params().Name)
	case *rsa.PublicKey:
		return cose.AlgorithmPS256, nil
	}
	return 0, fmt.Errorf("unsupported key %T", s.Key.Public())
}

// Sign emits a COSE_Sign1 CoRIM (application/rim+cose) with the signer's
// certificate chain in x5chain, which is what VTS validates against its
// configured CA certificates.
func (s *Signer) Sign(uc *corim.UnsignedCorim) ([]byte, error) {
	alg, err := s.alg()
	if err != nil {
		return nil, err
	}
	signer, err := cose.NewSigner(alg, s.Key)
	if err != nil {
		return nil, err
	}
	sc := corim.NewSignedCorim()
	sc.UnsignedCorim = *uc
	sc.Meta = *corim.NewMeta().SetSigner(s.Name, nil)
	if err := sc.AddSigningCert(s.Cert.Raw); err != nil {
		return nil, err
	}
	for _, c := range s.Intermediates {
		if err := sc.AddIntermediateCerts(c.Raw); err != nil {
			return nil, err
		}
	}
	return sc.Sign(signer)
}

// Unsigned emits the canonical #6.501 bytes (application/rim+cbor), for a
// lab whose VTS does not require signatures.
func Unsigned(uc *corim.UnsignedCorim) ([]byte, error) {
	b, err := uc.ToCBOR()
	if err != nil {
		return nil, err
	}
	if len(b) < 3 || string(b[:3]) != string(prefixUnsigned) {
		return nil, errors.New("encoder did not emit the #6.501 tag")
	}
	return b, nil
}

// IDString renders a CoRIM id for the report.
func IDString(uc *corim.UnsignedCorim) string {
	if uc.ID.String() != "" {
		return uc.ID.String()
	}
	b, _ := uc.ID.MarshalCBOR()
	return hex.EncodeToString(b)
}
