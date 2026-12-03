// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package corimsign wraps unsigned CoRIMs in COSE_Sign1, as corimtool
// sign-corim does, so that a Veraison provisioning service that accepts only
// signed CoRIMs (require-signed-corim) takes them. The signing key is any
// crypto.Signer: a PEM file today, a KMS- or HSM-held key behind the same
// interface. The signing certificate, and any intermediates, travel in the
// x5chain header; Veraison verifies the chain against its configured CoRIM
// CAs and the signature against the leaf.
package corimsign

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/veraison/corim/corim"
	cose "github.com/veraison/go-cose"
)

// Media types of CoRIM submissions; the profile parameter is appended by
// ContentType.
const (
	MediaTypeSigned   = "application/rim+cose"
	MediaTypeUnsigned = "application/rim+cbor"
)

// ContentType is the Content-Type of a submission under profile.
func ContentType(signed bool, profile string) string {
	mt := MediaTypeUnsigned
	if signed {
		mt = MediaTypeSigned
	}
	return fmt.Sprintf(`%s; profile="%s"`, mt, profile)
}

// Signer signs CoRIMs with one key and certificate chain.
type Signer struct {
	key   crypto.Signer
	alg   cose.Algorithm
	leaf  *x509.Certificate
	inter []byte // DER of the intermediates, concatenated
	name  string
}

// New returns a Signer for key, whose certificate is chain[0]; chain[1:] are
// intermediates, in order, up to but excluding the root Veraison trusts.
func New(key crypto.Signer, chain []*x509.Certificate) (*Signer, error) {
	if key == nil {
		return nil, errors.New("no signing key")
	}
	if len(chain) == 0 {
		return nil, errors.New("no signing certificate")
	}
	leaf := chain[0]
	pub, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(key.Public()) {
		return nil, errors.New("the signing certificate is not for the signing key")
	}
	alg, err := algorithmFor(key.Public())
	if err != nil {
		return nil, err
	}
	s := &Signer{key: key, alg: alg, leaf: leaf, name: leaf.Subject.CommonName}
	for _, c := range chain[1:] {
		s.inter = append(s.inter, c.Raw...)
	}
	if s.name == "" {
		s.name = "fluidstack"
	}
	return s, nil
}

// LoadFiles returns a Signer for a PEM private key (PKCS #8, SEC 1 or PKCS #1)
// and a PEM certificate file whose first certificate is the signing
// certificate and whose others are intermediates.
func LoadFiles(keyPath, certPath string) (*Signer, error) {
	key, err := loadKey(keyPath)
	if err != nil {
		return nil, fmt.Errorf("CoRIM signing key: %w", err)
	}
	chain, err := loadCerts(certPath)
	if err != nil {
		return nil, fmt.Errorf("CoRIM signing certificate: %w", err)
	}
	return New(key, chain)
}

// Sign wraps an unsigned CoRIM (CBOR) in COSE_Sign1.
func (s *Signer) Sign(unsigned []byte) ([]byte, error) {
	uc, err := corim.UnmarshalAndValidateUnsignedCorimFromCBOR(unsigned)
	if err != nil {
		return nil, fmt.Errorf("parsing unsigned CoRIM: %w", err)
	}
	if uc.Profile == nil {
		return nil, errors.New("unsigned CoRIM declares no profile")
	}
	sc := corim.NewSignedCorim()
	sc.UnsignedCorim = *uc
	sc.Meta.Signer.SetName(s.name)
	if err := sc.AddSigningCert(s.leaf.Raw); err != nil {
		return nil, err
	}
	if len(s.inter) > 0 {
		if err := sc.AddIntermediateCerts(s.inter); err != nil {
			return nil, err
		}
	}
	cs, err := cose.NewSigner(s.alg, optsShim{s.key, s.alg})
	if err != nil {
		return nil, fmt.Errorf("COSE signer: %w", err)
	}
	return sc.Sign(cs)
}

func algorithmFor(pub crypto.PublicKey) (cose.Algorithm, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return cose.AlgorithmES256, nil
		case elliptic.P384():
			return cose.AlgorithmES384, nil
		case elliptic.P521():
			return cose.AlgorithmES512, nil
		}
		return 0, fmt.Errorf("unsupported EC curve %s", k.Curve.Params().Name)
	case *rsa.PublicKey:
		return cose.AlgorithmPS256, nil
	case ed25519.PublicKey:
		return cose.AlgorithmEdDSA, nil
	}
	return 0, fmt.Errorf("unsupported signing key type %T", pub)
}

// optsShim supplies the hash for the algorithm when go-cose passes nil
// SignerOpts, which signers that call opts.HashFunc() (KMS and PKCS #11
// signers among them) need.
type optsShim struct {
	crypto.Signer
	alg cose.Algorithm
}

func (o optsShim) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil {
		opts = hashOf(o.alg)
	}
	return o.Signer.Sign(r, digest, opts)
}

// hashOf is the digest the algorithm signs; EdDSA signs the message itself.
func hashOf(alg cose.Algorithm) crypto.Hash {
	switch alg {
	case cose.AlgorithmES384:
		return crypto.SHA384
	case cose.AlgorithmES512:
		return crypto.SHA512
	case cose.AlgorithmEdDSA:
		return crypto.Hash(0)
	}
	return crypto.SHA256
}

func loadKey(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		s, ok := k.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("unsupported key type %T", k)
		}
		return s, nil
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	return nil, errors.New("not a PKCS #8, SEC 1 or PKCS #1 private key")
}

func loadCerts(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificate")
	}
	return certs, nil
}
