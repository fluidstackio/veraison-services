// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package admission

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"
)

// MaxBoundBootstrapValidity caps an EK-bound bootstrap credential. It exists to
// get one device enrolled, after which it is consumed; a week is already
// generous for a box that is racked and powered within days of being issued.
const MaxBoundBootstrapValidity = 7 * 24 * time.Hour

// BootstrapParams describe one bootstrap credential.
type BootstrapParams struct {
	NodeID string
	// EKSHA256, when set, binds the credential to one TPM: the collector refuses
	// enrolment if the EK the device offers is any other, and consumes the
	// credential once that device is enrolled. Empty mints the legacy unbound
	// (bearer) form.
	EKSHA256 string
	// Kind KindSPDMHost mints a host bootstrap credential (node-id and kind
	// SANs, no EK): single-use, capped at MaxBoundBootstrapValidity, and
	// accepted only on the host enrollment route. Empty mints a TPM credential.
	Kind     string
	Validity time.Duration
	CACert   *x509.Certificate
	CAKey    crypto.Signer
}

// Bootstrap is a minted credential.
type Bootstrap struct {
	CertPEM []byte
	KeyPEM  []byte
	Cert    *x509.Certificate
	// SHA256 is the certificate fingerprint, the key the collector tracks
	// consumption under.
	SHA256 string
}

// MintBootstrap generates a device key and signs a bootstrap client
// certificate carrying the node-id SAN and, when bound, the ek-sha256 SAN --
// the same SAN pair an enrolled credential carries, read by NodeIDFromCert and
// EKSHA256FromCert. A host credential carries the node-id and kind SANs. A
// bound or host credential's validity is capped at MaxBoundBootstrapValidity;
// an unbound one keeps the caller's choice.
func MintBootstrap(p BootstrapParams) (*Bootstrap, error) {
	if p.CACert == nil || p.CAKey == nil {
		return nil, fmt.Errorf("bootstrap CA cert and key are required")
	}
	if p.NodeID == "" {
		return nil, fmt.Errorf("node id is required")
	}
	if p.Validity <= 0 {
		return nil, fmt.Errorf("validity must be positive")
	}
	var sans []*url.URL
	ek := strings.ToLower(strings.TrimSpace(p.EKSHA256))
	switch {
	case p.Kind != "" && p.Kind != KindSPDMHost:
		return nil, fmt.Errorf("unknown credential kind %q", p.Kind)
	case p.Kind == KindSPDMHost && ek != "":
		return nil, fmt.Errorf("a host bootstrap credential carries no EK binding")
	case p.Kind == KindSPDMHost:
		if p.Validity > MaxBoundBootstrapValidity {
			return nil, fmt.Errorf("a host bootstrap credential may live at most %s, got %s",
				MaxBoundBootstrapValidity, p.Validity)
		}
		var err error
		if sans, err = HostSANs(p.NodeID); err != nil {
			return nil, err
		}
	case ek != "":
		if p.Validity > MaxBoundBootstrapValidity {
			return nil, fmt.Errorf("an EK-bound bootstrap credential may live at most %s, got %s",
				MaxBoundBootstrapValidity, p.Validity)
		}
		var err error
		if sans, err = ClientSANs(p.NodeID, ek); err != nil {
			return nil, err
		}
	default:
		nodeURI, err := url.Parse(URNNodeID + p.NodeID)
		if err != nil {
			return nil, fmt.Errorf("building node-id SAN: %w", err)
		}
		sans = []*url.URL{nodeURI}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating device key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generating serial: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: p.NodeID},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(p.Validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		URIs:                  sans,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.CACert, key.Public(), p.CAKey)
	if err != nil {
		return nil, fmt.Errorf("signing bootstrap certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	return &Bootstrap{
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		Cert:    cert,
		SHA256:  hex.EncodeToString(sum[:]),
	}, nil
}

// BootstrapEKSHA256 returns the EK fingerprint a bootstrap credential is bound
// to, or "" for an unbound (legacy) credential. Any ek-sha256 SAN, even an
// empty or malformed one, makes the credential bound, so a bad binding is an
// error rather than a silent fallback to the bearer form.
func BootstrapEKSHA256(cert *x509.Certificate) (string, error) {
	for _, u := range cert.URIs {
		if strings.HasPrefix(u.String(), URNEKSHA256) {
			return EKSHA256FromCert(cert)
		}
	}
	return "", nil
}

// SPKISHA256 is the hex sha-256 over a certificate's DER SubjectPublicKeyInfo:
// the pin devices hold for the collector (fs-pki prints the same value).
func SPKISHA256(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}
