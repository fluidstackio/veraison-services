// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"

	"github.com/veraison/services/scheme/tcg-tpm/credactivation"
)

// tpm2-tools' credential file ("versioned" format expected by tpm2_activatecredential
// -i): a big-endian magic and version header, then the marshaled TPM2B_ID_OBJECT and
// TPM2B_ENCRYPTED_SECRET.
const (
	makeCredentialMagic   uint32 = 0xBADCC0DE
	makeCredentialVersion uint32 = 1
)

// tpmAgent is the set of device-side TPM operations the connect-back flows need.
// The real implementation (execAgent) shells to tpm2-tools; tests supply a fake, so
// the HTTP flow logic can be exercised without a TPM.
type tpmAgent interface {
	// EKCertPEM returns the device's EK certificate as PEM. The collector chains it
	// to the ST TPM CA.
	EKCertPEM() (string, error)
	// AK returns the attestation public key as PEM SPKI and its raw TPM name
	// (alg||digest), which credential activation is bound to.
	// akPublic is its TPM2B_PUBLIC, which lets the collector check that the
	// name and the key belong to one restricted signing key.
	AK() (akPubPEM string, akName, akPublic []byte, err error)
	// ActivateCredential recovers the challenge secret from the make-side blobs,
	// proving the AK resides on this TPM's EK.
	ActivateCredential(credBlob, secretBlob []byte) (recovered []byte, err error)
	// Quote produces a CBOR evidence bundle over the verifier's nonce.
	Quote(nonce []byte) ([]byte, error)
}

// execAgent drives tpm2-tools on the Opengear CM8100.
type execAgent struct {
	quote      quoteConfig // Quote inputs (node-id, pcrs, ak-ctx, tpm, tool paths)
	ekCtx      string      // EK context file or persistent handle (for activatecredential)
	ekCertPath string      // provisioned EK certificate (PEM or DER)

	readpublic       string
	activatecred     string
	startauthsession string
	policysecret     string
	flushcontext     string
}

// newExecAgent fills in default tpm2-tools binary names.
func newExecAgent(q quoteConfig, ekCtx, ekCertPath string) *execAgent {
	return &execAgent{
		quote:            q,
		ekCtx:            ekCtx,
		ekCertPath:       ekCertPath,
		readpublic:       "tpm2_readpublic",
		activatecred:     "tpm2_activatecredential",
		startauthsession: "tpm2_startauthsession",
		policysecret:     "tpm2_policysecret",
		flushcontext:     "tpm2_flushcontext",
	}
}

func (a *execAgent) EKCertPEM() (string, error) {
	if a.ekCertPath == "" {
		return "", fmt.Errorf("no EK certificate path configured (--ek-cert)")
	}
	data, err := os.ReadFile(a.ekCertPath)
	if err != nil {
		return "", fmt.Errorf("reading EK cert: %w", err)
	}
	p, err := certPEM(data)
	if err != nil {
		return "", fmt.Errorf("EK cert %s: %w", a.ekCertPath, err)
	}
	return string(p), nil
}

// AK reads the AK's public area and name in one tpm2_readpublic call and
// derives the PEM from that area, so all three describe the same key. The same
// check the collector runs (credactivation.AKPublic) runs here first, so a
// mismatched or unrestricted AK fails on the device with a clear error.
func (a *execAgent) AK() (string, []byte, []byte, error) {
	work, cleanup, err := tempWorkDir(a.quote.work)
	if err != nil {
		return "", nil, nil, err
	}
	defer cleanup()

	akPublic := filepath.Join(work, "ak.tss")
	akName := filepath.Join(work, "ak.name")
	if err := runCmd(a.readpublic,
		"-T", a.quote.tpm, "-c", a.quote.akCtx, "-f", "tss", "-o", akPublic, "-n", akName,
	); err != nil {
		return "", nil, nil, fmt.Errorf("tpm2_readpublic: %w", err)
	}
	public, err := os.ReadFile(akPublic)
	if err != nil {
		return "", nil, nil, fmt.Errorf("reading AK public area: %w", err)
	}
	name, err := os.ReadFile(akName)
	if err != nil {
		return "", nil, nil, fmt.Errorf("reading AK name: %w", err)
	}
	pemText, err := akPEM(public, name)
	if err != nil {
		return "", nil, nil, err
	}
	return pemText, name, public, nil
}

// akPEM checks the public area against the name and returns its key as PEM.
func akPEM(public, name []byte) (string, error) {
	key, err := credactivation.AKPublic(public, name)
	if err != nil {
		return "", fmt.Errorf("AK public area: %w", err)
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return "", fmt.Errorf("encoding AK public key: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

func (a *execAgent) ActivateCredential(credBlob, secretBlob []byte) ([]byte, error) {
	blob, err := credentialFile(credBlob, secretBlob)
	if err != nil {
		return nil, err
	}
	work, cleanup, err := tempWorkDir(a.quote.work)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	credFile := filepath.Join(work, "cred.bin")
	if err := os.WriteFile(credFile, blob, 0o600); err != nil {
		return nil, fmt.Errorf("writing credential blob: %w", err)
	}

	// Credential activation uses the EK, whose auth is an endorsement-hierarchy
	// policy session.
	sess := filepath.Join(work, "session.ctx")
	if err := runCmd(a.startauthsession, "-T", a.quote.tpm, "--policy-session", "-S", sess); err != nil {
		return nil, fmt.Errorf("tpm2_startauthsession: %w", err)
	}
	defer runCmd(a.flushcontext, "-T", a.quote.tpm, sess) //nolint:errcheck
	if err := runCmd(a.policysecret, "-T", a.quote.tpm, "-S", sess, "-c", "e"); err != nil {
		return nil, fmt.Errorf("tpm2_policysecret: %w", err)
	}

	out := filepath.Join(work, "recovered.bin")
	if err := runCmd(a.activatecred,
		"-T", a.quote.tpm, "-c", a.quote.akCtx, "-C", a.ekCtx,
		"-i", credFile, "-o", out, "-P", "session:"+sess,
	); err != nil {
		return nil, fmt.Errorf("tpm2_activatecredential: %w", err)
	}
	recovered, err := os.ReadFile(out)
	if err != nil {
		return nil, fmt.Errorf("reading recovered secret: %w", err)
	}
	if len(recovered) == 0 {
		return nil, fmt.Errorf("tpm2_activatecredential recovered an empty secret")
	}
	return recovered, nil
}

func (a *execAgent) Quote(nonce []byte) ([]byte, error) {
	return quoteBundle(a.quote, nonce)
}

// credentialFile builds the file tpm2_activatecredential -i reads: an 8-byte
// big-endian header (magic, version) then the TPM2B_ID_OBJECT and the
// TPM2B_ENCRYPTED_SECRET the collector sent. Each blob must be one well-formed,
// non-empty TPM2B, or the tool would split the concatenation in the wrong place.
func credentialFile(credBlob, secretBlob []byte) ([]byte, error) {
	for _, b := range []struct {
		name string
		v    []byte
	}{{"credential blob", credBlob}, {"secret blob", secretBlob}} {
		if len(b.v) < 3 || int(binary.BigEndian.Uint16(b.v)) != len(b.v)-2 {
			return nil, fmt.Errorf("%s is not a single non-empty TPM2B (%d bytes)", b.name, len(b.v))
		}
	}
	out := binary.BigEndian.AppendUint32(nil, makeCredentialMagic)
	out = binary.BigEndian.AppendUint32(out, makeCredentialVersion)
	out = append(out, credBlob...)
	return append(out, secretBlob...), nil
}
