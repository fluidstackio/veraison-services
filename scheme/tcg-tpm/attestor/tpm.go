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
	AK() (akPubPEM string, akName []byte, err error)
	// ActivateCredential recovers the challenge secret from the make-side blobs,
	// proving the AK resides on this TPM's EK.
	ActivateCredential(credBlob, secretBlob []byte) (recovered []byte, err error)
	// Quote produces a CBOR evidence bundle over the verifier's nonce.
	Quote(nonce []byte) ([]byte, error)
}

// execAgent drives tpm2-tools on the Opengear CM8100. Flag spellings are the common
// tpm2-tools forms; the device's exact tool versions are confirmed in the lab.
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
	if block, _ := pem.Decode(data); block != nil {
		return string(data), nil // already PEM
	}
	// Assume DER; validate and wrap.
	if _, err := x509.ParseCertificate(data); err != nil {
		return "", fmt.Errorf("EK cert is neither PEM nor DER: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: data})), nil
}

func (a *execAgent) AK() (string, []byte, error) {
	work, cleanup, err := a.workDir()
	if err != nil {
		return "", nil, err
	}
	defer cleanup()

	akPem := filepath.Join(work, "ak.pem")
	akName := filepath.Join(work, "ak.name")
	if err := runCmd(a.readpublic,
		"-T", a.quote.tpm, "-c", a.quote.akCtx, "-f", "pem", "-o", akPem, "-n", akName,
	); err != nil {
		return "", nil, fmt.Errorf("tpm2_readpublic: %w", err)
	}
	pemBytes, err := os.ReadFile(akPem)
	if err != nil {
		return "", nil, fmt.Errorf("reading AK pem: %w", err)
	}
	name, err := os.ReadFile(akName)
	if err != nil {
		return "", nil, fmt.Errorf("reading AK name: %w", err)
	}
	return string(pemBytes), name, nil
}

func (a *execAgent) ActivateCredential(credBlob, secretBlob []byte) ([]byte, error) {
	work, cleanup, err := a.workDir()
	if err != nil {
		return nil, err
	}
	defer cleanup()

	// tpm2_activatecredential -i expects tpm2-tools' versioned credential file: an
	// 8-byte big-endian header (magic 0xBADCC0DE, version 1) followed by the
	// TPM2B_ID_OBJECT and TPM2B_ENCRYPTED_SECRET. The collector returns those two
	// TPM2B blobs; prepend the header so the tool accepts them (it otherwise rejects
	// the raw blobs with "did not match expected magic").
	hdr := make([]byte, 8)
	binary.BigEndian.PutUint32(hdr[0:4], makeCredentialMagic)
	binary.BigEndian.PutUint32(hdr[4:8], makeCredentialVersion)
	credFile := filepath.Join(work, "cred.bin")
	blob := append(append(append([]byte{}, hdr...), credBlob...), secretBlob...)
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
	return recovered, nil
}

func (a *execAgent) Quote(nonce []byte) ([]byte, error) {
	return quoteBundle(a.quote, nonce)
}

// workDir returns the configured working directory or a fresh temp dir with a
// cleanup func.
func (a *execAgent) workDir() (string, func(), error) {
	if a.quote.work != "" {
		return a.quote.work, func() {}, nil
	}
	d, err := os.MkdirTemp("", "fs-tpm-attestor-")
	if err != nil {
		return "", nil, fmt.Errorf("creating work dir: %w", err)
	}
	return d, func() { _ = os.RemoveAll(d) }, nil
}
