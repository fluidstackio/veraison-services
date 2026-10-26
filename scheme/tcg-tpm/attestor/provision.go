// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"os"
	"path/filepath"
)

// This is the device-side TPM setup that enroll/attest take as a precondition:
// the execAgent CONSUMES a persisted AK handle and an EK certificate file, but
// nothing CREATES them. runProvision drives the tpm2-tools sequence on a fresh
// CM8100 so it is ready to enrol, then leaves the handles and files where
// enroll/attest expect them (--ek-cert, --ek-ctx, --ak-ctx).
//
// The tpm2-tools flag spellings here are the common forms (matching tpm.go);
// the device's exact tool versions are confirmed in the lab. The arg-building
// helpers below are pure so they can be unit-tested without a TPM.

// provisionConfig is everything one provisioning run needs. Handles and output
// paths line up with the flags enroll/attest already consume.
type provisionConfig struct {
	tpm       string // TPM device for tpm2-tools -T
	ekAlg     string // EK key algorithm; RSA for the TCG EK profile (credential activation needs RSA)
	ekHandle  string // persistent handle to evict the EK to (enroll --ek-ctx)
	akHandle  string // persistent handle to evict the AK to (enroll/attest --ak-ctx)
	nvIndex   string // NV index holding the RSA EK cert on an ST TPM
	fromSvc   bool   // read the EK cert from a vendor service (tpm2_getekcertificate) instead of NV
	outEKCert string // where to write the EK cert PEM (enroll --ek-cert)
	outAKPub  string // where to write ak.pub (PEM)
	outAKName string // where to write ak.name (quote --ak-name)
	work      string // working dir for intermediates (default: a temp dir)

	// tpm2-tools binaries, overridable for lab variance.
	createekCmd         string
	evictcontrolCmd     string
	nvreadCmd           string
	getekcertificateCmd string
	createakCmd         string
	flushcontextCmd     string
}

// runProvision creates and persists the EK and AK and extracts the EK
// certificate, leaving a fresh CM8100 ready for `enroll`.
func runProvision(args []string) error {
	return provision(parseProvisionConfig(args))
}

// parseProvisionConfig turns the provision flags into a config. It is split from
// the exec so the flag defaults can be asserted without a TPM.
func parseProvisionConfig(args []string) provisionConfig {
	fs := flag.NewFlagSet("provision", flag.ExitOnError)
	var (
		tpm       = fs.String("tpm", "device:/dev/tpmrm0", "TPM device for tpm2-tools -T")
		ekAlg     = fs.String("ek-alg", "rsa", "EK key algorithm (RSA for the TCG EK profile; credential activation needs RSA)")
		ekHandle  = fs.String("ek-ctx", "0x81010001", "persistent handle to evict the EK to (matches enroll --ek-ctx)")
		akHandle  = fs.String("ak-ctx", "0x81010002", "persistent handle to evict the AK to (matches enroll/attest --ak-ctx)")
		nvIndex   = fs.String("ek-nv-index", "0x01c00002", "NV index holding the RSA EK certificate (ST TPM)")
		fromSvc   = fs.Bool("ek-cert-from-service", false, "fetch the EK cert via tpm2_getekcertificate instead of reading NV")
		outEKCert = fs.String("out-ek-cert", "ek.crt", "where to write the EK certificate PEM (feed to enroll --ek-cert)")
		outAKPub  = fs.String("out-ak-pub", "ak.pub", "where to write the AK public key PEM")
		outAKName = fs.String("out-ak-name", "ak.name", "where to write the AK name (feed to quote --ak-name)")
		workDir   = fs.String("work", "", "working directory for intermediate files (default: a temp dir)")

		createekCmd         = fs.String("createek-cmd", "tpm2_createek", "tpm2_createek binary")
		evictcontrolCmd     = fs.String("evictcontrol-cmd", "tpm2_evictcontrol", "tpm2_evictcontrol binary")
		nvreadCmd           = fs.String("nvread-cmd", "tpm2_nvread", "tpm2_nvread binary")
		getekcertificateCmd = fs.String("getekcertificate-cmd", "tpm2_getekcertificate", "tpm2_getekcertificate binary")
		createakCmd         = fs.String("createak-cmd", "tpm2_createak", "tpm2_createak binary")
		flushcontextCmd     = fs.String("flushcontext-cmd", "tpm2_flushcontext", "tpm2_flushcontext binary")
	)
	_ = fs.Parse(args)

	return provisionConfig{
		tpm: *tpm, ekAlg: *ekAlg, ekHandle: *ekHandle, akHandle: *akHandle,
		nvIndex: *nvIndex, fromSvc: *fromSvc,
		outEKCert: *outEKCert, outAKPub: *outAKPub, outAKName: *outAKName, work: *workDir,
		createekCmd: *createekCmd, evictcontrolCmd: *evictcontrolCmd,
		nvreadCmd: *nvreadCmd, getekcertificateCmd: *getekcertificateCmd,
		createakCmd: *createakCmd, flushcontextCmd: *flushcontextCmd,
	}
}

// provision runs the EK, EK-cert, and AK steps in order. It is kept thin: each
// tpm2 invocation is one runCmd with args from a pure helper, so the argv is
// exercised in tests and only the exec is untested.
func provision(cfg provisionConfig) error {
	work := cfg.work
	if work == "" {
		var err error
		work, err = os.MkdirTemp("", "fs-tpm-provision-")
		if err != nil {
			return fmt.Errorf("creating work dir: %w", err)
		}
		defer os.RemoveAll(work)
	}
	ekCtx := filepath.Join(work, "ek.ctx")
	ekPub := filepath.Join(work, "ek.pub")
	ekDER := filepath.Join(work, "ek.der")
	akCtx := filepath.Join(work, "ak.ctx")

	// 1. Create the EK and persist it. The EK is RSA (TCG EK profile); credential
	//    activation needs an RSA EK. evictcontrol fails if the handle is already
	//    occupied, which on a re-run simply means the EK is already there.
	if err := runCmd(cfg.createekCmd, createEKArgs(cfg.tpm, cfg.ekAlg, ekCtx, ekPub)...); err != nil {
		return fmt.Errorf("tpm2_createek: %w", err)
	}
	if err := runCmd(cfg.evictcontrolCmd, evictControlArgs(cfg.tpm, ekCtx, cfg.ekHandle)...); err != nil {
		return fmt.Errorf("tpm2_evictcontrol (EK -> %s): %w", cfg.ekHandle, err)
	}
	// Flush the transient EK now that it is persisted: TPMs have only a few transient
	// object slots, and createak (below) needs them free or fails with OBJECT_MEMORY.
	if err := runCmd(cfg.flushcontextCmd, "-T", cfg.tpm, "-t"); err != nil {
		return fmt.Errorf("tpm2_flushcontext (transient objects): %w", err)
	}

	// 2. Extract the EK certificate: from the TPM NV index by default, or from the
	//    vendor service when the deployment uses one. Validate the bytes parse as an
	//    x509 certificate before wrapping to PEM.
	if cfg.fromSvc {
		if err := runCmd(cfg.getekcertificateCmd, getEKCertArgs(cfg.tpm, ekDER)...); err != nil {
			return fmt.Errorf("tpm2_getekcertificate: %w", err)
		}
	} else {
		if err := runCmd(cfg.nvreadCmd, nvReadArgs(cfg.tpm, cfg.nvIndex, ekDER)...); err != nil {
			return fmt.Errorf("tpm2_nvread (%s): %w", cfg.nvIndex, err)
		}
	}
	der, err := os.ReadFile(ekDER)
	if err != nil {
		return fmt.Errorf("reading EK cert DER: %w", err)
	}
	certPEM, err := derToCertPEM(der)
	if err != nil {
		return fmt.Errorf("EK certificate: %w", err)
	}
	if err := os.WriteFile(cfg.outEKCert, certPEM, 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", cfg.outEKCert, err)
	}

	// 3. Create the AK under the EK and persist it. tpm2_createak satisfies the EK's
	//    endorsement-hierarchy policy itself, so no explicit policy session is built
	//    here (modern tpm2-tools; its -P is the endorsement auth, not a session).
	if err := runCmd(cfg.createakCmd,
		createAKArgs(cfg.tpm, cfg.ekHandle, akCtx, cfg.outAKPub, cfg.outAKName)...,
	); err != nil {
		return fmt.Errorf("tpm2_createak: %w", err)
	}
	if err := runCmd(cfg.evictcontrolCmd, evictControlArgs(cfg.tpm, akCtx, cfg.akHandle)...); err != nil {
		return fmt.Errorf("tpm2_evictcontrol (AK -> %s): %w", cfg.akHandle, err)
	}
	// Leave the TPM with no transient objects: the AK and EK now live at persistent
	// handles, and a leftover transient (which survives this process's exit until the
	// next TPM reset) would starve later createak/activatecredential of object slots.
	if err := runCmd(cfg.flushcontextCmd, "-T", cfg.tpm, "-t"); err != nil {
		return fmt.Errorf("tpm2_flushcontext (transient objects): %w", err)
	}

	src := "NV " + cfg.nvIndex
	if cfg.fromSvc {
		src = "vendor service"
	}
	fmt.Fprintf(os.Stderr, "provisioned TPM on %s:\n", cfg.tpm)
	fmt.Fprintf(os.Stderr, "  EK (%s) persisted at %s\n", cfg.ekAlg, cfg.ekHandle)
	fmt.Fprintf(os.Stderr, "  AK (ecc/sha256/ecdsa) persisted at %s\n", cfg.akHandle)
	fmt.Fprintf(os.Stderr, "  wrote %s (EK cert PEM, from %s), %s, %s\n", cfg.outEKCert, src, cfg.outAKPub, cfg.outAKName)
	// The value an operator binds an onboarding credential to (POST /v1/onboard
	// ek_sha256). Printed to stdout so it can be captured on its own.
	if ekCert, err := x509.ParseCertificate(der); err == nil {
		if ekSHA, err := admission.EKSHA256(ekCert.PublicKey); err == nil {
			fmt.Fprintf(os.Stderr, "  EK sha-256 (for onboarding ek_sha256): %s\n", ekSHA)
			fmt.Printf("ek_sha256=%s\n", ekSHA)
		}
	}
	fmt.Fprintf(os.Stderr, "next: enroll --ek-cert %s --ek-ctx %s --ak-ctx %s\n", cfg.outEKCert, cfg.ekHandle, cfg.akHandle)
	return nil
}

// derToCertPEM validates DER as an x509 certificate and wraps it in a PEM block,
// passing a cert that is already PEM through unchanged. Mirrors execAgent.EKCertPEM.
func derToCertPEM(data []byte) ([]byte, error) {
	if block, _ := pem.Decode(data); block != nil {
		return data, nil // already PEM
	}
	if _, err := x509.ParseCertificate(data); err != nil {
		return nil, fmt.Errorf("bytes are neither PEM nor DER x509: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: data}), nil
}

// --- pure argv builders (unit-tested; the exec itself needs a TPM) ---

// createEKArgs builds `tpm2_createek -G <alg> -c <ekCtx> -u <ekPub>`.
func createEKArgs(tpm, alg, ekCtx, ekPub string) []string {
	return []string{"-T", tpm, "-G", alg, "-c", ekCtx, "-u", ekPub}
}

// evictControlArgs builds `tpm2_evictcontrol -c <objCtx> <handle>`, persisting the
// object at the given persistent handle.
func evictControlArgs(tpm, objCtx, handle string) []string {
	return []string{"-T", tpm, "-c", objCtx, handle}
}

// nvReadArgs builds `tpm2_nvread -o <out> <nvIndex>`.
func nvReadArgs(tpm, nvIndex, out string) []string {
	return []string{"-T", tpm, "-o", out, nvIndex}
}

// getEKCertArgs builds `tpm2_getekcertificate -o <out>` for deployments that pull
// the EK cert from a vendor service.
func getEKCertArgs(tpm, out string) []string {
	return []string{"-T", tpm, "-o", out}
}

// createAKArgs builds the AK under the EK: ECC, sha256, ecdsa. tpm2_createak runs
// the EK's endorsement-hierarchy policy internally, so no policy session is passed;
// its -P is the (empty) endorsement auth, which must not be a session. The public
// key is written as PEM and the TPM name alongside it.
func createAKArgs(tpm, ekParent, akCtx, akPub, akName string) []string {
	return []string{
		"-T", tpm,
		"-C", ekParent,
		"-c", akCtx,
		"-G", "ecc", "-g", "sha256", "-s", "ecdsa",
		"-u", akPub, "-f", "pem", "-n", akName,
	}
}
