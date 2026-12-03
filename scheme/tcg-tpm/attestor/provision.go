// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
)

// Provisioning is the one-time device-side TPM setup enroll and attest assume:
// it creates and persists the EK and AK and extracts the EK certificate, leaving
// the handles and files where enroll/attest expect them (--ek-cert, --ek-ctx,
// --ak-ctx). The argv builders are pure so they can be tested without a TPM.
//
// Provisioning is idempotent. A persistent handle that already holds this
// TPM's EK, or a restricted signing key at the AK handle, is reused rather than
// recreated; a handle holding anything else is an error that names it. With
// --bootstrap-cert, the EK certificate is compared with the EK the onboarding
// credential is bound to before any handle is touched, so a bundle meant for
// another node stops here and its credential is never presented.

// provisionConfig is everything one provisioning run needs. Handles and output
// paths line up with the flags enroll/attest already consume.
type provisionConfig struct {
	tpm       string // TPM device for tpm2-tools -T
	ekAlg     string // EK key algorithm; RSA for the TCG EK profile (credential activation needs RSA)
	ekHandle  string // persistent handle to evict the EK to (enroll --ek-ctx)
	akHandle  string // persistent handle to evict the AK to (enroll/attest --ak-ctx)
	nvIndex   string // NV index holding the RSA EK cert
	fromSvc   bool   // read the EK cert from a vendor service (tpm2_getekcertificate) instead of NV
	outEKCert string // where to write the EK cert PEM (enroll --ek-cert)
	outAKPub  string // where to write ak.pub (PEM)
	outAKName string // where to write ak.name (quote --ak-name)
	work      string // working dir for intermediates (default: a temp dir)
	// bootstrapCert is the onboarding credential whose ek-sha256 binding the EK
	// must match; empty skips the check.
	bootstrapCert string

	// tpm2-tools binaries, overridable for lab variance.
	getcapCmd           string
	readpublicCmd       string
	createekCmd         string
	evictcontrolCmd     string
	nvreadCmd           string
	getekcertificateCmd string
	createakCmd         string
	flushcontextCmd     string
}

// runProvision creates (or reuses) and persists the EK and AK and extracts the
// EK certificate, leaving the TPM ready for `enroll`.
func runProvision(args []string) error {
	return provision(parseProvisionConfig(args))
}

// parseProvisionConfig turns the provision flags into a config. It is split from
// the exec so the flag defaults can be asserted without a TPM.
func parseProvisionConfig(args []string) provisionConfig {
	fs := flag.NewFlagSet("provision", flag.ExitOnError)
	var (
		tpm       = fs.String("tpm", defaultTPM, "TPM device for tpm2-tools -T")
		ekAlg     = fs.String("ek-alg", "rsa", "EK key algorithm (RSA for the TCG EK profile; credential activation needs RSA)")
		ekHandle  = fs.String("ek-ctx", defaultEKCtx, "persistent handle to evict the EK to (matches enroll --ek-ctx)")
		akHandle  = fs.String("ak-ctx", defaultAKCtx, "persistent handle to evict the AK to (matches enroll/attest --ak-ctx)")
		nvIndex   = fs.String("ek-nv-index", "0x01c00002", "NV index holding the RSA EK certificate (TCG default for RSA 2048)")
		fromSvc   = fs.Bool("ek-cert-from-service", false, "fetch the EK cert via tpm2_getekcertificate instead of reading NV")
		outEKCert = fs.String("out-ek-cert", "ek.crt", "where to write the EK certificate PEM (feed to enroll --ek-cert)")
		outAKPub  = fs.String("out-ak-pub", "ak.pub", "where to write the AK public key PEM")
		outAKName = fs.String("out-ak-name", "ak.name", "where to write the AK name (feed to quote --ak-name)")
		workDir   = fs.String("work", "", "parent directory for the per-run temp dir (default: the system temp dir)")
		bootCert  = fs.String("bootstrap-cert", "", "onboarding bootstrap certificate: stop before changing the TPM unless its EK is the one this credential is bound to")

		getcapCmd           = fs.String("getcap-cmd", "tpm2_getcap", "tpm2_getcap binary")
		readpublicCmd       = fs.String("readpublic-cmd", "tpm2_readpublic", "tpm2_readpublic binary")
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
		bootstrapCert: *bootCert,
		getcapCmd:     *getcapCmd, readpublicCmd: *readpublicCmd,
		createekCmd: *createekCmd, evictcontrolCmd: *evictcontrolCmd,
		nvreadCmd: *nvreadCmd, getekcertificateCmd: *getekcertificateCmd,
		createakCmd: *createakCmd, flushcontextCmd: *flushcontextCmd,
	}
}

// provision reads and checks the EK certificate, then makes sure the EK and AK
// are persisted at their handles, one runCmd per step with argv from a pure
// helper. Nothing persistent changes on the TPM until the certificate has been
// checked against the bootstrap credential's EK binding.
func provision(cfg provisionConfig) error {
	work, cleanup, err := tempWorkDir(cfg.work)
	if err != nil {
		return err
	}
	defer cleanup()
	ekCtx := filepath.Join(work, "ek.ctx")
	ekPub := filepath.Join(work, "ek.pub")
	ekDER := filepath.Join(work, "ek.der")
	akCtx := filepath.Join(work, "ak.ctx")

	// 1. Extract the EK certificate from NV (default) or the vendor service.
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
	ekPEM, err := certPEM(trimDER(der))
	if err != nil {
		return fmt.Errorf("EK certificate: %w", err)
	}
	ekCert, err := parseCertPEM(ekPEM)
	if err != nil {
		return fmt.Errorf("EK certificate: %w", err)
	}
	id, err := admission.NewEKIdentity(ekCert)
	if err != nil {
		return fmt.Errorf("EK certificate: %w", err)
	}

	// 2. Compare with the EK the onboarding credential is bound to.
	if cfg.bootstrapCert != "" {
		if err := checkBoundEK(cfg.bootstrapCert, id); err != nil {
			return err
		}
	}

	persisted, err := persistentHandles(cfg)
	if err != nil {
		return err
	}

	// 3. The EK: reuse it where the handle already holds it, otherwise create
	//    and persist it. Either way the persisted key must be the certificate's.
	ekReused := persisted[handleValue(cfg.ekHandle)]
	if !ekReused {
		if err := runCmd(cfg.createekCmd, createEKArgs(cfg.tpm, cfg.ekAlg, ekCtx, ekPub)...); err != nil {
			return fmt.Errorf("tpm2_createek: %w", err)
		}
		if err := runCmd(cfg.evictcontrolCmd, evictControlArgs(cfg.tpm, ekCtx, cfg.ekHandle)...); err != nil {
			return fmt.Errorf("tpm2_evictcontrol (EK -> %s): %w", cfg.ekHandle, err)
		}
		// Flush the transient EK now that it is persisted: TPMs have only a few
		// transient object slots, and createak (below) needs them free or fails
		// with OBJECT_MEMORY.
		if err := runCmd(cfg.flushcontextCmd, "-T", cfg.tpm, "-t"); err != nil {
			return fmt.Errorf("tpm2_flushcontext (transient objects): %w", err)
		}
	}
	if err := checkPersistedEK(cfg, work, id, ekReused); err != nil {
		return err
	}
	if err := writeFileAtomic(cfg.outEKCert, ekPEM, 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", cfg.outEKCert, err)
	}

	// 4. The AK: reuse a restricted signing key already at the handle, or create
	//    one under the EK and persist it. tpm2_createak satisfies the EK's
	//    endorsement-hierarchy policy itself, so no policy session is built.
	akReused := persisted[handleValue(cfg.akHandle)]
	if akReused {
		if err := reuseAK(cfg, work); err != nil {
			return err
		}
	} else {
		if err := runCmd(cfg.createakCmd,
			createAKArgs(cfg.tpm, cfg.ekHandle, akCtx, cfg.outAKPub, cfg.outAKName)...,
		); err != nil {
			return fmt.Errorf("tpm2_createak: %w", err)
		}
		if err := runCmd(cfg.evictcontrolCmd, evictControlArgs(cfg.tpm, akCtx, cfg.akHandle)...); err != nil {
			return fmt.Errorf("tpm2_evictcontrol (AK -> %s): %w", cfg.akHandle, err)
		}
		// Leave no transient objects: one survives this process until the next
		// TPM reset and would starve later commands of object slots.
		if err := runCmd(cfg.flushcontextCmd, "-T", cfg.tpm, "-t"); err != nil {
			return fmt.Errorf("tpm2_flushcontext (transient objects): %w", err)
		}
	}

	src := "NV " + cfg.nvIndex
	if cfg.fromSvc {
		src = "vendor service"
	}
	fmt.Fprintf(os.Stderr, "provisioned TPM on %s:\n", cfg.tpm)
	fmt.Fprintf(os.Stderr, "  EK (%s) %s\n", cfg.ekAlg, handleState(cfg.ekHandle, ekReused))
	fmt.Fprintf(os.Stderr, "  AK (restricted signing key) %s\n", handleState(cfg.akHandle, akReused))
	fmt.Fprintf(os.Stderr, "  wrote %s (EK cert PEM, from %s), %s, %s\n", cfg.outEKCert, src, cfg.outAKPub, cfg.outAKName)
	fmt.Fprintf(os.Stderr, "  EK certificate sha-256 (foundry ek_cert_hash): %s\n", id.Cert)
	fmt.Fprintf(os.Stderr, "  EK public key sha-256 (onboarding ek_sha256): %s\n", id.SPKI)
	// Either value binds an onboarding credential (POST /v1/onboard ek_sha256);
	// both go to stdout so they can be captured on their own.
	fmt.Printf("ek_sha256=%s\n", id.SPKI)
	fmt.Printf("ek_cert_sha256=%s\n", id.Cert)
	fmt.Fprintf(os.Stderr, "next: enroll --ek-cert %s --ek-ctx %s --ak-ctx %s\n", cfg.outEKCert, cfg.ekHandle, cfg.akHandle)
	return nil
}

func handleState(handle string, reused bool) string {
	if reused {
		return "already persisted at " + handle + "; reused"
	}
	return "persisted at " + handle
}

// checkBoundEK compares this TPM's EK with the ek-sha256 binding of the
// bootstrap certificate at path. An unbound credential carries no EK to
// compare, which is reported and allowed: the collector decides whether it
// accepts unbound credentials.
func checkBoundEK(path string, id admission.EKIdentity) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("bootstrap certificate: %w", err)
	}
	boot, err := parseCertPEM(data)
	if err != nil {
		return fmt.Errorf("bootstrap certificate %s: %w", path, err)
	}
	bound, err := admission.BootstrapEKSHA256(boot)
	if err != nil {
		return fmt.Errorf("bootstrap certificate %s: %w", path, err)
	}
	if bound == "" {
		fmt.Fprintf(os.Stderr, "  note: %s is not bound to an EK; the EK was not compared\n", path)
		return nil
	}
	if !id.Is(bound) {
		return fmt.Errorf("EK mismatch: the bootstrap credential is bound to EK %s, but this TPM's EK is "+
			"certificate sha-256 %s / public key sha-256 %s; the bundle was issued for another node or "+
			"with a wrong ek_cert_hash. Nothing was changed on the TPM and the credential was not used",
			bound, id.Cert, id.SPKI)
	}
	fmt.Fprintf(os.Stderr, "  EK matches the bootstrap credential's binding (%s)\n", bound)
	return nil
}

// persistedHandleRe matches one handle in tpm2_getcap handles-persistent
// output, which is a YAML list ("- 0x81010001").
var persistedHandleRe = regexp.MustCompile(`(?m)^\s*-\s*(0[xX][0-9a-fA-F]{1,8})\s*$`)

// persistentHandles lists the persistent handles the TPM holds, keyed by value.
func persistentHandles(cfg provisionConfig) (map[uint64]bool, error) {
	out, err := output(cfg.getcapCmd, getcapPersistentArgs(cfg.tpm)...)
	if err != nil {
		return nil, fmt.Errorf("tpm2_getcap handles-persistent: %w", err)
	}
	return parsePersistentHandles(out), nil
}

func parsePersistentHandles(out string) map[uint64]bool {
	m := map[uint64]bool{}
	for _, sm := range persistedHandleRe.FindAllStringSubmatch(out, -1) {
		if v, err := strconv.ParseUint(sm[1], 0, 32); err == nil {
			m[v] = true
		}
	}
	return m
}

// handleValue is the numeric value of a persistent handle such as 0x81010001.
// A context-file path or any value outside the persistent range (0x81xxxxxx) is
// 0, which never appears in the persisted set.
func handleValue(h string) uint64 {
	v, err := strconv.ParseUint(h, 0, 32)
	if err != nil || v>>24 != 0x81 {
		return 0
	}
	return v
}

// checkPersistedEK reads the public key at the EK handle and requires it to be
// the key in the EK certificate. A reused handle that holds another key (an
// SRK, an EK from another template) is refused rather than used for activation.
func checkPersistedEK(cfg provisionConfig, work string, id admission.EKIdentity, reused bool) error {
	pemPath := filepath.Join(work, "ek-persisted.pem")
	if err := runCmd(cfg.readpublicCmd, readPublicPEMArgs(cfg.tpm, cfg.ekHandle, pemPath)...); err != nil {
		return fmt.Errorf("tpm2_readpublic (EK at %s): %w", cfg.ekHandle, err)
	}
	data, err := os.ReadFile(pemPath)
	if err != nil {
		return fmt.Errorf("reading persisted EK public key: %w", err)
	}
	got, err := pemSPKISHA256(data)
	if err != nil {
		return fmt.Errorf("persisted EK public key at %s: %w", cfg.ekHandle, err)
	}
	if got == id.SPKI {
		return nil
	}
	if reused {
		return fmt.Errorf("persistent handle %s holds a key (public key sha-256 %s) that is not this TPM's EK "+
			"(certificate key sha-256 %s); evict it with `tpm2_evictcontrol -C o -c %s` or pass --ek-ctx with a free handle",
			cfg.ekHandle, got, id.SPKI, cfg.ekHandle)
	}
	return fmt.Errorf("the EK created at %s (public key sha-256 %s) is not the key in the EK certificate (sha-256 %s); "+
		"the certificate read is for another EK template: check --ek-alg and --ek-nv-index",
		cfg.ekHandle, got, id.SPKI)
}

// reuseAK takes the AK already persisted at the AK handle. It must be a
// restricted, non-exportable signing key (the check enroll and the collector
// run); its PEM and name are written where createak would have put them.
// Credential activation at enroll proves it shares this TPM with the EK.
func reuseAK(cfg provisionConfig, work string) error {
	pubPath := filepath.Join(work, "ak.tss")
	namePath := filepath.Join(work, "ak.name")
	if err := runCmd(cfg.readpublicCmd, readPublicTSSArgs(cfg.tpm, cfg.akHandle, pubPath, namePath)...); err != nil {
		return fmt.Errorf("tpm2_readpublic (AK at %s): %w", cfg.akHandle, err)
	}
	public, err := os.ReadFile(pubPath)
	if err != nil {
		return fmt.Errorf("reading AK public area: %w", err)
	}
	name, err := os.ReadFile(namePath)
	if err != nil {
		return fmt.Errorf("reading AK name: %w", err)
	}
	p, err := akPEM(public, name)
	if err != nil {
		return fmt.Errorf("persistent handle %s does not hold a usable AK (%v); evict it with "+
			"`tpm2_evictcontrol -C o -c %s` or pass --ak-ctx with a free handle", cfg.akHandle, err, cfg.akHandle)
	}
	if err := writeFileAtomic(cfg.outAKPub, []byte(p), 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", cfg.outAKPub, err)
	}
	if err := writeFileAtomic(cfg.outAKName, name, 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", cfg.outAKName, err)
	}
	return nil
}

// pemSPKISHA256 is the sha-256 of the SubjectPublicKeyInfo in a PEM PUBLIC KEY.
func pemSPKISHA256(data []byte) (string, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		return "", fmt.Errorf("not a PEM PUBLIC KEY")
	}
	if _, err := x509.ParsePKIXPublicKey(block.Bytes); err != nil {
		return "", err
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:]), nil
}

// parseCertPEM parses one PEM CERTIFICATE.
func parseCertPEM(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("no PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// trimDER cuts DER read from an NV index to the length its outer SEQUENCE
// declares. NV indices are sized by the vendor and some are padded after the
// certificate, which x509 refuses as trailing data. Anything that is not a
// definite-length SEQUENCE is returned unchanged.
func trimDER(b []byte) []byte {
	if len(b) < 2 || b[0] != 0x30 {
		return b
	}
	n, hdr := int(b[1]), 2
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 3 || len(b) < 2+k {
			return b
		}
		n = 0
		for _, c := range b[2 : 2+k] {
			n = n<<8 | int(c)
		}
		hdr += k
	}
	if hdr+n > len(b) {
		return b
	}
	return b[:hdr+n]
}

// certPEM checks data (PEM or DER) is one x509 certificate and returns it as a
// PEM CERTIFICATE block.
func certPEM(data []byte) ([]byte, error) {
	der := data
	if block, rest := pem.Decode(data); block != nil {
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("PEM block is %q, not CERTIFICATE", block.Type)
		}
		if b, _ := pem.Decode(rest); b != nil {
			return nil, fmt.Errorf("more than one PEM block")
		}
		der = block.Bytes
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		return nil, fmt.Errorf("not an x509 certificate: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// ekSHA256 is admission's EK fingerprint of a PEM EK certificate.
func ekSHA256(p []byte) (string, error) {
	block, _ := pem.Decode(p)
	if block == nil {
		return "", fmt.Errorf("no PEM certificate")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", err
	}
	return admission.EKSHA256(c.PublicKey)
}

// --- pure argv builders (unit-tested; the exec itself needs a TPM) ---

// getcapPersistentArgs builds `tpm2_getcap handles-persistent`.
func getcapPersistentArgs(tpm string) []string {
	return []string{"-T", tpm, "handles-persistent"}
}

// readPublicPEMArgs builds `tpm2_readpublic -c <handle> -f pem -o <out>`.
func readPublicPEMArgs(tpm, handle, out string) []string {
	return []string{"-T", tpm, "-c", handle, "-f", "pem", "-o", out}
}

// readPublicTSSArgs builds `tpm2_readpublic -c <handle> -f tss -o <public> -n <name>`.
func readPublicTSSArgs(tpm, handle, public, name string) []string {
	return []string{"-T", tpm, "-c", handle, "-f", "tss", "-o", public, "-n", name}
}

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
