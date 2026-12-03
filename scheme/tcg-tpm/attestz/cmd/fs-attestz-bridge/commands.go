// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/attestz"
	"github.com/veraison/services/scheme/tcg-tpm/attestz/certutil"
	"github.com/veraison/services/scheme/tcg-tpm/attestz/packaging"
)

// packager builds per-switch bring-up packages: locally (`package`) or for
// the dashboard's worklist (`worklist`). Device mode mints a single-use
// issuance token per package into packages.json.
type packager struct {
	f          *flags
	store      *packageStore
	ownerCAPEM string
	issueCAPEM string
	deviceBins map[string][]byte // arch -> binary, loaded on first use
	onboard    *onboardClient    // connect-back: the collector, dialled on first use
	log        *log.Logger
}

// modeFor maps a transport to the packaging mode the bridge builds, or false
// for connect-back (not built here) and anything unknown.
func modeFor(transport string) (packaging.Mode, bool) {
	switch transport {
	case transportAttestzNative:
		return packaging.ModeNative, true
	case transportAttestzDevice:
		return packaging.ModeDevice, true
	}
	return "", false
}

func newPackager(f *flags) (*packager, error) {
	p := &packager{f: f, log: log.New(os.Stderr, "", log.LstdFlags)}
	// --mode is the pre-enrollment spelling; fold it into --transport.
	switch f.mode {
	case "":
	case "native":
		f.transport = transportAttestzNative
	case "device":
		f.transport = transportAttestzDevice
	default:
		return nil, fmt.Errorf("--mode must be native or device (deprecated; use --transport), got %q", f.mode)
	}
	if f.ownerCACert == "" {
		return nil, errors.New("--owner-ca-cert is required: it is the switch's client CA for the gRPC profile")
	}
	ownerCA, err := certutil.LoadCert(f.ownerCACert)
	if err != nil {
		return nil, fmt.Errorf("owner CA: %w", err)
	}
	p.ownerCAPEM = certutil.CertPEM(ownerCA)
	store, err := newPackageStore(f.packageFile)
	if err != nil {
		return nil, err
	}
	p.store = store

	// Device-mode material is loaded lazily only if a device package is asked
	// for, but validated up front when the flags say it will be.
	if f.transport == transportAttestzDevice || len(f.deviceBins) > 0 {
		if err := p.loadDeviceMaterial(f.arch); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// deviceBinPath resolves --device-bin for arch: an explicit <arch>=<path>
// entry, else the bare <path> entry when arch is the --arch default.
func (p *packager) deviceBinPath(arch string) (string, error) {
	if path, ok := p.f.deviceBins[arch]; ok {
		return path, nil
	}
	if path, ok := p.f.deviceBins[""]; ok && arch == p.f.arch {
		return path, nil
	}
	have := make([]string, 0, len(p.f.deviceBins))
	for a := range p.f.deviceBins {
		if a == "" {
			a = p.f.arch
		}
		have = append(have, a)
	}
	sort.Strings(have)
	return "", fmt.Errorf("no --device-bin for %s (have: %s)", arch, strings.Join(have, ", "))
}

// loadDeviceMaterial validates the device-mode flags and loads the issue CA
// and the device binary for arch (once each; a fleet mixes architectures).
func (p *packager) loadDeviceMaterial(arch string) error {
	f := p.f
	if p.deviceBins == nil {
		p.deviceBins = map[string][]byte{}
	}
	if _, ok := p.deviceBins[arch]; ok {
		return nil
	}
	var missing []string
	if len(f.deviceBins) == 0 {
		missing = append(missing, "--device-bin")
	}
	if f.issueURL == "" {
		missing = append(missing, "--issue-url")
	}
	if f.issueCA == "" {
		missing = append(missing, "--issue-ca")
	}
	if f.packageFile == "" {
		missing = append(missing, "--package-file")
	}
	if len(missing) > 0 {
		return fmt.Errorf("device-mode packages need %s", strings.Join(missing, ", "))
	}
	path, err := p.deviceBinPath(arch)
	if err != nil {
		return err
	}
	bin, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("device binary (%s): %w", arch, err)
	}
	if p.issueCAPEM == "" {
		caPEM, err := os.ReadFile(f.issueCA)
		if err != nil {
			return fmt.Errorf("issue CA: %w", err)
		}
		if _, err := certutil.ParseCertsPEM(caPEM); err != nil {
			return fmt.Errorf("issue CA: %w", err)
		}
		p.issueCAPEM = string(caPEM)
	}
	p.deviceBins[arch] = bin
	return nil
}

// build renders one package. issuedBy is recorded on the token (a dashboard
// request id, or "cli").
func (p *packager) build(s *Switch, mode packaging.Mode, arch, issuedBy string) (*packaging.Result, *packageRecord, error) {
	in := packaging.Inputs{
		NodeID: s.NodeID, Serial: s.Serial, Addr: s.Addr, Class: s.Class, PCRs: s.PCRs,
		Hash: s.Hash, SSLProfileID: s.SSLProfileID, ServerName: s.ServerName,
		Mode: mode, Arch: arch, OwnerCACertPEM: p.ownerCAPEM, BuilderVersion: attestz.AgentVersion,
		Soft: p.f.soft, TPMTCTI: p.f.tpmTCTI, AKHandle: p.f.akHandle,
		ChassisManufacturer: p.f.chassisMfr, ChassisPartNumber: p.f.chassisPart,
	}
	var rec *packageRecord
	if mode == packaging.ModeDevice {
		if err := p.loadDeviceMaterial(arch); err != nil {
			return nil, nil, err
		}
		token, r, err := p.store.mint(s.NodeID, s.Serial, mode.Transport(), arch, s.ServerName, issuedBy, p.f.issueValidity)
		if err != nil {
			return nil, nil, fmt.Errorf("minting issuance token: %w", err)
		}
		rec = r
		in.DeviceBinary = p.deviceBins[arch]
		in.IssueURL = p.f.issueURL
		in.IssueCAPEM = p.issueCAPEM
		in.IssueToken = token
		in.IssueTokenExpiry = r.ExpiresAt
	}
	res, err := packaging.Build(in)
	if err != nil {
		return nil, nil, err
	}
	return res, rec, nil
}

// --- package: build locally ------------------------------------------------

// onboardClient returns the collector client, dialling the flags on first use
// so a bridge that never sees a connect-back device needs none of them.
func (p *packager) onboardClient() (*onboardClient, error) {
	if p.onboard == nil {
		c, err := newOnboardClient(p.f)
		if err != nil {
			return nil, err
		}
		p.onboard = c
	}
	return p.onboard, nil
}

// transientErr marks a failure to reach the collector (dial, TLS, read): the
// request stays open and the next poll retries, unlike a refusal or a build
// error, which the dashboard shows as failed.
type transientErr struct{ err error }

func (e *transientErr) Error() string { return e.err.Error() }
func (e *transientErr) Unwrap() error { return e.err }

// built is one package ready to hand over, whichever side produced it.
type built struct {
	Filename    string
	Bytes       []byte
	SHA256      string
	Notes       string
	Expires     *time.Time // credential_expires_at
	Fingerprint string     // connect-back only
	rec         *packageRecord
}

// produce makes the package for s over transport: builds it for the attestz
// transports, or relays the collector's bundle for connect-back. A
// *onboardRefused or build error is the device's problem (reported as failed);
// any other error from the collector is transient and returned as is.
func (p *packager) produce(ctx context.Context, s *Switch, transport, arch, issuedBy string) (*built, error) {
	if mode, ok := modeFor(transport); ok {
		res, rec, err := p.build(s, mode, arch, issuedBy)
		if err != nil {
			return nil, err
		}
		b := &built{Filename: res.Filename, Bytes: res.Bytes, SHA256: res.SHA256, rec: rec,
			Notes: fmt.Sprintf("%d files, %d bytes", len(res.Files), len(res.Bytes))}
		if rec != nil {
			exp := rec.ExpiresAt.UTC()
			b.Expires = &exp
		}
		return b, nil
	}
	if transport != transportConnectBack {
		return nil, fmt.Errorf("unknown transport %q (want %s, %s or %s)", transport,
			transportAttestzNative, transportAttestzDevice, transportConnectBack)
	}
	if s.EKSHA256 == "" {
		return nil, errors.New("connect-back needs ek_sha256 (the device EK public key's sha-256)")
	}
	c, err := p.onboardClient()
	if err != nil {
		return nil, err
	}
	platform := s.Platform
	if platform == "" {
		platform = s.Kind
	}
	bundle, err := c.Mint(ctx, s.NodeID, s.EKSHA256, platform, arch)
	if err != nil {
		var refused *onboardRefused
		if errors.As(err, &refused) {
			return nil, err
		}
		return nil, &transientErr{err}
	}
	sum := sha256.Sum256(bundle.Bytes)
	b := &built{Filename: bundle.Filename, Bytes: bundle.Bytes, SHA256: hex.EncodeToString(sum[:]),
		Expires: bundle.NotAfter, Fingerprint: bundle.Fingerprint,
		Notes: fmt.Sprintf("collector onboarding bundle, %d bytes", len(bundle.Bytes))}
	if bundle.Fingerprint != "" {
		b.Notes += ", bootstrap fingerprint " + bundle.Fingerprint
	}
	return b, nil
}

func (p *packager) packageCmd(targets []*Switch) error {
	transport := p.f.transport
	if _, ok := modeFor(transport); !ok && transport != transportConnectBack {
		return fmt.Errorf("--transport must be %s, %s or %s, got %q",
			transportAttestzNative, transportAttestzDevice, transportConnectBack, transport)
	}
	if err := os.MkdirAll(p.f.outDir, 0o750); err != nil {
		return err
	}
	var failed []string
	for _, s := range targets {
		b, err := p.produce(context.Background(), s, transport, p.f.arch, "cli:"+currentUser())
		if err != nil {
			p.log.Printf("%s: FAILED: %v", s.NodeID, err)
			failed = append(failed, s.NodeID)
			continue
		}
		path := filepath.Join(p.f.outDir, b.Filename)
		if err := os.WriteFile(path, b.Bytes, 0o640); err != nil {
			return err
		}
		line := fmt.Sprintf("%-24s %s  sha256=%s  %d bytes", s.NodeID, path, b.SHA256, len(b.Bytes))
		if b.Expires != nil {
			line += "  credential expires " + b.Expires.Format(time.RFC3339)
		}
		if b.Fingerprint != "" {
			line += "  fingerprint " + b.Fingerprint
		}
		fmt.Println(line)
	}
	if len(failed) > 0 {
		return fmt.Errorf("%d of %d failed: %s", len(failed), len(targets), strings.Join(failed, ", "))
	}
	return nil
}

func currentUser() string {
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	return "unknown"
}

// --- worklist: build for the dashboard -------------------------------------

func (p *packager) worklistOnce(ctx context.Context, d *dashboardClient) (int, error) {
	items, err := d.Worklist(ctx)
	if err != nil {
		return 0, err
	}
	for _, it := range items {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		p.handleItem(ctx, d, it)
	}
	return len(items), nil
}

func (p *packager) handleItem(ctx context.Context, d *dashboardClient, it workItem) {
	transport := it.transport()
	arch := it.Arch
	if arch == "" {
		arch = p.f.arch
	}
	s := &Switch{
		NodeID: it.NodeID, Addr: it.Addr, Serial: it.Serial, Class: it.Class, PCRs: it.PCRs,
		Hash: it.Hash, SSLProfileID: it.SSLProfileID, ServerName: it.ServerName,
		Mode: it.Mode, Kind: it.Kind, Transport: transport, EKSHA256: it.EKSHA256, Platform: it.Platform,
	}
	inv := Inventory{Switches: []Switch{*s}}
	var b *built
	err := inv.Validate()
	if err == nil {
		s = &inv.Switches[0]
		b, err = p.produce(ctx, s, transport, arch, "dashboard:"+it.RequestID)
	}
	out := packageResult{RequestID: it.RequestID, NodeID: it.NodeID, Transport: transport, Arch: arch,
		BuilderVersion: attestz.AgentVersion}
	var rec *packageRecord
	switch {
	case err != nil:
		var transient *transientErr
		if errors.As(err, &transient) {
			// The collector could not be reached (not: it said no). Leave the
			// request open; the next poll tries again.
			p.log.Printf("%s (%s): collector unreachable, will retry: %v", it.NodeID, it.RequestID, err)
			return
		}
		p.log.Printf("%s (%s): build FAILED: %v", it.NodeID, it.RequestID, err)
		out.Status = "failed"
		out.Error = err.Error()
	default:
		rec = b.rec
		out.Status = "built"
		out.Filename = b.Filename
		out.SHA256 = b.SHA256
		out.PackageB64 = base64.StdEncoding.EncodeToString(b.Bytes)
		out.Notes = b.Notes
		out.Fingerprint = b.Fingerprint
		if b.Expires != nil {
			exp := b.Expires.UTC().Format(time.RFC3339)
			out.CredentialExpiresAt = &exp
		}
	}
	handled, perr := d.PushPackage(ctx, out)
	switch {
	case perr != nil:
		p.log.Printf("%s (%s): push FAILED: %v", it.NodeID, it.RequestID, perr)
		if rec != nil {
			// The package never reached the dashboard, so nobody can download it:
			// its token must not stay live. The next poll re-lists the request
			// (it is still `requested`) and mints a fresh one.
			if _, err := p.store.revoke(it.NodeID, time.Now()); err != nil {
				p.log.Printf("%s: revoking token after failed push: %v", it.NodeID, err)
			}
		}
	case !handled:
		p.log.Printf("%s (%s): dashboard no longer wants this request (handled elsewhere); skipped", it.NodeID, it.RequestID)
		if rec != nil {
			// The token in a package nobody will download must not stay live.
			if _, err := p.store.revoke(it.NodeID, time.Now()); err != nil {
				p.log.Printf("%s: revoking orphaned token: %v", it.NodeID, err)
			}
		}
	default:
		p.log.Printf("%s (%s): %s pushed (%s)", it.NodeID, it.RequestID, out.Status, out.Filename)
	}
}

func (p *packager) worklistLoop(ctx context.Context, d *dashboardClient) error {
	if p.f.once {
		n, err := p.worklistOnce(ctx, d)
		if err != nil {
			return err
		}
		p.log.Printf("worklist: %d request(s) handled", n)
		return nil
	}
	if p.f.poll <= 0 {
		return errors.New("--poll must be positive")
	}
	p.log.Printf("polling %s every %s", d.base, p.f.poll)
	for {
		if n, err := p.worklistOnce(ctx, d); err != nil && ctx.Err() == nil {
			p.log.Printf("worklist: %v", err)
		} else if n > 0 {
			p.log.Printf("worklist: %d request(s) handled", n)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(p.f.poll):
		}
	}
}

// --- packages list ----------------------------------------------------------

func packagesList(f *flags) error {
	store, err := newPackageStore(f.packageFile)
	if err != nil {
		return err
	}
	fmt.Printf("%-24s %-14s %-7s %-11s %-20s %-20s %s\n", "NODE", "SERIAL", "MODE", "STATUS", "ISSUED", "EXPIRES", "BY")
	for _, r := range store.list() {
		fmt.Printf("%-24s %-14s %-7s %-11s %-20s %-20s %s\n", r.NodeID, r.Serial, r.Mode, r.Status,
			r.IssuedAt.Format("2006-01-02T15:04Z"), r.ExpiresAt.Format("2006-01-02T15:04Z"), r.IssuedBy)
	}
	return nil
}
