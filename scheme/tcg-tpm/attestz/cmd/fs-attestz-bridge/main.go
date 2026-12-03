// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// fs-attestz-bridge is the verifier-side half of TPM attestation for network
// switches that implement the OpenConfig attestz gRPC API (Arista EOS 4.36.0F+
// natively; anything else via fs-attestz-device). It is the "switch owner" in
// attestz terms: it enrolls each switch (verifies the vendor-issued IAK/IDevID,
// issues owner certs over the same TPM-resident keys), then on a schedule asks
// for a PCR quote over a Veraison-issued nonce, converts the quote into the
// TCG-TPM scheme's evidence bundle, and relays it to Veraison for appraisal.
//
// The switch never initiates a connection (attestz design): the bridge dials
// in. That is the opposite of the Opengear connect-back collector, which is why
// this is a separate binary rather than a collector mode.
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/attestz"
	"github.com/veraison/services/scheme/tcg-tpm/attestz/certutil"
	"github.com/veraison/services/scheme/tcg-tpm/attestz/pb"
	"github.com/veraison/services/scheme/tcg-tpm/bundle"
	"github.com/veraison/services/scheme/tcg-tpm/events"
	"github.com/veraison/services/scheme/tcg-tpm/verifier"
)

const (
	actionEnroll   = "enroll.attestz"
	actionBaseline = "baseline.attestz"
)

type flags struct {
	inventory string
	stateDir  string

	ownerCACert string
	ownerCAKey  string
	vendorCA    string
	clientCert  string
	clientKey   string
	skipVerify  bool
	insecure    bool

	veraisonURL        string
	provisionURL       string
	veraisonCA         string
	veraisonPin        string
	veraisonClientCert string
	veraisonClientKey  string
	replaceAnchor      bool
	corimSigningKey    string
	corimSigningCert   string
	corimUnsigned      bool
	provisionUser      string
	provisionPWFile    string

	eventsFile string
	rpcTimeout time.Duration
	validity   time.Duration

	// dashboard (inventory source and package worklist)
	dashboardURL string
	tokenFile    string
	dashboardCA  string
	site         string

	// packages / issuance
	mode              string // deprecated alias of transport
	transport         string
	arch              string
	deviceBins        map[string]string // arch -> static fs-attestz-device; key "" means "for --arch"
	issueURL          string
	issueCA           string
	packageFile       string
	outDir            string
	issueValidity     time.Duration
	soft              bool
	tpmTCTI           string
	akHandle          string
	chassisMfr        string
	chassisPart       string
	poll              time.Duration
	once              bool
	onboardURL        string
	onboardCA         string
	onboardClientCert string
	onboardClientKey  string
	onboardValidity   time.Duration
	issueListen       string
	issueCert         string
	issueKey          string
	selfVendorCA      string
	selfVendorKey     string

	// subcommand-specific
	force    bool
	outFile  string
	interval time.Duration
	jitter   time.Duration
	nonceLen int
}

func usage() {
	fmt.Fprintf(os.Stderr, `usage: fs-attestz-bridge <command> [flags] [node_id ...]

commands:
  enroll     verify a switch's vendor IAK/IDevID, issue owner certs, provision its AK anchor in Veraison
  attest     quote each switch over a Veraison nonce and relay the evidence; print the EAR tier
  baseline   TOFU: quote a switch and provision its PCR values as the golden set for its class (needs --force)
  run        attest every --interval, forever
  list       print the inventory with enrollment state
  package    build a switch bring-up package locally (--mode native|device)
  worklist   poll the dashboard for package requests, build and push them
  serve      run the issuance API device-mode switches obtain their IAK/IDevID from
  packages   list the issuance tokens minted into device packages

The inventory is --inventory <file>, or the dashboard's when --dashboard-url and
--token-file are given.

Common flags are read after the command. Run "fs-attestz-bridge <command> -h".
`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	f := bindFlags(fs, cmd)
	args := os.Args[2:]
	// `packages list` reads as a verb; drop it so the flags after it parse.
	if cmd == "packages" && len(args) > 0 && args[0] == "list" {
		args = args[1:]
	}
	_ = fs.Parse(args)
	if err := run(cmd, f, fs.Args()); err != nil {
		fmt.Fprintf(os.Stderr, "fs-attestz-bridge %s: %v\n", cmd, err)
		os.Exit(1)
	}
}

func bindFlags(fs *flag.FlagSet, cmd string) *flags {
	f := &flags{}
	fs.StringVar(&f.inventory, "inventory", "switches.json", "inventory JSON (see inventory.go for the shape)")
	fs.StringVar(&f.stateDir, "state-dir", "./state", "per-switch enrollment state (owner certs)")
	fs.StringVar(&f.ownerCACert, "owner-ca-cert", "", "switch-owner CA cert PEM; signs oIAK/oIDevID (required for enroll)")
	fs.StringVar(&f.ownerCAKey, "owner-ca-key", "", "switch-owner CA key PEM (required for enroll)")
	fs.StringVar(&f.vendorCA, "vendor-ca", "", "PEM bundle of the switch vendor's device CA(s) that issue IAK/IDevID (Arista device CA; the sim's vendor-ca.crt in the lab) (required)")
	fs.StringVar(&f.clientCert, "client-cert", "", "bridge's TLS client cert presented to switches (attestz is mutual TLS)")
	fs.StringVar(&f.clientKey, "client-key", "", "bridge's TLS client key")
	fs.BoolVar(&f.skipVerify, "skip-verify", false, "LAB ONLY: do not verify the switch's TLS cert chain")
	fs.BoolVar(&f.insecure, "insecure", false, "LAB ONLY: plaintext gRPC to the switch")
	fs.StringVar(&f.veraisonURL, "veraison-url", "", "Veraison verification base URL, e.g. https://host:8443")
	fs.StringVar(&f.provisionURL, "provision-url", "", "Veraison provisioning base URL, e.g. https://host:9443 (enroll provisions AK anchors; baseline provisions golden PCRs)")
	fs.StringVar(&f.veraisonCA, "veraison-ca", "", "PEM bundle to verify Veraison")
	fs.StringVar(&f.veraisonPin, "veraison-pin", "", "hex sha-256 of Veraison's server SPKI, instead of --veraison-ca")
	fs.StringVar(&f.veraisonClientCert, "veraison-client-cert", "", "bridge's client cert to Veraison, PEM")
	fs.StringVar(&f.veraisonClientKey, "veraison-client-key", "", "bridge's client key to Veraison, PEM")
	fs.BoolVar(&f.replaceAnchor, "replace-anchor-on-reenroll", false, "key the AK anchor deterministically by node-id so re-enrollment replaces the prior anchor (needs the Veraison store's force option)")
	fs.StringVar(&f.corimSigningKey, "provision-signing-key", "", "PEM private key that signs provisioned CoRIMs (COSE_Sign1, application/rim+cose)")
	fs.StringVar(&f.corimSigningCert, "provision-signing-cert", "", "PEM certificate of --provision-signing-key, followed by any intermediates")
	fs.BoolVar(&f.corimUnsigned, "provision-unsigned", false, "post CoRIMs unsigned (application/rim+cbor); only a Veraison without require-signed-corim takes them")
	fs.StringVar(&f.provisionUser, "provision-user", "", "HTTP basic-auth user for the provisioning service; omit for none")
	fs.StringVar(&f.provisionPWFile, "provision-password-file", "", "file holding the basic-auth password for --provision-user")
	fs.StringVar(&f.eventsFile, "events-file", "", "append-only JSONL interaction log for fs-dash-export; omit for stderr only")
	fs.DurationVar(&f.rpcTimeout, "rpc-timeout", 30*time.Second, "per-RPC timeout to a switch")
	fs.DurationVar(&f.validity, "owner-cert-validity", 90*24*time.Hour, "oIAK/oIDevID lifetime")
	fs.StringVar(&f.dashboardURL, "dashboard-url", "", "Bare Metal Security dashboard base URL; with --token-file the inventory (and the package worklist) come from it")
	fs.StringVar(&f.tokenFile, "token-file", "", "file holding the dashboard ingest bearer token")
	fs.StringVar(&f.dashboardCA, "dashboard-ca", "", "PEM bundle to verify the dashboard (lab); system roots otherwise")
	fs.StringVar(&f.site, "site", "", "site slug to scope dashboard reads to (unscoped tokens)")
	fs.StringVar(&f.selfVendorCA, "self-vendor-ca-cert", "", "self-vendor CA cert PEM: the bridge's own IAK/IDevID issuer for device-mode switches; also trusted at enroll")
	switch cmd {
	case "baseline":
		fs.BoolVar(&f.force, "force", false, "required: acknowledges that this trusts the switch's CURRENT boot as golden")
		fs.StringVar(&f.outFile, "out", "", "write the reference-value CoRIM here instead of submitting it")
		fs.IntVar(&f.nonceLen, "nonce-len", 32, "local nonce length for the baseline quote")
	case "run":
		fs.DurationVar(&f.interval, "interval", time.Hour, "attestation period")
		fs.DurationVar(&f.jitter, "jitter", 5*time.Minute, "random spread added to each period")
	case "package", "worklist":
		fs.StringVar(&f.transport, "transport", transportAttestzNative, "package: attestz-native (EOS attestz), attestz-device (fs-attestz-device) or connect-back (collector onboarding bundle)")
		fs.StringVar(&f.mode, "mode", "", "deprecated: native|device, an alias of --transport attestz-native|attestz-device")
		fs.StringVar(&f.onboardURL, "onboard-url", "", "connect-back: the collector's services API, e.g. https://collector.lab:9445")
		fs.StringVar(&f.onboardCA, "onboard-ca", "", "connect-back: PEM bundle that verifies the collector's services listener")
		fs.StringVar(&f.onboardClientCert, "onboard-client-cert", "", "connect-back: operator client cert for the collector's services API (mTLS)")
		fs.StringVar(&f.onboardClientKey, "onboard-client-key", "", "connect-back: operator client key")
		fs.DurationVar(&f.onboardValidity, "onboard-validity", 0, "connect-back: bootstrap credential lifetime to request (0 = the collector's default; max 168h)")
		fs.StringVar(&f.arch, "arch", "amd64", "device binary architecture")
		f.deviceBins = map[string]string{}
		fs.Func("device-bin", "static fs-attestz-device binary to ship in device packages: <path> (for --arch) or <arch>=<path>; repeatable", func(v string) error {
			arch, path, ok := strings.Cut(v, "=")
			if !ok {
				arch, path = "", v
			}
			if path == "" {
				return errors.New("--device-bin: empty path")
			}
			f.deviceBins[arch] = path
			return nil
		})
		fs.StringVar(&f.issueURL, "issue-url", "", "the bridge's issuance API as the switch reaches it, e.g. https://bridge.lab:9446")
		fs.StringVar(&f.issueCA, "issue-ca", "", "PEM of the CA that signed --issue-cert, shipped as bridge-services-ca.crt")
		fs.StringVar(&f.packageFile, "package-file", "packages.json", "issuance token store (token hashes only)")
		fs.DurationVar(&f.issueValidity, "issue-validity", maxIssueValidity, "issuance token lifetime (max 168h)")
		fs.BoolVar(&f.soft, "soft", false, "LAB: device packages use the soft signer instead of a TPM")
		fs.StringVar(&f.tpmTCTI, "tpm", "device:/dev/tpmrm0", "tpm2-tools TCTI the device will use")
		fs.StringVar(&f.akHandle, "ak-ctx", "0x81010003", "persistent handle of the device's ECC P-384 IAK")
		fs.StringVar(&f.chassisMfr, "chassis-manufacturer", "", "chassis manufacturer recorded on device-mode switches")
		fs.StringVar(&f.chassisPart, "chassis-part", "", "chassis part number recorded on device-mode switches")
		if cmd == "package" {
			fs.StringVar(&f.outDir, "out", "./packages", "directory to write packages into")
		} else {
			fs.DurationVar(&f.poll, "poll", time.Minute, "worklist poll period")
			fs.BoolVar(&f.once, "once", false, "one pass then exit")
		}
	case "serve":
		fs.StringVar(&f.issueListen, "issue-listen", ":9446", "issuance API listen address")
		fs.StringVar(&f.issueCert, "issue-cert", "", "TLS server cert PEM for the issuance API (required)")
		fs.StringVar(&f.issueKey, "issue-key", "", "TLS server key PEM (required)")
		fs.StringVar(&f.selfVendorKey, "self-vendor-ca-key", "", "self-vendor CA key PEM (required)")
		fs.StringVar(&f.packageFile, "package-file", "packages.json", "issuance token store")
		fs.DurationVar(&f.issueValidity, "issue-max-validity", maxIssueValidity, "informational cap on token lifetime")
	case "packages":
		fs.StringVar(&f.packageFile, "package-file", "packages.json", "issuance token store")
	}
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: fs-attestz-bridge %s [flags] [node_id ...]\n\n", cmd)
		fs.PrintDefaults()
	}
	return f
}

func run(cmd string, f *flags, names []string) error {
	switch cmd {
	case "-h", "--help", "help":
		usage()
		return nil
	case "enroll", "attest", "baseline", "run", "list", "package", "worklist":
	case "serve":
		return serveCmd(f)
	case "packages":
		return packagesList(f)
	default:
		usage()
		return fmt.Errorf("unknown command %q", cmd)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var dash *dashboardClient
	if f.dashboardURL != "" {
		var err error
		if dash, err = newDashboardClient(f.dashboardURL, f.tokenFile, f.dashboardCA, f.site); err != nil {
			return err
		}
	}
	if cmd == "worklist" {
		if dash == nil {
			return errors.New("worklist needs --dashboard-url and --token-file")
		}
		p, err := newPackager(f)
		if err != nil {
			return err
		}
		return p.worklistLoop(ctx, dash)
	}

	inv, err := loadInventory(ctx, f, dash)
	if err != nil {
		return err
	}
	targets, err := inv.Select(names)
	if err != nil {
		return err
	}
	st, err := newState(f.stateDir)
	if err != nil {
		return err
	}
	if cmd == "list" {
		return list(st, targets)
	}
	if cmd == "package" {
		p, err := newPackager(f)
		if err != nil {
			return err
		}
		return p.packageCmd(targets)
	}

	b, err := newBridge(f, st)
	if err != nil {
		return err
	}
	defer b.close()

	switch cmd {
	case "enroll":
		return b.forEach(ctx, targets, b.enroll)
	case "attest":
		return b.forEach(ctx, targets, b.attest)
	case "baseline":
		if !f.force {
			return errors.New("baseline trusts whatever the switch booted right now; pass --force to acknowledge that")
		}
		return b.forEach(ctx, targets, b.baseline)
	case "run":
		return b.loop(ctx, targets)
	}
	return nil
}

// --- bridge ----------------------------------------------------------------

type bridge struct {
	f      *flags
	st     *State
	owner  *attestz.OwnerCA
	vendor *x509.CertPool
	client *tls.Certificate
	ver    *verifier.Client
	rec    *events.Recorder
	log    *log.Logger
}

func newBridge(f *flags, st *State) (*bridge, error) {
	b := &bridge{f: f, st: st, log: log.New(os.Stderr, "", log.LstdFlags)}

	if f.vendorCA == "" && f.selfVendorCA == "" && !f.skipVerify {
		return nil, errors.New("--vendor-ca (and/or --self-vendor-ca-cert) is required (or LAB ONLY --skip-verify)")
	}
	if f.vendorCA != "" || f.selfVendorCA != "" {
		pool := x509.NewCertPool()
		for _, path := range []string{f.vendorCA, f.selfVendorCA} {
			if path == "" {
				continue
			}
			pemBytes, err := os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("vendor CA: %w", err)
			}
			if !pool.AppendCertsFromPEM(pemBytes) {
				return nil, fmt.Errorf("vendor CA %s contained no certificates", path)
			}
		}
		b.vendor = pool
	}
	if f.ownerCACert != "" || f.ownerCAKey != "" {
		ca, err := attestz.LoadOwnerCA(f.ownerCACert, f.ownerCAKey)
		if err != nil {
			return nil, fmt.Errorf("owner CA: %w", err)
		}
		b.owner = ca
	}
	if f.clientCert != "" || f.clientKey != "" {
		c, err := tls.LoadX509KeyPair(f.clientCert, f.clientKey)
		if err != nil {
			return nil, fmt.Errorf("client credential: %w", err)
		}
		b.client = &c
	} else {
		b.log.Printf("WARNING: no --client-cert; the switch cannot authenticate this bridge (attestz expects mutual TLS)")
	}
	if f.skipVerify {
		b.log.Printf("WARNING: --skip-verify: switch TLS certificates are NOT verified (lab only)")
	}
	if f.insecure {
		b.log.Printf("WARNING: --insecure: plaintext gRPC to switches (lab only)")
	}

	if f.veraisonURL != "" || f.provisionURL != "" {
		if f.veraisonClientCert == "" || f.veraisonClientKey == "" {
			return nil, errors.New("--veraison-client-cert and --veraison-client-key are required with --veraison-url/--provision-url")
		}
		if f.veraisonCA == "" && f.veraisonPin == "" {
			return nil, errors.New("one of --veraison-ca or --veraison-pin is required")
		}
		httpc, err := verifier.MTLSHTTPClient(f.veraisonClientCert, f.veraisonClientKey, f.veraisonCA, f.veraisonPin)
		if err != nil {
			return nil, err
		}
		b.ver = verifier.New(httpc, f.veraisonURL, f.provisionURL)
		if err := configureProvisioning(b.ver, f); err != nil {
			return nil, err
		}
	}

	rec, err := events.NewRecorder(f.eventsFile, 1000)
	if err != nil {
		return nil, err
	}
	b.rec = rec
	return b, nil
}

func (b *bridge) close() {
	if b.rec != nil {
		_ = b.rec.Close()
	}
}

func (b *bridge) dial(ctx context.Context, s *Switch) (*attestz.Client, error) {
	var ownerPool *x509.CertPool
	if b.owner != nil {
		ownerPool = b.owner.Pool()
	}
	tc, warns := attestz.TLSConfigForSwitch(b.vendor, ownerPool, b.client, s.ServerName, b.f.skipVerify)
	for _, w := range warns {
		b.log.Printf("%s: %s", s.NodeID, w)
	}
	return attestz.Dial(ctx, attestz.Config{
		Addr: s.Addr, TLS: tc, Insecure: b.f.insecure, Timeout: b.f.rpcTimeout,
	})
}

type nodeFn func(ctx context.Context, s *Switch) error

// forEach runs fn per switch, keeps going on failure, and returns an error
// naming every switch that failed. A fleet run should report all of them, not
// stop at the first.
func (b *bridge) forEach(ctx context.Context, targets []*Switch, fn nodeFn) error {
	var failed []string
	for _, s := range targets {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := fn(ctx, s); err != nil {
			b.log.Printf("%s: FAILED: %v", s.NodeID, err)
			failed = append(failed, s.NodeID)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("%d of %d failed: %s", len(failed), len(targets), strings.Join(failed, ", "))
	}
	return nil
}

func (b *bridge) record(e events.Event) {
	if b.rec != nil {
		b.rec.Record(e)
	}
}

// --- enroll ------------------------------------------------------------------

func (b *bridge) enroll(ctx context.Context, s *Switch) error {
	if b.owner == nil {
		return errors.New("enroll needs --owner-ca-cert/--owner-ca-key")
	}
	if b.vendor == nil {
		return errors.New("enroll needs --vendor-ca: the vendor chain is the only proof the IAK is TPM-resident")
	}
	c, err := b.dial(ctx, s)
	if err != nil {
		return err
	}
	defer c.Close()

	res, err := c.Enroll(ctx, b.owner, b.vendor, attestz.EnrollOptions{
		ExpectedSerial: s.Serial, Validity: b.f.validity, SSLProfileID: s.SSLProfileID,
	})
	if err != nil {
		b.record(events.Event{NodeID: s.NodeID, Phase: events.PhaseEnroll, Action: actionEnroll,
			Result: events.ResultRejected, Detail: err.Error()})
		return err
	}

	provisioned := false
	if b.ver != nil && b.f.provisionURL != "" {
		corim, err := verifier.BuildAKAnchorCoRIM(s.NodeID, s.Class, res.AKPub, b.f.replaceAnchor)
		if err != nil {
			return fmt.Errorf("building AK anchor: %w", err)
		}
		if err := b.ver.SubmitCoRIM(ctx, corim); err != nil {
			// Fail closed, like the collector: an enrollment whose anchor is not in
			// Veraison would pass here and then be rejected at every attestation.
			b.record(events.Event{NodeID: s.NodeID, Phase: events.PhaseEnroll, Action: actionEnroll,
				Result: events.ResultRejected, Detail: "anchor provisioning: " + err.Error()})
			return fmt.Errorf("provisioning AK anchor: %w", err)
		}
		provisioned = true
	} else {
		b.log.Printf("%s: WARNING: no --provision-url; AK anchor NOT provisioned in Veraison (provision manually)", s.NodeID)
	}

	if err := b.st.Save(s.NodeID, s.Class, res, provisioned); err != nil {
		return fmt.Errorf("saving state: %w", err)
	}
	b.record(events.Event{NodeID: s.NodeID, Phase: events.PhaseEnroll, Action: actionEnroll,
		Result: events.ResultOK, Detail: fmt.Sprintf("serial %s class %s anchor-provisioned=%v", res.Serial, s.Class, provisioned)})
	fmt.Printf("%-24s enrolled  serial=%s  oIAK until %s  anchor=%v\n",
		s.NodeID, res.Serial, res.OIAKCert.NotAfter.Format(time.RFC3339), provisioned)
	return nil
}

// --- attest ------------------------------------------------------------------

// quote asks the switch for a quote over nonce and returns the verified
// evidence bundle. Everything the verifier will check is checked here first,
// against the oIAK recorded at enrollment, so a failure is attributed to the
// right place: a switch whose IAK no longer matches is told to re-enroll, a
// quote that does not bind its PCRs never leaves the building.
func (b *bridge) quote(ctx context.Context, c *attestz.Client, s *Switch, nonce []byte) (*bundle.Bundle, error) {
	_, akPub, _, err := b.st.Load(s.NodeID)
	if err != nil {
		return nil, err
	}
	resp, err := c.Attest(ctx, nil, nonce, s.HashAlg(), s.PCRs)
	if err != nil {
		return nil, fmt.Errorf("Attest RPC: %w", err)
	}
	// The cert the switch says it quoted with must be the one we issued.
	certPEM, err := attestz.AttestationCertPEM(resp)
	if err != nil {
		return nil, err
	}
	presented, err := certutil.ParseCertPEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("attestation cert: %w", err)
	}
	if !certutil.SamePublicKey(presented.PublicKey, akPub) {
		return nil, errors.New("switch presented an attestation cert over a different key than the enrolled oIAK; re-enroll (RMA'd supervisor or factory reset?)")
	}
	if b.owner != nil {
		if err := certutil.VerifyChain(presented, b.owner.Pool(), nil, time.Now()); err != nil {
			return nil, fmt.Errorf("presented oIAK does not chain to the owner CA: %w", err)
		}
	}
	if got := resp.GetControlCardId().GetControlCardSerial(); s.Serial != "" && got != "" && got != s.Serial {
		return nil, fmt.Errorf("control card serial %q does not match inventory %q", got, s.Serial)
	}

	bdl, err := attestz.BundleFromAttestResponse(resp, s.NodeID)
	if err != nil {
		return nil, err
	}
	if err := attestz.Preverify(bdl, akPub, nonce, s.PCRs, s.HashAlg()); err != nil {
		return nil, fmt.Errorf("local pre-verification: %w", err)
	}
	return bdl, nil
}

func (b *bridge) attest(ctx context.Context, s *Switch) error {
	if b.ver == nil || b.f.veraisonURL == "" {
		return errors.New("attest needs --veraison-url (the nonce comes from the verifier session)")
	}
	c, err := b.dial(ctx, s)
	if err != nil {
		return err
	}
	defer c.Close()

	sessionURL, nonce, err := b.ver.OpenSession(ctx)
	if err != nil {
		return fmt.Errorf("opening verifier session: %w", err)
	}
	bdl, err := b.quote(ctx, c, s, nonce)
	if err != nil {
		b.record(events.Event{NodeID: s.NodeID, Phase: events.PhaseAttest, Action: events.ActionAttestEvidence,
			Result: events.ResultRejected, Detail: err.Error()})
		return err
	}
	wire, err := bdl.Encode()
	if err != nil {
		return err
	}
	ear, err := b.ver.SubmitEvidence(ctx, sessionURL, wire)
	if err != nil {
		b.record(events.Event{NodeID: s.NodeID, Phase: events.PhaseAttest, Action: events.ActionAttestEvidence,
			Result: events.ResultRejected, Detail: err.Error()})
		return fmt.Errorf("verifier: %w", err)
	}
	tier := verifier.TierFromEAR(ear)
	b.record(events.Event{NodeID: s.NodeID, Phase: events.PhaseAttest, Action: events.ActionAttestEvidence,
		Result: events.ResultOK, Tier: tier, Detail: tier, EAR: events.JWTFromEAR(ear)})
	fmt.Printf("%-24s %-12s pcrs=%v bank=%s\n", s.NodeID, tier, s.PCRs, s.Hash)
	return nil
}

// --- baseline ----------------------------------------------------------------

// baseline is TOFU: whatever the switch booted right now becomes the golden
// set for its class. The quote is still verified against the enrolled oIAK
// (so a forged baseline needs the TPM), but nothing says the image is good --
// Secure Boot on the switch is what vouches for that. Re-run per EOS upgrade.
func (b *bridge) baseline(ctx context.Context, s *Switch) error {
	if b.ver == nil && b.f.outFile == "" {
		return errors.New("baseline needs --provision-url or --out")
	}
	c, err := b.dial(ctx, s)
	if err != nil {
		return err
	}
	defer c.Close()

	nonce := make([]byte, b.f.nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	bdl, err := b.quote(ctx, c, s, nonce)
	if err != nil {
		return err
	}
	corim, err := verifier.BuildRefValCoRIM(s.Class, bdl.PCRs)
	if err != nil {
		return err
	}
	if b.f.outFile != "" {
		if err := os.WriteFile(b.f.outFile, corim, 0o640); err != nil {
			return err
		}
		fmt.Printf("%-24s wrote %s (class %s, %d PCRs)\n", s.NodeID, b.f.outFile, s.Class, len(bdl.PCRs))
	} else {
		if err := b.ver.SubmitCoRIM(ctx, corim); err != nil {
			return fmt.Errorf("provisioning golden PCRs: %w", err)
		}
		fmt.Printf("%-24s golden PCRs provisioned for class %s\n", s.NodeID, s.Class)
	}
	for _, p := range bdl.PCRs {
		fmt.Printf("    PCR %-2d %x\n", p.Index, p.Value)
	}
	b.record(events.Event{NodeID: s.NodeID, Phase: events.PhaseAttest, Action: actionBaseline,
		Result: events.ResultOK, Detail: fmt.Sprintf("class %s pcrs %v", s.Class, bdl.SortedIndices())})
	return nil
}

// --- run ---------------------------------------------------------------------

func (b *bridge) loop(ctx context.Context, targets []*Switch) error {
	if b.f.interval <= 0 {
		return errors.New("--interval must be positive")
	}
	b.log.Printf("attesting %d switches every %s (+ up to %s jitter)", len(targets), b.f.interval, b.f.jitter)
	for {
		if err := b.forEach(ctx, targets, b.attest); err != nil && ctx.Err() == nil {
			b.log.Printf("round: %v", err)
		}
		wait := b.f.interval
		if b.f.jitter > 0 {
			n, _ := rand.Int(rand.Reader, big.NewInt(int64(b.f.jitter)))
			wait += time.Duration(n.Int64())
		}
		select {
		case <-ctx.Done():
			b.log.Printf("stopping")
			return nil
		case <-time.After(wait):
		}
	}
}

// --- list --------------------------------------------------------------------

func list(st *State, targets []*Switch) error {
	fmt.Printf("%-24s %-28s %-14s %-40s %s\n", "NODE", "ADDR", "SERIAL", "CLASS", "ENROLLED")
	for _, s := range targets {
		state := "no"
		if oiak, _, rec, err := st.Load(s.NodeID); err == nil {
			state = "until " + oiak.NotAfter.Format("2006-01-02")
			if rec != nil && !rec.Provision {
				state += " (anchor NOT provisioned)"
			}
		}
		fmt.Printf("%-24s %-28s %-14s %-40s %s\n", s.NodeID, s.Addr, s.Serial, s.Class, state)
	}
	return nil
}

// keep pb referenced for the selection type in case callers extend this file.
var _ = pb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE

// loadInventory prefers the dashboard when configured; otherwise the file.
func loadInventory(ctx context.Context, f *flags, dash *dashboardClient) (*Inventory, error) {
	if dash != nil {
		return dash.FetchInventory(ctx)
	}
	return LoadInventory(f.inventory)
}

// serveCmd runs the issuance API.
func serveCmd(f *flags) error {
	if f.issueCert == "" || f.issueKey == "" || f.selfVendorCA == "" || f.selfVendorKey == "" {
		return errors.New("serve needs --issue-cert, --issue-key, --self-vendor-ca-cert and --self-vendor-ca-key")
	}
	caCert, err := certutil.LoadCert(f.selfVendorCA)
	if err != nil {
		return fmt.Errorf("self-vendor CA cert: %w", err)
	}
	caKey, err := certutil.LoadSigner(f.selfVendorKey)
	if err != nil {
		return fmt.Errorf("self-vendor CA key: %w", err)
	}
	store, err := newPackageStore(f.packageFile)
	if err != nil {
		return err
	}
	if f.packageFile == "" {
		return errors.New("--package-file is required: the issuance API consumes tokens from it")
	}
	iss, err := newIssuer(store, caCert, caKey, log.New(os.Stderr, "", log.LstdFlags))
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return serveIssue(ctx, f.issueListen, f.issueCert, f.issueKey, iss)
}
