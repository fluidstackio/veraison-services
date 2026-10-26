// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// fs-attestz-device serves the OpenConfig attestz services (TpmEnrollzService,
// TpmAttestzService) for one control card, the role an Arista EOS 4.36+
// supervisor plays natively. Run it in the lab sim (soft signer or swtpm) or on
// a Linux box with a TPM that lacks native attestz.
//
//	fs-attestz-device init  --dir ./state --serial JPE26000001 --vendor-ca-cert ... --vendor-ca-key ... [--soft-seed HEX | --tpm TCTI --ak-ctx HANDLE]
//	fs-attestz-device init  --dir ./state --serial JPE26000001 --issue-url https://bridge:9446 --issue-token-file ./issue-token --issue-ca bridge-services-ca.crt [...]
//	fs-attestz-device serve --dir ./state --listen :9339 [--soft | --tpm TCTI --ak-ctx HANDLE] [--client-ca bundle.pem]
//	fs-attestz-device pcrs  --dir ./state [--soft | --tpm ...] [--bank sha384] [--extend 7:deadbeef]
//
// `init` has two modes. With --vendor-ca-cert/--vendor-ca-key it is LAB ONLY:
// it stands in for the vendor's factory, minting the IAK and IDevID
// certificates from a lab "vendor CA". With --issue-url it is the package flow:
// the device generates its keys and obtains the certificates from the bridge's
// issuance API with the single-use token shipped in its package. A real Arista
// switch needs neither; it ships with factory certificates.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/veraison/services/scheme/tcg-tpm/attestz/certutil"
	"github.com/veraison/services/scheme/tcg-tpm/attestz/device"
)

const vendorCertValidity = 10 * 365 * 24 * time.Hour

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "fs-attestz-device: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: fs-attestz-device <init|serve|pcrs> [flags]")
	}
	switch args[0] {
	case "init":
		return runInit(args[1:])
	case "serve":
		return runServe(args[1:])
	case "pcrs":
		return runPCRs(args[1:])
	default:
		return fmt.Errorf("unknown subcommand %q (init, serve, pcrs)", args[0])
	}
}

// signerFlags are shared by every subcommand that needs the attestation key.
type signerFlags struct {
	soft     bool
	softSeed string
	tpm      string
	akCtx    string
	workDir  string
}

func (f *signerFlags) bind(fs *flag.FlagSet, withSeed bool) {
	fs.BoolVar(&f.soft, "soft", false, "use the in-process soft signer (lab); state dir must hold soft-seed.hex")
	if withSeed {
		fs.StringVar(&f.softSeed, "soft-seed", "", "hex seed for the soft signer (lab); implies --soft. Random if --soft without a seed")
	}
	fs.StringVar(&f.tpm, "tpm", "", "tpm2-tools TCTI of a real TPM or swtpm, e.g. device:/dev/tpmrm0, swtpm:host=127.0.0.1,port=2321")
	fs.StringVar(&f.akCtx, "ak-ctx", "", "persistent handle or context file of the ECC P-384 IAK (with --tpm)")
	fs.StringVar(&f.workDir, "work-dir", "", "scratch dir for tpm2-tools outputs (temp if empty)")
}

// open builds the signer. In the state dir, soft mode reads soft-seed.hex.
func (f *signerFlags) open(dir string) (device.Signer, error) {
	switch {
	case f.tpm != "" || f.akCtx != "":
		if f.tpm == "" || f.akCtx == "" {
			return nil, errors.New("--tpm and --ak-ctx go together")
		}
		return device.NewTpm2ToolsSigner(device.Tpm2ToolsConfig{TCTI: f.tpm, AKContext: f.akCtx, WorkDir: f.workDir})
	case f.soft || f.softSeed != "":
		seed, err := loadSeed(dir, f.softSeed)
		if err != nil {
			return nil, err
		}
		return device.NewSoftSigner(seed)
	default:
		return nil, errors.New("choose --soft (lab) or --tpm/--ak-ctx")
	}
}

func loadSeed(dir, hexSeed string) ([]byte, error) {
	if hexSeed != "" {
		return hex.DecodeString(strings.TrimSpace(hexSeed))
	}
	data, err := os.ReadFile(filepath.Join(dir, device.FileSoftSeed))
	if err != nil {
		return nil, fmt.Errorf("soft seed: %w (run init with --soft-seed, or pass --soft-seed)", err)
	}
	return hex.DecodeString(strings.TrimSpace(string(data)))
}

// --- init -------------------------------------------------------------------

func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	var (
		dir, serial, slot, mfr, part, chassis string
		vendorCert, vendorKey, idevidDNS      string
		issueURL, issueTokenFile, issueCA     string
		sf                                    signerFlags
	)
	fs.StringVar(&dir, "dir", "", "state directory to create (required)")
	fs.StringVar(&serial, "serial", "", "control-card serial, bound into the IAK and IDevID subjects (required)")
	fs.StringVar(&slot, "slot", "1", "control-card slot")
	fs.StringVar(&mfr, "chassis-manufacturer", "Lab", "chassis manufacturer")
	fs.StringVar(&part, "chassis-part", "", "chassis part number")
	fs.StringVar(&chassis, "chassis-serial", "", "chassis serial number")
	fs.StringVar(&vendorCert, "vendor-ca-cert", "", "LAB vendor CA cert PEM that signs the IAK/IDevID (required)")
	fs.StringVar(&vendorKey, "vendor-ca-key", "", "LAB vendor CA key PEM (required)")
	fs.StringVar(&idevidDNS, "idevid-dns", "", "optional DNS SAN for the IDevID (what the bridge dials; lab mode only -- the issuance API sets it from the package)")
	fs.StringVar(&issueURL, "issue-url", "", "bridge issuance API, e.g. https://bridge:9446 (package flow; excludes --vendor-ca-*)")
	fs.StringVar(&issueTokenFile, "issue-token-file", "", "file holding the single-use issuance token from the package")
	fs.StringVar(&issueCA, "issue-ca", "", "PEM bundle that pins the issuance API's TLS cert (bridge-services-ca.crt)")
	sf.bind(fs, true)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if dir == "" || serial == "" {
		return errors.New("init: --dir and --serial are required")
	}
	labMode := vendorCert != "" || vendorKey != ""
	issueMode := issueURL != "" || issueTokenFile != "" || issueCA != ""
	switch {
	case labMode && issueMode:
		return errors.New("init: --vendor-ca-* (lab) and --issue-* (package) are mutually exclusive")
	case labMode && (vendorCert == "" || vendorKey == ""):
		return errors.New("init: --vendor-ca-cert and --vendor-ca-key go together")
	case issueMode && (issueURL == "" || issueTokenFile == "" || issueCA == ""):
		return errors.New("init: --issue-url, --issue-token-file and --issue-ca go together")
	case !labMode && !issueMode:
		return errors.New("init: choose --vendor-ca-cert/--vendor-ca-key (lab) or --issue-url/--issue-token-file/--issue-ca (package)")
	}
	if sf.tpm == "" && sf.softSeed == "" {
		// --soft without a seed: mint one, so the identity is stable afterwards.
		sf.soft = true
		seed := make([]byte, 32)
		if _, err := rand.Read(seed); err != nil {
			return err
		}
		sf.softSeed = hex.EncodeToString(seed)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}

	signer, err := sf.open(dir)
	if err != nil {
		return err
	}
	idevidKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return err
	}
	keyPEM, err := certutil.KeyPEM(idevidKey)
	if err != nil {
		return err
	}

	var iak, idevid *x509.Certificate
	var vendorCAPEM string
	if labMode {
		ca, err := certutil.LoadCert(vendorCert)
		if err != nil {
			return fmt.Errorf("vendor CA cert: %w", err)
		}
		caKey, err := certutil.LoadSigner(vendorKey)
		if err != nil {
			return fmt.Errorf("vendor CA key: %w", err)
		}
		iak, err = certutil.IssueLeaf(ca, caKey, signer.IAKPublic(), certutil.Template{
			Subject: certutil.SubjectWithSerial("IAK", serial), Role: certutil.RoleAttestation, Validity: vendorCertValidity})
		if err != nil {
			return fmt.Errorf("issuing IAK cert: %w", err)
		}
		tmpl := certutil.Template{
			Subject: certutil.SubjectWithSerial("IDevID", serial), Role: certutil.RoleDevID, Validity: vendorCertValidity}
		if idevidDNS != "" {
			tmpl.DNSNames = []string{idevidDNS}
		}
		idevid, err = certutil.IssueLeaf(ca, caKey, &idevidKey.PublicKey, tmpl)
		if err != nil {
			return fmt.Errorf("issuing IDevID cert: %w", err)
		}
		vendorCAPEM = certutil.CertPEM(ca)
	} else {
		tok, err := os.ReadFile(issueTokenFile)
		if err != nil {
			return fmt.Errorf("issue token: %w", err)
		}
		caPEM, err := os.ReadFile(issueCA)
		if err != nil {
			return fmt.Errorf("issue CA: %w", err)
		}
		fmt.Printf("requesting IAK/IDevID certificates for serial %s from %s\n", serial, issueURL)
		issued, err := device.RequestCerts(context.Background(), issueURL, string(caPEM), device.IssueRequest{
			Token: string(tok), Serial: serial, ChassisManufacturer: mfr, ChassisPartNumber: part,
		}, signer.IAKPublic(), &idevidKey.PublicKey)
		if err != nil {
			return err
		}
		iak, idevid, vendorCAPEM = issued.IAKCert, issued.IDevIDCert, certutil.CertPEM(issued.VendorCA)
	}

	id := device.Identity{Serial: serial, Slot: slot, ChassisManufacturer: mfr, ChassisPartNumber: part, ChassisSerial: chassis}
	idJSON, _ := json.MarshalIndent(id, "", "  ")
	files := map[string]struct {
		content string
		mode    os.FileMode
	}{
		device.FileIAKCert:    {certutil.CertPEM(iak), 0o640},
		device.FileIDevIDCert: {certutil.CertPEM(idevid), 0o640},
		device.FileIDevIDKey:  {keyPEM, 0o600},
		device.FileIdentity:   {string(idJSON) + "\n", 0o640},
		"vendor-ca.crt":       {vendorCAPEM, 0o640},
	}
	if sf.softSeed != "" {
		files[device.FileSoftSeed] = struct {
			content string
			mode    os.FileMode
		}{sf.softSeed + "\n", 0o600}
	}
	for name, f := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(f.content), f.mode); err != nil {
			return fmt.Errorf("writing %s: %w", name, err)
		}
	}
	fmt.Printf("initialised %s: serial=%s signer=%s\n", dir, serial, signerKind(sf))
	fmt.Printf("  IAK    %s (CN=%s)\n", filepath.Join(dir, device.FileIAKCert), iak.Subject.CommonName)
	fmt.Printf("  IDevID %s + %s\n", filepath.Join(dir, device.FileIDevIDCert), filepath.Join(dir, device.FileIDevIDKey))
	if labMode {
		fmt.Println("  LAB ONLY: these certificates were minted by a lab vendor CA. A real switch ships with them.")
	} else {
		fmt.Printf("  issued by %s (bridge self-vendor CA); the issuance token is now consumed\n", iak.Issuer.CommonName)
	}
	return nil
}

func signerKind(sf signerFlags) string {
	if sf.tpm != "" {
		return "tpm2-tools(" + sf.tpm + ", " + sf.akCtx + ")"
	}
	return "soft"
}

// --- serve ------------------------------------------------------------------

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	var (
		dir, listen, clientCA string
		sf                    signerFlags
	)
	fs.StringVar(&dir, "dir", "", "state directory from init (required)")
	fs.StringVar(&listen, "listen", ":9339", "gRPC listen address (attestz shares 9339 with gNOI/gNSI/gNMI)")
	fs.StringVar(&clientCA, "client-ca", "", "PEM bundle of CAs whose clients may call; sets mTLS require-and-verify. Omit to request but not require (lab)")
	sf.bind(fs, false)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if dir == "" {
		return errors.New("serve: --dir is required")
	}
	id, err := loadIdentity(dir)
	if err != nil {
		return err
	}
	signer, err := sf.open(dir)
	if err != nil {
		return err
	}
	store := device.NewFileStore(dir)
	certs, err := store.Load()
	if err != nil {
		return err
	}
	iak, err := certutil.ParseCertPEM(certs.IAKCertPEM)
	if err != nil {
		return fmt.Errorf("stored IAK cert: %w", err)
	}
	if !certutil.SamePublicKey(iak.PublicKey, signer.IAKPublic()) {
		return errors.New("the IAK certificate in --dir is not over this signer's key (wrong --dir, --tpm or seed)")
	}

	tlsCfg, err := serverTLS(dir, certs, clientCA)
	if err != nil {
		return err
	}
	logger := log.New(os.Stderr, "", log.LstdFlags|log.LUTC)
	srv := device.NewServer(id, signer, store, logger)
	g := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(tlsCfg)),
		grpc.ChainUnaryInterceptor(logUnary(logger)),
	)
	srv.Register(g)

	lis, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	logger.Printf("fs-attestz-device: serial=%s listening on %s (enrolled=%v, mTLS required=%v)",
		id.Serial, lis.Addr(), srv.Enrolled(), clientCA != "")

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() { errc <- g.Serve(lis) }()
	select {
	case <-ctx.Done():
		logger.Printf("fs-attestz-device: shutting down")
		done := make(chan struct{})
		go func() { g.GracefulStop(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			g.Stop()
		}
		return nil
	case err := <-errc:
		return err
	}
}

// serverTLS presents oIDevID once enrolled, IDevID before; the key is the same.
func serverTLS(dir string, certs device.Certs, clientCA string) (*tls.Config, error) {
	certPEM := certs.IDevIDCertPEM
	if certs.OIDevIDCertPEM != "" {
		certPEM = certs.OIDevIDCertPEM
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, device.FileIDevIDKey))
	if err != nil {
		return nil, fmt.Errorf("IDevID key: %w", err)
	}
	cert, err := tls.X509KeyPair([]byte(certPEM), keyPEM)
	if err != nil {
		return nil, fmt.Errorf("IDevID key pair: %w", err)
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.RequestClientCert,
		// Re-read on each handshake so an enrollment that just installed the
		// oIDevID is presented without a restart.
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			c, err := device.NewFileStore(dir).Load()
			if err != nil || c.OIDevIDCertPEM == "" {
				return &cert, nil
			}
			pair, err := tls.X509KeyPair([]byte(c.OIDevIDCertPEM), keyPEM)
			if err != nil {
				return &cert, nil
			}
			return &pair, nil
		},
	}
	if clientCA != "" {
		pool, err := certutil.LoadPool(clientCA)
		if err != nil {
			return nil, fmt.Errorf("client CA: %w", err)
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return cfg, nil
}

func logUnary(l *log.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
		start := time.Now()
		resp, err := h(ctx, req)
		result := "ok"
		if err != nil {
			result = err.Error()
		}
		l.Printf("rpc %s %s (%s)", info.FullMethod, result, time.Since(start).Round(time.Millisecond))
		return resp, err
	}
}

func loadIdentity(dir string) (device.Identity, error) {
	var id device.Identity
	data, err := os.ReadFile(filepath.Join(dir, device.FileIdentity))
	if err != nil {
		return id, fmt.Errorf("identity: %w (run init first)", err)
	}
	if err := json.Unmarshal(data, &id); err != nil {
		return id, fmt.Errorf("identity.json: %w", err)
	}
	if id.Serial == "" {
		return id, errors.New("identity.json has no serial")
	}
	return id, nil
}

// --- pcrs -------------------------------------------------------------------

func runPCRs(args []string) error {
	fs := flag.NewFlagSet("pcrs", flag.ContinueOnError)
	var (
		dir, bank, extend string
		sf                signerFlags
	)
	fs.StringVar(&dir, "dir", "", "state directory from init (required with --soft)")
	fs.StringVar(&bank, "bank", "sha384", "PCR bank: sha256, sha384, sha512")
	fs.StringVar(&extend, "extend", "", "soft signer only: <idx>:<hexdata> to extend before printing (in-process only; nothing is persisted)")
	sf.bind(fs, true)
	if err := fs.Parse(args); err != nil {
		return err
	}
	alg, err := device.ParseBank(bank)
	if err != nil {
		return err
	}
	signer, err := sf.open(dir)
	if err != nil {
		return err
	}
	all := make([]int, 24)
	for i := range all {
		all[i] = i
	}
	var values map[int][]byte
	switch s := signer.(type) {
	case *device.SoftSigner:
		if extend != "" {
			idxStr, data, ok := strings.Cut(extend, ":")
			if !ok {
				return errors.New("--extend wants <idx>:<hexdata>")
			}
			idx, err := strconv.Atoi(idxStr)
			if err != nil {
				return fmt.Errorf("--extend index: %w", err)
			}
			raw, err := hex.DecodeString(data)
			if err != nil {
				return fmt.Errorf("--extend data: %w", err)
			}
			if err := s.Extend(idx, alg, raw); err != nil {
				return err
			}
			fmt.Fprintln(os.Stderr, "note: --extend changed the soft bank for this process only; the serving device is unaffected")
		}
		values, err = s.PCRs(alg, all)
	case *device.Tpm2ToolsSigner:
		if extend != "" {
			return errors.New("--extend is for the soft signer; extend a real TPM with tpm2_pcrextend")
		}
		values, err = s.ReadPCRs(alg, all)
	default:
		return fmt.Errorf("unsupported signer %T", signer)
	}
	if err != nil {
		return err
	}
	idx := make([]int, 0, len(values))
	for i := range values {
		idx = append(idx, i)
	}
	sort.Ints(idx)
	fmt.Printf("%s:\n", bank)
	for _, i := range idx {
		fmt.Printf("  %2d : 0x%s\n", i, strings.ToUpper(hex.EncodeToString(values[i])))
	}
	return nil
}
