// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Command fs-rim-ingest brings vendor reference-value CoRIMs into a Veraison
// deployment. See package ingest for the pipeline; this is the operator
// surface:
//
//	fs-rim-ingest package  <firmware-package>   [flags]
//	fs-rim-ingest corim    <file|dir>...        [flags]
//	fs-rim-ingest rim-service <rim-id>...       [flags]
//	fs-rim-ingest extract  --in P --out D ...   (sandbox child; not for operators)
//
// Shared flags choose the vendor trust (--vendor-root, --vendor-cert,
// --allow-unsigned), the target scheme (--profile), the deployment signature
// (--sign-cert/--sign-key, else unsigned) and the destination (--submit URL
// and/or --stage DIR; neither is a dry run). A JSON report always goes to
// --report.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/veraison/services/ingest"
	"github.com/veraison/services/ingest/normalize"
	"github.com/veraison/services/ingest/sandbox"
	"github.com/veraison/services/ingest/source"
	"github.com/veraison/services/ingest/submit"
	"github.com/veraison/services/ingest/verify"
)

const tool = "fs-rim-ingest"

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

type common struct {
	vendorRoots, vendorCerts                                    multi
	allowUnsigned                                               bool
	profile                                                     string
	signCert, signKey, signerName                               string
	stage, submitURL                                            string
	submitCA, submitCert, submitKey, submitUser, submitPassFile string
	report                                                      string
	timeout                                                     time.Duration
}

func (c *common) bind(fs *flag.FlagSet) {
	fs.Var(&c.vendorRoots, "vendor-root", "PEM root the vendor's CoRIM signatures must chain to; repeatable (required unless --allow-unsigned)")
	fs.Var(&c.vendorCerts, "vendor-cert", "PEM intermediate or signer certificate obtained out of band, for CoRIMs that carry no x5chain; repeatable")
	fs.BoolVar(&c.allowUnsigned, "allow-unsigned", false, "admit unsigned CoRIMs (lab only; they are reported as unsigned, never as verified)")
	fs.StringVar(&c.profile, "profile", "", "CoRIM profile of the scheme that will consume these reference values (overrides the vendor's, if any)")
	fs.StringVar(&c.signCert, "sign-cert", "", "PEM certificate (plus chain) to re-sign under; the deployment's CoRIM CA or a leaf it issued")
	fs.StringVar(&c.signKey, "sign-key", "", "PEM private key for --sign-cert")
	fs.StringVar(&c.signerName, "signer-name", "", "signer name for the CoRIM meta (default: the certificate CN)")
	fs.StringVar(&c.stage, "stage", "", "directory to write the produced CoRIMs to (for an offline signing step, or review)")
	fs.StringVar(&c.submitURL, "submit", "", "provisioning service base URL (https://host:9443); submits every produced CoRIM")
	fs.StringVar(&c.submitCA, "submit-ca", "", "PEM CA for the provisioning service's TLS certificate")
	fs.StringVar(&c.submitCert, "submit-client-cert", "", "PEM client certificate for mTLS to provisioning")
	fs.StringVar(&c.submitKey, "submit-client-key", "", "PEM client key for mTLS to provisioning")
	fs.StringVar(&c.submitUser, "submit-user", "", "basic-auth user for provisioning (the cluster's provisioner role)")
	fs.StringVar(&c.submitPassFile, "submit-password-file", "", "file holding the basic-auth password")
	fs.StringVar(&c.report, "report", "fs-rim-ingest-report.json", "where to write the JSON report")
	fs.DurationVar(&c.timeout, "timeout", 15*time.Minute, "overall deadline")
}

func (c *common) pipeline() (*source.Pipeline, error) {
	pol := &verify.Policy{AllowUnsigned: c.allowUnsigned}
	if len(c.vendorRoots) > 0 {
		roots, err := verify.LoadPEMCerts(c.vendorRoots...)
		if err != nil {
			return nil, err
		}
		pol.Roots = x509.NewCertPool()
		for _, r := range roots {
			pol.Roots.AddCert(r)
		}
	}
	if len(c.vendorCerts) > 0 {
		extra, err := verify.LoadPEMCerts(c.vendorCerts...)
		if err != nil {
			return nil, err
		}
		pol.Extra = extra
	}
	if pol.Roots == nil && !c.allowUnsigned {
		return nil, errors.New("give --vendor-root (what signed CoRIMs must chain to) or --allow-unsigned")
	}
	pl := &source.Pipeline{Policy: pol, Profile: c.profile, StageDir: c.stage}
	if (c.signCert == "") != (c.signKey == "") {
		return nil, errors.New("--sign-cert and --sign-key go together")
	}
	if c.signCert != "" {
		s, err := normalize.LoadSigner(c.signCert, c.signKey, c.signerName)
		if err != nil {
			return nil, err
		}
		pl.Signer = s
	}
	if c.stage != "" {
		if err := os.MkdirAll(c.stage, 0o700); err != nil {
			return nil, err
		}
	}
	if c.submitURL != "" {
		pl.Submit = &submit.Client{
			BaseURL: c.submitURL, CAFile: c.submitCA, ClientCert: c.submitCert, ClientKey: c.submitKey,
			Username: c.submitUser, PasswordFile: c.submitPassFile,
		}
	}
	if c.submitURL == "" && c.stage == "" {
		fmt.Fprintln(os.Stderr, tool+": neither --submit nor --stage given: dry run, nothing leaves this process")
	}
	return pl, nil
}

// parse lets flags and positionals interleave ("package FILE --flag" reads as
// naturally as "package --flag FILE"); Go's flag package would otherwise stop
// at the first positional and hand every later flag back as an argument.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			pos = append(pos, a)
			continue
		}
		flags = append(flags, a)
		name := strings.TrimLeft(a, "-")
		if strings.Contains(name, "=") {
			continue
		}
		f := fs.Lookup(name)
		if f == nil {
			continue // let fs.Parse report it
		}
		if b, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() {
			continue
		}
		if i+1 < len(args) {
			flags = append(flags, args[i+1])
			i++
		}
	}
	if err := fs.Parse(flags); err != nil {
		return nil, err
	}
	return pos, nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", tool, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: fs-rim-ingest package|corim|rim-service|extract ... (-h for flags)")
	}
	switch args[0] {
	case "package":
		return runPackage(args[1:])
	case "corim":
		return runFiles(args[1:])
	case "rim-service":
		return runRIMService(args[1:])
	case "extract":
		return runExtract(args[1:])
	case "-h", "--help", "help":
		fmt.Println("usage: fs-rim-ingest package|corim|rim-service|extract [flags]")
		return nil
	}
	return fmt.Errorf("unknown command %q", args[0])
}

func finish(rep *ingest.Report, path string, runErr error) error {
	rep.Finished = time.Now().UTC()
	rep.Tally()
	if path != "" {
		if err := rep.Write(path); err != nil {
			return err
		}
	}
	fmt.Printf("%s: %d candidate(s): %d submitted, %d staged, %d refused, %d error(s); report %s\n",
		rep.Entry, rep.Candidates, rep.Submitted, rep.Staged, rep.Refused, rep.Errors, path)
	for _, c := range rep.Corims {
		line := fmt.Sprintf("  %-9s %s", c.Action, c.Path)
		if c.ID != "" {
			line += "  id=" + c.ID
		}
		if c.Signature.Signer != "" {
			line += "  signer=" + c.Signature.Signer
		}
		if c.Error != "" {
			line += "  " + c.Error
		}
		fmt.Println(line)
	}
	if runErr != nil {
		return runErr
	}
	if rep.Errors > 0 {
		return fmt.Errorf("%d CoRIM(s) failed", rep.Errors)
	}
	if rep.Candidates > 0 && rep.Refused == rep.Candidates {
		return errors.New("every CoRIM was refused by policy")
	}
	return nil
}

func runPackage(args []string) error {
	fs := flag.NewFlagSet("package", flag.ContinueOnError)
	var c common
	c.bind(fs)
	sandboxMode := fs.String("sandbox", "process", "process (in this process, pure Go + bsdtar) or docker (locked-down container)")
	image := fs.String("sandbox-image", "fluidstack/fs-rim-ingest:local", "image for --sandbox docker")
	dockerBin := fs.String("docker", "docker", "docker-compatible binary for --sandbox docker")
	noTools := fs.Bool("no-tools", false, "process sandbox: never run bsdtar (PE/self-extracting packages are then refused)")
	workDir := fs.String("work-dir", "", "where to extract (default: the OS temp dir)")
	dellKey := fs.String("dell-key", "", "Dell's armored OpenPGP release key, to authenticate a Dell Update Package")
	dellFpr := fs.String("dell-fingerprint", source.DellPGRE2012, "pinned fingerprint --dell-key must carry")
	requireSig := fs.Bool("require-package-signature", false, "fail unless the package's own signature verified")
	maxFiles := fs.Int("max-files", sandbox.DefaultLimits.MaxFiles, "extraction limit")
	maxBytes := fs.Int64("max-bytes", sandbox.DefaultLimits.MaxBytes, "extraction limit, total")
	maxFileBytes := fs.Int64("max-file-bytes", sandbox.DefaultLimits.MaxFileBytes, "extraction limit, per file")
	maxDepth := fs.Int("max-depth", sandbox.DefaultLimits.MaxDepth, "nested archive depth")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("package: exactly one firmware package path")
	}
	pl, err := c.pipeline()
	if err != nil {
		return err
	}
	lim := sandbox.Limits{MaxFiles: *maxFiles, MaxBytes: *maxBytes, MaxFileBytes: *maxFileBytes, MaxDepth: *maxDepth, Timeout: c.timeout}
	var unpacker source.Unpacker
	switch *sandboxMode {
	case "process":
		ex := &sandbox.Extractor{Limits: lim, Tools: map[sandbox.Format]string{}}
		if !*noTools {
			if _, err := exec.LookPath("bsdtar"); err == nil {
				ex.Tools[sandbox.FormatPE] = "bsdtar"
			}
		}
		unpacker = ex
	case "docker":
		unpacker = &sandbox.Docker{Image: *image, Binary: *dockerBin, Limits: lim}
	default:
		return fmt.Errorf("--sandbox must be process or docker, got %q", *sandboxMode)
	}
	var dell *source.DellPolicy
	if *dellKey != "" {
		dell = &source.DellPolicy{KeyPath: *dellKey, Fingerprint: *dellFpr}
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	rep := &ingest.Report{Tool: tool, Started: time.Now().UTC()}
	err = source.Package(ctx, pos[0], source.PackageOptions{
		Unpacker: unpacker, SandboxName: *sandboxMode, WorkDir: *workDir, Dell: dell, RequireSignature: *requireSig,
	}, pl, rep)
	return finish(rep, c.report, err)
}

func runFiles(args []string) error {
	fs := flag.NewFlagSet("corim", flag.ContinueOnError)
	var c common
	c.bind(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errors.New("corim: give at least one CoRIM file or directory")
	}
	pl, err := c.pipeline()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	rep := &ingest.Report{Tool: tool, Started: time.Now().UTC()}
	err = source.Files(ctx, pos, pl, rep)
	return finish(rep, c.report, err)
}

func runRIMService(args []string) error {
	fs := flag.NewFlagSet("rim-service", flag.ContinueOnError)
	var c common
	c.bind(fs)
	base := fs.String("url", source.DefaultRIMServiceURL, "RIM service base URL")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errors.New("rim-service: give at least one RIM id")
	}
	pl, err := c.pipeline()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	rep := &ingest.Report{Tool: tool, Started: time.Now().UTC()}
	err = source.RIMService(ctx, *base, pos, pl, rep)
	return finish(rep, c.report, err)
}

// runExtract is the sandbox child: it only unpacks, with the limits the parent
// passed, and prints the stats. It is what the docker sandbox runs.
func runExtract(args []string) error {
	fs := flag.NewFlagSet("extract", flag.ContinueOnError)
	in := fs.String("in", "", "package to unpack")
	out := fs.String("out", "", "empty directory to unpack into")
	maxFiles := fs.Int("max-files", sandbox.DefaultLimits.MaxFiles, "")
	maxBytes := fs.Int64("max-bytes", sandbox.DefaultLimits.MaxBytes, "")
	maxFileBytes := fs.Int64("max-file-bytes", sandbox.DefaultLimits.MaxFileBytes, "")
	maxDepth := fs.Int("max-depth", sandbox.DefaultLimits.MaxDepth, "")
	timeout := fs.Duration("timeout", sandbox.DefaultLimits.Timeout, "")
	noTools := fs.Bool("no-tools", false, "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *in == "" || *out == "" {
		return errors.New("extract: --in and --out are required")
	}
	// An empty package is almost always a bind mount the container runtime
	// could not see (colima and Docker Desktop share only configured paths),
	// not an empty file; say so instead of "not a recognised format".
	if info, err := os.Stat(*in); err != nil {
		return fmt.Errorf("extract: %w", err)
	} else if info.Size() == 0 {
		return fmt.Errorf("extract: %s is empty inside the sandbox; if it is not empty on the host, the container runtime cannot see that path (move it under a shared directory)", *in)
	}
	ex := &sandbox.Extractor{
		Limits: sandbox.Limits{MaxFiles: *maxFiles, MaxBytes: *maxBytes, MaxFileBytes: *maxFileBytes, MaxDepth: *maxDepth, Timeout: *timeout},
		Tools:  map[sandbox.Format]string{},
	}
	if !*noTools {
		if _, err := exec.LookPath("bsdtar"); err == nil {
			ex.Tools[sandbox.FormatPE] = "bsdtar"
		}
	}
	st, err := ex.Extract(context.Background(), *in, filepath.Clean(*out))
	fmt.Printf("files=%d bytes=%d skipped=%d archives=%d format=%s\n", st.Files, st.Bytes, st.Skipped, st.Archives, st.Format)
	return err
}
