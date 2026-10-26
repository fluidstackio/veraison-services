// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package source

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/veraison/services/ingest"
	"github.com/veraison/services/ingest/discover"
	"github.com/veraison/services/ingest/sandbox"
)

// Unpacker is either the in-process extractor or the docker one.
type Unpacker interface {
	Extract(ctx context.Context, src, dst string) (sandbox.Stats, error)
}

// PackageOptions configure the package entry point.
type PackageOptions struct {
	Unpacker Unpacker
	// SandboxName is recorded in the report ("process" or "docker").
	SandboxName string
	// WorkDir holds the extraction; a fresh subdirectory is created and
	// removed afterwards. Empty uses the OS temp dir.
	WorkDir string
	// Dell authenticates a Dell DUP when the tree turns out to be one.
	Dell *DellPolicy
	// RequireSignature ends the run when the package's own signature could
	// not be verified (no policy for its format, or a bad signature).
	RequireSignature bool
}

// Package extracts a firmware package in the sandbox, authenticates it where
// a format policy exists, finds the CoRIMs inside and runs them through the
// pipeline. The package is never executed.
func Package(ctx context.Context, path string, o PackageOptions, pl *Pipeline, rep *ingest.Report) error {
	rep.Entry = "package"
	info := &ingest.PackageInfo{Path: path, Sandbox: o.SandboxName}
	rep.Package = info

	sum, err := fileSHA256(path)
	if err != nil {
		return err
	}
	info.SHA256 = sum

	work, err := os.MkdirTemp(o.WorkDir, "fs-rim-ingest-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	out := filepath.Join(work, "tree")
	if err := os.Mkdir(out, 0o700); err != nil {
		return err
	}

	if o.Unpacker == nil {
		return errors.New("no unpacker configured")
	}
	st, err := o.Unpacker.Extract(ctx, path, out)
	info.Extracted = ingest.ExtractStats{Files: st.Files, Bytes: st.Bytes, Skipped: st.Skipped, Archives: st.Archives}
	info.Format = st.Format
	if err != nil {
		return fmt.Errorf("extract: %w", err)
	}

	// Package-level authenticity. Only formats with a policy can be verified;
	// everything else is reported as not checked, never as verified.
	root := out
	if dup := findDUPRoot(out); dup != "" {
		root = dup
		if err := o.Dell.Authenticate(dup, info); err != nil {
			if o.RequireSignature {
				return fmt.Errorf("package signature: %w", err)
			}
			if info.Signature.Scheme == "" {
				info.Signature = ingest.SignatureInfo{Scheme: "openpgp", Detail: err.Error()}
			}
		}
	} else {
		info.Signature = ingest.SignatureInfo{Scheme: "none", Detail: "no package-signature policy for this format; CoRIM signatures are the only authentication"}
		if o.RequireSignature {
			return errors.New("package signature required but this format has no verification policy")
		}
	}
	_ = root

	cands, err := discover.Find(out)
	if err != nil {
		return fmt.Errorf("discover: %w", err)
	}
	pl.Process(ctx, cands, rep)
	return nil
}

// findDUPRoot locates package.xml(.sign) at the top level or one level down
// (bsdtar keeps the DUP flat; a zip of a DUP adds a directory).
func findDUPRoot(out string) string {
	if IsDellDUP(out) {
		return out
	}
	entries, _ := os.ReadDir(out)
	for _, e := range entries {
		if e.IsDir() && IsDellDUP(filepath.Join(out, e.Name())) {
			return filepath.Join(out, e.Name())
		}
	}
	return ""
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
