// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package sandbox unpacks a firmware package without trusting it.
//
// Two layers. The in-process extractor is pure Go for zip, tar, gzip and bzip2
// and runs libarchive (bsdtar) for everything else it recognises, such as the
// PE self-extracting update packages Dell ships; it enforces hard limits on
// file count, total and per-file size, nesting depth and wall time, refuses
// path traversal and never creates symlinks, hard links or devices. The docker
// layer (docker.go) runs that same extractor inside a container with no
// network, no capabilities, a read-only root and memory/pid limits, so even a
// libarchive bug in the face of a hostile package is contained.
package sandbox

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Limits bound what an extraction may produce. Zero values take the defaults.
type Limits struct {
	MaxFiles     int
	MaxBytes     int64 // total across all files, nested archives included
	MaxFileBytes int64
	MaxDepth     int // nested archives: 0 = only the package itself
	Timeout      time.Duration
}

// DefaultLimits are generous for a firmware bundle (hundreds of MB) and tight
// for a zip bomb (a few GB, not a few PB).
var DefaultLimits = Limits{
	MaxFiles:     20000,
	MaxBytes:     4 << 30,
	MaxFileBytes: 1 << 30,
	MaxDepth:     3,
	Timeout:      10 * time.Minute,
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits
	if l.MaxFiles <= 0 {
		l.MaxFiles = d.MaxFiles
	}
	if l.MaxBytes <= 0 {
		l.MaxBytes = d.MaxBytes
	}
	if l.MaxFileBytes <= 0 {
		l.MaxFileBytes = d.MaxFileBytes
	}
	if l.MaxDepth < 0 {
		l.MaxDepth = 0
	}
	if l.Timeout <= 0 {
		l.Timeout = d.Timeout
	}
	return l
}

// Stats is what came out.
type Stats struct {
	Files    int
	Bytes    int64
	Skipped  int
	Archives int
	Format   string // of the top-level package
}

// ErrLimit is wrapped by every limit violation so callers can tell a hostile
// or oversized package from an I/O failure.
var ErrLimit = errors.New("extraction limit exceeded")

// Format identifies a container by its leading bytes.
type Format string

const (
	FormatZip     Format = "zip"
	FormatTar     Format = "tar"
	FormatGzip    Format = "gzip"
	FormatBzip2   Format = "bzip2"
	FormatPE      Format = "pe" // Windows executable: Dell DUP, NVIDIA .exe bundles
	FormatUnknown Format = ""
)

// Detect sniffs the format from the first bytes (and the tar magic at 257).
func Detect(head []byte) Format {
	switch {
	case len(head) >= 4 && bytes.Equal(head[:4], []byte("PK\x03\x04")):
		return FormatZip
	case len(head) >= 2 && head[0] == 0x1f && head[1] == 0x8b:
		return FormatGzip
	case len(head) >= 3 && bytes.Equal(head[:3], []byte("BZh")):
		return FormatBzip2
	case len(head) >= 262 && bytes.Equal(head[257:262], []byte("ustar")):
		return FormatTar
	case len(head) >= 2 && head[0] == 'M' && head[1] == 'Z':
		return FormatPE
	}
	return FormatUnknown
}

// DetectFile sniffs a file on disk.
func DetectFile(path string) (Format, error) {
	f, err := os.Open(path)
	if err != nil {
		return FormatUnknown, err
	}
	defer f.Close()
	head := make([]byte, 512)
	n, _ := io.ReadFull(f, head)
	return Detect(head[:n]), nil
}

// Extractor unpacks in-process. Tools lists external extractors it may run;
// an empty list means pure Go only, and a PE package is then an error rather
// than a silent skip.
type Extractor struct {
	Limits Limits
	// Tools maps a format to the external command that unpacks it. Only
	// "bsdtar" is known; it is run as `bsdtar -xf <src> -C <dst>`.
	Tools map[Format]string
}

// Extract unpacks src into dst (which must exist and be empty), recursing into
// nested archives up to Limits.MaxDepth. Every file lands as a regular file
// with mode 0600 under a directory the caller owns; nothing is executed.
func (e *Extractor) Extract(ctx context.Context, src, dst string) (Stats, error) {
	lim := e.Limits.withDefaults()
	ctx, cancel := context.WithTimeout(ctx, lim.Timeout)
	defer cancel()

	st := &Stats{}
	format, err := DetectFile(src)
	if err != nil {
		return *st, err
	}
	st.Format = string(format)
	if format == FormatUnknown {
		return *st, fmt.Errorf("%s: not a recognised package format", filepath.Base(src))
	}
	if err := e.extractOne(ctx, src, format, dst, 0, lim, st); err != nil {
		return *st, err
	}
	return *st, nil
}

func (e *Extractor) extractOne(ctx context.Context, src string, format Format, dst string, depth int, lim Limits, st *Stats) error {
	if ctx.Err() != nil {
		return fmt.Errorf("%w: %v", ErrLimit, ctx.Err())
	}
	var err error
	switch format {
	case FormatZip:
		err = e.unzip(ctx, src, dst, lim, st)
	case FormatTar:
		err = e.untarFile(ctx, src, dst, lim, st, func(r io.Reader) (io.Reader, error) { return r, nil })
	case FormatGzip:
		err = e.untarFile(ctx, src, dst, lim, st, func(r io.Reader) (io.Reader, error) { return gzip.NewReader(r) })
	case FormatBzip2:
		err = e.untarFile(ctx, src, dst, lim, st, func(r io.Reader) (io.Reader, error) { return bzip2.NewReader(r), nil })
	case FormatPE:
		err = e.tool(ctx, src, format, dst, lim, st)
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
	if err != nil {
		return err
	}
	if depth >= lim.MaxDepth {
		return nil
	}
	// Nested archives: anything that sniffs as a container is unpacked beside
	// itself into <name>.d/. The original stays so a manifest hash over it
	// still works.
	var nested []string
	walkErr := filepath.WalkDir(dst, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() || strings.HasSuffix(p, ".d") {
			return err
		}
		f, err := DetectFile(p)
		if err != nil {
			return err
		}
		if f != FormatUnknown && (f != FormatPE || e.Tools[FormatPE] != "") {
			nested = append(nested, p)
		}
		return nil
	})
	if walkErr != nil {
		return walkErr
	}
	for _, n := range nested {
		if ctx.Err() != nil {
			return fmt.Errorf("%w: %v", ErrLimit, ctx.Err())
		}
		f, _ := DetectFile(n)
		sub := n + ".d"
		if err := os.Mkdir(sub, 0o700); err != nil {
			return err
		}
		st.Archives++
		if err := e.extractOne(ctx, n, f, sub, depth+1, lim, st); err != nil {
			// A nested archive that is not actually one (a gzip-looking blob)
			// is not fatal: the file itself is still there. Limits are.
			if errors.Is(err, ErrLimit) {
				return err
			}
			_ = os.RemoveAll(sub)
		}
	}
	return nil
}

// safeJoin refuses any entry name that would escape dst.
func safeJoin(dst, name string) (string, error) {
	name = filepath.ToSlash(name)
	if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "\x00") {
		return "", fmt.Errorf("unsafe entry name %q", name)
	}
	clean := filepath.Clean(filepath.FromSlash(name))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("unsafe entry name %q", name)
	}
	// Windows drive letters inside a zip made on Windows.
	if len(clean) >= 2 && clean[1] == ':' {
		return "", fmt.Errorf("unsafe entry name %q", name)
	}
	full := filepath.Join(dst, clean)
	rel, err := filepath.Rel(dst, full)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "", fmt.Errorf("unsafe entry name %q", name)
	}
	return full, nil
}

// writeEntry copies one regular file out under the limits.
func writeEntry(dst, name string, r io.Reader, size int64, lim Limits, st *Stats) error {
	full, err := safeJoin(dst, name)
	if err != nil {
		st.Skipped++
		return nil
	}
	if st.Files+1 > lim.MaxFiles {
		return fmt.Errorf("%w: more than %d files", ErrLimit, lim.MaxFiles)
	}
	if size > lim.MaxFileBytes {
		return fmt.Errorf("%w: %s declares %d bytes (max %d)", ErrLimit, name, size, lim.MaxFileBytes)
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(full, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	// Copy one byte past the per-file cap so a lying header is caught.
	n, err := io.Copy(f, io.LimitReader(r, lim.MaxFileBytes+1))
	cerr := f.Close()
	if err != nil {
		return err
	}
	if cerr != nil {
		return cerr
	}
	if n > lim.MaxFileBytes {
		return fmt.Errorf("%w: %s exceeds %d bytes", ErrLimit, name, lim.MaxFileBytes)
	}
	st.Files++
	st.Bytes += n
	if st.Bytes > lim.MaxBytes {
		return fmt.Errorf("%w: total exceeds %d bytes", ErrLimit, lim.MaxBytes)
	}
	return nil
}

func (e *Extractor) unzip(ctx context.Context, src, dst string, lim Limits, st *Stats) error {
	zr, err := zip.OpenReader(src)
	if err != nil {
		return fmt.Errorf("zip: %w", err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		if ctx.Err() != nil {
			return fmt.Errorf("%w: %v", ErrLimit, ctx.Err())
		}
		mode := f.Mode()
		if mode.IsDir() {
			continue
		}
		if !mode.IsRegular() { // symlinks and anything exotic
			st.Skipped++
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return fmt.Errorf("zip %s: %w", f.Name, err)
		}
		werr := writeEntry(dst, f.Name, rc, int64(f.UncompressedSize64), lim, st)
		rc.Close()
		if werr != nil {
			return werr
		}
	}
	return nil
}

func (e *Extractor) untarFile(ctx context.Context, src, dst string, lim Limits, st *Stats, wrap func(io.Reader) (io.Reader, error)) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	r, err := wrap(f)
	if err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(src), err)
	}
	// Decide tar-or-not from the decompressed bytes, not by trying: a stream
	// of zeros is a valid empty tar, and a lone compressed file must still be
	// written out under the per-file cap.
	br := bufio.NewReaderSize(r, 1024)
	head, _ := br.Peek(512)
	if len(head) < 262 || !bytes.Equal(head[257:262], []byte("ustar")) {
		return e.loneCompressed(src, dst, lim, st, wrap)
	}
	tr := tar.NewReader(br)
	for {
		if ctx.Err() != nil {
			return fmt.Errorf("%w: %v", ErrLimit, ctx.Err())
		}
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("tar: %w", err)
		}
		switch h.Typeflag {
		case tar.TypeReg, tar.TypeRegA:
			if err := writeEntry(dst, h.Name, tr, h.Size, lim, st); err != nil {
				return err
			}
		case tar.TypeDir:
		default: // symlink, hardlink, char/block, fifo
			st.Skipped++
		}
	}
}

// loneCompressed handles a .gz/.bz2 that wraps a single file rather than a tar.
func (e *Extractor) loneCompressed(src, dst string, lim Limits, st *Stats, wrap func(io.Reader) (io.Reader, error)) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	r, err := wrap(f)
	if err != nil {
		return err
	}
	name := strings.TrimSuffix(strings.TrimSuffix(filepath.Base(src), ".gz"), ".bz2")
	if name == filepath.Base(src) {
		name += ".out"
	}
	return writeEntry(dst, name, r, 0, lim, st)
}

// tool runs an external extractor under the timeout and applies the limits
// after the fact (libarchive has no hooks). On a violation the output is
// removed so nothing oversized survives.
func (e *Extractor) tool(ctx context.Context, src string, format Format, dst string, lim Limits, st *Stats) error {
	bin := e.Tools[format]
	if bin == "" {
		return fmt.Errorf("%s packages need an external extractor (bsdtar); none allowed in this sandbox mode", format)
	}
	if bin != "bsdtar" {
		return fmt.Errorf("unknown extractor %q", bin)
	}
	path, err := exec.LookPath(bin)
	if err != nil {
		return fmt.Errorf("%s not found: %w", bin, err)
	}
	cmd := exec.CommandContext(ctx, path, "-xf", src, "-C", dst,
		"--no-same-owner", "--no-same-permissions", "--no-xattrs", "--no-acls", "--no-fflags")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Dir = dst
	out, err := cmd.CombinedOutput()
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("%w: %s timed out", ErrLimit, bin)
		}
		return fmt.Errorf("%s: %v: %s", bin, err, strings.TrimSpace(string(out)))
	}
	return e.auditTree(dst, lim, st)
}

// auditTree enforces the limits on a tree an external tool produced, removes
// anything that is not a regular file or directory, and strips permissions
// to 0600/0700.
func (e *Extractor) auditTree(root string, lim Limits, st *Stats) error {
	var fail error
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			return nil
		}
		if d.IsDir() {
			return os.Chmod(p, 0o700)
		}
		if !d.Type().IsRegular() {
			st.Skipped++
			return os.Remove(p)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		st.Files++
		st.Bytes += info.Size()
		if info.Size() > lim.MaxFileBytes {
			fail = fmt.Errorf("%w: %s is %d bytes", ErrLimit, d.Name(), info.Size())
			return fs.SkipAll
		}
		if st.Files > lim.MaxFiles || st.Bytes > lim.MaxBytes {
			fail = fmt.Errorf("%w: tool output exceeds limits", ErrLimit)
			return fs.SkipAll
		}
		return os.Chmod(p, 0o600)
	})
	if err != nil {
		return err
	}
	if fail != nil {
		_ = os.RemoveAll(root)
		_ = os.Mkdir(root, 0o700)
		return fail
	}
	return nil
}
