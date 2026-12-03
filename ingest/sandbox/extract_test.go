// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func mkZip(t *testing.T, entries map[string][]byte) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(data)
	}
	_ = zw.Close()
	p := filepath.Join(t.TempDir(), "pkg.zip")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func mkTarGz(t *testing.T, entries map[string][]byte, extra ...tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, data := range entries {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(data)
	}
	for i := range extra {
		_ = tw.WriteHeader(&extra[i])
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func extractTo(t *testing.T, ex *Extractor, src string) (string, Stats, error) {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "out")
	if err := os.Mkdir(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := ex.Extract(context.Background(), src, dst)
	return dst, st, err
}

func TestZipSlipIsSkipped(t *testing.T) {
	p := mkZip(t, map[string][]byte{"../../escape.txt": []byte("x"), "ok/corim.cbor": []byte("y"), "/abs.txt": []byte("z")})
	dst, st, err := extractTo(t, &Extractor{}, p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Files != 1 || st.Skipped != 2 {
		t.Fatalf("files=%d skipped=%d", st.Files, st.Skipped)
	}
	if _, err := os.Stat(filepath.Join(dst, "..", "..", "escape.txt")); err == nil {
		t.Fatal("zip-slip entry was written outside the sandbox")
	}
}

func TestSymlinksAndDevicesAreNotCreated(t *testing.T) {
	data := mkTarGz(t, map[string][]byte{"a.txt": []byte("a")},
		tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
		tar.Header{Name: "dev", Typeflag: tar.TypeChar},
	)
	p := filepath.Join(t.TempDir(), "pkg.tgz")
	_ = os.WriteFile(p, data, 0o600)
	dst, st, err := extractTo(t, &Extractor{}, p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Skipped != 2 || st.Files != 1 {
		t.Fatalf("files=%d skipped=%d", st.Files, st.Skipped)
	}
	if _, err := os.Lstat(filepath.Join(dst, "link")); err == nil {
		t.Fatal("symlink was created")
	}
}

func TestLimitsAreEnforced(t *testing.T) {
	big := bytes.Repeat([]byte("A"), 2000)
	p := mkZip(t, map[string][]byte{"a": big, "b": big, "c": big})
	_, _, err := extractTo(t, &Extractor{Limits: Limits{MaxBytes: 5000}}, p)
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("total cap: got %v", err)
	}
	_, _, err = extractTo(t, &Extractor{Limits: Limits{MaxFiles: 2}}, p)
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("file cap: got %v", err)
	}
	_, _, err = extractTo(t, &Extractor{Limits: Limits{MaxFileBytes: 100}}, p)
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("per-file cap: got %v", err)
	}
}

func TestLyingZipHeaderIsCaught(t *testing.T) {
	// A zip whose central directory claims 10 bytes but inflates to more:
	// build a real zip then patch the declared size is fiddly, so emulate via
	// a tar header that under-declares (tar reads exactly Size, so the file
	// is just truncated) -- the guard that matters is io.LimitReader on the
	// per-file cap, exercised by TestLimitsAreEnforced. Here: a gzip bomb-ish
	// lone file that expands past the cap.
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = gz.Write(bytes.Repeat([]byte{0}, 1<<20))
	_ = gz.Close()
	p := filepath.Join(t.TempDir(), "blob.gz")
	_ = os.WriteFile(p, buf.Bytes(), 0o600)
	_, _, err := extractTo(t, &Extractor{Limits: Limits{MaxFileBytes: 4096}}, p)
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("gzip expansion past cap: got %v", err)
	}
}

func TestNestedArchivesUpToDepth(t *testing.T) {
	inner := mkTarGz(t, map[string][]byte{"deep/rim.cbor": []byte("corim")})
	mid := mkTarGz(t, map[string][]byte{"inner.tgz": inner})
	p := mkZip(t, map[string][]byte{"mid.tgz": mid, "readme.txt": []byte("hi")})
	dst, st, err := extractTo(t, &Extractor{Limits: Limits{MaxDepth: 2}}, p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Archives != 2 {
		t.Fatalf("nested archives: %d", st.Archives)
	}
	if _, err := os.Stat(filepath.Join(dst, "mid.tgz.d", "inner.tgz.d", "deep", "rim.cbor")); err != nil {
		t.Fatalf("nested file missing: %v", err)
	}
	// Depth 0: nothing nested is opened.
	dst, st, err = extractTo(t, &Extractor{Limits: Limits{MaxDepth: 0}}, p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Archives != 0 {
		t.Fatalf("depth 0 opened %d archives", st.Archives)
	}
	if _, err := os.Stat(filepath.Join(dst, "mid.tgz.d")); err == nil {
		t.Fatal("depth 0 still unpacked a nested archive")
	}
}

func TestPEWithoutToolIsRefused(t *testing.T) {
	p := filepath.Join(t.TempDir(), "dup.exe")
	_ = os.WriteFile(p, append([]byte("MZ"), make([]byte, 600)...), 0o600)
	_, _, err := extractTo(t, &Extractor{}, p)
	if err == nil || errors.Is(err, ErrLimit) {
		t.Fatalf("PE without bsdtar should be refused cleanly, got %v", err)
	}
}

func TestDetect(t *testing.T) {
	cases := map[Format][]byte{
		FormatZip: []byte("PK\x03\x04"), FormatGzip: {0x1f, 0x8b}, FormatBzip2: []byte("BZh9"), FormatPE: []byte("MZ\x90"),
	}
	for want, head := range cases {
		if got := Detect(head); got != want {
			t.Errorf("%q: got %q want %q", head, got, want)
		}
	}
	tarHead := make([]byte, 262)
	copy(tarHead[257:], "ustar")
	if Detect(tarHead) != FormatTar {
		t.Error("tar magic not detected")
	}
	if Detect([]byte("hello")) != FormatUnknown {
		t.Error("plain text detected as a format")
	}
}
