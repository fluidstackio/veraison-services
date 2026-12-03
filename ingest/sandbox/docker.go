// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// Docker runs the extraction inside a locked-down container. The container
// image carries fs-rim-ingest and bsdtar; the package is mounted read-only,
// the output directory read-write, and the container gets:
//
//   - no network                        (--network none)
//   - no capabilities, no privilege gain (--cap-drop ALL, no-new-privileges)
//   - a read-only root with a tmpfs /tmp (--read-only, --tmpfs)
//   - a memory and pid ceiling          (--memory, --pids-limit)
//   - an unprivileged uid               (--user)
//
// so a package crafted against libarchive or the Go extractors can at worst
// crash its own container.
type Docker struct {
	Image     string
	Binary    string // docker or podman; default "docker"
	MemoryMB  int    // default 2048
	PidsLimit int    // default 128
	UID       int    // default 65534 (nobody)
	Limits    Limits
}

// Extract mounts src and dst and runs `fs-rim-ingest extract` inside the
// container with the same limits the in-process extractor honours. Stats
// come back on stdout as "files=N bytes=N skipped=N archives=N format=F".
func (d *Docker) Extract(ctx context.Context, src, dst string) (Stats, error) {
	var st Stats
	bin := d.Binary
	if bin == "" {
		bin = "docker"
	}
	if d.Image == "" {
		return st, fmt.Errorf("docker sandbox: no image configured")
	}
	absSrc, err := filepath.Abs(src)
	if err != nil {
		return st, err
	}
	absDst, err := filepath.Abs(dst)
	if err != nil {
		return st, err
	}
	if err := os.MkdirAll(absDst, 0o700); err != nil {
		return st, err
	}
	// The output directory must be writable by the container's uid; it is
	// private to this run and removed afterwards.
	if err := os.Chmod(absDst, 0o777); err != nil { //nolint:gosec
		return st, err
	}
	mem := d.MemoryMB
	if mem <= 0 {
		mem = 2048
	}
	pids := d.PidsLimit
	if pids <= 0 {
		pids = 128
	}
	uid := d.UID
	if uid <= 0 {
		uid = 65534
	}
	lim := d.Limits.withDefaults()
	args := []string{
		"run", "--rm",
		"--network", "none",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--read-only",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=256m",
		"--memory", strconv.Itoa(mem) + "m",
		"--pids-limit", strconv.Itoa(pids),
		"--user", strconv.Itoa(uid),
		"-v", absSrc + ":/in/package:ro",
		"-v", absDst + ":/out",
		d.Image,
		"extract",
		"--in", "/in/package",
		"--out", "/out",
		"--max-files", strconv.Itoa(lim.MaxFiles),
		"--max-bytes", strconv.FormatInt(lim.MaxBytes, 10),
		"--max-file-bytes", strconv.FormatInt(lim.MaxFileBytes, 10),
		"--max-depth", strconv.Itoa(lim.MaxDepth),
		"--timeout", lim.Timeout.String(),
	}
	cctx, cancel := context.WithTimeout(ctx, lim.Timeout+30e9)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return st, fmt.Errorf("docker sandbox: %v: %s", err, strings.TrimSpace(string(out)))
	}
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.HasPrefix(line, "files=") {
			continue
		}
		for _, kv := range strings.Fields(line) {
			k, v, _ := strings.Cut(kv, "=")
			switch k {
			case "files":
				st.Files, _ = strconv.Atoi(v)
			case "bytes":
				st.Bytes, _ = strconv.ParseInt(v, 10, 64)
			case "skipped":
				st.Skipped, _ = strconv.Atoi(v)
			case "archives":
				st.Archives, _ = strconv.Atoi(v)
			case "format":
				st.Format = v
			}
		}
	}
	// Re-own the output so the caller can read and remove it regardless of
	// what uid the container used; permissions are tightened again here.
	_ = filepath.WalkDir(absDst, func(p string, de os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if de.IsDir() {
			_ = os.Chmod(p, 0o700)
		} else {
			_ = os.Chmod(p, 0o600)
		}
		return nil
	})
	return st, nil
}
