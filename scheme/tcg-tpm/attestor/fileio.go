// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// stageFile writes r to a new temp file beside path with mode perm and syncs it.
// The temp file is created 0600, so a key is never readable by others even
// before the chmod. The caller renames it into place or removes it.
func stageFile(path string, r io.Reader, perm os.FileMode) (tmp string, n int64, err error) {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return "", 0, err
	}
	tmp = f.Name()
	n, err = io.Copy(f, r)
	if err == nil {
		err = f.Chmod(perm)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return "", 0, err
	}
	return tmp, n, nil
}

// commit renames tmp over path and syncs the directory, so after a crash path
// holds either the old content or the new, never a partial file.
func commit(tmp, path string) error {
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// writeFileAtomic replaces path with data in one rename.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, _, err := stageFile(path, bytes.NewReader(data), perm)
	if err != nil {
		return err
	}
	return commit(tmp, path)
}

// writeCredential replaces a key/cert pair. Both are staged before either is
// renamed, so a failed write leaves the old pair intact and the window in which
// the two disagree is two renames long.
func writeCredential(keyPath string, keyPEM []byte, certPath string, certPEM []byte) error {
	keyTmp, _, err := stageFile(keyPath, bytes.NewReader(keyPEM), 0o600)
	if err != nil {
		return fmt.Errorf("writing key: %w", err)
	}
	certTmp, _, err := stageFile(certPath, bytes.NewReader(certPEM), 0o644)
	if err != nil {
		_ = os.Remove(keyTmp)
		return fmt.Errorf("writing cert: %w", err)
	}
	if err := commit(keyTmp, keyPath); err != nil {
		_ = os.Remove(certTmp)
		return fmt.Errorf("installing key: %w", err)
	}
	if err := commit(certTmp, certPath); err != nil {
		return fmt.Errorf("installing cert (key %s already replaced): %w", keyPath, err)
	}
	return nil
}
