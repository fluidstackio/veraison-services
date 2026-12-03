// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package device

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// Certs is the device's certificate set. IAK and IDevID are vendor-issued at
// manufacture; oIAK and oIDevID are owner-issued at enrollment and empty before.
type Certs struct {
	IAKCertPEM, IDevIDCertPEM, OIAKCertPEM, OIDevIDCertPEM string
}

// Store persists the certificate set. On a real switch the owner certs land in
// non-volatile storage; here it is memory or a directory.
type Store interface {
	Load() (Certs, error)
	SaveOwner(oiakPEM, oidevidPEM string) error
}

// MemStore keeps the certs in memory (tests, SOFT sim).
type MemStore struct {
	mu sync.RWMutex
	c  Certs
}

// NewMemStore seeds a MemStore.
func NewMemStore(c Certs) *MemStore { return &MemStore{c: c} }

// Load implements Store.
func (m *MemStore) Load() (Certs, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.c, nil
}

// SaveOwner implements Store.
func (m *MemStore) SaveOwner(oiakPEM, oidevidPEM string) error {
	if oiakPEM == "" {
		return errors.New("store: oIAK cert is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.c.OIAKCertPEM = oiakPEM
	if oidevidPEM != "" {
		m.c.OIDevIDCertPEM = oidevidPEM
	}
	return nil
}

// File names inside a FileStore directory.
const (
	FileIAKCert     = "iak.crt"
	FileIDevIDCert  = "idevid.crt"
	FileIDevIDKey   = "idevid.key"
	FileOIAKCert    = "oiak.crt"
	FileOIDevIDCert = "oidevid.crt"
	FileIdentity    = "identity.json"
	FileSoftSeed    = "soft-seed.hex"
)

// FileStore keeps the certs as PEM files in one directory. Load tolerates
// missing owner certs (not yet enrolled) but not missing vendor certs.
type FileStore struct {
	dir string
	mu  sync.Mutex
}

// NewFileStore wraps dir; it is created on first SaveOwner if absent.
func NewFileStore(dir string) *FileStore { return &FileStore{dir: dir} }

// Dir is the backing directory.
func (f *FileStore) Dir() string { return f.dir }

// Load implements Store.
func (f *FileStore) Load() (Certs, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var c Certs
	var err error
	if c.IAKCertPEM, err = f.read(FileIAKCert, true); err != nil {
		return c, err
	}
	if c.IDevIDCertPEM, err = f.read(FileIDevIDCert, true); err != nil {
		return c, err
	}
	if c.OIAKCertPEM, err = f.read(FileOIAKCert, false); err != nil {
		return c, err
	}
	if c.OIDevIDCertPEM, err = f.read(FileOIDevIDCert, false); err != nil {
		return c, err
	}
	return c, nil
}

// SaveOwner implements Store. Writes are atomic per file (tmp + rename).
func (f *FileStore) SaveOwner(oiakPEM, oidevidPEM string) error {
	if oiakPEM == "" {
		return errors.New("store: oIAK cert is required")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := os.MkdirAll(f.dir, 0o750); err != nil {
		return err
	}
	if err := f.write(FileOIAKCert, oiakPEM); err != nil {
		return err
	}
	if oidevidPEM != "" {
		if err := f.write(FileOIDevIDCert, oidevidPEM); err != nil {
			return err
		}
	}
	return nil
}

func (f *FileStore) read(name string, required bool) (string, error) {
	data, err := os.ReadFile(filepath.Join(f.dir, name))
	if err != nil {
		if os.IsNotExist(err) && !required {
			return "", nil
		}
		return "", fmt.Errorf("store: %s: %w", name, err)
	}
	return string(data), nil
}

func (f *FileStore) write(name, content string) error {
	path := filepath.Join(f.dir, name)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o640); err != nil {
		return fmt.Errorf("store: writing %s: %w", name, err)
	}
	return os.Rename(tmp, path)
}
