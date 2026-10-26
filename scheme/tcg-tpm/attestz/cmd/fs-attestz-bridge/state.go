// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/attestz"
	"github.com/veraison/services/scheme/tcg-tpm/attestz/certutil"
)

// State is the bridge's per-switch record of an enrollment: the vendor certs
// it saw and the owner certs it issued. The oIAK's public key is the Veraison
// trust anchor, and is what every later quote is checked against before it is
// relayed -- so a switch whose IAK changed (RMA'd supervisor, factory reset)
// is caught here as "re-enroll", not as a mysterious verifier rejection.
//
// Layout: <state-dir>/<node_id>/{iak.crt,idevid.crt,oiak.crt,oidevid.crt,enroll.json}
type State struct {
	dir string
}

// EnrollRecord is enroll.json.
type EnrollRecord struct {
	NodeID     string    `json:"node_id"`
	Serial     string    `json:"serial"`
	Class      string    `json:"class"`
	EnrolledAt time.Time `json:"enrolled_at"`
	OIAKExpiry time.Time `json:"oiak_expiry"`
	Vendor     string    `json:"vendor_id,omitempty"` // chassis manufacturer / part as reported
	Provision  bool      `json:"anchor_provisioned"`
}

func newState(dir string) (*State, error) {
	if dir == "" {
		return nil, errors.New("--state-dir is required")
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("state dir: %w", err)
	}
	return &State{dir: dir}, nil
}

func (s *State) nodeDir(nodeID string) string { return filepath.Join(s.dir, nodeID) }

// Save writes an enrollment result.
func (s *State) Save(nodeID, class string, r *attestz.EnrollResult, provisioned bool) error {
	d := s.nodeDir(nodeID)
	if err := os.MkdirAll(d, 0o750); err != nil {
		return err
	}
	files := map[string]*x509.Certificate{
		"iak.crt": r.IAKCert, "idevid.crt": r.IDevIDCert,
		"oiak.crt": r.OIAKCert, "oidevid.crt": r.OIDevIDCert,
	}
	for name, c := range files {
		if c == nil {
			continue
		}
		if err := os.WriteFile(filepath.Join(d, name), []byte(certutil.CertPEM(c)), 0o640); err != nil {
			return fmt.Errorf("writing %s: %w", name, err)
		}
	}
	rec := EnrollRecord{
		NodeID: nodeID, Serial: r.Serial, Class: class,
		EnrolledAt: time.Now().UTC(), OIAKExpiry: r.OIAKCert.NotAfter, Provision: provisioned,
	}
	if r.VendorID != nil {
		rec.Vendor = r.VendorID.GetChassisManufacturer() + " " + r.VendorID.GetChassisPartNumber()
	}
	b, _ := json.MarshalIndent(rec, "", "  ")
	return os.WriteFile(filepath.Join(d, "enroll.json"), b, 0o640)
}

// Load returns the oIAK cert and its (ECDSA) key for a node, plus the record.
func (s *State) Load(nodeID string) (*x509.Certificate, *ecdsa.PublicKey, *EnrollRecord, error) {
	d := s.nodeDir(nodeID)
	oiak, err := certutil.LoadCert(filepath.Join(d, "oiak.crt"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil, fmt.Errorf("%s is not enrolled (no %s); run `enroll` first", nodeID, filepath.Join(d, "oiak.crt"))
		}
		return nil, nil, nil, err
	}
	pub, err := certutil.ECDSAPublicKey(oiak)
	if err != nil {
		return nil, nil, nil, err
	}
	var rec EnrollRecord
	if b, err := os.ReadFile(filepath.Join(d, "enroll.json")); err == nil {
		_ = json.Unmarshal(b, &rec)
	}
	return oiak, pub, &rec, nil
}
