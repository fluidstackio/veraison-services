// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"
)

// packageRecord is one issuance token minted into a device-mode package. The
// token itself is never stored: only its sha256, like the dashboard's ingest
// tokens, so a copy of packages.json cannot be used to obtain certificates.
type packageRecord struct {
	NodeID         string     `json:"node_id"`
	Serial         string     `json:"serial"`
	Mode           string     `json:"mode"`
	Arch           string     `json:"arch"`
	ServerName     string     `json:"server_name,omitempty"`
	IssuedAt       time.Time  `json:"issued_at"`
	IssuedBy       string     `json:"issued_by"` // local user, or dashboard request id
	ExpiresAt      time.Time  `json:"expires_at"`
	Status         string     `json:"status"`
	ConsumedAt     *time.Time `json:"consumed_at,omitempty"`
	ConsumedSerial string     `json:"consumed_serial,omitempty"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
}

const (
	pkgIssued     = "issued"
	pkgConsumed   = "consumed"
	pkgRevoked    = "revoked"
	pkgSuperseded = "superseded"
)

// packageStore is packages.json: token sha256 -> record.
type packageStore struct {
	path string
	mu   sync.Mutex
	recs map[string]*packageRecord
	// What was last read from or written to path, so another process's writes
	// (worklist mints, serve consumes: they are separate binaries sharing one
	// file) are picked up before every operation.
	loadedMod  time.Time
	loadedSize int64
}

func newPackageStore(path string) (*packageStore, error) {
	s := &packageStore{path: path, recs: map[string]*packageRecord{}}
	if path == "" {
		return s, nil
	}
	if err := s.reloadLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

// reloadLocked re-reads the file when its mtime or size differs from the last
// load. Called with the lock held, at the start of every operation: the
// worklist and the issuance server are different processes, and a token minted
// by one must be redeemable at the other without a restart.
func (s *packageStore) reloadLocked() error {
	if s.path == "" {
		return nil
	}
	st, err := os.Stat(s.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("package store: %w", err)
	}
	if st.ModTime().Equal(s.loadedMod) && st.Size() == s.loadedSize && s.recs != nil && len(s.recs) > 0 {
		return nil
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return fmt.Errorf("reading package store: %w", err)
	}
	var on struct {
		Tokens map[string]*packageRecord `json:"tokens"`
	}
	if err := json.Unmarshal(data, &on); err != nil {
		return fmt.Errorf("parsing %s: %w", s.path, err)
	}
	s.recs = map[string]*packageRecord{}
	if on.Tokens != nil {
		s.recs = on.Tokens
	}
	s.loadedMod, s.loadedSize = st.ModTime(), st.Size()
	return nil
}

func (s *packageStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(struct {
		Tokens map[string]*packageRecord `json:"tokens"`
	}{s.recs}, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	if st, err := os.Stat(s.path); err == nil {
		s.loadedMod, s.loadedSize = st.ModTime(), st.Size()
	}
	return nil
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// mint creates a fresh token for a node and records it, superseding any
// older unconsumed token for the same node. Returns the plaintext token
// (goes into the package, nowhere else) and its record.
func (s *packageStore) mint(nodeID, serial, mode, arch, serverName, issuedBy string, validity time.Duration) (string, *packageRecord, error) {
	if validity <= 0 || validity > maxIssueValidity {
		return "", nil, fmt.Errorf("issuance validity must be within (0, %s]", maxIssueValidity)
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	now := time.Now().UTC()
	rec := &packageRecord{
		NodeID: nodeID, Serial: serial, Mode: mode, Arch: arch, ServerName: serverName,
		IssuedAt: now, IssuedBy: issuedBy, ExpiresAt: now.Add(validity), Status: pkgIssued,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadLocked(); err != nil {
		return "", nil, err
	}
	for _, r := range s.recs {
		if r.NodeID == nodeID && r.Status == pkgIssued {
			r.Status = pkgSuperseded
		}
	}
	s.recs[tokenHash(token)] = rec
	if err := s.saveLocked(); err != nil {
		return "", nil, err
	}
	return token, rec, nil
}

// issueError carries the HTTP status the issuance handler should answer with.
type issueError struct {
	status int
	msg    string
}

func (e *issueError) Error() string { return e.msg }

// consume validates a presented token against the serial the device claims
// and marks it used. Every failure is specific, because the operator on the
// switch sees it.
func (s *packageStore) consume(token, serial string, now time.Time) (*packageRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadLocked(); err != nil {
		return nil, err
	}
	rec, ok := s.recs[tokenHash(token)]
	if !ok {
		return nil, &issueError{404, "unknown issuance token"}
	}
	switch rec.Status {
	case pkgIssued:
	case pkgConsumed:
		return nil, &issueError{409, "issuance token already used"}
	default:
		return nil, &issueError{409, "issuance token is " + rec.Status}
	}
	if now.After(rec.ExpiresAt) {
		return nil, &issueError{410, "issuance token expired " + rec.ExpiresAt.Format(time.RFC3339)}
	}
	if rec.Serial != serial {
		return nil, &issueError{403, fmt.Sprintf("token was issued for serial %q, device claims %q", rec.Serial, serial)}
	}
	t := now.UTC()
	rec.Status = pkgConsumed
	rec.ConsumedAt = &t
	rec.ConsumedSerial = serial
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	cp := *rec
	return &cp, nil
}

func (s *packageStore) revoke(nodeID string, now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadLocked(); err != nil {
		return 0, err
	}
	n := 0
	t := now.UTC()
	for _, r := range s.recs {
		if r.NodeID == nodeID && r.Status == pkgIssued {
			r.Status = pkgRevoked
			r.RevokedAt = &t
			n++
		}
	}
	if n == 0 {
		return 0, errors.New("no issued token for " + nodeID)
	}
	return n, s.saveLocked()
}

func (s *packageStore) list() []packageRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadLocked()
	out := make([]packageRecord, 0, len(s.recs))
	for _, r := range s.recs {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IssuedAt.After(out[j].IssuedAt) })
	return out
}

const maxIssueValidity = 7 * 24 * time.Hour
