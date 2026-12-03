// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package enrolllog is the per-enrollment audit transcript, shared by the
// device-side attestor and the collector. Each side records every step of one
// enrollment and its result in order, then -- when enrollment completes -- hashes
// the transcript and signs the hash:
//
//   - the device signs its transcript with the per-device key it just enrolled,
//     and carries the issued client cert so the collector can verify it;
//   - the collector signs its transcript with the enrollment CA key.
//
// The signature is over a sha-256 commitment to the exact transcript bytes carried
// in the sealed object, so a verifier needs nothing but the public key: it rehashes
// the embedded bytes and checks the signature. A tampered step fails closed.
//
// It is a leaf: only the standard library, so the attestor keeps its small
// dependency surface. The transport of a sealed log (upload to the collector, or
// anywhere else) is the caller's concern; this package only builds, signs and
// verifies it.
package enrolllog

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// Roles and step results, kept as constants so both sides agree.
const (
	RoleClient = "client"
	RoleServer = "server"

	ResultOK   = "ok"
	ResultFail = "error"

	OutcomeEnrolled = "enrolled"
	OutcomeFailed   = "failed"
)

// Step is one recorded action and its outcome.
type Step struct {
	Seq    int       `json:"seq"`
	Time   time.Time `json:"ts"`
	Step   string    `json:"step"`
	Result string    `json:"result"`           // ResultOK | ResultFail
	Detail string    `json:"detail,omitempty"` // outcome word, or the error text
}

// Transcript is the ordered record of one enrollment session, from one side.
type Transcript struct {
	Role     string    `json:"role"`              // RoleClient | RoleServer
	Agent    string    `json:"agent"`             // producer version string
	NodeID   string    `json:"node_id,omitempty"` // device identity, once known
	Platform string    `json:"platform,omitempty"`
	Session  string    `json:"session,omitempty"` // enroll_id correlating the two sides
	Started  time.Time `json:"started"`
	Ended    time.Time `json:"ended"`
	Outcome  string    `json:"outcome"` // OutcomeEnrolled | OutcomeFailed
	Steps    []Step    `json:"steps"`
}

// Log accumulates an enrollment transcript. It is safe for concurrent use, though
// one enrollment is sequential on each side.
type Log struct {
	mu  sync.Mutex
	t   Transcript
	now func() time.Time
}

// New starts a transcript for role ("client"/"server") produced by agent.
func New(role, agent string) *Log {
	now := time.Now
	return &Log{t: Transcript{Role: role, Agent: agent, Started: now().UTC()}, now: now}
}

// Identify fills the device identity as it becomes known; empty arguments are left
// unchanged, so it can be called more than once as more is learned.
func (l *Log) Identify(nodeID, platform, session string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if nodeID != "" {
		l.t.NodeID = nodeID
	}
	if platform != "" {
		l.t.Platform = platform
	}
	if session != "" {
		l.t.Session = session
	}
}

// OK records a successful step.
func (l *Log) OK(step, detail string) { l.add(step, ResultOK, detail) }

// Fail records a failed step and returns err unchanged, so a caller can write
//
//	return l.Fail("enroll/ek", err)
func (l *Log) Fail(step string, err error) error {
	if err != nil {
		l.add(step, ResultFail, err.Error())
	} else {
		l.add(step, ResultFail, "")
	}
	return err
}

func (l *Log) add(step, result, detail string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.t.Steps = append(l.t.Steps, Step{
		Seq:    len(l.t.Steps) + 1,
		Time:   l.now().UTC(),
		Step:   step,
		Result: result,
		Detail: detail,
	})
}

// Finalize stamps the end time and outcome and returns a copy of the transcript.
func (l *Log) Finalize(outcome string) Transcript {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.t.Ended = l.now().UTC()
	l.t.Outcome = outcome
	cp := l.t
	cp.Steps = append([]Step(nil), l.t.Steps...)
	return cp
}

// Sealed is a signed, hash-committed transcript. The commitment is sha-256 over the
// transcript's canonical marshalling (what json.Marshal of the Transcript struct
// produces), so the embedded, human-readable transcript can be re-indented on disk
// without breaking verification: a verifier recanonicalises it before hashing.
type Sealed struct {
	Transcript json.RawMessage `json:"transcript"`            // the transcript (readable)
	HashAlg    string          `json:"hash_alg"`              // "sha-256"
	Hash       string          `json:"hash"`                  // hex sha-256 of the canonical transcript
	SigAlg     string          `json:"sig_alg"`               // signing algorithm (see sigAlg)
	Signature  string          `json:"signature"`             // base64 signature over the hash
	Signer     string          `json:"signer,omitempty"`      // human label, e.g. "enrollment-ca"
	SignerCert string          `json:"signer_cert,omitempty"` // PEM of the signer's cert, if any
}

// Seal commits to the transcript with sha-256 over its canonical marshalling and
// signs the hash with signer. signerCertPEM (optional) lets a verifier recover the
// public key; label is recorded for humans.
func Seal(t Transcript, signer crypto.Signer, signerCertPEM []byte, label string) (*Sealed, error) {
	raw, err := json.Marshal(t)
	if err != nil {
		return nil, fmt.Errorf("marshalling transcript: %w", err)
	}
	// Commit to the form Verify recomputes: a first marshal writes invalid UTF-8
	// as an escape that a decode and re-marshal does not reproduce.
	if raw, err = canonicalTranscript(raw); err != nil {
		return nil, err
	}
	digest := sha256.Sum256(raw)

	alg, err := sigAlg(signer.Public())
	if err != nil {
		return nil, err
	}
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("signing transcript: %w", err)
	}
	return &Sealed{
		Transcript: raw,
		HashAlg:    "sha-256",
		Hash:       hex.EncodeToString(digest[:]),
		SigAlg:     alg,
		Signature:  base64.StdEncoding.EncodeToString(sig),
		Signer:     label,
		SignerCert: string(signerCertPEM),
	}, nil
}

// canonicalTranscript recanonicalises the embedded transcript: decode it to the
// struct and remarshal, so any whitespace a tool added on disk is normalised away.
func canonicalTranscript(raw json.RawMessage) ([]byte, error) {
	var t Transcript
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, fmt.Errorf("decoding transcript: %w", err)
	}
	return json.Marshal(t)
}

// Verify recanonicalises the embedded transcript, checks its hash matches the
// committed hash, and verifies the signature against pub.
func Verify(s *Sealed, pub crypto.PublicKey) error {
	canon, err := canonicalTranscript(s.Transcript)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(canon)
	if got := hex.EncodeToString(digest[:]); got != s.Hash {
		return fmt.Errorf("transcript hash %s does not match committed %s (tampered)", got, s.Hash)
	}
	sig, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil {
		return fmt.Errorf("decoding signature: %w", err)
	}
	switch pk := pub.(type) {
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(pk, digest[:], sig) {
			return fmt.Errorf("ECDSA signature does not verify")
		}
	case *rsa.PublicKey:
		if err := rsa.VerifyPKCS1v15(pk, crypto.SHA256, digest[:], sig); err != nil {
			return fmt.Errorf("RSA signature does not verify: %w", err)
		}
	default:
		return fmt.Errorf("unsupported signer public key type %T", pub)
	}
	return nil
}

// Decode parses the embedded transcript bytes.
func (s *Sealed) Decode() (Transcript, error) {
	var t Transcript
	err := json.Unmarshal(s.Transcript, &t)
	return t, err
}

// sigAlg names the signature algorithm for a signer's public key.
func sigAlg(pub crypto.PublicKey) (string, error) {
	switch pub.(type) {
	case *ecdsa.PublicKey:
		return "ecdsa-sha256", nil
	case *rsa.PublicKey:
		return "rsa-pkcs1-sha256", nil
	default:
		return "", fmt.Errorf("unsupported signer public key type %T", pub)
	}
}

// WriteSealed writes a sealed transcript as indented JSON (0o640).
func WriteSealed(path string, s *Sealed) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o640)
}

// WriteUnsigned writes a transcript as indented JSON with no signature, for the
// audit trail of an enrollment that failed before it could be sealed (0o640).
func WriteUnsigned(path string, t Transcript) error {
	b, err := json.MarshalIndent(struct {
		Transcript
		Sealed bool `json:"sealed"`
	}{t, false}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o640)
}
