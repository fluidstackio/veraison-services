// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package source holds the entry points -- a firmware package, CoRIM files,
// the NVIDIA RIM service -- and the one pipeline every candidate CoRIM goes
// through afterwards: verify, canonicalise, sign (or not), submit (or stage).
package source

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/veraison/services/ingest"
	"github.com/veraison/services/ingest/normalize"
	"github.com/veraison/services/ingest/submit"
	"github.com/veraison/services/ingest/verify"
)

// Pipeline is what happens to every candidate, whatever produced it.
type Pipeline struct {
	Policy  *verify.Policy
	Profile string
	// Signer re-signs under the deployment CA; nil emits unsigned #6.501,
	// which only a lab VTS without require-signed-corim accepts.
	Signer *normalize.Signer
	// Submit posts to provisioning; StageDir writes files for an offline
	// signing step instead (or as well). Neither set is a dry run.
	Submit   *submit.Client
	StageDir string
}

// Process runs the candidates through the pipeline and appends to the report.
func (p *Pipeline) Process(ctx context.Context, cands []ingest.Candidate, rep *ingest.Report) {
	rep.Candidates += len(cands)
	for _, c := range cands {
		rep.Corims = append(rep.Corims, p.one(ctx, c))
	}
	rep.Tally()
}

func (p *Pipeline) one(ctx context.Context, c ingest.Candidate) ingest.CorimResult {
	r := ingest.CorimResult{Path: c.Path, Form: c.Form, SHA256: c.SHA256}
	fail := func(action string, err error) ingest.CorimResult {
		r.Action, r.Error = action, err.Error()
		return r
	}

	vr, err := p.Policy.Verify(c)
	if err != nil {
		r.Signature = ingest.SignatureInfo{Verified: false, Detail: err.Error()}
		return fail("refused", err)
	}
	r.Signature = vr.Signature

	uc, n, err := normalize.Canonical(vr.Payload, p.Profile)
	if err != nil {
		return fail("error", fmt.Errorf("canonicalise: %w", err))
	}
	r.ID, r.Comids = normalize.IDString(uc), n
	if uc.Profile != nil {
		r.Profile = uc.Profile.String()
	}

	var out []byte
	signed := p.Signer != nil
	if signed {
		out, err = p.Signer.Sign(uc)
	} else {
		out, err = normalize.Unsigned(uc)
	}
	if err != nil {
		return fail("error", fmt.Errorf("encode: %w", err))
	}
	sum := sha256.Sum256(out)
	r.Output = hex.EncodeToString(sum[:])

	if p.StageDir != "" {
		ext := ".cbor"
		if signed {
			ext = ".cose"
		}
		name := sanitize(filepath.Base(c.Path)) + "." + r.Output[:12] + ext
		path := filepath.Join(p.StageDir, name)
		if err := os.WriteFile(path, out, 0o600); err != nil {
			return fail("error", err)
		}
		r.OutputPath = path
		r.Action = "staged"
	}
	if p.Submit != nil {
		if r.Profile == "" {
			return fail("error", errors.New("cannot submit without a profile: the CoRIM has none and --profile was not given"))
		}
		if err := p.Submit.Submit(ctx, out, signed, r.Profile); err != nil {
			return fail("error", err)
		}
		r.Action = "submitted"
	}
	if r.Action == "" {
		r.Action = "dry-run"
	}
	return r
}

func sanitize(s string) string {
	s = strings.TrimSuffix(s, filepath.Ext(s))
	var b strings.Builder
	for _, ch := range s {
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_' || ch == '.' {
			b.WriteRune(ch)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "corim"
	}
	return b.String()
}
