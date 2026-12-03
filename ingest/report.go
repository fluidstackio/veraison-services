// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"encoding/json"
	"os"
	"time"
)

// Candidate is a file that looks like a CoRIM, before any verification.
type Candidate struct {
	// Path is where it was found, relative to the package root (or the file
	// path / RIM id for the other entry points).
	Path string `json:"path"`
	// Form is how it is encoded: "cose" (COSE_Sign1, possibly under the older
	// 500/502 tags), "tagged" (#6.501 unsigned CoRIM) or "bare" (an untagged
	// corim-map, which is how NVIDIA's RIM service CoRIMs carry their payload).
	Form   string `json:"form"`
	SHA256 string `json:"sha256"`
	Data   []byte `json:"-"`
}

// SignatureInfo records how (or that) something was authenticated.
type SignatureInfo struct {
	Verified bool     `json:"verified"`
	Scheme   string   `json:"scheme,omitempty"` // "cose-x5chain", "cose-oob-chain", "openpgp", "unsigned"
	Signer   string   `json:"signer,omitempty"`
	Chain    []string `json:"chain,omitempty"`
	Detail   string   `json:"detail,omitempty"`
}

// Component is one firmware image a package carries (from a PLDM payload).
type Component struct {
	Version string `json:"version"`
	Size    int    `json:"size"`
	SHA384  string `json:"sha384"`
}

// PackageInfo describes the package that was ingested and how far its own
// authenticity could be established. A package whose signature was not
// checked is reported as such; it is never reported as verified by omission.
type PackageInfo struct {
	Path       string        `json:"path"`
	SHA256     string        `json:"sha256"`
	Format     string        `json:"format"`
	Signature  SignatureInfo `json:"signature"`
	Vendor     string        `json:"vendor,omitempty"`
	Version    string        `json:"version,omitempty"`
	Components []Component   `json:"components,omitempty"`
	Extracted  ExtractStats  `json:"extracted"`
	Sandbox    string        `json:"sandbox"`
}

// ExtractStats is what the sandbox produced.
type ExtractStats struct {
	Files    int   `json:"files"`
	Bytes    int64 `json:"bytes"`
	Skipped  int   `json:"skipped"` // symlinks, devices, unsafe paths
	Archives int   `json:"nested_archives"`
}

// CorimResult is the fate of one candidate.
type CorimResult struct {
	Path      string        `json:"path"`
	Form      string        `json:"form"`
	SHA256    string        `json:"sha256"`
	ID        string        `json:"corim_id,omitempty"`
	Profile   string        `json:"profile,omitempty"`
	Comids    int           `json:"comids"`
	Signature SignatureInfo `json:"signature"`
	// Output is the sha256 of what was produced for Veraison (signed or not).
	Output     string `json:"output_sha256,omitempty"`
	OutputPath string `json:"output_path,omitempty"`
	// Action is one of "submitted", "staged", "dry-run", "refused", "error".
	Action string `json:"action"`
	Error  string `json:"error,omitempty"`
}

// Report is the whole run, written as JSON for the operator and the audit trail.
type Report struct {
	Tool       string        `json:"tool"`
	Started    time.Time     `json:"started"`
	Finished   time.Time     `json:"finished"`
	Entry      string        `json:"entry"` // "package", "files", "rim-service"
	Package    *PackageInfo  `json:"package,omitempty"`
	Candidates int           `json:"candidates"`
	Corims     []CorimResult `json:"corims"`
	Submitted  int           `json:"submitted"`
	Staged     int           `json:"staged"`
	Refused    int           `json:"refused"`
	Errors     int           `json:"errors"`
}

// Write stores the report as indented JSON (0600: it names signers and digests,
// nothing secret, but it is an audit record and should not be world-writable).
func (r *Report) Write(path string) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// Tally fills the counters from the per-CoRIM actions.
func (r *Report) Tally() {
	r.Submitted, r.Staged, r.Refused, r.Errors = 0, 0, 0, 0
	for _, c := range r.Corims {
		switch c.Action {
		case "submitted":
			r.Submitted++
		case "staged":
			r.Staged++
		case "refused":
			r.Refused++
		case "error":
			r.Errors++
		}
	}
}
