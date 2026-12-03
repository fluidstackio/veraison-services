// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package packaging builds the per-switch bring-up package the dashboard
// offers for download: what an operator applies to one switch so that the
// bridge can enroll and attest it. Two modes:
//
//   - native: the switch runs attestz itself (Arista EOS 4.36.0F+). The package
//     is configuration and trust material only -- nothing executes on the box.
//   - device: the switch runs fs-attestz-device. The package carries the static
//     binary, an installer, and a single-use issuance token with which the
//     device obtains its IAK/IDevID certificates from the bridge. No CA private
//     key ever ships in a package.
//
// The archive is deterministic: the same inputs give the same bytes, so a
// re-push of the same request is idempotent at the dashboard.
package packaging

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/attestz/certutil"
)

// Mode selects what the package contains.
type Mode string

const (
	// ModeNative is for a switch with built-in attestz (EOS 4.36.0F+).
	ModeNative Mode = "native"
	// ModeDevice is for a switch running fs-attestz-device.
	ModeDevice Mode = "device"
)

// Transport is the dashboard's name for the mode (docs/dashboard-contract.md):
// attestz-native / attestz-device. It names the archive.
func (m Mode) Transport() string {
	switch m {
	case ModeNative:
		return "attestz-native"
	case ModeDevice:
		return "attestz-device"
	}
	return string(m)
}

// Inputs is everything Build needs. The switch fields mirror the bridge's
// inventory line.
type Inputs struct {
	NodeID, Serial, Addr, Class string
	PCRs                        []int
	Hash, SSLProfileID          string
	ServerName                  string
	Mode                        Mode
	Arch                        string

	OwnerCACertPEM string // required: the switch's TLS client CA for the gRPC profile
	BuilderVersion string

	// Device mode only.
	DeviceBinary     []byte
	IssueURL         string
	IssueCAPEM       string
	IssueToken       string
	IssueTokenExpiry time.Time

	ChassisManufacturer, ChassisPartNumber string
	Soft                                   bool // install.sh uses --soft rather than --tpm
	TPMTCTI, AKHandle                      string
}

// Result is the built archive.
type Result struct {
	Filename string
	Bytes    []byte
	SHA256   string
	Files    []string // archive member paths, in order
}

const (
	defaultTCTI     = "device:/dev/tpmrm0"
	defaultAKHandle = "0x81010003"
	defaultArch     = "amd64"
	defaultHash     = "sha384"
	defaultPort     = "9339"
)

var nodeIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// modTime is the fixed timestamp on every archive member. The archive is a
// function of its inputs, not of when it was built.
var modTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// Build validates in, renders the files for the mode, and returns the tar.gz.
func Build(in Inputs) (*Result, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	in.applyDefaults()

	root := "enroll-" + in.NodeID + "/"
	entry, err := in.inventoryEntry()
	if err != nil {
		return nil, err
	}

	type member struct {
		name string
		mode int64
		data []byte
	}
	var members []member
	add := func(name string, mode int64, data []byte) {
		members = append(members, member{name, mode, data})
	}

	add("README.md", 0o644, []byte(in.readme()))
	add("owner-ca.crt", 0o644, []byte(in.OwnerCACertPEM))
	add("inventory-entry.json", 0o644, entry)

	switch in.Mode {
	case ModeNative:
		add("eos-config.txt", 0o644, []byte(in.eosConfig()))
		add("verify.sh", 0o755, []byte(in.verifyScript()))
	case ModeDevice:
		add("fs-attestz-device", 0o755, in.DeviceBinary)
		add("install.sh", 0o755, []byte(in.installScript()))
		add("fs-attestz-device.conf", 0o644, []byte(in.deviceConf()))
		add("bridge-services-ca.crt", 0o644, []byte(in.IssueCAPEM))
		add("issue-token", 0o600, []byte(in.IssueToken+"\n"))
	}

	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	// No name, no mtime: the gzip header must not vary between builds.
	gz.Header = gzip.Header{OS: 255}
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{
		Name: root, Typeflag: tar.TypeDir, Mode: 0o755, ModTime: modTime, Format: tar.FormatPAX,
	}); err != nil {
		return nil, err
	}
	files := make([]string, 0, len(members))
	for _, m := range members {
		if err := tw.WriteHeader(&tar.Header{
			Name: root + m.name, Typeflag: tar.TypeReg, Mode: m.mode,
			Size: int64(len(m.data)), ModTime: modTime, Format: tar.FormatPAX,
		}); err != nil {
			return nil, fmt.Errorf("tar %s: %w", m.name, err)
		}
		if _, err := tw.Write(m.data); err != nil {
			return nil, fmt.Errorf("tar %s: %w", m.name, err)
		}
		files = append(files, root+m.name)
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(buf.Bytes())
	return &Result{
		Filename: fmt.Sprintf("enroll-%s-%s.tar.gz", in.NodeID, in.Mode.Transport()),
		Bytes:    buf.Bytes(),
		SHA256:   hex.EncodeToString(sum[:]),
		Files:    files,
	}, nil
}

func (in *Inputs) validate() error {
	var missing []string
	for _, f := range []struct {
		name  string
		empty bool
	}{
		{"node_id", in.NodeID == ""}, {"serial", in.Serial == ""},
		{"addr", in.Addr == ""}, {"class", in.Class == ""},
		{"owner CA cert", in.OwnerCACertPEM == ""},
	} {
		if f.empty {
			missing = append(missing, f.name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("packaging: missing %s", strings.Join(missing, ", "))
	}
	if !nodeIDRE.MatchString(in.NodeID) {
		return fmt.Errorf("packaging: node_id %q is not a safe archive name", in.NodeID)
	}
	if _, err := certutil.ParseCertPEM(in.OwnerCACertPEM); err != nil {
		return fmt.Errorf("packaging: owner CA cert: %w", err)
	}
	switch in.Mode {
	case ModeNative:
	case ModeDevice:
		var need []string
		if len(in.DeviceBinary) == 0 {
			need = append(need, "device binary")
		}
		if in.IssueURL == "" {
			need = append(need, "issue URL")
		}
		if in.IssueToken == "" {
			need = append(need, "issue token")
		}
		if in.IssueCAPEM == "" {
			need = append(need, "issue CA")
		}
		if len(need) > 0 {
			return fmt.Errorf("packaging: device mode needs %s", strings.Join(need, ", "))
		}
		if _, err := certutil.ParseCertsPEM([]byte(in.IssueCAPEM)); err != nil {
			return fmt.Errorf("packaging: issue CA: %w", err)
		}
		if !strings.HasPrefix(in.IssueURL, "https://") {
			return errors.New("packaging: issue URL must be https")
		}
		if in.IssueTokenExpiry.IsZero() {
			return errors.New("packaging: issue token expiry is required in device mode")
		}
	default:
		return fmt.Errorf("packaging: unknown mode %q", in.Mode)
	}
	seen := map[int]bool{}
	for _, p := range in.PCRs {
		if p < 0 || p > 23 || seen[p] {
			return fmt.Errorf("packaging: bad PCR list %v", in.PCRs)
		}
		seen[p] = true
	}
	return nil
}

func (in *Inputs) applyDefaults() {
	if in.Arch == "" {
		in.Arch = defaultArch
	}
	if in.Hash == "" {
		in.Hash = defaultHash
	}
	if len(in.PCRs) == 0 {
		in.PCRs = []int{0, 1, 2, 3, 4, 5, 6, 7}
	}
	sorted := append([]int(nil), in.PCRs...)
	sort.Ints(sorted)
	in.PCRs = sorted
	if in.TPMTCTI == "" {
		in.TPMTCTI = defaultTCTI
	}
	if in.AKHandle == "" {
		in.AKHandle = defaultAKHandle
	}
	if in.BuilderVersion == "" {
		in.BuilderVersion = "fs-attestz-bridge"
	}
	if !strings.Contains(in.Addr, ":") || strings.HasSuffix(in.Addr, "]") {
		in.Addr += ":" + defaultPort
	}
}

// inventoryEntry is this device's line in the bridge inventory, so the
// operator can paste it into switches.json when not using the dashboard.
func (in *Inputs) inventoryEntry() ([]byte, error) {
	entry := map[string]any{
		"node_id": in.NodeID, "addr": in.Addr, "serial": in.Serial, "class": in.Class,
		"pcrs": in.PCRs, "hash": in.Hash, "ssl_profile_id": in.SSLProfileID,
		"server_name": in.ServerName, "mode": string(in.Mode), "transport": in.Mode.Transport(),
	}
	b, err := json.MarshalIndent(map[string]any{"switches": []any{entry}}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func pcrList(p []int) string {
	s := make([]string, len(p))
	for i, v := range p {
		s[i] = fmt.Sprint(v)
	}
	return strings.Join(s, ",")
}
