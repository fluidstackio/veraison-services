// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package packaging

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/veraison/services/scheme/tcg-tpm/attestz/certutil"
)

func caPEM(t *testing.T, cn string) string {
	t.Helper()
	c, _, err := certutil.NewCA(cn, time.Hour)
	require.NoError(t, err)
	return certutil.CertPEM(c)
}

func base(t *testing.T, mode Mode) Inputs {
	return Inputs{
		NodeID: "wdl2-leaf1a", Serial: "JPE22340123", Addr: "[fc00::11]", Class: "arista-eos/DCS-7280CR3-32P4/4.36.2F",
		Mode: mode, OwnerCACertPEM: caPEM(t, "owner"), BuilderVersion: "test/0",
		SSLProfileID: "attestz", ServerName: "leaf1a.lab",
	}
}

func deviceInputs(t *testing.T) Inputs {
	in := base(t, ModeDevice)
	in.DeviceBinary = []byte("#!/bin/sh\necho fake binary\n")
	in.IssueURL = "https://bridge.lab:9446"
	in.IssueCAPEM = caPEM(t, "bridge services")
	in.IssueToken = "tok_abc123"
	in.IssueTokenExpiry = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	in.ChassisManufacturer = "Lab"
	in.ChassisPartNumber = "SIM-7280"
	return in
}

func untar(t *testing.T, b []byte) map[string]string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(b))
	require.NoError(t, err)
	tr := tar.NewReader(gz)
	out := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		if h.Typeflag == tar.TypeDir {
			continue
		}
		data, err := io.ReadAll(tr)
		require.NoError(t, err)
		out[h.Name] = string(data)
	}
	return out
}

func TestBuild_Native(t *testing.T) {
	res, err := Build(base(t, ModeNative))
	require.NoError(t, err)
	require.Equal(t, "enroll-wdl2-leaf1a-attestz-native.tar.gz", res.Filename)
	require.Equal(t, []string{
		"enroll-wdl2-leaf1a/README.md", "enroll-wdl2-leaf1a/owner-ca.crt",
		"enroll-wdl2-leaf1a/inventory-entry.json", "enroll-wdl2-leaf1a/eos-config.txt",
		"enroll-wdl2-leaf1a/verify.sh",
	}, res.Files)
	files := untar(t, res.Bytes)
	require.Contains(t, files["enroll-wdl2-leaf1a/README.md"], "wdl2-leaf1a")
	require.Contains(t, files["enroll-wdl2-leaf1a/eos-config.txt"], "ssl profile attestz")
	require.Contains(t, files["enroll-wdl2-leaf1a/eos-config.txt"], "Support for Enrollment and Attestation")
	require.Contains(t, files["enroll-wdl2-leaf1a/verify.sh"], `fs-attestz-bridge enroll`)
	require.Contains(t, files["enroll-wdl2-leaf1a/inventory-entry.json"], `"addr": "[fc00::11]:9339"`)
	require.Contains(t, files["enroll-wdl2-leaf1a/inventory-entry.json"], `"mode": "native"`)
	require.Contains(t, files["enroll-wdl2-leaf1a/inventory-entry.json"], `"transport": "attestz-native"`)
}

func TestBuild_Device(t *testing.T) {
	in := deviceInputs(t)
	res, err := Build(in)
	require.NoError(t, err)
	require.Equal(t, "enroll-wdl2-leaf1a-attestz-device.tar.gz", res.Filename)
	files := untar(t, res.Bytes)
	for _, name := range []string{"README.md", "owner-ca.crt", "inventory-entry.json", "fs-attestz-device",
		"install.sh", "fs-attestz-device.conf", "bridge-services-ca.crt", "issue-token"} {
		require.Contains(t, files, "enroll-wdl2-leaf1a/"+name, name)
	}
	require.Equal(t, string(in.DeviceBinary), files["enroll-wdl2-leaf1a/fs-attestz-device"])
	require.Equal(t, "tok_abc123\n", files["enroll-wdl2-leaf1a/issue-token"])
	conf := files["enroll-wdl2-leaf1a/fs-attestz-device.conf"]
	require.Contains(t, conf, `ISSUE_URL="https://bridge.lab:9446"`)
	require.Contains(t, conf, `SERIAL="JPE22340123"`)
	require.Contains(t, conf, `--tpm "device:/dev/tpmrm0" --ak-ctx "0x81010003"`)
	inst := files["enroll-wdl2-leaf1a/install.sh"]
	require.Contains(t, inst, "--issue-url")
	require.Contains(t, inst, "--issue-token-file ./issue-token")
	require.Contains(t, inst, "set -euo pipefail")
	// bash 3.2 + set -u: an empty array must be expanded with the ${a[@]+...} idiom.
	require.Contains(t, inst, `${DNS[@]+"${DNS[@]}"}`)
	require.NotContains(t, inst, `crt "${DNS[@]}"`)
	require.Contains(t, files["enroll-wdl2-leaf1a/README.md"], "2026-11-01T00:00:00Z")

	// Modes in the archive.
	gz, _ := gzip.NewReader(bytes.NewReader(res.Bytes))
	tr := tar.NewReader(gz)
	modes := map[string]int64{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		modes[strings.TrimPrefix(h.Name, "enroll-wdl2-leaf1a/")] = h.Mode
	}
	require.Equal(t, int64(0o755), modes["install.sh"])
	require.Equal(t, int64(0o755), modes["fs-attestz-device"])
	require.Equal(t, int64(0o600), modes["issue-token"])
}

func TestBuild_SoftSigner(t *testing.T) {
	in := deviceInputs(t)
	in.Soft = true
	res, err := Build(in)
	require.NoError(t, err)
	files := untar(t, res.Bytes)
	require.Contains(t, files["enroll-wdl2-leaf1a/fs-attestz-device.conf"], "SIGNER_ARGS=(--soft)")
}

func TestBuild_Deterministic(t *testing.T) {
	in := deviceInputs(t) // fresh CAs are random; determinism is over identical inputs
	a, err := Build(in)
	require.NoError(t, err)
	b, err := Build(in)
	require.NoError(t, err)
	require.Equal(t, a.SHA256, b.SHA256)
	require.Equal(t, a.Bytes, b.Bytes)
}

func TestBuild_Validation(t *testing.T) {
	cases := map[string]func(*Inputs){
		"no node":        func(i *Inputs) { i.NodeID = "" },
		"bad node":       func(i *Inputs) { i.NodeID = "../x" },
		"no serial":      func(i *Inputs) { i.Serial = "" },
		"no class":       func(i *Inputs) { i.Class = "" },
		"bad owner CA":   func(i *Inputs) { i.OwnerCACertPEM = "nope" },
		"bad mode":       func(i *Inputs) { i.Mode = "weird" },
		"dup PCR":        func(i *Inputs) { i.PCRs = []int{1, 1} },
		"no binary":      func(i *Inputs) { i.DeviceBinary = nil },
		"no token":       func(i *Inputs) { i.IssueToken = "" },
		"no issue URL":   func(i *Inputs) { i.IssueURL = "" },
		"http issue URL": func(i *Inputs) { i.IssueURL = "http://bridge" },
		"no issue CA":    func(i *Inputs) { i.IssueCAPEM = "" },
		"no expiry":      func(i *Inputs) { i.IssueTokenExpiry = time.Time{} },
	}
	for name, mutate := range cases {
		in := deviceInputs(t)
		mutate(&in)
		_, err := Build(in)
		require.Error(t, err, name)
	}
}
