// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package source

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/veraison/corim/corim"

	"github.com/veraison/services/ingest"
	"github.com/veraison/services/ingest/sandbox"
	"github.com/veraison/services/ingest/submit"
	"github.com/veraison/services/ingest/verify"
)

const td = "../testdata/nvidia/"

func nvidiaPolicy(t *testing.T) *verify.Policy {
	t.Helper()
	roots, err := verify.LoadPEMCerts(td + "nvidia-rim-root.pem")
	if err != nil {
		t.Fatal(err)
	}
	extra, err := verify.LoadPEMCerts(td+"nvidia-corim-signing-cx8-ica.pem", td+"nvidia-corim-signer-cx8-id-1.pem")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(roots[0])
	return &verify.Policy{Roots: pool, Extra: extra, Now: time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)}
}

// firmwareBundle is what an NVIDIA-style package looks like: images plus the
// CoRIMs for them, as a tarball.
func firmwareBundle(t *testing.T) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	add := func(name string, data []byte) {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(data)
	}
	for _, f := range []string{"NV_NIC_FIRMWARE_CX8_40.47.2682-LTS_900-9X81E-00EX-DT0.cbor", "NV_NIC_FIRMWARE_CX8_40.47.2682-LTS_900-9X81E-00EX-ST0.cbor"} {
		b, err := os.ReadFile(td + f)
		if err != nil {
			t.Fatal(err)
		}
		add("bundle/rims/"+f, b)
	}
	add("bundle/firmware/cx8.bin", bytes.Repeat([]byte{0xee}, 65536))
	add("bundle/README", []byte("firmware bundle"))
	_ = tw.Close()
	_ = gz.Close()
	p := filepath.Join(t.TempDir(), "nvfw-bundle.tar.gz")
	_ = os.WriteFile(p, buf.Bytes(), 0o600)
	return p
}

func TestPackageEndToEndStaged(t *testing.T) {
	stage := t.TempDir()
	pl := &Pipeline{Policy: nvidiaPolicy(t), Profile: "tag:example.com,2026:test", StageDir: stage}
	rep := &ingest.Report{Tool: "test", Started: time.Now()}
	err := Package(context.Background(), firmwareBundle(t), PackageOptions{
		Unpacker: &sandbox.Extractor{}, SandboxName: "process",
	}, pl, rep)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Package == nil || rep.Package.Format != "gzip" || rep.Package.Signature.Scheme != "none" || rep.Package.Signature.Verified {
		t.Fatalf("package info: %+v", rep.Package)
	}
	if rep.Candidates != 2 || rep.Staged != 2 || rep.Errors != 0 || rep.Refused != 0 {
		t.Fatalf("report: %+v", rep)
	}
	for _, c := range rep.Corims {
		if !c.Signature.Verified || c.Action != "staged" || c.Comids == 0 || c.Profile != "tag:example.com,2026:test" {
			t.Fatalf("corim: %+v", c)
		}
		out, err := os.ReadFile(c.OutputPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := corim.UnmarshalUnsignedCorimFromCBOR(out); err != nil {
			t.Fatalf("staged output does not parse as a Veraison CoRIM: %v", err)
		}
	}
}

func TestPackageRefusesUnsignedByDefault(t *testing.T) {
	// A bundle whose CoRIM is a bare unsigned map and a policy without
	// AllowUnsigned: refused, and the run reports it as such.
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	payload := []byte{0xd9, 0x01, 0xf5, 0xa2, 0x00, 0x61, 0x78, 0x01, 0x81, 0x41, 0x00}
	_ = tw.WriteHeader(&tar.Header{Name: "rim.cbor", Mode: 0o644, Size: int64(len(payload)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(payload)
	_ = tw.Close()
	_ = gz.Close()
	p := filepath.Join(t.TempDir(), "b.tgz")
	_ = os.WriteFile(p, buf.Bytes(), 0o600)
	pl := &Pipeline{Policy: nvidiaPolicy(t), StageDir: t.TempDir()}
	rep := &ingest.Report{}
	if err := Package(context.Background(), p, PackageOptions{Unpacker: &sandbox.Extractor{}}, pl, rep); err != nil {
		t.Fatal(err)
	}
	if rep.Candidates != 1 || rep.Refused != 1 || rep.Corims[0].Signature.Verified {
		t.Fatalf("%+v", rep)
	}
}

func TestFilesEntryAndSubmit(t *testing.T) {
	var submitted int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != `application/rim+cbor; profile="tag:example.com,2026:test"` {
			w.WriteHeader(415)
			return
		}
		submitted++
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"status":"success"}`))
	}))
	defer srv.Close()
	pl := &Pipeline{Policy: nvidiaPolicy(t), Profile: "tag:example.com,2026:test", Submit: &submit.Client{BaseURL: srv.URL}}
	rep := &ingest.Report{}
	err := Files(context.Background(), []string{td + "NV_NIC_FIRMWARE_CX8_40.47.2682-LTS_900-9X81E-00EX-DT0.cbor", td}, pl, rep)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Candidates != 3 || rep.Submitted != 3 || submitted != 3 {
		t.Fatalf("candidates=%d submitted=%d/%d", rep.Candidates, rep.Submitted, submitted)
	}
	if err := Files(context.Background(), []string{td + "nvidia-rim-root.pem"}, pl, &ingest.Report{}); err == nil {
		t.Fatal("a non-CoRIM file named explicitly must be an error")
	}
}

func TestRIMServiceEntry(t *testing.T) {
	nv, _ := os.ReadFile(td + "NV_NIC_FIRMWARE_CX8_40.47.2682-LTS_900-9X81E-00EX-DT0.cbor")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/rim/GOOD":
			writeRIM(w, nv, "CORIM", true)
		case "/v1/rim/BADSUM":
			writeRIM(w, nv, "CORIM", false)
		case "/v1/rim/XML":
			writeRIM(w, []byte("<SoftwareIdentity/>"), "TCG", true)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	pl := &Pipeline{Policy: nvidiaPolicy(t), Profile: "p", StageDir: t.TempDir()}
	rep := &ingest.Report{}
	if err := RIMService(context.Background(), srv.URL, []string{"GOOD", "XML"}, pl, rep); err != nil {
		t.Fatal(err)
	}
	if rep.Staged != 1 || rep.Refused != 1 {
		t.Fatalf("%+v", rep)
	}
	if err := RIMService(context.Background(), srv.URL, []string{"BADSUM"}, pl, &ingest.Report{}); err == nil {
		t.Fatal("sha256 mismatch from the RIM service accepted")
	}
	if err := RIMService(context.Background(), srv.URL, []string{"../x"}, pl, &ingest.Report{}); err == nil {
		t.Fatal("path characters in a RIM id accepted")
	}
}
