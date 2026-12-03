// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

const nvidiaFixture = "../testdata/nvidia/NV_NIC_FIRMWARE_CX8_40.47.2682-LTS_900-9X81E-00EX-DT0.cbor"

func TestClassifyForms(t *testing.T) {
	nv, err := os.ReadFile(nvidiaFixture)
	if err != nil {
		t.Fatal(err)
	}
	if got := Classify("anything.bin", nv); got != "cose" {
		t.Fatalf("NVIDIA CoRIM (500/502/18): got %q", got)
	}
	// Bare COSE_Sign1 (tag 18) with content type rim+cbor: strip the two outer tags.
	bare18 := nv[6:]
	if got := Classify("x", bare18); got != "cose" {
		t.Fatalf("bare tag-18 CoRIM: got %q", got)
	}
	tagged := append([]byte{0xd9, 0x01, 0xf5}, mustCBOR(t, map[uint64]any{0: "id", 1: []any{[]byte{1}}})...)
	if got := Classify("x", tagged); got != "tagged" {
		t.Fatalf("#6.501: got %q", got)
	}
	bareMap := mustCBOR(t, map[uint64]any{0: "id", 1: []any{[]byte{1}}})
	if got := Classify("rim.cbor", bareMap); got != "bare" {
		t.Fatalf("bare corim-map with .cbor name: got %q", got)
	}
	if got := Classify("rim.bin", bareMap); got != "" {
		t.Fatalf("bare corim-map under an unrelated name must not be promoted, got %q", got)
	}
	if got := Classify("x.cbor", mustCBOR(t, map[uint64]any{5: "nope"})); got != "" {
		t.Fatalf("random CBOR map classified as %q", got)
	}
	if got := Classify("x.cbor", []byte("not cbor at all")); got != "" {
		t.Fatalf("text classified as %q", got)
	}
}

func mustCBOR(t *testing.T, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestFindWalksTreeByContent(t *testing.T) {
	root := t.TempDir()
	nv, _ := os.ReadFile(nvidiaFixture)
	_ = os.MkdirAll(filepath.Join(root, "fw", "rims"), 0o700)
	_ = os.WriteFile(filepath.Join(root, "fw", "rims", "renamed.dat"), nv, 0o600)
	_ = os.WriteFile(filepath.Join(root, "fw", "image.bin"), make([]byte, 100000), 0o600)
	_ = os.WriteFile(filepath.Join(root, "notes.txt"), []byte("release notes"), 0o600)
	cands, err := Find(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 || cands[0].Path != "fw/rims/renamed.dat" || cands[0].Form != "cose" {
		t.Fatalf("got %+v", cands)
	}
	if len(cands[0].SHA256) != 64 {
		t.Fatal("sha256 missing")
	}
}
