// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package discover finds CoRIMs in an extracted tree by what they are, not
// what they are called: vendors name them .cbor, .corim, .cose or .rim, and a
// CoRIM hidden under another name is still a CoRIM. Only small files are
// read (a CoRIM is kilobytes; firmware images are not).
package discover

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/fxamacker/cbor/v2"

	"github.com/veraison/services/ingest"
)

// MaxCandidateBytes is the largest file inspected. Reference-value CoRIMs for
// a whole platform are well under this; a firmware image is well over it.
const MaxCandidateBytes = 4 << 20

var (
	prefixSignedChoice = []byte{0xd9, 0x01, 0xf4} // #6.500 tagged-corim-type-choice (older draft)
	prefixSigned502    = []byte{0xd9, 0x01, 0xf6} // #6.502 tagged-signed-corim (older draft)
	prefixUnsigned     = []byte{0xd9, 0x01, 0xf5} // #6.501 unsigned-corim
)

// Classify says whether data is a CoRIM and in which form; "" means no.
func Classify(name string, data []byte) string {
	switch {
	case bytes.HasPrefix(data, prefixSignedChoice), bytes.HasPrefix(data, prefixSigned502):
		return "cose"
	case bytes.HasPrefix(data, prefixUnsigned):
		return "tagged"
	case len(data) > 2 && data[0] == 0xd2 && data[1] == 0x84: // #6.18 COSE_Sign1 over a 4-array
		if isCorimSign1(data) {
			return "cose"
		}
		return ""
	}
	// A bare corim-map: NVIDIA's RIM service hands the payload out this way
	// once unwrapped, and some tools write it to disk. Only accept it from a
	// file whose name says CoRIM, so random CBOR maps are not promoted.
	ext := strings.ToLower(filepath.Ext(name))
	if ext == ".cbor" || ext == ".corim" || ext == ".rim" || ext == ".cose" {
		if isBareCorimMap(data) {
			return "bare"
		}
	}
	return ""
}

// isCorimSign1 checks the COSE protected header's content type, which signed
// CoRIMs set to application/rim+cbor (or a tagged CoRIM payload follows).
func isCorimSign1(data []byte) bool {
	var raw cbor.RawTag
	if err := cbor.Unmarshal(data, &raw); err != nil || raw.Number != 18 {
		return false
	}
	var arr []cbor.RawMessage
	if err := cbor.Unmarshal(raw.Content, &arr); err != nil || len(arr) != 4 {
		return false
	}
	var protected []byte
	if err := cbor.Unmarshal(arr[0], &protected); err != nil {
		return false
	}
	var hdr map[any]any
	if err := cbor.Unmarshal(protected, &hdr); err == nil {
		if ct, ok := hdr[uint64(3)]; ok {
			if s, ok := ct.(string); ok && strings.HasPrefix(s, "application/rim+cbor") {
				return true
			}
		}
	}
	var payload []byte
	if err := cbor.Unmarshal(arr[2], &payload); err != nil {
		return false
	}
	return bytes.HasPrefix(payload, prefixUnsigned) || isBareCorimMap(payload)
}

// isBareCorimMap accepts a map with key 0 (id) and key 1 (tags array).
func isBareCorimMap(data []byte) bool {
	var m map[uint64]cbor.RawMessage
	if err := cbor.Unmarshal(data, &m); err != nil {
		return false
	}
	_, hasID := m[0]
	tags, hasTags := m[1]
	if !hasID || !hasTags {
		return false
	}
	var arr []cbor.RawMessage
	return cbor.Unmarshal(tags, &arr) == nil && len(arr) > 0
}

// Find walks root and returns every CoRIM candidate, with paths relative to
// root. Files above MaxCandidateBytes are not read.
func Find(root string) ([]ingest.Candidate, error) {
	var out []ingest.Candidate
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() == 0 || info.Size() > MaxCandidateBytes {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		form := Classify(d.Name(), data)
		if form == "" {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		sum := sha256.Sum256(data)
		out = append(out, ingest.Candidate{
			Path: filepath.ToSlash(rel), Form: form, SHA256: hex.EncodeToString(sum[:]), Data: data,
		})
		return nil
	})
	return out, err
}

// One wraps a single blob (a file handed over directly, or a RIM-service
// response) as a candidate, or returns false if it is not a CoRIM.
func One(name string, data []byte) (ingest.Candidate, bool) {
	form := Classify(name, data)
	if form == "" {
		return ingest.Candidate{}, false
	}
	sum := sha256.Sum256(data)
	return ingest.Candidate{Path: name, Form: form, SHA256: hex.EncodeToString(sum[:]), Data: data}, true
}
