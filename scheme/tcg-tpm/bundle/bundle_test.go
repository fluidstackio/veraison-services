// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package bundle

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func sample() *Bundle {
	return &Bundle{
		SchemaVersion: SchemaVersion, AgentVersion: "test/1", NodeID: "og-1",
		Quote: []byte("quote"), Signature: []byte("sig"),
		PCRs: []PCR{{Index: 0, Value: bytes.Repeat([]byte{1}, 32)}, {Index: 7, Value: bytes.Repeat([]byte{2}, 32)}},
	}
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	data, err := sample().Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeBundle(data)
	if err != nil || !reflect.DeepEqual(got, sample()) {
		t.Fatalf("round trip: %+v %v", got, err)
	}
}

// A map with node_id twice decoded to the last value. The collector checks
// node_id against the channel and Veraison reads it again, so a bundle must
// not be able to carry two answers.
func TestDecodeBundle_DuplicateKeyRejected(t *testing.T) {
	b := sample()
	m := map[int]any{1: b.SchemaVersion, 3: "og-victim", 4: b.Quote, 5: b.Signature, 6: b.PCRs}
	data, _ := cbor.Marshal(m)
	// Append a second key 3 by hand: grow the map header by one, add 3: "og-1".
	if data[0] != 0xa5 {
		t.Fatalf("unexpected header 0x%x", data[0])
	}
	extra, _ := cbor.Marshal("og-1")
	dup := append([]byte{0xa6}, data[1:]...)
	dup = append(append(dup, 0x03), extra...)
	if _, err := DecodeBundle(dup); !errors.Is(err, ErrSchema) {
		t.Fatalf("duplicate node_id: %v", err)
	}
}

// FuzzDecodeBundle: arbitrary bytes never panic; whatever decodes is valid and
// survives an encode/decode round trip unchanged.
func FuzzDecodeBundle(f *testing.F) {
	data, _ := sample().Encode()
	f.Add(data)
	f.Add([]byte{0xa0})
	f.Add([]byte{0xbf, 0x01, 0x61, 0x31, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := DecodeBundle(data)
		if err != nil {
			if !errors.Is(err, ErrSchema) {
				t.Fatalf("error outside ErrSchema: %v", err)
			}
			return
		}
		if err := b.Validate(); err != nil {
			t.Fatalf("decoded an invalid bundle: %v", err)
		}
		enc, err := b.Encode()
		if err != nil {
			t.Fatal(err)
		}
		back, err := DecodeBundle(enc)
		if err != nil || !reflect.DeepEqual(back, b) {
			t.Fatalf("round trip: %v", err)
		}
	})
}
