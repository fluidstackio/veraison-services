// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package enrolllog

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
)

// FuzzVerify feeds arbitrary sealed objects to Verify. None may panic, and a
// sealed log that verifies commits, by its hash, to its canonical transcript.
func FuzzVerify(f *testing.F) {
	key := newKey(f)
	sealed, err := Seal(buildLog().Finalize(OutcomeEnrolled), key, nil, "test")
	if err != nil {
		f.Fatal(err)
	}
	good, _ := json.Marshal(sealed)
	f.Add(good)
	f.Add([]byte(`{"transcript":{},"hash":"","signature":""}`))
	f.Add([]byte(`{"transcript":null}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var s Sealed
		if json.Unmarshal(data, &s) != nil {
			return
		}
		if err := Verify(&s, key.Public()); err != nil {
			return
		}
		canon, err := canonicalTranscript(s.Transcript)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(canon)
		if hex.EncodeToString(sum[:]) != s.Hash {
			t.Fatal("verified a log whose hash is not its transcript's")
		}
	})
}

// FuzzSealVerify: any transcript content seals and then verifies.
func FuzzSealVerify(f *testing.F) {
	key := newKey(f)
	f.Add("og-1", "opengear-cm8100/25.11.2", "step", "detail\n\x00")
	f.Fuzz(func(t *testing.T, node, platform, step, detail string) {
		l := New(RoleClient, "fuzz")
		l.Identify(node, platform, "")
		l.OK(step, detail)
		s, err := Seal(l.Finalize(OutcomeEnrolled), key, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		if err := Verify(s, key.Public()); err != nil {
			t.Fatalf("own seal does not verify: %v", err)
		}
	})
}
