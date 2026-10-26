// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package events

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestRecorder_RingAndFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	r, err := NewRecorder(path, 3)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		r.Record(Event{NodeID: fmt.Sprintf("og-%d", i), Phase: PhaseAttest, Action: ActionAttestEvidence, Result: ResultOK})
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}

	// Ring keeps only the last 3, newest first.
	recent := r.Recent(10)
	if len(recent) != 3 {
		t.Fatalf("recent len = %d, want 3", len(recent))
	}
	if recent[0].NodeID != "og-4" || recent[2].NodeID != "og-2" {
		t.Fatalf("ring order wrong: %s..%s", recent[0].NodeID, recent[2].NodeID)
	}
	if recent[0].Time.IsZero() {
		t.Fatalf("Record did not stamp a time")
	}

	// The file holds all five, one JSON object per line.
	f, _ := os.Open(path)
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("line %d not valid JSON: %v", n, err)
		}
		n++
	}
	if n != 5 {
		t.Fatalf("log has %d lines, want 5", n)
	}
}

func TestRecorder_NoFile(t *testing.T) {
	r, err := NewRecorder("", 10)
	if err != nil {
		t.Fatal(err)
	}
	r.Record(Event{NodeID: "x"})
	if len(r.Recent(0)) != 1 {
		t.Fatalf("ring-only recorder did not store the event")
	}
}

// jwt builds an unsigned compact JWT carrying the given claims.
func jwt(t *testing.T, claims map[string]any) string {
	t.Helper()
	b, _ := json.Marshal(claims)
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"ES256"}`)) + "." + enc(b) + "." + enc([]byte("sig"))
}

func TestTierFromEAR(t *testing.T) {
	aff := jwt(t, map[string]any{"ear.status": "affirming"})

	cases := map[string]struct {
		body string
		want string
	}{
		"bare jwt affirming":  {aff, TierAffirming},
		"jwt warning":         {jwt(t, map[string]any{"ear.status": "warning"}), TierWarning},
		"jwt contraindicated": {jwt(t, map[string]any{"ear.status": "contraindicated"}), TierContraindicated},
		"jwt numeric warning": {jwt(t, map[string]any{"ear.status": float64(64)}), TierWarning},
		"wrapped in result":   {`{"result":"` + aff + `"}`, TierAffirming},
		"json string jwt":     {`"` + aff + `"`, TierAffirming},
		"decoded claims":      {`{"ear.status":"warning"}`, TierWarning},
		"submods worst":       {`{"submods":{"a":{"ear.status":"affirming"},"b":{"ear.status":"contraindicated"}}}`, TierContraindicated},
		"garbage":             {"not an ear", TierUnknown},
		"empty":               {"", TierUnknown},
	}
	for name, c := range cases {
		if got := TierFromEAR([]byte(c.body)); got != c.want {
			t.Errorf("%s: TierFromEAR = %q, want %q", name, got, c.want)
		}
	}
}

func TestJWTFromEAR(t *testing.T) {
	// A minimal compact JWS: header.payload.signature with a decodable payload.
	tok := "eyJhbGciOiJFUzI1NiJ9.eyJlYXIuc3RhdHVzIjoiYWZmaXJtaW5nIn0.c2ln"
	for name, in := range map[string]string{
		"bare":            tok,
		"json string":     `"` + tok + `"`,
		"session wrapper": `{"status":"complete","result":"` + tok + `"}`,
		"ear key":         `{"ear":"` + tok + `"}`,
	} {
		if got := JWTFromEAR([]byte(in)); got != tok {
			t.Errorf("%s: got %q", name, got)
		}
	}
	for name, in := range map[string]string{
		"decoded claims": `{"ear.status":"affirming"}`,
		"empty":          "",
		"two segments":   "a.b",
	} {
		if got := JWTFromEAR([]byte(in)); got != "" {
			t.Errorf("%s: got %q, want empty", name, got)
		}
	}
}
