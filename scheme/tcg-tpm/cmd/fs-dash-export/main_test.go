// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/events"
)

func ev(ts, node, action, result, tier, detail string) events.Event {
	t, _ := time.Parse(time.RFC3339, ts)
	return events.Event{Time: t, NodeID: node, Action: action, Result: result, Tier: tier, Detail: detail}
}

func hex64(c byte) string { return strings.Repeat(string(c), 64) }

func TestAggregate(t *testing.T) {
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	A, R := events.ResultOK, events.ResultRejected
	evs := []events.Event{
		ev("2026-10-14T09:00:00Z", "og-1", events.ActionAttestEvidence, A, "affirming", "affirming"),
		ev("2026-10-15T08:00:00Z", "og-1", events.ActionAttestEvidence, A, "warning", "warning"),
		ev("2026-10-15T09:00:00Z", "og-2", events.ActionEnrollActivate, A, "", "enrolled"),
		ev("2026-10-15T10:00:00Z", "og-1", events.ActionAttestRenew, A, "", "renewed"),
		ev("2026-10-15T10:30:00Z", "og-1", events.ActionAttestEvidence, A, "affirming", "affirming"),
		ev("2026-10-15T11:00:00Z", "unknown", events.ActionEnrollEK, R, "", "ek-not-endorsed"),
		ev("2026-10-15T11:15:00Z", "og-1", events.ActionAttestEvidence, R, "", "quote-rejected"),
		ev("2026-10-15T11:30:00Z", "og-2", events.ActionAttestEvidence, R, "", "quote-rejected"),
	}

	reg := admission.NewRegistry()
	for _, id := range []string{"og-1", "og-2"} {
		if err := reg.Upsert(admission.Entry{
			NodeID: id, ClientCertSHA256: hex64('a'), EKSHA256: hex64('b'),
			NotAfter: "2026-10-18T09:00:00Z",
		}); err != nil {
			t.Fatal(err)
		}
	}

	ds := aggregate(evs, reg, now, 14, 10)

	// activity: 14 days, today has 2 attestations/1 enrol/1 renewal, yesterday 1.
	if len(ds.activity) != 14 {
		t.Fatalf("activity rows = %d, want 14", len(ds.activity))
	}
	today := ds.activity[13]
	if today.Date != "2026-10-15" || today.Attestations != 2 || today.Enrollments != 1 || today.Renewals != 1 {
		t.Fatalf("today row wrong: %+v", today)
	}
	if y := ds.activity[12]; y.Date != "2026-10-14" || y.Attestations != 1 {
		t.Fatalf("yesterday row wrong: %+v", y)
	}

	// tiers
	tiers := map[string]int{}
	for _, r := range ds.tiers {
		tiers[r.Tier] = r.Count
	}
	if tiers["affirming"] != 2 || tiers["warning"] != 1 {
		t.Fatalf("tiers wrong: %+v", ds.tiers)
	}

	// detections: quote-rejected (2, critical) first, then ek-not-endorsed (1, high).
	if len(ds.detections) != 2 || ds.detections[0].Kind != "quote-rejected" || ds.detections[0].Count != 2 ||
		ds.detections[0].Severity != "critical" {
		t.Fatalf("detections wrong: %+v", ds.detections)
	}
	if ds.detections[1].Kind != "ek-not-endorsed" || ds.detections[1].Severity != "high" ||
		ds.detections[1].Phase != events.PhaseEnroll {
		t.Fatalf("second detection wrong: %+v", ds.detections[1])
	}

	// devices
	dv := map[string]deviceRow{}
	for _, d := range ds.devices {
		dv[d.NodeID] = d
	}
	if d := dv["og-1"]; d.LastTier != "affirming" || d.Detections != 1 || d.CertExpires == "" {
		t.Fatalf("og-1 device wrong: %+v", d)
	}
	if d := dv["og-2"]; d.LastTier != "pending" || d.Detections != 1 {
		t.Fatalf("og-2 device wrong: %+v", d)
	}

	// feed: newest first.
	if len(ds.feed) != 8 || ds.feed[0].NodeID != "og-2" || ds.feed[0].Result != events.ResultRejected {
		t.Fatalf("feed head wrong: %+v", ds.feed[0])
	}
}
