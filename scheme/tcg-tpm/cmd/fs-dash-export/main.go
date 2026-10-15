// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Command fs-dash-export turns the collector's interaction log into the five
// datasets the Veraison attestation dashboard reads: activity_daily, tiers,
// detections, devices and events. Point it at the collector's --events-file (and,
// for credential expiry, its pin registry) and upload the JSON it writes to the
// dashboard.
//
//	fs-dash-export --events ./events.jsonl --pins ./pins.json --out ./dash/
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/events"
)

func parseFlags(eventsPath, pinsPath, outDir, dbOut *string, days, recent *int) {
	flag.StringVar(eventsPath, "events", "", "collector --events-file JSONL log (required)")
	flag.StringVar(pinsPath, "pins", "", "collector pin registry JSON, for credential expiry (optional)")
	flag.StringVar(outDir, "out", ".", "directory to write the five dataset JSON files into")
	flag.StringVar(dbOut, "db-out", "", "if set, also write {rows,updated} documents here for the db-backed dashboard")
	flag.IntVar(days, "days", 14, "number of days in the activity window")
	flag.IntVar(recent, "recent", 20, "number of recent interactions in the events feed")
	flag.Parse()
}

// devState is a device's running state as events are replayed.
type devState struct {
	lastSeen time.Time
	lastTier string
	dets     int
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "fs-dash-export: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	eventsPath := ""
	pinsPath := ""
	outDir := "."
	dbOut := ""
	days := 14
	recent := 20
	parseFlags(&eventsPath, &pinsPath, &outDir, &dbOut, &days, &recent)

	if eventsPath == "" {
		return fmt.Errorf("--events is required")
	}
	evs, err := readEvents(eventsPath)
	if err != nil {
		return err
	}
	var reg *admission.Registry
	if pinsPath != "" {
		if reg, err = admission.LoadRegistry(pinsPath); err != nil {
			return fmt.Errorf("pin registry: %w", err)
		}
	}

	ds := aggregate(evs, reg, time.Now().UTC(), days, recent)
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	for name, v := range map[string]any{
		"activity_daily.json": ds.activity,
		"tiers.json":          ds.tiers,
		"detections.json":     ds.detections,
		"devices.json":        ds.devices,
		"events.json":         ds.feed,
	} {
		if err := writeJSON(filepath.Join(outDir, name), v); err != nil {
			return err
		}
	}
	fmt.Printf("wrote 5 datasets to %s from %d events\n", outDir, len(evs))

	if dbOut != "" {
		if err := writeDBDocs(dbOut, ds); err != nil {
			return err
		}
		fmt.Printf("wrote db documents to %s\n", dbOut)
	}
	return nil
}

// writeDBDocs writes one {rows, updated} document per collection for the db-backed
// dashboard; the bridge pushes these to the artifact database (collection "data").
func writeDBDocs(dir string, ds datasets) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	docs := map[string]any{
		"meta":       map[string]any{"title": "Veraison Attestation Monitor", "updated": now},
		"activity":   map[string]any{"rows": ds.activity, "updated": now},
		"tiers":      map[string]any{"rows": ds.tiers, "updated": now},
		"detections": map[string]any{"rows": ds.detections, "updated": now},
		"devices":    map[string]any{"rows": ds.devices, "updated": now},
		"events":     map[string]any{"rows": ds.feed, "updated": now},
	}
	for name, v := range docs {
		if err := writeJSON(filepath.Join(dir, name+".json"), v); err != nil {
			return err
		}
	}
	return nil
}

// --- dataset row shapes (json tags match the dashboard datasets) ---

type activityRow struct {
	Date         string `json:"date"`
	Attestations int    `json:"attestations"`
	Enrollments  int    `json:"enrollments"`
	Renewals     int    `json:"renewals"`
}
type tierRow struct {
	Tier  string `json:"tier"`
	Count int    `json:"count"`
}
type detectRow struct {
	Kind     string `json:"kind"`
	Count    int    `json:"count"`
	Severity string `json:"severity"`
	Phase    string `json:"phase"`
}
type deviceRow struct {
	NodeID      string `json:"node_id"`
	Platform    string `json:"platform"`
	LastSeen    string `json:"last_seen"`
	LastTier    string `json:"last_tier"`
	CertExpires string `json:"cert_expires"`
	Detections  int    `json:"detections"`
}
type feedRow struct {
	Ts     string `json:"ts"`
	NodeID string `json:"node_id"`
	Action string `json:"action"`
	Result string `json:"result"`
	Detail string `json:"detail"`
}

type datasets struct {
	activity   []activityRow
	tiers      []tierRow
	detections []detectRow
	devices    []deviceRow
	feed       []feedRow
}

// severity classifies a detection kind for the dashboard's shading.
var severity = map[string]string{
	"quote-rejected":               "critical",
	"ek-mismatch":                  "critical",
	"channel-identity-mismatch":    "critical",
	"credential-activation-failed": "high",
	"unpinned-client":              "high",
	"ek-not-endorsed":              "high",
	"ek-chain-invalid":             "high",
	"bootstrap-cert-invalid":       "medium",
	"credential-mismatch":          "medium",
	"node-id-claim-mismatch":       "medium",
	"malformed-client-cert":        "medium",
}

func severityOf(kind string) string {
	if s, ok := severity[kind]; ok {
		return s
	}
	return "medium"
}

// aggregate reduces raw events (and the pinned device set) into the dashboard's
// datasets. now and the windows are parameters so it is deterministic to test.
func aggregate(evs []events.Event, reg *admission.Registry, now time.Time, days, recent int) datasets {
	var ds datasets

	// activity_daily over a fixed window ending today.
	type counts struct{ att, enr, ren int }
	perDay := map[string]*counts{}
	window := make([]string, days)
	for i := 0; i < days; i++ {
		d := now.AddDate(0, 0, -(days - 1 - i)).Format("2006-01-02")
		window[i] = d
		perDay[d] = &counts{}
	}
	bump := func(day, field string) {
		c := perDay[day]
		if c == nil {
			return // outside the window
		}
		switch field {
		case "att":
			c.att++
		case "enr":
			c.enr++
		case "ren":
			c.ren++
		}
	}

	// tiers + detections + per-device state, in one pass.
	tierCount := map[string]int{}
	detCount := map[string]int{}
	dev := map[string]*devState{}
	devOf := func(id string) *devState {
		if dev[id] == nil {
			dev[id] = &devState{}
		}
		return dev[id]
	}

	for _, e := range evs {
		day := e.Time.UTC().Format("2006-01-02")
		switch {
		case e.Result == events.ResultOK && e.Action == events.ActionAttestEvidence:
			bump(day, "att")
			if e.Tier != "" {
				tierCount[e.Tier]++
			}
			s := devOf(e.NodeID)
			if e.Time.After(s.lastSeen) {
				s.lastSeen, s.lastTier = e.Time, e.Tier
			}
		case e.Result == events.ResultOK && e.Action == events.ActionEnrollActivate:
			bump(day, "enr")
			s := devOf(e.NodeID)
			if e.Time.After(s.lastSeen) {
				s.lastSeen = e.Time
			}
		case e.Result == events.ResultOK && e.Action == events.ActionAttestRenew:
			bump(day, "ren")
			s := devOf(e.NodeID)
			if e.Time.After(s.lastSeen) {
				s.lastSeen = e.Time
			}
		case e.Result == events.ResultRejected:
			if e.Detail != "" {
				detCount[e.Detail]++
			}
			if e.NodeID != "" && e.NodeID != "unknown" {
				devOf(e.NodeID).dets++
			}
		}
	}

	for _, d := range window {
		c := perDay[d]
		ds.activity = append(ds.activity, activityRow{d, c.att, c.enr, c.ren})
	}
	for _, t := range []string{events.TierAffirming, events.TierWarning, events.TierContraindicated, events.TierUnknown} {
		if n := tierCount[t]; n > 0 {
			ds.tiers = append(ds.tiers, tierRow{t, n})
		}
	}
	for kind, n := range detCount {
		ds.detections = append(ds.detections, detectRow{kind, n, severityOf(kind), phaseOf(kind)})
	}
	sort.Slice(ds.detections, func(i, j int) bool { return ds.detections[i].Count > ds.detections[j].Count })

	// devices: the enrolled set is the pin registry when available, else whatever
	// nodes appeared in events.
	ids := deviceIDs(reg, dev)
	for _, id := range ids {
		s := dev[id]
		row := deviceRow{NodeID: id, Platform: "—", LastTier: "pending"}
		if s != nil {
			if !s.lastSeen.IsZero() {
				row.LastSeen = s.lastSeen.UTC().Format(time.RFC3339)
			}
			if s.lastTier != "" {
				row.LastTier = s.lastTier
			}
			row.Detections = s.dets
		}
		if reg != nil {
			if e, ok := reg.ByNodeID(id); ok {
				if e.NotAfter != "" {
					row.CertExpires = e.NotAfter
				}
				if e.Platform != "" {
					row.Platform = e.Platform
				}
			}
		}
		ds.devices = append(ds.devices, row)
	}

	// events: the most recent, newest first.
	n := recent
	if n > len(evs) {
		n = len(evs)
	}
	for i := len(evs) - 1; i >= len(evs)-n; i-- {
		e := evs[i]
		ds.feed = append(ds.feed, feedRow{
			Ts: e.Time.UTC().Format(time.RFC3339), NodeID: e.NodeID,
			Action: e.Action, Result: e.Result, Detail: e.Detail,
		})
	}
	return ds
}

func phaseOf(kind string) string {
	switch kind {
	case "bootstrap-cert-invalid", "ek-chain-invalid", "ek-not-endorsed",
		"credential-activation-failed", "node-id-claim-mismatch":
		return events.PhaseEnroll
	default:
		return events.PhaseAttest
	}
}

// deviceIDs is the sorted union of the pinned devices and any nodes seen in events.
func deviceIDs(reg *admission.Registry, dev map[string]*devState) []string {
	set := map[string]bool{}
	if reg != nil {
		for _, id := range reg.NodeIDs() {
			set[id] = true
		}
	}
	for id := range dev {
		if id != "" && id != "unknown" {
			set[id] = true
		}
	}
	ids := make([]string, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func readEvents(path string) ([]events.Event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening events: %w", err)
	}
	defer f.Close()

	var out []events.Event
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var e events.Event
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, fmt.Errorf("parsing event log: %w", err)
		}
		out = append(out, e)
	}
	return out, sc.Err()
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}
