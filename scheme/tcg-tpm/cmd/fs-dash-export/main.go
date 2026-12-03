// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Command fs-dash-export ships the collector's interaction log to the attestation
// dashboard. Point it at the collector's --events-file (and, for credential
// expiry and pinned identities, its pin registry).
//
// The primary mode pushes the raw log and registry to the dashboard's ingest
// route, which stores and aggregates them itself:
//
//	fs-dash-export --events ./events.jsonl --pins ./pins.json \
//	    --tofu ./tofu.json --anchor tpm_enrollment_ca=./pki/enrollment-ca.crt \
//	    --push https://dashboard/api/attest --token-file ingest.tok
//
// The site mode sends the same payload to the site's export service instead
// (site-export-contract.md: POST /ingest/attest), signed with the site collector
// key so central can verify it after pulling it from the site. The body is
// serialised once, those bytes are signed, those bytes are sent:
//
//	SITE_COLLECTOR_KEY=/etc/site/collector.key fs-dash-export --events ./events.jsonl \
//	    --site wdl2 --site-push http://site-export:9470 --site-token-file ingest.tok
//
// Both modes may run in one invocation during migration; they share one payload.
//
// --tofu adds the baseline's golden-measurement record (the reference values
// per firmware class) and --anchor, repeatable, adds a public CA certificate the
// collector trusts, by role. Only certificates are ever read: a file that also
// holds a private key is refused outright rather than filtered.
//
// Events are deduplicated server-side by content, so the whole log is pushed
// every time and only new lines land -- the simplest thing that is correct, and
// it means a missed run never loses anything.
//
// --out keeps the older file export (five aggregated JSON datasets) for anything
// that still reads those.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/events"
	"github.com/veraison/services/scheme/tcg-tpm/sitesign"
)

type flags struct {
	eventsPath, pinsPath, outDir string
	tofuPath                     string
	anchors                      anchorFlags
	pushURL, tokenFile, site     string
	sitePushURL, siteTokenFile   string
	siteKeyPath, siteKID         string
	collectorVersion             string
	days, recent                 int
}

// anchorFlags collects repeated --anchor kind=path pairs. The kind is the role the
// certificate plays for the collector (tpm_enrollment_ca, tpm_bootstrap_ca,
// tpm_ek_root, tpm_server_ca, tpm_veraison_ca); the dashboard groups by it.
type anchorFlags []anchorSpec

type anchorSpec struct{ kind, path string }

func (a *anchorFlags) String() string {
	var parts []string
	for _, s := range *a {
		parts = append(parts, s.kind+"="+s.path)
	}
	return strings.Join(parts, ",")
}

func (a *anchorFlags) Set(v string) error {
	kind, path, ok := strings.Cut(v, "=")
	if !ok || kind == "" || path == "" {
		return fmt.Errorf("--anchor wants kind=path, got %q", v)
	}
	if !strings.HasPrefix(kind, "tpm_") {
		return fmt.Errorf("--anchor kind %q must start with tpm_ (it is a Veraison-side anchor)", kind)
	}
	*a = append(*a, anchorSpec{kind: kind, path: path})
	return nil
}

func parseFlags(f *flags) {
	flag.StringVar(&f.eventsPath, "events", "", "collector --events-file JSONL log (required)")
	flag.StringVar(&f.pinsPath, "pins", "", "collector pin registry JSON: credential expiry and pinned identities (optional)")
	flag.StringVar(&f.tofuPath, "tofu", "", "baseline --tofu-file JSON: golden PCRs per firmware class (optional)")
	flag.Var(&f.anchors, "anchor", "kind=path of a public CA certificate the collector trusts; repeatable (optional)")
	flag.StringVar(&f.pushURL, "push", "", "dashboard ingest URL (.../api/attest); pushes the log and registry")
	flag.StringVar(&f.tokenFile, "token-file", "", "file holding the dashboard ingest token (else $FS_DASH_TOKEN)")
	flag.StringVar(&f.site, "site", "", "site slug to record when the token is not site-scoped (optional for --push, required for --site-push)")
	flag.StringVar(&f.sitePushURL, "site-push", "", "site export service base URL (or its .../ingest/attest route); signs and pushes the payload there")
	flag.StringVar(&f.siteTokenFile, "site-token-file", "", "file holding the site ingest token (else $SITE_INGEST_TOKEN)")
	flag.StringVar(&f.siteKeyPath, "site-key", "", "site collector private key, PKCS#8 PEM Ed25519 (else $SITE_COLLECTOR_KEY)")
	flag.StringVar(&f.siteKID, "site-kid", "", "key id to send as X-Site-Key-Id (else the <site-key>.kid sidecar)")
	flag.StringVar(&f.collectorVersion, "collector-version", "", "collector version to stamp on pushed events (optional)")
	flag.StringVar(&f.outDir, "out", "", "if set, also write the five aggregated dataset JSON files here")
	flag.IntVar(&f.days, "days", 14, "number of days in the --out activity window")
	flag.IntVar(&f.recent, "recent", 20, "number of recent interactions in the --out events feed")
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
	var f flags
	parseFlags(&f)

	if f.eventsPath == "" {
		return fmt.Errorf("--events is required")
	}
	if f.pushURL == "" && f.sitePushURL == "" && f.outDir == "" {
		return fmt.Errorf("nothing to do: give --push, --site-push and/or --out")
	}
	if f.sitePushURL != "" && f.site == "" {
		return fmt.Errorf("--site-push needs --site: the site service rejects a body that does not name its site")
	}
	evs, err := readEvents(f.eventsPath)
	if err != nil {
		return err
	}
	var reg *admission.Registry
	if f.pinsPath != "" {
		if reg, err = admission.LoadRegistry(f.pinsPath); err != nil {
			return fmt.Errorf("pin registry: %w", err)
		}
	}

	if f.pushURL != "" || f.sitePushURL != "" {
		p := buildPayload(evs, reg, f.site, f.collectorVersion)
		if f.tofuPath != "" {
			if p.GoldenRIMs, err = readTOFU(f.tofuPath); err != nil {
				return err
			}
		}
		for _, a := range f.anchors {
			ta, err := readAnchor(a)
			if err != nil {
				return err
			}
			p.TrustAnchors = append(p.TrustAnchors, ta)
		}
		// Credentials and the signing key are loaded before either push so a
		// misconfigured site mode fails before anything reaches the dashboard.
		var token string
		if f.pushURL != "" {
			if token, err = loadToken(f.tokenFile); err != nil {
				return err
			}
		}
		var signer *sitesign.Signer
		var siteToken string
		if f.sitePushURL != "" {
			keyPath := f.siteKeyPath
			if keyPath == "" {
				keyPath = os.Getenv(sitesign.EnvKeyPath)
			}
			if signer, err = sitesign.Load(keyPath, f.siteKID); err != nil {
				return err
			}
			if siteToken, err = loadSiteToken(f.siteTokenFile); err != nil {
				return err
			}
		}
		if f.pushURL != "" {
			res, err := push(f.pushURL, token, p)
			if err != nil {
				return err
			}
			fmt.Printf("pushed %d events to %s: %d new, %d already known; %d devices, %d golden RIMs, %d trust anchors\n",
				res.Received, f.pushURL, res.Inserted, res.Duplicate, res.Devices, res.GoldenRIMs, res.TrustAnchors)
		}
		if f.sitePushURL != "" {
			url := siteIngestURL(f.sitePushURL)
			res, err := pushSite(url, siteToken, signer, p)
			if err != nil {
				return err
			}
			state := "stored"
			if res.Dup {
				state = "already stored (dup)"
			}
			fmt.Printf("site: %s record %s %s as seq %d, kid %s, %d events (%d with EAR)\n",
				url, res.ID, state, res.Seq, signer.KeyID, len(p.Events), countEAR(p.Events))
		}
	}

	if f.outDir != "" {
		ds := aggregate(evs, reg, time.Now().UTC(), f.days, f.recent)
		if err := os.MkdirAll(f.outDir, 0o755); err != nil {
			return err
		}
		for name, v := range map[string]any{
			"activity_daily.json": ds.activity,
			"tiers.json":          ds.tiers,
			"detections.json":     ds.detections,
			"devices.json":        ds.devices,
			"events.json":         ds.feed,
		} {
			if err := writeJSON(filepath.Join(f.outDir, name), v); err != nil {
				return err
			}
		}
		fmt.Printf("wrote 5 datasets to %s from %d events\n", f.outDir, len(evs))
	}
	return nil
}

// --- push mode: the dashboard's /api/attest ---

// payload is what /api/attest accepts (schema 1). Events go verbatim -- the
// dashboard's field names are the collector's -- and devices are the pin
// registry's entries, whose JSON tags already match.
type payload struct {
	Schema           int               `json:"schema"`
	CollectorVersion string            `json:"collector_version,omitempty"`
	Site             string            `json:"site,omitempty"`
	Devices          []admission.Entry `json:"devices"`
	Events           []events.Event    `json:"events"`
	GoldenRIMs       []goldenRIM       `json:"golden_rims,omitempty"`
	TrustAnchors     []trustAnchor     `json:"trust_anchors,omitempty"`
}

// goldenRIM mirrors fs-tpm-baseline's tofuRecord (its JSON is the contract; the
// baseline is a separate main package). Fields absent on older records stay
// empty and the dashboard shows the record as composite-only.
type goldenRIM struct {
	Class       string            `json:"class"`
	NodeID      string            `json:"node_id"`
	PCRs        []int             `json:"pcrs"`
	PCRDigest   string            `json:"pcr_digest"`
	PCRValues   map[string]string `json:"pcr_values,omitempty"`
	CoRIMSHA256 string            `json:"corim_sha256,omitempty"`
	BaselinedAt time.Time         `json:"baselined_at"`
}

// trustAnchor is one public CA certificate the collector trusts. The dashboard
// parses the PEM itself (subject, validity, fingerprint); this side only names
// the role and where it came from.
type trustAnchor struct {
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	PEM        string `json:"pem"`
	Provenance string `json:"provenance,omitempty"`
}

type pushResult struct {
	Received     int `json:"events_received"`
	Inserted     int `json:"events_inserted"`
	Duplicate    int `json:"events_duplicate"`
	Devices      int `json:"devices"`
	GoldenRIMs   int `json:"golden_rims"`
	TrustAnchors int `json:"trust_anchors"`
}

// readTOFU loads the baseline's TOFU store: a JSON object keyed by class.
func readTOFU(path string) ([]goldenRIM, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("tofu file: %w", err)
	}
	var recs map[string]goldenRIM
	if err := json.Unmarshal(data, &recs); err != nil {
		return nil, fmt.Errorf("tofu file %s: %w", path, err)
	}
	out := make([]goldenRIM, 0, len(recs))
	for class, r := range recs {
		if r.Class == "" {
			r.Class = class
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Class < out[j].Class })
	return out, nil
}

// readAnchor loads one public certificate for the push. It refuses a file that
// carries any private key: the PKI directory keeps .key files next to the .crt
// files, and a typo must fail loudly rather than ship a key to the dashboard.
func readAnchor(a anchorSpec) (trustAnchor, error) {
	data, err := os.ReadFile(a.path)
	if err != nil {
		return trustAnchor{}, fmt.Errorf("anchor %s: %w", a.kind, err)
	}
	var certs []string
	rest := data
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if strings.Contains(blk.Type, "PRIVATE KEY") {
			return trustAnchor{}, fmt.Errorf("anchor %s: %s holds a %s; only public certificates are pushed", a.kind, a.path, blk.Type)
		}
		if blk.Type == "CERTIFICATE" {
			if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
				return trustAnchor{}, fmt.Errorf("anchor %s: %s: %w", a.kind, a.path, err)
			}
			certs = append(certs, string(pem.EncodeToMemory(blk)))
		}
	}
	if len(certs) != 1 {
		return trustAnchor{}, fmt.Errorf("anchor %s: %s holds %d certificates, want exactly 1", a.kind, a.path, len(certs))
	}
	base := filepath.Base(a.path)
	host, _ := os.Hostname()
	return trustAnchor{
		Kind:       a.kind,
		Name:       strings.TrimSuffix(base, filepath.Ext(base)),
		PEM:        certs[0],
		Provenance: fmt.Sprintf("pushed by fs-dash-export from %s on %s", a.path, host),
	}, nil
}

func buildPayload(evs []events.Event, reg *admission.Registry, site, version string) payload {
	p := payload{Schema: 1, CollectorVersion: version, Site: site, Events: evs}
	if p.Events == nil {
		p.Events = []events.Event{}
	}
	p.Devices = []admission.Entry{}
	if reg != nil {
		for _, id := range reg.NodeIDs() {
			if e, ok := reg.ByNodeID(id); ok {
				p.Devices = append(p.Devices, e)
			}
		}
	}
	return p
}

// loadToken reads the ingest token from the file (preferred: it stays out of the
// process list and shell history) or from $FS_DASH_TOKEN.
func loadToken(path string) (string, error) {
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("token file: %w", err)
		}
		if t := strings.TrimSpace(string(b)); t != "" {
			return t, nil
		}
		return "", fmt.Errorf("token file %s is empty", path)
	}
	if t := strings.TrimSpace(os.Getenv("FS_DASH_TOKEN")); t != "" {
		return t, nil
	}
	return "", fmt.Errorf("--push needs --token-file or $FS_DASH_TOKEN")
}

func push(url, token string, p payload) (pushResult, error) {
	var res pushResult
	body, err := json.Marshal(p)
	if err != nil {
		return res, err
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return res, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	// Default transport: TLS is verified. A dashboard with a private CA is a
	// deployment matter (trust the CA on this host), not a flag here.
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return res, fmt.Errorf("push: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return res, fmt.Errorf("push: %s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	if err := json.Unmarshal(data, &res); err != nil {
		return res, fmt.Errorf("push: unexpected response: %s", strings.TrimSpace(string(data)))
	}
	return res, nil
}

// --- site push mode: the site export service's /ingest/attest ---

// siteResult is the ingest listener's reply: 201 {seq,id} stored, 200
// {seq,id,dup:true} when that (collection, id) was already there.
type siteResult struct {
	Seq int64  `json:"seq"`
	ID  string `json:"id"`
	Dup bool   `json:"dup"`
}

// siteIngestURL accepts the service base URL (http://host:9470) or the route
// itself, so a script can pass either without producing a double path.
func siteIngestURL(u string) string {
	u = strings.TrimRight(u, "/")
	if strings.HasSuffix(u, "/ingest/attest") {
		return u
	}
	return u + "/ingest/attest"
}

// loadSiteToken reads the site ingest bearer token from the file, else from
// $SITE_INGEST_TOKEN. It is a local credential that never leaves the site, but
// still never belongs on a command line.
func loadSiteToken(path string) (string, error) {
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("site token file: %w", err)
		}
		if t := strings.TrimSpace(string(b)); t != "" {
			return t, nil
		}
		return "", fmt.Errorf("site token file %s is empty", path)
	}
	if t := strings.TrimSpace(os.Getenv("SITE_INGEST_TOKEN")); t != "" {
		return t, nil
	}
	return "", fmt.Errorf("--site-push needs --site-token-file or $SITE_INGEST_TOKEN")
}

// recordID is the producer's id for the record: the hex sha256 of the body
// bytes. The whole log is pushed every run, so two runs with nothing new send
// the same bytes and the site answers dup; a run with one more event is a new
// record. It is an idempotency key only; central verifies the signature, not
// this id.
func recordID(body []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(body))
}

func countEAR(evs []events.Event) int {
	n := 0
	for _, e := range evs {
		if e.EAR != "" {
			n++
		}
	}
	return n
}

// signedRequest serialises the payload once and builds the ingest request around
// exactly those bytes: the signature covers them, the body is them. Nothing
// between here and the wire re-encodes the body.
func signedRequest(url, token string, signer *sitesign.Signer, p payload) (*http.Request, []byte, error) {
	body, err := json.Marshal(p)
	if err != nil {
		return nil, nil, err
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.ContentLength = int64(len(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set(sitesign.HeaderKeyID, signer.KeyID)
	req.Header.Set(sitesign.HeaderSignature, signer.Sign(body))
	// Not part of contract v1's signed material; the site may take it as the
	// record id or derive its own. Idempotency only.
	req.Header.Set("X-Site-Record-Id", recordID(body))
	return req, body, nil
}

func pushSite(url, token string, signer *sitesign.Signer, p payload) (siteResult, error) {
	var res siteResult
	req, _, err := signedRequest(url, token, signer, p)
	if err != nil {
		return res, err
	}
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return res, fmt.Errorf("site push: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return res, fmt.Errorf("site push: %s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	if err := json.Unmarshal(data, &res); err != nil {
		return res, fmt.Errorf("site push: unexpected response: %s", strings.TrimSpace(string(data)))
	}
	if resp.StatusCode == http.StatusOK && !res.Dup {
		// The contract reserves 200 for the duplicate case; an honest 200 without
		// dup is a service that did not read it, worth seeing in the log.
		res.Dup = true
	}
	return res, nil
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
	"ak-not-bound":                 "critical",
	"unpinned-client":              "high",
	"ek-not-endorsed":              "high",
	"ek-chain-invalid":             "high",
	"bootstrap-ek-mismatch":        "critical",
	"bootstrap-credential-reused":  "high",
	"bootstrap-unbound":            "medium",
	"bootstrap-cert-invalid":       "medium",
	"credential-mismatch":          "medium",
	"node-id-claim-mismatch":       "medium",
	"malformed-client-cert":        "medium",
	"spdm-node-mismatch":           "high",
	"spdm-nonce-mismatch":          "high",
	"host-kind-mismatch":           "high",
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
		case e.Result == events.ResultOK && (e.Action == events.ActionAttestEvidence || e.Action == events.ActionSPDMEvidence ||
			e.Action == events.ActionSPIREEvidence):
			bump(day, "att")
			if e.Tier != "" {
				tierCount[e.Tier]++
			}
			s := devOf(e.NodeID)
			if e.Time.After(s.lastSeen) {
				s.lastSeen, s.lastTier = e.Time, e.Tier
			}
		case e.Result == events.ResultOK && (e.Action == events.ActionEnrollActivate || e.Action == events.ActionEnrollHost):
			bump(day, "enr")
			s := devOf(e.NodeID)
			if e.Time.After(s.lastSeen) {
				s.lastSeen = e.Time
			}
		case e.Result == events.ResultOK && (e.Action == events.ActionAttestRenew || e.Action == events.ActionSPDMRenew):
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
