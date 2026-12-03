// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// Periodic attestation. A device attests on a schedule (every 60 minutes by
// default) and renews its credential before it expires. Three ways to run it,
// picked by what the box has:
//
//   - systemd: a oneshot service + timer (schedule install, on a box with systemd)
//   - cron:    a /etc/cron.d entry                (schedule install --mode cron)
//   - loop:    `attest --config CONF --every 60m` kept alive by whatever init
//              the box has (schedule install --mode loop prints the command)
//
// All three run `attest --config CONF`, which reads the bundle's
// fs-attestor.conf so the schedule never carries flags that can drift from it.

// loadConf reads a shell-style KEY="value" env file (the bundle's
// fs-attestor.conf). Relative paths in it are resolved against its directory.
func loadConf(path string) (map[string]string, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	dir, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return nil, "", err
	}
	m := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
		m[strings.TrimSpace(k)] = v
	}
	return m, dir, sc.Err()
}

func confPath(m map[string]string, dir, key, def string) string {
	v := m[key]
	if v == "" {
		v = def
	}
	if v == "" || filepath.IsAbs(v) {
		return v
	}
	return filepath.Join(dir, v)
}

// attestConfig is what a scheduled run needs, from the conf file.
type attestConfig struct {
	collector, serverPin, nodeID, tpm, akCtx, pcrs string
	clientCert, clientKey                          string
}

func attestConfigFrom(path string) (*attestConfig, error) {
	m, dir, err := loadConf(path)
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	withDefault := func(k, def string) string {
		if v := m[k]; v != "" {
			return v
		}
		return def
	}
	c := &attestConfig{
		collector: m["COLLECTOR_URL"], serverPin: m["SERVER_PIN"], nodeID: m["NODE_ID"],
		tpm: withDefault("TPM", defaultTPM), akCtx: withDefault("AK_CTX", defaultAKCtx), pcrs: withDefault("PCRS", defaultPCRs),
		clientCert: confPath(m, dir, "CLIENT_CERT", "state/client.crt"),
		clientKey:  confPath(m, dir, "CLIENT_KEY", "state/client.key"),
	}
	for _, k := range []string{"COLLECTOR_URL", "SERVER_PIN", "NODE_ID"} {
		if m[k] == "" {
			return nil, fmt.Errorf("config %s: %s is not set", path, k)
		}
	}
	if c.collector, err = checkHTTPSURL(c.collector); err != nil {
		return nil, fmt.Errorf("config %s: COLLECTOR_URL: %w", path, err)
	}
	if _, err := parsePins(c.serverPin); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	if _, err := parsePCRSelection(c.pcrs); err != nil {
		return nil, fmt.Errorf("config %s: PCRS: %w", path, err)
	}
	return c, nil
}

// certNotAfter reads the expiry of the current client certificate.
func certNotAfter(path string) (time.Time, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, err
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return time.Time{}, fmt.Errorf("%s: not PEM", path)
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return time.Time{}, err
	}
	return cert.NotAfter, nil
}

// attestOnce runs one round: renew first if the credential is within
// renewBefore of expiry (or already expired), then attest. Returns the EAR.
func attestOnce(c *attestConfig, serverCA string, renewBefore time.Duration, newAgent func(quoteConfig) tpmAgent) ([]byte, error) {
	notAfter, err := certNotAfter(c.clientCert)
	if err != nil {
		return nil, fmt.Errorf("client certificate: %w", err)
	}
	if time.Until(notAfter) < renewBefore {
		httpc, err := dialer(c.clientCert, c.clientKey, serverCA, c.serverPin)
		if err != nil {
			return nil, err
		}
		keyPEM, certPEM, err := renewFlow(httpc, c.collector)
		if err != nil {
			return nil, fmt.Errorf("renew (credential expires %s): %w", notAfter.Format(time.RFC3339), err)
		}
		if err := writeCredential(c.clientKey, keyPEM, c.clientCert, certPEM); err != nil {
			return nil, err
		}
		fmt.Fprintf(os.Stderr, "renewed credential (was expiring %s)\n", notAfter.Format(time.RFC3339))
	}
	httpc, err := dialer(c.clientCert, c.clientKey, serverCA, c.serverPin)
	if err != nil {
		return nil, err
	}
	ag := newAgent(c.quoteCfg())
	return attestFlow(ag, httpc, c.collector)
}

// quoteCfg mirrors clientFlags.quoteCfg, with the default tool names.
func (c *attestConfig) quoteCfg() quoteConfig {
	return quoteConfig{
		nodeID: c.nodeID, pcrs: c.pcrs, akCtx: c.akCtx, tpm: c.tpm, agentVer: Version,
		quoteCmd: "tpm2_quote", pcrreadCmd: "tpm2_pcrread",
	}
}

// attestLoop attests now and then every interval until ctx ends, logging
// failures and carrying on: a missed round is the collector's finding, not a
// reason for the device to stop trying. maxRounds <= 0 means forever.
func attestLoop(ctx context.Context, every time.Duration, maxRounds int, round func() error) int {
	n := 0
	for {
		n++
		if err := round(); err != nil {
			fmt.Fprintf(os.Stderr, "%s attest round %d failed: %v\n", time.Now().UTC().Format(time.RFC3339), n, err)
		}
		if maxRounds > 0 && n >= maxRounds {
			return n
		}
		select {
		case <-ctx.Done():
			return n
		case <-time.After(every):
		}
	}
}

// --- schedule install / remove ---

const scheduleName = "fs-tpm-attest"

// cronSpec turns an interval into a cron schedule. Minute granularity: an
// interval under an hour must divide 60; one of whole hours must divide 24.
// offset spreads the start minute per device so a fleet does not attest in
// lockstep.
func cronSpec(every time.Duration, offset int) (string, error) {
	mins := int(every / time.Minute)
	if mins <= 0 || every%time.Minute != 0 {
		return "", fmt.Errorf("interval %s must be whole minutes", every)
	}
	switch {
	case mins < 60:
		if 60%mins != 0 {
			return "", fmt.Errorf("interval %s does not divide an hour; use the loop mode", every)
		}
		return fmt.Sprintf("%d-59/%d * * * *", offset%mins, mins), nil
	case mins%60 == 0 && (mins/60) <= 24 && 24%(mins/60) == 0:
		return fmt.Sprintf("%d */%d * * *", offset%60, mins/60), nil
	}
	return "", fmt.Errorf("interval %s does not fit cron; use the loop mode (attest --every)", every)
}

// safePathRE is what a path may contain to be written unquoted into a unit file
// or cron line: no whitespace, no newline, no systemd "%" specifier or cron "%"
// newline, no shell metacharacters.
var safePathRE = regexp.MustCompile(`^/[A-Za-z0-9._/+@:-]*$`)

// scheduleFiles renders the systemd unit+timer or the cron.d entry.
func scheduleFiles(mode, exe, conf string, every time.Duration, offset int) (map[string]string, error) {
	for _, p := range []string{exe, conf} {
		if !safePathRE.MatchString(p) {
			return nil, fmt.Errorf("path %q must be absolute and use only [A-Za-z0-9._/+@:-]", p)
		}
	}
	if every < time.Minute || every%time.Second != 0 {
		return nil, fmt.Errorf("interval %s must be whole seconds and at least 1m", every)
	}
	cmd := fmt.Sprintf("%s attest --config %s", exe, conf)
	switch mode {
	case "systemd":
		return map[string]string{
			scheduleName + ".service": fmt.Sprintf(`[Unit]
Description=TPM attestation to the Fluidstack collector (fs-tpm-attestor)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=%s
`, cmd),
			scheduleName + ".timer": fmt.Sprintf(`[Unit]
Description=Attest every %s

[Timer]
OnBootSec=2min
OnUnitActiveSec=%ds
RandomizedDelaySec=%ds
Persistent=true
Unit=%s.service

[Install]
WantedBy=timers.target
`, every, int(every/time.Second), offset%300+1, scheduleName),
		}, nil
	case "cron":
		spec, err := cronSpec(every, offset)
		if err != nil {
			return nil, err
		}
		return map[string]string{
			scheduleName: fmt.Sprintf("# fs-tpm-attestor: attest every %s (installed by `fs-tpm-attestor schedule install`)\n%s root %s >/dev/null 2>&1\n", every, spec, cmd),
		}, nil
	}
	return nil, fmt.Errorf("unknown mode %q", mode)
}

// detectMode picks systemd when it is running, else cron.d if present, else loop.
func detectMode() string {
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		if _, err := exec.LookPath("systemctl"); err == nil {
			return "systemd"
		}
	}
	if st, err := os.Stat("/etc/cron.d"); err == nil && st.IsDir() {
		return "cron"
	}
	return "loop"
}

func runSchedule(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: fs-tpm-attestor schedule install|remove|show [flags]")
	}
	fs := flag.NewFlagSet("schedule", flag.ExitOnError)
	conf := fs.String("config", "", "bundle fs-attestor.conf the scheduled run reads (required for install)")
	every := fs.Duration("every", 60*time.Minute, "attestation interval")
	mode := fs.String("mode", "auto", "auto|systemd|cron|loop")
	unitDir := fs.String("unit-dir", "/etc/systemd/system", "where systemd units go")
	cronDir := fs.String("cron-dir", "/etc/cron.d", "where the cron entry goes")
	exe := fs.String("exe", "", "attestor path to schedule (default: this executable)")
	dry := fs.Bool("dry-run", false, "print what would be written, write nothing")
	_ = fs.Parse(args[1:])

	if *exe == "" {
		e, err := os.Executable()
		if err != nil {
			return err
		}
		*exe = e
	}
	m := *mode
	if m == "auto" {
		m = detectMode()
	}
	offset := rand.IntN(300) //nolint:gosec // spread, not secrecy

	switch args[0] {
	case "show":
		fmt.Printf("mode=%s every=%s exe=%s\n", m, *every, *exe)
		return nil
	case "remove":
		return removeSchedule(*unitDir, *cronDir, *dry)
	case "install":
	default:
		return fmt.Errorf("unknown schedule command %q", args[0])
	}
	if *conf == "" {
		return fmt.Errorf("schedule install: --config is required")
	}
	confAbs, err := filepath.Abs(*conf)
	if err != nil {
		return err
	}
	if _, err := attestConfigFrom(confAbs); err != nil {
		return err
	}
	if m == "loop" {
		fmt.Printf("no systemd or cron.d here; run this under the box's init to attest every %s:\n  %s attest --config %s --every %s\n", *every, *exe, confAbs, *every)
		return nil
	}
	files, err := scheduleFiles(m, *exe, confAbs, *every, offset)
	if err != nil {
		return err
	}
	dir := *unitDir
	if m == "cron" {
		dir = *cronDir
	}
	for name, body := range files {
		path := filepath.Join(dir, name)
		if *dry {
			fmt.Printf("---- %s\n%s", path, body)
			continue
		}
		if err := writeFileAtomic(path, []byte(body), 0o644); err != nil {
			return fmt.Errorf("writing %s: %w", path, err)
		}
		fmt.Printf("wrote %s\n", path)
	}
	if *dry {
		return nil
	}
	if m == "systemd" {
		for _, a := range [][]string{{"daemon-reload"}, {"enable", "--now", scheduleName + ".timer"}} {
			if out, err := exec.Command("systemctl", a...).CombinedOutput(); err != nil {
				return fmt.Errorf("systemctl %s: %v: %s", strings.Join(a, " "), err, strings.TrimSpace(string(out)))
			}
		}
		fmt.Printf("enabled %s.timer: attests every %s (first run 2 min after boot)\n", scheduleName, *every)
	} else {
		fmt.Printf("cron entry installed: attests every %s\n", *every)
	}
	return nil
}

// loopContext ends on SIGTERM/SIGINT so a supervised loop stops cleanly.
func loopContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-ch
		cancel()
	}()
	return ctx, cancel
}

// removeSchedule disables and deletes whatever schedule install wrote.
func removeSchedule(unitDir, cronDir string, dry bool) error {
	timer := filepath.Join(unitDir, scheduleName+".timer")
	units := 0
	for _, p := range []string{timer, filepath.Join(unitDir, scheduleName+".service"), filepath.Join(cronDir, scheduleName)} {
		if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if dry {
			fmt.Printf("would remove %s\n", p)
			continue
		}
		if p == timer {
			if out, err := exec.Command("systemctl", "disable", "--now", scheduleName+".timer").CombinedOutput(); err != nil {
				fmt.Fprintf(os.Stderr, "warning: systemctl disable: %v: %s\n", err, strings.TrimSpace(string(out)))
			}
		}
		if err := os.Remove(p); err != nil {
			return err
		}
		if strings.HasPrefix(p, unitDir) {
			units++
		}
		fmt.Printf("removed %s\n", p)
	}
	if units > 0 {
		if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl daemon-reload: %v: %s", err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}
