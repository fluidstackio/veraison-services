// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
)

// splitScript returns a script's header, the payload, and the payload sha-256
// and start offset the header records.
func splitScript(t testing.TB, script []byte) (header string, payload []byte, wantSHA string, start int) {
	t.Helper()
	m := regexp.MustCompile(`(?m)^PAYLOAD_START=([0-9]+)$`).FindSubmatch(script)
	if m == nil {
		t.Fatal("no PAYLOAD_START in the header")
	}
	start, _ = strconv.Atoi(string(m[1]))
	if start < 2 || start > len(script)+1 {
		t.Fatalf("PAYLOAD_START %d out of range", start)
	}
	s := regexp.MustCompile(`(?m)^PAYLOAD_SHA256='([0-9a-f]{64})'$`).FindSubmatch(script)
	if s == nil {
		t.Fatal("no PAYLOAD_SHA256 in the header")
	}
	return string(script[:start-1]), script[start-1:], string(s[1]), start
}

func TestOnboard_IssuesScript(t *testing.T) {
	e := setup(t)
	ssrv, client, store := withOnboarding(t, e)
	amd := filepath.Join(t.TempDir(), "fs-tpm-attestor")
	if err := os.WriteFile(amd, []byte("#!/bin/sh\necho amd64\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	builds, err := loadAttestorBuilds(map[string]string{"amd64": amd})
	if err != nil {
		t.Fatal(err)
	}
	e.c.attestors["amd64"] = builds["amd64"]
	ek := strings.Repeat("4d", 32)

	resp := postOnboard(t, client, ssrv.URL, onboardRequest{
		NodeID: "gpu-node-7", EKSHA256: ek, Platform: "dell-xe9680", Arch: "amd64", Validity: "72h", Format: "script",
	})
	if resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("status %s: %s", resp.Status, b)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/x-shellscript" {
		t.Fatalf("content-type %q", ct)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, `filename="enroll-gpu-node-7.sh"`) {
		t.Fatalf("content-disposition %q", cd)
	}
	fp := resp.Header.Get("X-Onboard-Fingerprint")
	notAfter := resp.Header.Get("X-Onboard-Not-After")
	script, _ := io.ReadAll(resp.Body)

	header, payload, wantSHA, _ := splitScript(t, script)
	if !strings.HasPrefix(header, "#!/bin/sh\n") || !strings.HasSuffix(header, "exit 0\n") {
		t.Fatalf("header framing:\n%s", header)
	}
	if sum := sha256.Sum256(payload); hex.EncodeToString(sum[:]) != wantSHA {
		t.Fatal("payload sha-256 in the header does not match the payload")
	}
	for _, want := range []string{"NODE_ID='gpu-node-7'", "EK_SHA256='" + ek + "'", "NOT_AFTER='" + notAfter + "'", fp} {
		if !strings.Contains(header, want) {
			t.Fatalf("header lacks %q", want)
		}
	}
	if placeholderRe.MatchString(header) {
		t.Fatal("header has unrendered placeholders")
	}
	files := readBundle(t, payload)
	if got := string(files["gpu-node-7/fs-tpm-attestor"].data); got != "#!/bin/sh\necho amd64\n" {
		t.Fatalf("the amd64 attestor build is not in the payload: %q", got)
	}
	for name, mode := range map[string]int64{
		"first-boot.sh": 0o755, "fs-attestor.conf": 0o600, "bootstrap/bootstrap.key": 0o600, "bootstrap/bootstrap.crt": 0o644,
	} {
		if f, ok := files["gpu-node-7/"+name]; !ok || f.mode != mode {
			t.Fatalf("%s: present %v mode %o", name, ok, f.mode)
		}
	}
	if rec, ok := store.get(fp); !ok || rec.Status != onboardIssued || rec.NodeID != "gpu-node-7" || rec.EKSHA256 != ek {
		t.Fatalf("the credential was not recorded before the script was returned: %+v", rec)
	}
}

func TestOnboard_ScriptNeedsAnAttestorBuild(t *testing.T) {
	e := setup(t)
	ssrv, client, _ := withOnboarding(t, e)
	resp := postOnboard(t, client, ssrv.URL, onboardRequest{
		NodeID: "gpu-node-8", EKSHA256: strings.Repeat("5e", 32), Arch: "riscv64", Format: "script",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %s", resp.Status)
	}
}

// --- running the script ---------------------------------------------------

// scriptEnv is one node's worth of state for running enroll-<node>.sh: a fake
// attestor or the real one, fake tpm2-tools on PATH, and a prefix to unpack to.
type scriptEnv struct {
	t        *testing.T
	dir      string // world-readable, so an unprivileged run can read the script
	prefix   string
	fakeBin  string // fake tpm2-tools
	tpmState string // FAKETPM_DIR
	logPath  string // the fake attestor's argv log
}

// fakeAttestor records each invocation, writes the client cert enroll would,
// and fails provision with FAKE_PROVISION_FAIL when set.
const fakeAttestor = `#!/bin/sh
printf '%s\n' "$*" >>"$FAKE_ATTESTOR_LOG"
case $1 in
    provision)
        if [ -n "${FAKE_PROVISION_FAIL:-}" ]; then echo "$FAKE_PROVISION_FAIL" >&2; exit 1; fi ;;
    enroll)
        while [ $# -gt 0 ]; do
            if [ "$1" = --out-cert ]; then echo cert >"$2"; fi
            shift
        done ;;
esac
exit 0
`

var scriptTools = []string{
	"tpm2_getcap", "tpm2_createek", "tpm2_evictcontrol", "tpm2_nvread", "tpm2_readpublic",
	"tpm2_createak", "tpm2_flushcontext", "tpm2_startauthsession", "tpm2_policysecret",
	"tpm2_activatecredential", "tpm2_quote", "tpm2_pcrread", "tpm2_getekcertificate",
}

func newScriptEnv(t *testing.T) *scriptEnv {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the enroll script targets Linux nodes; run this suite in the Linux container")
	}
	if os.Geteuid() != 0 {
		t.Skip("the enroll script runs as root; run this suite as root in the container")
	}
	dir, err := os.MkdirTemp("", "enroll-script-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	s := &scriptEnv{
		t: t, dir: dir, prefix: filepath.Join(dir, "opt"), fakeBin: filepath.Join(dir, "bin"),
		tpmState: filepath.Join(dir, "tpm"), logPath: filepath.Join(dir, "attestor.log"),
	}
	fake, err := os.ReadFile("../packaging/testdata/faketpm.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{s.fakeBin, s.tpmState} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, tool := range scriptTools {
		if err := os.WriteFile(filepath.Join(s.fakeBin, tool), fake, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// script builds enroll-<node>.sh for node with the given attestor and
// bootstrap certificate, and writes it into the env.
func (s *scriptEnv) script(node string, attestor, bootCert []byte, notAfter time.Time) string {
	s.t.Helper()
	body, err := buildScript(bundleInputs{
		nodeID: node, platform: "dell-xe9680", collectorURL: "https://collector.example:9444",
		serverPin: strings.Repeat("0f", 32), ekSHA256: strings.Repeat("6a", 32), fingerprint: strings.Repeat("7b", 32),
		notAfter: notAfter, bootstrapCert: bootCert, bootstrapKey: []byte("-----BEGIN EC PRIVATE KEY-----\n"),
		attestor: attestor, packagingDir: "../packaging",
	})
	if err != nil {
		s.t.Fatal(err)
	}
	p := filepath.Join(s.dir, "enroll-"+node+".sh")
	if err := os.WriteFile(p, body, 0o644); err != nil {
		s.t.Fatal(err)
	}
	return p
}

type runResult struct {
	code   int
	output string
}

// run executes `sh script args...` with the fake tools on PATH unless noTools.
func (s *scriptEnv) run(script string, cred *syscall.Credential, noTools bool, extraEnv []string, args ...string) runResult {
	s.t.Helper()
	path := "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	if !noTools {
		path = s.fakeBin + ":" + path
	}
	cmd := exec.Command("sh", append([]string{script}, args...)...)
	cmd.Dir = s.dir
	cmd.Env = append([]string{
		"PATH=" + path, "FAKETPM_DIR=" + s.tpmState, "FAKE_ATTESTOR_LOG=" + s.logPath, "HOME=" + s.dir,
	}, extraEnv...)
	if cred != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	}
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		s.t.Fatal(err)
	}
	return runResult{code, string(out)}
}

func (s *scriptEnv) attestorLog() string {
	b, err := os.ReadFile(s.logPath)
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		s.t.Fatal(err)
	}
	return string(b)
}

func mustFail(t *testing.T, r runResult, want string) {
	t.Helper()
	if r.code == 0 {
		t.Fatalf("script succeeded, want failure containing %q:\n%s", want, r.output)
	}
	if !strings.Contains(r.output, want) {
		t.Fatalf("want %q in:\n%s", want, r.output)
	}
}

func mustPass(t *testing.T, r runResult) {
	t.Helper()
	if r.code != 0 {
		t.Fatalf("script failed (%d):\n%s", r.code, r.output)
	}
}

func fileMode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

var future = time.Now().Add(72 * time.Hour)

func TestScript_EnrollsWithFakeAttestor(t *testing.T) {
	s := newScriptEnv(t)
	sc := s.script("node-a", []byte(fakeAttestor), []byte("cert\n"), future)

	mustPass(t, s.run(sc, nil, false, nil, "--prefix", s.prefix, "--tpm-device", "/dev/null"))

	dest := filepath.Join(s.prefix, "node-a")
	log := s.attestorLog()
	for _, want := range []string{
		"provision --tpm device:/dev/null --ek-ctx 0x81010001 --ak-ctx 0x81010002 --bootstrap-cert bootstrap/bootstrap.crt",
		"enroll --collector https://collector.example:9444 --server-pin " + strings.Repeat("0f", 32),
		"--node-id node-a", "--platform dell-xe9680",
		"schedule install --config " + dest + "/fs-attestor.conf --every 60m --mode auto",
	} {
		if !strings.Contains(log, want) {
			t.Fatalf("attestor log lacks %q:\n%s", want, log)
		}
	}
	for p, want := range map[string]os.FileMode{
		dest: 0o700, dest + "/bootstrap": 0o700, dest + "/state": 0o700, dest + "/ek": 0o700,
		dest + "/bootstrap/bootstrap.key": 0o600, dest + "/fs-attestor.conf": 0o600, dest + "/fs-tpm-attestor": 0o755,
	} {
		if got := fileMode(t, p); got != want {
			t.Errorf("%s mode %o want %o", p, got, want)
		}
	}
	if entries, _ := filepath.Glob(filepath.Join(s.prefix, ".enroll-*")); len(entries) != 0 {
		t.Fatalf("staging left behind: %v", entries)
	}

	// The node is now enrolled: a second run is refused, --force goes ahead.
	mustFail(t, s.run(sc, nil, false, nil, "--prefix", s.prefix, "--tpm-device", "/dev/null"), "already enrolled")
	mustPass(t, s.run(sc, nil, false, nil, "--prefix", s.prefix, "--tpm-device", "/dev/null", "--force"))
	if n := strings.Count(s.attestorLog(), "enroll --collector"); n != 2 {
		t.Fatalf("enroll ran %d times, want 2", n)
	}
}

func TestScript_CheckSpendsNothing(t *testing.T) {
	s := newScriptEnv(t)
	sc := s.script("node-b", []byte(fakeAttestor), []byte("cert\n"), future)
	r := s.run(sc, nil, false, nil, "--prefix", s.prefix, "--tpm-device", "/dev/null", "--check")
	mustPass(t, r)
	if !strings.Contains(r.output, "check passed") {
		t.Fatalf("no check verdict:\n%s", r.output)
	}
	log := s.attestorLog()
	if !strings.Contains(log, "provision ") || strings.Contains(log, "enroll ") || strings.Contains(log, "schedule ") {
		t.Fatalf("--check must provision and stop:\n%s", log)
	}
	// A failed provision (the EK check) stops before enroll.
	r = s.run(sc, nil, false, []string{"FAKE_PROVISION_FAIL=EK mismatch"}, "--prefix", s.prefix, "--tpm-device", "/dev/null")
	mustFail(t, r, "EK mismatch")
	if strings.Contains(s.attestorLog(), "enroll ") {
		t.Fatal("enroll ran after a failed provision")
	}
}

func TestScript_Refusals(t *testing.T) {
	s := newScriptEnv(t)
	sc := s.script("node-c", []byte(fakeAttestor), []byte("cert\n"), future)
	base := []string{"--prefix", s.prefix, "--tpm-device", "/dev/null"}

	t.Run("not root", func(t *testing.T) {
		mustFail(t, s.run(sc, &syscall.Credential{Uid: 65534, Gid: 65534}, false, nil, base...), "must run as root")
	})
	t.Run("no TPM device", func(t *testing.T) {
		mustFail(t, s.run(sc, nil, false, nil, "--prefix", s.prefix, "--tpm-device", "/dev/no-such-tpm"), "no TPM at /dev/no-such-tpm")
	})
	t.Run("no tpm2-tools", func(t *testing.T) {
		mustFail(t, s.run(sc, nil, true, nil, base...), "tpm2-tools missing: tpm2_getcap")
	})
	t.Run("relative prefix", func(t *testing.T) {
		mustFail(t, s.run(sc, nil, false, nil, "--prefix", "opt", "--tpm-device", "/dev/null"), "must be an absolute path")
	})
	t.Run("prefix with shell characters", func(t *testing.T) {
		mustFail(t, s.run(sc, nil, false, nil, "--prefix", "/opt/$(id)", "--tpm-device", "/dev/null"), "may use only")
	})
	t.Run("unknown argument", func(t *testing.T) {
		mustFail(t, s.run(sc, nil, false, nil, "--frobnicate"), "unknown argument")
	})
	t.Run("damaged payload", func(t *testing.T) {
		body, _ := os.ReadFile(sc)
		body[len(body)-10] ^= 0xff
		bad := filepath.Join(s.dir, "damaged.sh")
		if err := os.WriteFile(bad, body, 0o644); err != nil {
			t.Fatal(err)
		}
		mustFail(t, s.run(bad, nil, false, nil, base...), "the file is damaged or was altered")
		if _, err := os.Stat(filepath.Join(s.prefix, "node-c")); !os.IsNotExist(err) {
			t.Fatal("a damaged payload was unpacked")
		}
	})
	t.Run("expired credential", func(t *testing.T) {
		old := s.script("node-d", []byte(fakeAttestor), []byte("cert\n"), time.Now().Add(-time.Hour))
		mustFail(t, s.run(old, nil, false, nil, base...), "expired")
		// --check still runs, with a warning.
		r := s.run(old, nil, false, nil, append(base, "--check")...)
		mustPass(t, r)
		if !strings.Contains(r.output, "warning: the bootstrap credential expired") {
			t.Fatalf("no expiry warning:\n%s", r.output)
		}
	})
	t.Run("symlinked node directory", func(t *testing.T) {
		if err := os.MkdirAll(s.prefix, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(s.dir, filepath.Join(s.prefix, "node-c")); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(filepath.Join(s.prefix, "node-c"))
		mustFail(t, s.run(sc, nil, false, nil, base...), "symbolic link")
	})
	if strings.Contains(s.attestorLog(), "enroll ") {
		t.Fatal("a refused run reached enroll")
	}
}

// --- the real attestor against fake tpm2-tools ------------------------------

// buildAttestor compiles fs-tpm-attestor for this host.
func buildAttestor(t *testing.T) []byte {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not on PATH")
	}
	out := filepath.Join(t.TempDir(), "fs-tpm-attestor")
	cmd := exec.Command("go", "build", "-o", out, "../attestor")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building the attestor: %v\n%s", err, b)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// stageFakeTPM gives the fake TPM an RSA EK with a certificate and an AK, and
// returns the EK's identity.
func (s *scriptEnv) stageFakeTPM() admission.EKIdentity {
	s.t.Helper()
	ekKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		s.t.Fatal(err)
	}
	signer, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "ek"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ekKey.PublicKey, signer)
	if err != nil {
		s.t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	id, err := admission.NewEKIdentity(cert)
	if err != nil {
		s.t.Fatal(err)
	}
	akKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	write := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(s.tpmState, name), data, 0o644); err != nil {
			s.t.Fatal(err)
		}
	}
	pubPEM := func(k any) []byte {
		b, _ := x509.MarshalPKIXPublicKey(k)
		return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: b})
	}
	write("ekcert.der", der)
	write("ek.pem", pubPEM(&ekKey.PublicKey))
	write("ak.pem", pubPEM(&akKey.PublicKey))
	write("ak.name", append([]byte{0, 0x0b}, bytes.Repeat([]byte{1}, 32)...))
	return id
}

func mintBound(t *testing.T, node, ek string) []byte {
	t.Helper()
	ca, key := mkCA(t, "bootstrap")
	bs, err := admission.MintBootstrap(admission.BootstrapParams{NodeID: node, EKSHA256: ek, Validity: time.Hour, CACert: ca, CAKey: key})
	if err != nil {
		t.Fatal(err)
	}
	return bs.CertPEM
}

// The script's EK check is the attestor's: --check against a TPM whose EK is the
// bound one passes and persists the EK and AK; against another TPM it fails
// before anything is persisted, naming both EKs.
func TestScript_RealAttestorChecksTheEK(t *testing.T) {
	s := newScriptEnv(t)
	attestor := buildAttestor(t)
	id := s.stageFakeTPM()
	base := []string{"--prefix", s.prefix, "--tpm-device", "/dev/null", "--check"}

	wrong := s.script("node-e", attestor, mintBound(t, "node-e", strings.Repeat("ab", 32)), future)
	r := s.run(wrong, nil, false, nil, base...)
	mustFail(t, r, "EK mismatch")
	if !strings.Contains(r.output, id.Cert) {
		t.Fatalf("the refusal does not name this TPM's EK:\n%s", r.output)
	}
	if entries, _ := os.ReadDir(filepath.Join(s.tpmState, "persist")); len(entries) != 0 {
		t.Fatalf("a refused EK still persisted %d objects", len(entries))
	}

	// Foundry's ek_cert_hash is the certificate hash; that is what the bundle binds.
	right := s.script("node-f", attestor, mintBound(t, "node-f", id.Cert), future)
	r = s.run(right, nil, false, nil, base...)
	mustPass(t, r)
	for _, want := range []string{"EK matches the bootstrap credential's binding", "check passed"} {
		if !strings.Contains(r.output, want) {
			t.Fatalf("want %q in:\n%s", want, r.output)
		}
	}
	// A second check reuses the persisted EK (the AK reuse is covered in the
	// attestor's own tests, which build a real AK public area).
	if err := os.Remove(filepath.Join(s.tpmState, "persist", "0x81010002")); err != nil {
		t.Fatal(err)
	}
	r = s.run(right, nil, false, nil, base...)
	mustPass(t, r)
	if !strings.Contains(r.output, "already persisted at 0x81010001; reused") {
		t.Fatalf("EK not reused:\n%s", r.output)
	}
}
