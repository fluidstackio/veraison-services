// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"

	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// Fuzz targets for every parser of input the attestor does not produce itself:
// tpm2-tools output, collector responses, certificate and key files, and the
// bundle config the schedule reads.

func FuzzParsePCRSelection(f *testing.F) {
	for _, s := range []string{defaultPCRs, "sha1:0", "sha512:23,0", "sha256:0,0", "sha256: 1 ,2", ":", "md5:1", "sha256:-1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		sel, err := parsePCRSelection(s)
		if err != nil {
			return
		}
		if _, ok := pcrBanks[sel.bank]; !ok || len(sel.indices) == 0 {
			t.Fatalf("%q: accepted %+v", s, sel)
		}
		for i, n := range sel.indices {
			if n < 0 || n > maxPCR || slices.Contains(sel.indices[:i], n) {
				t.Fatalf("%q: bad index %d in %v", s, n, sel.indices)
			}
		}
		// The normalised form is what tpm2-tools sees; it must parse back the same.
		again, err := parsePCRSelection(sel.String())
		if err != nil || again.String() != sel.String() || strings.HasPrefix(sel.String(), "-") {
			t.Fatalf("%q: normalised %q does not round-trip: %v", s, sel.String(), err)
		}
	})
}

func FuzzParsePCRRead(f *testing.F) {
	f.Add(samplePCRRead, defaultPCRs)
	f.Add("  sha1:\n    0 : 0x"+strings.Repeat("11", 20)+"\n"+samplePCRRead, "sha256:0,15")
	f.Add("sha256:\n 0 : 0xAB\n 0 : 0xAB\n", "sha256:0")
	f.Add("sha256:\r\n  999 : 0x00\r\n", "sha1:0")
	f.Fuzz(func(t *testing.T, out, selStr string) {
		sel, err := parsePCRSelection(selStr)
		if err != nil {
			return
		}
		pcrs, err := parsePCRRead(out, sel)
		if err != nil {
			return
		}
		if len(pcrs) != len(sel.indices) {
			t.Fatalf("got %d PCRs for %v", len(pcrs), sel.indices)
		}
		for i, p := range pcrs {
			if p.Index != sel.indices[i] || len(p.Value) != pcrBanks[sel.bank] {
				t.Fatalf("PCR %d: index %d, %d-byte value", i, p.Index, len(p.Value))
			}
		}
	})
}

func FuzzDecodeNonce(f *testing.F) {
	for _, s := range []string{"", "AA==", base64.StdEncoding.EncodeToString(testNonce), base64.RawURLEncoding.EncodeToString(make([]byte, 64)), "3q2-7wEC_w", "====", "A\nA=="} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		b, err := decodeNonce(s)
		if err != nil {
			return
		}
		if len(b) < minNonceLen || len(b) > maxNonceLen {
			t.Fatalf("%q: accepted a %d-byte nonce", s, len(b))
		}
		if again, err := decodeNonce(base64.StdEncoding.EncodeToString(b)); err != nil || !bytes.Equal(again, b) {
			t.Fatalf("%q: re-encoded nonce decodes to %x (%v), want %x", s, again, err, b)
		}
	})
}

func FuzzCheckQuoteNonce(f *testing.F) {
	nonce := bytes.Repeat([]byte{7}, 32)
	good := quoteMsg(f, tpm2.TagAttestQuote, nonce)
	f.Add(good, nonce)
	f.Add(good, nonce[:31])
	f.Add(good[:20], nonce)
	f.Add([]byte{0xff, 0x54, 0x43, 0x47, 0x80, 0x18}, []byte{})
	f.Fuzz(func(t *testing.T, msg, nonce []byte) {
		if checkQuoteNonce(msg, nonce) != nil {
			return
		}
		att, err := tpm2.DecodeAttestationData(msg)
		if err != nil || att.Type != tpm2.TagAttestQuote || !bytes.Equal(att.ExtraData, nonce) {
			t.Fatalf("accepted a quote that is not over the nonce: %v", err)
		}
	})
}

func FuzzCredentialFile(f *testing.F) {
	f.Add([]byte{0, 3, 'a', 'b', 'c'}, []byte{0, 2, 'x', 'y'})
	f.Add([]byte{0, 0}, []byte{0, 1, 0})
	f.Add([]byte{}, []byte{0xff, 0xff})
	f.Fuzz(func(t *testing.T, cred, secret []byte) {
		out, err := credentialFile(cred, secret)
		if err != nil {
			return
		}
		for _, b := range [][]byte{cred, secret} {
			if len(b) < 3 || int(binary.BigEndian.Uint16(b)) != len(b)-2 {
				t.Fatalf("accepted a malformed TPM2B %x", b)
			}
		}
		hdr := []byte{0xBA, 0xDC, 0xC0, 0xDE, 0, 0, 0, 1}
		if want := slices.Concat(hdr, cred, secret); !bytes.Equal(out, want) {
			t.Fatalf("credential file %x, want %x", out, want)
		}
	})
}

func FuzzCertPEM(f *testing.F) {
	der := selfSignedDER(f)
	p := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	f.Add(der)
	f.Add(p)
	f.Add(append(slices.Clone(p), p...))
	f.Add(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	f.Add([]byte("not a cert"))
	f.Fuzz(func(t *testing.T, data []byte) {
		out, err := certPEM(data)
		if err != nil {
			return
		}
		block, rest := pem.Decode(out)
		if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
			t.Fatalf("output is not one PEM CERTIFICATE: %q", out)
		}
		if again, err := certPEM(out); err != nil || !bytes.Equal(again, out) {
			t.Fatalf("certPEM is not idempotent: %v", err)
		}
		_, _ = ekSHA256(out)
	})
}

func FuzzCheckIssuedCert(f *testing.F) {
	keyPEM, csr, err := genKeyCSR()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(issue(f, csr))
	_, otherCSR, _ := genKeyCSR()
	f.Add(issue(f, otherCSR))
	f.Add("NOT-A-CERT")
	f.Add(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x30, 0}})))
	f.Fuzz(func(t *testing.T, certPEMStr string) {
		_, _ = nodeIDFromCertPEM([]byte(certPEMStr))
		if checkIssuedCert(keyPEM, certPEMStr) != nil {
			return
		}
		// What checkIssuedCert accepts, the dialer must be able to load.
		if _, err := tls.X509KeyPair([]byte(certPEMStr), keyPEM); err != nil {
			t.Fatalf("accepted a cert TLS cannot pair with the key: %v", err)
		}
	})
}

func FuzzParseECPrivateKeyPEM(f *testing.F) {
	keyPEM, _, _ := genKeyCSR()
	f.Add(keyPEM)
	f.Add(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte{0x30, 0}}))
	f.Add([]byte("junk"))
	f.Fuzz(func(t *testing.T, data []byte) {
		k, err := parseECPrivateKeyPEM(data)
		if err == nil && k == nil {
			t.Fatal("nil key with no error")
		}
	})
}

func FuzzServerError(f *testing.F) {
	f.Add(403, []byte(`{"detection":{"kind":"ek-mismatch","detail":"x"}}`))
	f.Add(500, []byte(`{"error":"boom\nINJECTED"}`))
	f.Add(502, []byte("<html>\r\nbad gateway"))
	f.Fuzz(func(t *testing.T, code int, body []byte) {
		msg := serverError(code, body).Error()
		if strings.ContainsAny(msg, "\r\n") {
			t.Fatalf("collector text reached the log unquoted: %q", msg)
		}
		if len(msg) > 2*4*(512+3)+100 {
			t.Fatalf("message is %d bytes", len(msg))
		}
	})
}

func FuzzEarSummary(f *testing.F) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"submods":{"TCG-TPM":{"ear.status":"affirming"}}}`))
	f.Add([]byte(`{"result":"a.` + payload + `.c"}`))
	f.Add([]byte(`{"tier":"warning"}`))
	f.Add([]byte(`{"result":"a..c"}`))
	f.Add([]byte("garbage"))
	f.Fuzz(func(t *testing.T, ear []byte) {
		if earSummary(ear) == "" {
			t.Fatal("empty summary")
		}
	})
}

func FuzzCheckOffer(f *testing.F) {
	good, _ := json.Marshal(wire.AttestorOffer{SHA256: strings.Repeat("ab", 32), Size: 10, Path: wire.PathAttestBinary + "?arch=amd64"})
	f.Add(good)
	f.Add([]byte(`{"arch":"arm64","sha256":"ab","size":-1,"path":"@evil.example/"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var o wire.AttestorOffer
		if json.Unmarshal(raw, &o) != nil {
			return
		}
		o.Arch = runtime.GOARCH // the arch check is a plain comparison; fuzz the rest
		if checkOffer(&o) != nil {
			return
		}
		const base = "https://collector.example:9443"
		u, err := url.Parse(base + o.Path)
		if err != nil {
			return // the GET fails; nothing is fetched
		}
		if u.Host != "collector.example:9443" || u.User != nil || u.Path != wire.PathAttestBinary {
			t.Fatalf("offer path %q leaves the binary endpoint: %s", o.Path, u)
		}
		if o.Size <= 0 || o.Size > maxAttestorSize || len(o.SHA256) != 64 {
			t.Fatalf("accepted %+v", o)
		}
	})
}

func FuzzAttestConfig(f *testing.F) {
	pin := strings.Repeat("ab", 32)
	f.Add("NODE_ID=og\nCOLLECTOR_URL=https://c:9443\nSERVER_PIN=" + pin + "\n")
	f.Add("# c\nNODE_ID=\"og\"\nCOLLECTOR_URL='http://c'\nSERVER_PIN=" + pin + "\nPCRS=sha256:0,0\n")
	f.Add("=\n==\n\"\nCLIENT_KEY=../k\n")
	f.Fuzz(func(t *testing.T, content string) {
		conf := filepath.Join(t.TempDir(), "fs-attestor.conf")
		if err := os.WriteFile(conf, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := attestConfigFrom(conf)
		if err != nil {
			return
		}
		if _, err := checkHTTPSURL(c.collector); err != nil || c.nodeID == "" {
			t.Fatalf("accepted collector %q node %q", c.collector, c.nodeID)
		}
		if _, err := parsePins(c.serverPin); err != nil {
			t.Fatal(err)
		}
		if !filepath.IsAbs(c.clientCert) || !filepath.IsAbs(c.clientKey) {
			t.Fatalf("relative credential path %q %q", c.clientCert, c.clientKey)
		}
	})
}

func FuzzScheduleFiles(f *testing.F) {
	f.Add("/opt/fs-tpm-attestor", "/opt/og/fs-attestor.conf", int64(3600), 7, true)
	f.Add("/opt/a b", "/opt/c%n", int64(900), 299, false)
	f.Add("/opt/a\nx", "/c", int64(60), 0, true)
	f.Fuzz(func(t *testing.T, exe, conf string, everySec int64, offset int, systemd bool) {
		if offset < 0 || everySec > 1<<32 {
			return
		}
		mode := map[bool]string{true: "systemd", false: "cron"}[systemd]
		every := time.Duration(everySec) * time.Second
		files, err := scheduleFiles(mode, exe, conf, every, offset)
		if err != nil {
			return
		}
		// Any accepted path renders the same shape as a plain one: nothing injected.
		ref, err := scheduleFiles(mode, "/a", "/b", every, offset)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exe + " attest --config " + conf
		for name, body := range files {
			if strings.Contains(body, "%") {
				t.Fatalf("%s carries a %% specifier:\n%s", name, body)
			}
			if got, want := strings.Count(body, "\n"), strings.Count(ref[name], "\n"); got != want {
				t.Fatalf("%s has %d lines, want %d:\n%s", name, got, want, body)
			}
		}
		if mode == "cron" && !strings.HasSuffix(strings.TrimSpace(files["fs-tpm-attest"]), " root "+cmd+" >/dev/null 2>&1") {
			t.Fatalf("cron line does not run %q:\n%s", cmd, files["fs-tpm-attest"])
		}
		if mode == "systemd" && !strings.Contains(files["fs-tpm-attest.service"], "\nExecStart="+cmd+"\n") {
			t.Fatalf("unit does not run %q", cmd)
		}
	})
}
