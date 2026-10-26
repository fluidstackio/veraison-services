// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package source

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/veraison/services/ingest"
)

// buildPLDM makes a minimal DSP0267 rev-1 package with the given components.
func buildPLDM(t *testing.T, version string, comps map[string][]byte) []byte {
	t.Helper()
	var hdr bytes.Buffer
	hdr.Write(bytes.Repeat([]byte{0xf0}, 16)) // identifier
	hdr.WriteByte(1)                          // format revision
	hdr.Write([]byte{0, 0})                   // header size (unused here)
	hdr.Write(make([]byte, 13))               // release date-time
	hdr.Write([]byte{8, 0})                   // component bitmap bit length
	hdr.WriteByte(1)                          // version string type
	hdr.WriteByte(byte(len(version)))
	hdr.WriteString(version)
	hdr.WriteByte(0) // device id records
	_ = binary.Write(&hdr, binary.LittleEndian, uint16(len(comps)))
	// Component table needs image offsets, so lay out images after a header of
	// known size: compute the table size first.
	names := make([]string, 0, len(comps))
	for n := range comps {
		names = append(names, n)
	}
	tableLen := 0
	for _, n := range names {
		tableLen += 22 + len(n)
	}
	off := hdr.Len() + tableLen
	var table bytes.Buffer
	for _, n := range names {
		table.Write(make([]byte, 12))
		_ = binary.Write(&table, binary.LittleEndian, uint32(off))
		_ = binary.Write(&table, binary.LittleEndian, uint32(len(comps[n])))
		table.WriteByte(1)
		table.WriteByte(byte(len(n)))
		table.WriteString(n)
		off += len(comps[n])
	}
	out := append(hdr.Bytes(), table.Bytes()...)
	for _, n := range names {
		out = append(out, comps[n]...)
	}
	return out
}

func TestParsePLDM(t *testing.T) {
	pkg := buildPLDM(t, "HGX-TEST_1.0", map[string][]byte{"ERoT 1.2.3": []byte("erot-image"), "GPU VBIOS 97.10": bytes.Repeat([]byte{7}, 5000)})
	ver, comps, err := parsePLDM(pkg)
	if err != nil {
		t.Fatal(err)
	}
	if ver != "HGX-TEST_1.0" || len(comps) != 2 {
		t.Fatalf("ver=%q comps=%d", ver, len(comps))
	}
	seen := map[string]int{}
	for _, c := range comps {
		seen[c.version] = len(c.image)
	}
	if seen["ERoT 1.2.3"] != 10 || seen["GPU VBIOS 97.10"] != 5000 {
		t.Fatalf("images: %v", seen)
	}
	if _, _, err := parsePLDM(pkg[:40]); err == nil {
		t.Fatal("truncated package parsed")
	}
}

// fakeDUP lays out a Dell-style tree: signed package.xml (UTF-16LE with BOM)
// carrying the hash-of-hash of payload/*.fwpkg, with a detached signature by
// a throwaway key whose fingerprint the policy pins.
func fakeDUP(t *testing.T, tamper func(manifest []byte) []byte) (root, keyPath, fpr string) {
	t.Helper()
	ent, err := openpgp.NewEntity("Test Signer", "", "test@example.com", &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 2048})
	if err != nil {
		t.Fatal(err)
	}
	root = t.TempDir()
	_ = os.Mkdir(filepath.Join(root, "payload"), 0o700)
	payload := buildPLDM(t, "HGX-TEST_1.0", map[string][]byte{"ERoT 1.2.3": []byte("erot-image")})
	_ = os.WriteFile(filepath.Join(root, "payload", "fw.fwpkg"), payload, 0o600)
	ph := sha256.Sum256(payload)
	hoh := sha256.Sum256([]byte(hex.EncodeToString(ph[:])))
	xml := `<?xml version="1.0"?><SoftwareComponent hash="` + hex.EncodeToString(hoh[:]) + `" vendorVersion="20.26.06.16"/>`
	manifest := []byte{0xff, 0xfe}
	for _, r := range xml {
		manifest = append(manifest, byte(r), 0)
	}
	if tamper != nil {
		manifest = tamper(manifest)
	}
	var sig bytes.Buffer
	if err := openpgp.DetachSign(&sig, ent, bytes.NewReader(manifest), nil); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(root, "package.xml"), manifest, 0o600)
	_ = os.WriteFile(filepath.Join(root, "package.xml.sign"), sig.Bytes(), 0o600)
	var pub bytes.Buffer
	w, _ := armorWriter(&pub)
	_ = ent.Serialize(w)
	_ = w.Close()
	keyPath = filepath.Join(root, "signer.asc")
	_ = os.WriteFile(keyPath, pub.Bytes(), 0o600)
	fpr = strings.ToUpper(hex.EncodeToString(ent.PrimaryKey.Fingerprint))
	return
}

func TestDellAuthenticate(t *testing.T) {
	root, key, fpr := fakeDUP(t, nil)
	if !IsDellDUP(root) {
		t.Fatal("tree not recognised as a DUP")
	}
	info := &ingest.PackageInfo{}
	if err := (&DellPolicy{KeyPath: key, Fingerprint: fpr}).Authenticate(root, info); err != nil {
		t.Fatal(err)
	}
	if !info.Signature.Verified || info.Signature.Scheme != "openpgp" || info.Version != "20.26.06.16" {
		t.Fatalf("%+v", info)
	}
	if len(info.Components) != 1 || info.Components[0].Version != "ERoT 1.2.3" || len(info.Components[0].SHA384) != 96 {
		t.Fatalf("components: %+v", info.Components)
	}

	// Wrong pinned fingerprint: the key is refused before anything is read.
	info = &ingest.PackageInfo{}
	err := (&DellPolicy{KeyPath: key, Fingerprint: DellPGRE2012}).Authenticate(root, info)
	if err == nil || !strings.Contains(err.Error(), "pinned") || info.Signature.Verified {
		t.Fatalf("fingerprint pin: %v %+v", err, info.Signature)
	}

	// No key: reported as not checked, never verified.
	info = &ingest.PackageInfo{}
	if err := (*DellPolicy)(nil).Authenticate(root, info); err == nil || info.Signature.Verified {
		t.Fatalf("nil policy: %v %+v", err, info.Signature)
	}
}

func TestDellPayloadSwapIsCaught(t *testing.T) {
	// The manifest is genuinely signed, but the payload beside it is not the
	// one its hash-of-hash covers.
	root, key, fpr := fakeDUP(t, nil)
	other := buildPLDM(t, "HGX-OTHER_9.9", map[string][]byte{"ERoT 9.9.9": []byte("swapped-image")})
	_ = os.WriteFile(filepath.Join(root, "payload", "fw.fwpkg"), other, 0o600)
	info := &ingest.PackageInfo{}
	err := (&DellPolicy{KeyPath: key, Fingerprint: fpr}).Authenticate(root, info)
	if err == nil || !strings.Contains(err.Error(), "hash-of-hash") || info.Signature.Verified {
		t.Fatalf("payload swap: %v %+v", err, info.Signature)
	}
}

func TestDellBadSignature(t *testing.T) {
	root, key, fpr := fakeDUP(t, nil)
	// Flip a byte of the manifest after signing.
	m, _ := os.ReadFile(filepath.Join(root, "package.xml"))
	m[len(m)-4] ^= 1
	_ = os.WriteFile(filepath.Join(root, "package.xml"), m, 0o600)
	info := &ingest.PackageInfo{}
	err := (&DellPolicy{KeyPath: key, Fingerprint: fpr}).Authenticate(root, info)
	if err == nil || !strings.Contains(err.Error(), "does not verify") || info.Signature.Verified {
		t.Fatalf("bad signature: %v %+v", err, info.Signature)
	}
}
