// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package source

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/veraison/services/ingest"
)

// DellPGRE2012 is the fingerprint of Dell's product-group release signing
// key, which signs Dell update packages. The same fingerprint was served by
// linux.dell.com and keyserver.ubuntu.com on 2026-09-24. A key file whose
// fingerprint differs is refused regardless of what it is called.
const DellPGRE2012 = "42550ABD1E80D7C1BC0BAD851285491434D8786F"

// DellPolicy authenticates a Dell Update Package (DUP). KeyPath is Dell's
// armored public key; Fingerprint pins it (default DellPGRE2012).
type DellPolicy struct {
	KeyPath     string
	Fingerprint string
}

// IsDellDUP says whether an extracted tree is a DUP: package.xml with its
// detached signature beside it.
func IsDellDUP(root string) bool {
	_, e1 := os.Stat(filepath.Join(root, "package.xml"))
	_, e2 := os.Stat(filepath.Join(root, "package.xml.sign"))
	return e1 == nil && e2 == nil
}

// Authenticate checks the extracted DUP, in this order, hashing nothing until
// the package is known to be Dell's:
//  1. the key file carries the pinned fingerprint;
//  2. package.xml.sign is a good signature over package.xml by that key;
//  3. the signed package.xml contains the hash-of-hash of the PLDM payload
//     (SHA-256 over the lowercase-hex SHA-256 of the .fwpkg, Dell's
//     construction), binding the payload to the signed manifest.
//
// It then lists the PLDM components for the report. Any failure is returned
// with the signature marked unverified; the caller decides whether that ends
// the run.
func (p *DellPolicy) Authenticate(root string, info *ingest.PackageInfo) error {
	info.Vendor = "Dell"
	if p == nil || p.KeyPath == "" {
		info.Signature = ingest.SignatureInfo{Scheme: "openpgp", Detail: "not checked: no Dell key given"}
		return errors.New("Dell package signature not checked: give --dell-key")
	}
	want := strings.ToUpper(strings.ReplaceAll(p.Fingerprint, " ", ""))
	if want == "" {
		want = DellPGRE2012
	}
	armored, err := os.ReadFile(p.KeyPath)
	if err != nil {
		return err
	}
	ring, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(armored))
	if err != nil || len(ring) != 1 {
		return fmt.Errorf("%s: expected exactly one OpenPGP key: %v", p.KeyPath, err)
	}
	ent := ring[0]
	fpr := strings.ToUpper(hex.EncodeToString(ent.PrimaryKey.Fingerprint))
	if fpr != want {
		info.Signature = ingest.SignatureInfo{Scheme: "openpgp", Detail: "key fingerprint " + fpr + " is not the pinned " + want}
		return fmt.Errorf("%s: fingerprint %s is not the pinned Dell key %s", p.KeyPath, fpr, want)
	}
	signer := ""
	for name := range ent.Identities {
		signer = name
		break
	}

	manifest, err := os.ReadFile(filepath.Join(root, "package.xml"))
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(filepath.Join(root, "package.xml.sign"))
	if err != nil {
		return err
	}
	// Dell signs with a v3 signature, which go-crypto refuses to parse; verify
	// that form directly (pgpv3.go) and leave v4 to the library.
	if v3, perr := parseV3Signature(sig); perr == nil {
		rsaPub, ok := ent.PrimaryKey.PublicKey.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("pinned key is %T, v3 verification needs RSA", ent.PrimaryKey.PublicKey)
		}
		err = v3.verify(rsaPub, ent.PrimaryKey.KeyId, manifest)
	} else {
		cfg := &packet.Config{}
		if bytes.HasPrefix(bytes.TrimSpace(sig), []byte("-----BEGIN")) {
			_, err = openpgp.CheckArmoredDetachedSignature(ring, bytes.NewReader(manifest), bytes.NewReader(sig), cfg)
		} else {
			_, err = openpgp.CheckDetachedSignature(ring, bytes.NewReader(manifest), bytes.NewReader(sig), cfg)
		}
	}
	if err != nil {
		info.Signature = ingest.SignatureInfo{Scheme: "openpgp", Signer: signer, Detail: "signature over package.xml does not verify: " + err.Error()}
		return fmt.Errorf("Dell signature over package.xml does not verify: %w", err)
	}

	payloads, _ := filepath.Glob(filepath.Join(root, "payload", "*.fwpkg"))
	if len(payloads) != 1 {
		info.Signature = ingest.SignatureInfo{Scheme: "openpgp", Signer: signer, Detail: fmt.Sprintf("manifest verified but found %d .fwpkg payloads, want 1", len(payloads))}
		return fmt.Errorf("expected one .fwpkg payload, found %d", len(payloads))
	}
	payload, err := os.ReadFile(payloads[0])
	if err != nil {
		return err
	}
	ph := sha256.Sum256(payload)
	phHex := hex.EncodeToString(ph[:])
	hoh := sha256.Sum256([]byte(phHex))
	text := strings.ToLower(decodeText(manifest))
	if !strings.Contains(text, hex.EncodeToString(hoh[:])) {
		info.Signature = ingest.SignatureInfo{Scheme: "openpgp", Signer: signer, Detail: "signed package.xml does not cover this payload (hash-of-hash absent)"}
		return errors.New("signed package.xml does not cover this payload (hash-of-hash absent)")
	}
	if v := attr(text, "vendorversion"); v != "" {
		info.Version = v
	}
	info.Signature = ingest.SignatureInfo{
		Verified: true, Scheme: "openpgp", Signer: signer,
		Detail: "package.xml signed by fingerprint " + fpr + "; payload bound by hash-of-hash",
	}

	pldmVer, comps, err := parsePLDM(payload)
	if err != nil {
		return fmt.Errorf("PLDM payload: %w", err)
	}
	if info.Version == "" {
		info.Version = pldmVer
	}
	for _, c := range comps {
		sum := sha512.Sum384(c.image)
		info.Components = append(info.Components, ingest.Component{
			Version: c.version, Size: len(c.image), SHA384: hex.EncodeToString(sum[:]),
		})
	}
	return nil
}

// attr pulls a quoted XML attribute out of lowercased text.
func attr(text, name string) string {
	i := strings.Index(text, name+`="`)
	if i < 0 {
		return ""
	}
	rest := text[i+len(name)+2:]
	j := strings.IndexByte(rest, '"')
	if j < 0 {
		return ""
	}
	return rest[:j]
}

// decodeText turns Dell's UTF-16 (BOM) manifest into a Go string.
func decodeText(b []byte) string {
	le := len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE
	be := len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF
	if !le && !be {
		return string(b)
	}
	u := make([]uint16, 0, len(b)/2)
	for i := 2; i+1 < len(b); i += 2 {
		if le {
			u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
		} else {
			u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
		}
	}
	return string(utf16.Decode(u))
}

type pldmComponent struct {
	version string
	image   []byte
}

// parsePLDM reads a DMTF DSP0267 firmware update package (header format
// revision 1, as NVIDIA's are) far enough to return each component image and
// its version string.
func parsePLDM(d []byte) (string, []pldmComponent, error) {
	need := func(o, n int) error {
		if o < 0 || n < 0 || o+n > len(d) {
			return errors.New("PLDM package truncated")
		}
		return nil
	}
	o := 16 // package header identifier (UUID)
	if err := need(o, 20); err != nil {
		return "", nil, err
	}
	if rev := d[o]; rev != 1 {
		return "", nil, fmt.Errorf("PLDM header format revision %d not supported", rev)
	}
	o += 1 + 2 + 13 // format revision, header size, release date-time
	o += 2          // component bitmap bit length
	vlen := int(d[o+1])
	o += 2
	if err := need(o, vlen); err != nil {
		return "", nil, err
	}
	ver := string(d[o : o+vlen])
	o += vlen
	if err := need(o, 1); err != nil {
		return "", nil, err
	}
	ndev := int(d[o])
	o++
	for i := 0; i < ndev; i++ {
		if err := need(o, 2); err != nil {
			return "", nil, err
		}
		l := int(binary.LittleEndian.Uint16(d[o:]))
		if l < 2 {
			return "", nil, errors.New("PLDM device record length invalid")
		}
		o += l
	}
	if err := need(o, 2); err != nil {
		return "", nil, err
	}
	ncomp := int(binary.LittleEndian.Uint16(d[o:]))
	o += 2
	var comps []pldmComponent
	for i := 0; i < ncomp; i++ {
		if err := need(o, 22); err != nil {
			return "", nil, err
		}
		o += 12 // classification, identifier, comparison stamp, options, activation
		loc := int(binary.LittleEndian.Uint32(d[o:]))
		size := int(binary.LittleEndian.Uint32(d[o+4:]))
		o += 8
		cvl := int(d[o+1])
		o += 2
		if err := need(o, cvl); err != nil {
			return "", nil, err
		}
		cv := string(d[o : o+cvl])
		o += cvl
		if loc < 0 || size < 0 || loc+size > len(d) || loc+size < loc {
			return "", nil, fmt.Errorf("component %d image out of bounds", i)
		}
		comps = append(comps, pldmComponent{version: cv, image: d[loc : loc+size]})
	}
	return ver, comps, nil
}
