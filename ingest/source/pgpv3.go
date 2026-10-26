// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package source

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // only to name the algorithm; refused below
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
)

// Dell's release key signs package.xml with a version-3 OpenPGP signature
// (RFC 4880 §5.2.2), which go-crypto no longer parses. The packet is small
// and the construction is fixed -- hash(data || sigtype || creation-time),
// RSA PKCS#1 v1.5 -- so it is verified here directly. Only RSA with SHA-256
// or stronger is accepted; a v3 signature over SHA-1 or MD5 is refused, as it
// should be in 2026.

// v3Signature is the parsed packet.
type v3Signature struct {
	sigType  byte
	created  uint32
	keyID    uint64
	hashAlgo byte
	left16   [2]byte
	sig      []byte // RSA signature, big-endian MPI body
}

// parseV3Signature reads one old- or new-format signature packet, armored or
// binary, and returns it only if it is version 3. Anything else is reported
// as such so the caller can fall back to go-crypto for v4.
func parseV3Signature(raw []byte) (*v3Signature, error) {
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("-----BEGIN")) {
		blk, err := armor.Decode(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("armor: %w", err)
		}
		if raw, err = io.ReadAll(io.LimitReader(blk.Body, 1<<16)); err != nil {
			return nil, err
		}
	}
	if len(raw) < 2 || raw[0]&0x80 == 0 {
		return nil, errors.New("not an OpenPGP packet")
	}
	var tag int
	var body []byte
	if raw[0]&0x40 != 0 { // new format
		tag = int(raw[0] & 0x3f)
		n, hdr, err := newFormatLength(raw[1:])
		if err != nil {
			return nil, err
		}
		if 1+hdr+n > len(raw) {
			return nil, errors.New("signature packet truncated")
		}
		body = raw[1+hdr : 1+hdr+n]
	} else { // old format
		tag = int(raw[0]>>2) & 0x0f
		lt := raw[0] & 0x03
		var n, hdr int
		switch lt {
		case 0:
			n, hdr = int(raw[1]), 1
		case 1:
			if len(raw) < 3 {
				return nil, errors.New("signature packet truncated")
			}
			n, hdr = int(binary.BigEndian.Uint16(raw[1:])), 2
		case 2:
			if len(raw) < 5 {
				return nil, errors.New("signature packet truncated")
			}
			n, hdr = int(binary.BigEndian.Uint32(raw[1:])), 4
		default:
			return nil, errors.New("indeterminate-length signature packet")
		}
		if 1+hdr+n > len(raw) {
			return nil, errors.New("signature packet truncated")
		}
		body = raw[1+hdr : 1+hdr+n]
	}
	if tag != 2 {
		return nil, fmt.Errorf("packet tag %d is not a signature", tag)
	}
	if len(body) < 19 {
		return nil, errors.New("signature packet too short")
	}
	if body[0] != 3 {
		return nil, fmt.Errorf("signature version %d (not v3)", body[0])
	}
	if body[1] != 5 {
		return nil, errors.New("v3 signature: hashed material length is not 5")
	}
	s := &v3Signature{
		sigType: body[2],
		created: binary.BigEndian.Uint32(body[3:7]),
		keyID:   binary.BigEndian.Uint64(body[7:15]),
	}
	if body[15] != 1 { // public-key algorithm: RSA (encrypt or sign)
		return nil, fmt.Errorf("v3 signature: public-key algorithm %d is not RSA", body[15])
	}
	s.hashAlgo = body[16]
	copy(s.left16[:], body[17:19])
	mpi := body[19:]
	if len(mpi) < 2 {
		return nil, errors.New("v3 signature: no MPI")
	}
	bits := int(binary.BigEndian.Uint16(mpi))
	n := (bits + 7) / 8
	if len(mpi) < 2+n {
		return nil, errors.New("v3 signature: MPI truncated")
	}
	s.sig = mpi[2 : 2+n]
	return s, nil
}

func newFormatLength(b []byte) (n, hdr int, err error) {
	if len(b) == 0 {
		return 0, 0, errors.New("signature packet truncated")
	}
	switch {
	case b[0] < 192:
		return int(b[0]), 1, nil
	case b[0] < 224:
		if len(b) < 2 {
			return 0, 0, errors.New("signature packet truncated")
		}
		return int(b[0]-192)<<8 + int(b[1]) + 192, 2, nil
	case b[0] == 255:
		if len(b) < 5 {
			return 0, 0, errors.New("signature packet truncated")
		}
		return int(binary.BigEndian.Uint32(b[1:5])), 5, nil
	}
	return 0, 0, errors.New("partial-length signature packet")
}

// verifyV3 checks the signature over data with pub. The key id must be the
// one the caller pinned (the signer's primary key), the hash must be SHA-2.
func (s *v3Signature) verify(pub *rsa.PublicKey, wantKeyID uint64, data []byte) error {
	if s.keyID != wantKeyID {
		return fmt.Errorf("signature issuer %016X is not the pinned key %016X", s.keyID, wantKeyID)
	}
	if s.sigType != 0x00 && s.sigType != 0x01 {
		return fmt.Errorf("signature type 0x%02x is not a document signature", s.sigType)
	}
	var h hash.Hash
	var ch crypto.Hash
	switch s.hashAlgo {
	case 8:
		h, ch = sha256.New(), crypto.SHA256
	case 9:
		h, ch = sha512.New384(), crypto.SHA384
	case 10:
		h, ch = sha512.New(), crypto.SHA512
	case 1, 2:
		_ = sha1.New // MD5 (1) and SHA-1 (2): known, refused
		return fmt.Errorf("v3 signature uses hash algorithm %d (MD5/SHA-1); refused", s.hashAlgo)
	default:
		return fmt.Errorf("v3 signature hash algorithm %d unsupported", s.hashAlgo)
	}
	h.Write(data)
	var trailer [5]byte
	trailer[0] = s.sigType
	binary.BigEndian.PutUint32(trailer[1:], s.created)
	h.Write(trailer[:])
	digest := h.Sum(nil)
	if digest[0] != s.left16[0] || digest[1] != s.left16[1] {
		return errors.New("v3 signature: leading hash bytes do not match (data differs)")
	}
	if err := rsa.VerifyPKCS1v15(pub, ch, digest, s.sig); err != nil {
		return fmt.Errorf("v3 RSA signature does not verify: %w", err)
	}
	return nil
}
