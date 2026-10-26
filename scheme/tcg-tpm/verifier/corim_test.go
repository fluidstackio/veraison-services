// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
	"github.com/veraison/services/scheme/tcg-tpm/bundle"
)

func decodeCoRIM(t *testing.T, cbor []byte) (*corim.UnsignedCorim, *comid.Comid) {
	t.Helper()
	var uc corim.UnsignedCorim
	require.NoError(t, uc.FromCBOR(cbor))
	require.NotNil(t, uc.Profile)
	require.Equal(t, Profile, uc.Profile.String())
	require.Len(t, uc.Tags, 1)
	require.Equal(t, corim.ComidTag, uc.Tags[0].Number)
	var c comid.Comid
	require.NoError(t, c.FromCBOR(uc.Tags[0].Content))
	return &uc, &c
}

func fill(b byte, n int) []byte {
	return bytes.Repeat([]byte{b}, n)
}

func TestBuildRefValCoRIM_AlgByWidth(t *testing.T) {
	cases := map[int]string{20: "sha-1", 32: "sha-256", 48: "sha-384", 64: "sha-512"}
	for width, alg := range cases {
		pcrs := []bundle.PCR{{Index: 0, Value: fill(0xa0, width)}, {Index: 7, Value: fill(0xa7, width)}}
		cbor, err := BuildRefValCoRIM("arista-eos/test/1.0", pcrs)
		require.NoError(t, err, "width %d", width)

		_, c := decodeCoRIM(t, cbor)
		require.NotNil(t, c.Triples.ReferenceValues)
		vals := c.Triples.ReferenceValues.Values
		require.Len(t, vals, 1)
		ms := vals[0].Measurements.Values
		require.Len(t, ms, 2)
		require.Equal(t, "0", *ms[0].Val.Name)
		require.Equal(t, "7", *ms[1].Val.Name)
		d := (*ms[0].Val.Digests)[0]
		require.Equal(t, alg, d.Algorithm.String(), "width %d", width)
		require.Equal(t, fill(0xa0, width), d.Value)
	}
}

func TestBuildRefValCoRIM_Errors(t *testing.T) {
	_, err := BuildRefValCoRIM("", []bundle.PCR{{Index: 0, Value: fill(1, 32)}})
	require.Error(t, err)

	_, err = BuildRefValCoRIM("cls", nil)
	require.Error(t, err)

	_, err = BuildRefValCoRIM("cls", []bundle.PCR{{Index: 0, Value: fill(1, 32)}, {Index: 1, Value: fill(2, 48)}})
	require.ErrorContains(t, err, "one bank")

	_, err = BuildRefValCoRIM("cls", []bundle.PCR{{Index: 0, Value: fill(1, 17)}})
	require.ErrorContains(t, err, "hash bank")
}

func TestBuildAKAnchorCoRIM(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	cbor, err := BuildAKAnchorCoRIM("node-1", "arista-eos/DCS-7280/4.36", &key.PublicKey, false)
	require.NoError(t, err)
	_, c := decodeCoRIM(t, cbor)
	require.NotNil(t, c.Triples.AttestVerifKeys)
	keys := *c.Triples.AttestVerifKeys
	require.Len(t, keys, 1)
	require.NotNil(t, keys[0].Environment.Instance)
	require.NotNil(t, keys[0].Environment.Class)
	require.Len(t, keys[0].VerifKeys, 1)
}

func TestBuildAKAnchorCoRIM_ReplaceIsDeterministic(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)

	a1, err := BuildAKAnchorCoRIM("node-1", "cls", &key.PublicKey, true)
	require.NoError(t, err)
	a2, err := BuildAKAnchorCoRIM("node-1", "cls", &key.PublicKey, true)
	require.NoError(t, err)
	b, err := BuildAKAnchorCoRIM("node-2", "cls", &key.PublicKey, true)
	require.NoError(t, err)

	ua1, c1 := decodeCoRIM(t, a1)
	ua2, c2 := decodeCoRIM(t, a2)
	ub, cb := decodeCoRIM(t, b)
	require.Equal(t, ua1.ID, ua2.ID)
	require.Equal(t, c1.TagIdentity.TagID, c2.TagIdentity.TagID)
	require.NotEqual(t, ua1.ID, ub.ID)
	require.NotEqual(t, c1.TagIdentity.TagID, cb.TagIdentity.TagID)

	// Without replace, IDs are fresh each time.
	r1, _ := BuildAKAnchorCoRIM("node-1", "cls", &key.PublicKey, false)
	r2, _ := BuildAKAnchorCoRIM("node-1", "cls", &key.PublicKey, false)
	ur1, _ := decodeCoRIM(t, r1)
	ur2, _ := decodeCoRIM(t, r2)
	require.NotEqual(t, ur1.ID, ur2.ID)
}

func TestBuildAKAnchorCoRIM_Errors(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, err := BuildAKAnchorCoRIM("", "cls", &key.PublicKey, false)
	require.Error(t, err)
	_, err = BuildAKAnchorCoRIM("n", "", &key.PublicKey, false)
	require.Error(t, err)
	_, err = BuildAKAnchorCoRIM("n", "cls", nil, false)
	require.Error(t, err)
}
