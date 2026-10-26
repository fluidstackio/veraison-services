// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"crypto/x509"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/veraison/services/ingest"
	"github.com/veraison/services/ingest/discover"
)

const td = "../testdata/nvidia/"

// nvidiaPolicy is the real NVIDIA chain: root from nvtrust, ICA and signer
// leaf from docs.ndis.nvidia.com, all obtained out of band. The NIC CoRIMs
// carry no x5chain, so this is the oob-chain path.
func nvidiaPolicy(t *testing.T) *Policy {
	t.Helper()
	roots, err := LoadPEMCerts(td + "nvidia-rim-root.pem")
	if err != nil {
		t.Fatal(err)
	}
	extra, err := LoadPEMCerts(td+"nvidia-corim-signing-cx8-ica.pem", td+"nvidia-corim-signer-cx8-id-1.pem")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	for _, r := range roots {
		pool.AddCert(r)
	}
	return &Policy{Roots: pool, Extra: extra, Now: time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)}
}

func fixture(t *testing.T) ingest.Candidate {
	t.Helper()
	nv, err := os.ReadFile(td + "NV_NIC_FIRMWARE_CX8_40.47.2682-LTS_900-9X81E-00EX-DT0.cbor")
	if err != nil {
		t.Fatal(err)
	}
	c, ok := discover.One("nv.cbor", nv)
	if !ok {
		t.Fatal("fixture not classified")
	}
	return c
}

func TestNVIDIACoRIMVerifiesUnderOOBChain(t *testing.T) {
	r, err := nvidiaPolicy(t).Verify(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if !r.Signature.Verified || r.Signature.Scheme != "cose-oob-chain" {
		t.Fatalf("signature: %+v", r.Signature)
	}
	if !strings.Contains(r.Signature.Signer, "NVIDIA") || len(r.Signature.Chain) != 3 {
		t.Fatalf("signer %q chain %v", r.Signature.Signer, r.Signature.Chain)
	}
	if len(r.Payload) == 0 {
		t.Fatal("no payload")
	}
}

func TestTamperedPayloadFails(t *testing.T) {
	c := fixture(t)
	data := append([]byte(nil), c.Data...)
	data[len(data)-100] ^= 0x01
	c.Data = data
	if _, err := nvidiaPolicy(t).Verify(c); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("tampered CoRIM accepted: %v", err)
	}
}

func TestWrongRootFails(t *testing.T) {
	p := nvidiaPolicy(t)
	// The ICA as the only root: the leaf chains to it, so this still passes --
	// which is the point of pinning the real root. Use an unrelated cert as
	// root instead: the leaf itself (not a CA) must not verify as a root.
	leaf, _ := LoadPEMCerts(td + "nvidia-corim-signer-cx8-id-1.pem")
	p.Roots = x509.NewCertPool()
	p.Roots.AddCert(leaf[0])
	p.Extra = nil
	if _, err := p.Verify(fixture(t)); err == nil {
		t.Fatal("verified with no usable chain")
	}
}

func TestNoOOBCertsNoChain(t *testing.T) {
	p := nvidiaPolicy(t)
	p.Extra = nil
	if _, err := p.Verify(fixture(t)); err == nil || !strings.Contains(err.Error(), "no x5chain") {
		t.Fatalf("expected the no-chain refusal, got %v", err)
	}
}

func TestUnsignedRefusedUnlessAllowed(t *testing.T) {
	c := ingest.Candidate{Form: "tagged", Data: []byte{0xd9, 0x01, 0xf5, 0xa0}}
	if _, err := (&Policy{}).Verify(c); err == nil {
		t.Fatal("unsigned admitted by default")
	}
	r, err := (&Policy{AllowUnsigned: true}).Verify(c)
	if err != nil {
		t.Fatal(err)
	}
	if r.Signature.Verified || r.Signature.Scheme != "unsigned" {
		t.Fatalf("unsigned must never read as verified: %+v", r.Signature)
	}
}

func TestExpiredChainFails(t *testing.T) {
	p := nvidiaPolicy(t)
	p.Now = time.Date(2060, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := p.Verify(fixture(t)); err == nil {
		t.Fatal("expired chain accepted")
	}
}
