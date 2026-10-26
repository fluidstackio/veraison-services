// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/veraison/services/scheme/tcg-tpm/attestz"
)

// Inventory is the bridge's view of the switches it is responsible for. It is
// deliberately a flat file: the source of truth for "which switches exist" is
// foundry/dcfab, and a one-line exporter from there is the intended producer.
//
//	{
//	  "switches": [
//	    {
//	      "node_id": "wdl2-leaf1a",
//	      "addr": "[fc00:4:f01:4::11]:9339",
//	      "serial": "JPE22340123",
//	      "class": "arista-eos/DCS-7280CR3-32P4/4.36.2F",
//	      "pcrs": [0,1,2,3,4,5,6,7],
//	      "hash": "sha384",
//	      "ssl_profile_id": "",
//	      "server_name": ""
//	    }
//	  ]
//	}
//
// node_id is the Veraison trust-anchor instance and the evidence bundle's
// node_id. class keys the golden PCR reference values: every switch that runs
// the same model + EOS image shares a class, so one baseline covers them all.
type Inventory struct {
	Switches []Switch `json:"switches"`
}

// Switch is one attestable control card.
type Switch struct {
	NodeID       string `json:"node_id"`
	Addr         string `json:"addr"`
	Serial       string `json:"serial"`
	Class        string `json:"class"`
	PCRs         []int  `json:"pcrs"`
	Hash         string `json:"hash,omitempty"`
	SSLProfileID string `json:"ssl_profile_id,omitempty"`
	// ServerName overrides the TLS server name when the IDevID's SAN does not
	// match the address dialled (common: dialling by link-local or ULA).
	ServerName string `json:"server_name,omitempty"`
	// Mode (native|device) and the dashboard's Kind/Transport are carried for
	// packaging; enroll/attest only need the fields above. A connect-back
	// entry (Opengear) is never dialled: it has no addr and only matters to
	// `package`/`worklist`.
	Mode      string `json:"mode,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Transport string `json:"transport,omitempty"`
	// Connect-back only: the sha-256 of the device EK public key the bootstrap
	// credential is bound to, and the platform recorded on it.
	EKSHA256 string `json:"ek_sha256,omitempty"`
	Platform string `json:"platform,omitempty"`
}

// ConnectBack reports whether this entry enrolls by dialling the collector
// (so the bridge never dials it).
func (s *Switch) ConnectBack() bool { return s.Transport == transportConnectBack }

// DefaultPCRs is what the attestz spec treats as the firmware + boot policy
// set: SRTM, platform config, option ROMs, their config, boot manager, GPT,
// vendor-specific, Secure Boot policy.
var DefaultPCRs = []int{0, 1, 2, 3, 4, 5, 6, 7}

// LoadInventory reads and validates the file.
func LoadInventory(path string) (*Inventory, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading inventory: %w", err)
	}
	var inv Inventory
	if err := json.Unmarshal(data, &inv); err != nil {
		return nil, fmt.Errorf("inventory %s: %w", path, err)
	}
	if err := inv.Validate(); err != nil {
		return nil, fmt.Errorf("inventory %s: %w", path, err)
	}
	return &inv, nil
}

// Validate applies defaults and refuses an inventory that would make a
// confusing failure later (duplicate node IDs, empty class, bad hash name).
func (inv *Inventory) Validate() error {
	if len(inv.Switches) == 0 {
		return fmt.Errorf("no switches listed")
	}
	seen := map[string]bool{}
	for i := range inv.Switches {
		s := &inv.Switches[i]
		switch {
		case s.NodeID == "":
			return fmt.Errorf("switch %d has no node_id", i)
		case seen[s.NodeID]:
			return fmt.Errorf("node_id %q appears more than once", s.NodeID)
		case s.Addr == "" && !s.ConnectBack():
			return fmt.Errorf("%s: no addr", s.NodeID)
		case s.Class == "":
			return fmt.Errorf("%s: no class (needed to key the golden PCRs)", s.NodeID)
		}
		seen[s.NodeID] = true
		if s.Addr != "" && (!strings.Contains(s.Addr, ":") || strings.HasSuffix(s.Addr, "]")) {
			s.Addr += ":9339"
		}
		if len(s.PCRs) == 0 {
			s.PCRs = append([]int(nil), DefaultPCRs...)
		}
		sort.Ints(s.PCRs)
		for j := 1; j < len(s.PCRs); j++ {
			if s.PCRs[j] == s.PCRs[j-1] {
				return fmt.Errorf("%s: PCR %d listed twice", s.NodeID, s.PCRs[j])
			}
		}
		for _, p := range s.PCRs {
			if p < 0 || p > 23 {
				return fmt.Errorf("%s: PCR %d out of range 0-23", s.NodeID, p)
			}
		}
		if s.Hash == "" {
			s.Hash = "sha384"
		}
		if _, err := attestz.ParseHash(s.Hash); err != nil {
			return fmt.Errorf("%s: %w", s.NodeID, err)
		}
	}
	return nil
}

// HashAlg resolves the switch's configured bank.
func (s *Switch) HashAlg() crypto.Hash {
	h, _ := attestz.ParseHash(s.Hash) // validated at load
	return h
}

// Select returns the switches named, or all when names is empty. Unknown
// names are an error rather than silently skipped.
func (inv *Inventory) Select(names []string) ([]*Switch, error) {
	if len(names) == 0 {
		out := make([]*Switch, 0, len(inv.Switches))
		for i := range inv.Switches {
			out = append(out, &inv.Switches[i])
		}
		return out, nil
	}
	byID := map[string]*Switch{}
	for i := range inv.Switches {
		byID[inv.Switches[i].NodeID] = &inv.Switches[i]
	}
	var out []*Switch
	for _, n := range names {
		s, ok := byID[n]
		if !ok {
			return nil, fmt.Errorf("%q is not in the inventory", n)
		}
		out = append(out, s)
	}
	return out, nil
}
