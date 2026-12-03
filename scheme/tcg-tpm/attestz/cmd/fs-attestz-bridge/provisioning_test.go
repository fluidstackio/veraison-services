// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/veraison/services/scheme/tcg-tpm/verifier"
)

func TestConfigureProvisioning(t *testing.T) {
	pw := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(pw, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		f  flags
		ok bool
	}{
		"no provisioning":         {flags{}, true},
		"neither signed nor bare": {flags{provisionURL: "https://v:9443"}, false},
		"unsigned":                {flags{provisionURL: "https://v:9443", corimUnsigned: true}, true},
		"key without cert":        {flags{provisionURL: "https://v:9443", corimSigningKey: "k"}, false},
		"signed and unsigned": {flags{provisionURL: "https://v:9443", corimSigningKey: "k", corimSigningCert: "c",
			corimUnsigned: true}, false},
		"missing signing key file": {flags{provisionURL: "https://v:9443", corimSigningKey: "/nonexistent",
			corimSigningCert: "/nonexistent"}, false},
		"basic auth": {flags{provisionURL: "https://v:9443", corimUnsigned: true, provisionUser: "provisioner",
			provisionPWFile: pw}, true},
		"user without password": {flags{provisionURL: "https://v:9443", corimUnsigned: true, provisionUser: "p"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := tc.f
			err := configureProvisioning(verifier.New(nil, "", f.provisionURL), &f)
			if (err == nil) != tc.ok {
				t.Fatalf("ok=%v, err=%v", tc.ok, err)
			}
		})
	}
}
