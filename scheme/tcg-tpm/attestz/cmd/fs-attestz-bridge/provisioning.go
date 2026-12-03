// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/veraison/services/scheme/tcg-tpm/corimsign"
	"github.com/veraison/services/scheme/tcg-tpm/verifier"
)

// configureProvisioning sets how the Veraison client submits CoRIMs: signed
// with --provision-signing-key, or bare with --provision-unsigned, and with
// basic auth when --provision-user is given. With --provision-url set, one of
// signed or unsigned must be chosen.
func configureProvisioning(v *verifier.Client, f *flags) error {
	switch {
	case (f.corimSigningKey == "") != (f.corimSigningCert == ""):
		return errors.New("--provision-signing-key and --provision-signing-cert go together")
	case f.corimSigningKey != "" && f.corimUnsigned:
		return errors.New("--provision-unsigned contradicts --provision-signing-key")
	case f.provisionURL != "" && f.corimSigningKey == "" && !f.corimUnsigned:
		return errors.New("--provision-url needs --provision-signing-key and --provision-signing-cert (or --provision-unsigned for a Veraison that takes unsigned CoRIMs)")
	case (f.provisionUser == "") != (f.provisionPWFile == ""):
		return errors.New("--provision-user and --provision-password-file go together")
	}
	if f.corimSigningKey != "" {
		s, err := corimsign.LoadFiles(f.corimSigningKey, f.corimSigningCert)
		if err != nil {
			return err
		}
		v.WithCoRIMSigner(s)
	}
	if f.corimUnsigned {
		v.WithUnsignedCoRIMs()
	}
	if f.provisionUser != "" {
		pw, err := os.ReadFile(f.provisionPWFile)
		if err != nil {
			return fmt.Errorf("--provision-password-file: %w", err)
		}
		p := strings.TrimRight(string(pw), "\r\n")
		if p == "" {
			return errors.New("--provision-password-file is empty")
		}
		v.WithProvisioningBasicAuth(f.provisionUser, p)
	}
	return nil
}
