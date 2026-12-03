// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package source

import (
	"io"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
)

func armorWriter(w io.Writer) (io.WriteCloser, error) {
	return armor.Encode(w, openpgpPublicKeyType, nil)
}

const openpgpPublicKeyType = "PGP PUBLIC KEY BLOCK"
