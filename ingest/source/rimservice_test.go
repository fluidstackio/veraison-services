// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package source

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
)

func writeRIM(w http.ResponseWriter, rim []byte, format string, goodSum bool) {
	sum := sha256.Sum256(rim)
	s := hex.EncodeToString(sum[:])
	if !goodSum {
		s = "00" + s[2:]
	}
	_ = json.NewEncoder(w).Encode(rimResponse{ID: "x", RIM: base64.StdEncoding.EncodeToString(rim), SHA256: s, RIMFormat: format})
}
