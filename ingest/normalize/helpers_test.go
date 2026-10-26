// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package normalize

import (
	"testing"

	"github.com/veraison/services/ingest"
	"github.com/veraison/services/ingest/discover"
)

func mustCandidate(t *testing.T, data []byte) ingest.Candidate {
	t.Helper()
	c, ok := discover.One("nv.cbor", data)
	if !ok {
		t.Fatal("fixture not a CoRIM")
	}
	return c
}
