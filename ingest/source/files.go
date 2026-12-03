// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package source

import (
	"context"
	"fmt"
	"os"

	"github.com/veraison/services/ingest"
	"github.com/veraison/services/ingest/discover"
)

// Files is the direct entry point: CoRIM files (or directories of them) the
// operator already holds. A file that is not a CoRIM is an error, not a skip:
// the operator named it on purpose.
func Files(ctx context.Context, paths []string, pl *Pipeline, rep *ingest.Report) error {
	rep.Entry = "files"
	var cands []ingest.Candidate
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return err
		}
		if info.IsDir() {
			found, err := discover.Find(p)
			if err != nil {
				return err
			}
			for i := range found {
				found[i].Path = p + "/" + found[i].Path
			}
			cands = append(cands, found...)
			continue
		}
		if info.Size() > discover.MaxCandidateBytes {
			return fmt.Errorf("%s: %d bytes is too large for a CoRIM", p, info.Size())
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		c, ok := discover.One(p, data)
		if !ok {
			return fmt.Errorf("%s: not a CoRIM (no COSE_Sign1, #6.501 or corim-map found)", p)
		}
		cands = append(cands, c)
	}
	pl.Process(ctx, cands, rep)
	return nil
}
