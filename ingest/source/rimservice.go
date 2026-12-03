// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package source

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/veraison/services/ingest"
	"github.com/veraison/services/ingest/discover"
)

// DefaultRIMServiceURL is NVIDIA's public RIM service; GET /v1/rim/{id}.
const DefaultRIMServiceURL = "https://rim.attestation.nvidia.com"

// rimResponse mirrors the service's JSON (as scheme/nvidia-coserv reads it).
type rimResponse struct {
	ID          string `json:"id"`
	RIM         string `json:"rim"`
	SHA256      string `json:"sha256"`
	LastUpdated string `json:"last_updated"`
	RIMFormat   string `json:"rim_format"`
	RequestID   string `json:"request_id"`
}

// RIMService fetches CoRIMs by id from NVIDIA's RIM service. The service's
// own sha256 field is checked against the bytes; a TCG (SWID XML) RIM is
// reported and skipped, since nothing here consumes XML.
func RIMService(ctx context.Context, baseURL string, ids []string, pl *Pipeline, rep *ingest.Report) error {
	rep.Entry = "rim-service"
	if baseURL == "" {
		baseURL = DefaultRIMServiceURL
	}
	client := &http.Client{Timeout: 60 * time.Second}
	var cands []ingest.Candidate
	for _, id := range ids {
		if strings.ContainsAny(id, "/?#") {
			return fmt.Errorf("RIM id %q contains path characters", id)
		}
		url := strings.TrimRight(baseURL, "/") + "/v1/rim/" + id
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("%s: RIM service returned %s", id, resp.Status)
		}
		var rr rimResponse
		if err := json.Unmarshal(body, &rr); err != nil {
			return fmt.Errorf("%s: RIM service response: %w", id, err)
		}
		raw, err := base64.StdEncoding.DecodeString(rr.RIM)
		if err != nil {
			return fmt.Errorf("%s: RIM is not base64: %w", id, err)
		}
		sum := sha256.Sum256(raw)
		if rr.SHA256 != "" && !strings.EqualFold(rr.SHA256, hex.EncodeToString(sum[:])) {
			return fmt.Errorf("%s: RIM service sha256 %s does not match the bytes (%x)", id, rr.SHA256, sum)
		}
		if !strings.EqualFold(rr.RIMFormat, "CORIM") {
			rep.Corims = append(rep.Corims, ingest.CorimResult{
				Path: id, Form: strings.ToLower(rr.RIMFormat), SHA256: hex.EncodeToString(sum[:]),
				Action: "refused", Error: "RIM format " + rr.RIMFormat + " is not a CoRIM",
			})
			continue
		}
		c, ok := discover.One(id+".cbor", raw)
		if !ok {
			rep.Corims = append(rep.Corims, ingest.CorimResult{
				Path: id, SHA256: hex.EncodeToString(sum[:]), Action: "refused",
				Error: "RIM service says CORIM but the bytes are not a recognisable CoRIM",
			})
			continue
		}
		c.Path = id
		cands = append(cands, c)
	}
	pl.Process(ctx, cands, rep)
	return nil
}
