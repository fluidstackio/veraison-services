// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"

	"github.com/veraison/services/scheme/tcg-tpm/admission"
	"github.com/veraison/services/scheme/tcg-tpm/enrolllog"
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// finishServerLog seals the collector's enrollment transcript with the enrollment CA
// key and writes it to <log-dir>/<node>-server.json. It never fails the request: a
// logging error is logged, not returned. A no-op when --enroll-log-dir is unset.
func (c *collector) finishServerLog(lg *enrolllog.Log, outcome, nodeID string) {
	if c.logDir == "" {
		return
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.enrollmentCA.Raw})
	sealed, err := enrolllog.Seal(lg.Finalize(outcome), c.enrollmentKey, caPEM, "enrollment-ca")
	if err != nil {
		log.Printf("enrolllog: sealing server transcript: %v", err)
		return
	}
	path := filepath.Join(c.logDir, logFileName(nodeID, "server"))
	if err := enrolllog.WriteSealed(path, sealed); err != nil {
		log.Printf("enrolllog: writing server transcript: %v", err)
		return
	}
	log.Printf("enrollment log (server) sealed %s -> %s", short(sealed.Hash), path)
}

// handleEnrollLog accepts the device's signed enrollment transcript, verifies its
// signature against the per-device cert it carries (which must be the credential
// currently pinned for this node), and stores it next to the server's own
// transcript.
func (c *collector) handleEnrollLog(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate) {
	nodeID, err := admission.NodeIDFromCert(leaf)
	if err != nil {
		writeErr(w, http.StatusForbidden, nil, fmt.Sprintf("bootstrap cert has no node-id: %v", err))
		return
	}

	var up wire.EnrollLogUpload
	if err := readJSON(w, r, &up); err != nil {
		writeErr(w, http.StatusBadRequest, nil, err.Error())
		return
	}
	var sealed enrolllog.Sealed
	if err := json.Unmarshal(up.SealedJSON, &sealed); err != nil {
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("sealed log: %v", err))
		return
	}

	// The device signs with the key it just enrolled and carries the issued cert.
	// Trust the signature only if that cert is the one pinned for this node.
	signerCert, err := parseCertPEM(sealed.SignerCert)
	if err != nil {
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("signer_cert: %v", err))
		return
	}
	pin, ok := c.reg.ByNodeID(nodeID)
	if !ok || pin.ClientCertSHA256 != admission.CertSHA256(signerCert) || !admission.ChainsTo(signerCert, c.enrollPool) {
		writeErr(w, http.StatusForbidden, nil, fmt.Sprintf("signer cert is not the credential pinned for node %q", nodeID))
		return
	}
	if err := enrolllog.Verify(&sealed, signerCert.PublicKey); err != nil {
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("log signature: %v", err))
		return
	}
	// Store exactly what the signature covers: the canonical transcript, not
	// the uploaded bytes, which may carry fields the hash never saw.
	t, err := sealed.Decode()
	if err == nil {
		sealed.Transcript, err = json.Marshal(t)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, nil, fmt.Sprintf("transcript: %v", err))
		return
	}

	if c.logDir == "" {
		// Verified but nowhere to persist it (logging disabled).
		writeJSON(w, http.StatusOK, wire.EnrollLogResponse{Stored: false, Hash: sealed.Hash})
		return
	}
	path := filepath.Join(c.logDir, logFileName(nodeID, "client"))
	if err := enrolllog.WriteSealed(path, &sealed); err != nil {
		writeErr(w, http.StatusInternalServerError, nil, fmt.Sprintf("storing log: %v", err))
		return
	}
	log.Printf("enrollment log (client) verified %s -> %s", short(sealed.Hash), path)
	writeJSON(w, http.StatusOK, wire.EnrollLogResponse{Stored: true, Hash: sealed.Hash})
}

var unsafeFileChars = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// logFileName builds a filesystem-safe "<node>-<side>.json".
func logFileName(nodeID, side string) string {
	node := unsafeFileChars.ReplaceAllString(nodeID, "_")
	if node == "" {
		node = "unknown"
	}
	return node + "-" + side + ".json"
}

// ensureLogDir creates the transcript directory if logging is enabled.
func ensureLogDir(dir string) error {
	if dir == "" {
		return nil
	}
	return os.MkdirAll(dir, 0o750)
}
