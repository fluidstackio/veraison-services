// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Command fakeveraison is a stand-in for Veraison's challenge-response API for
// the SPIRE end-to-end harness. It issues 32-byte session nonces and appraises
// a TCG-TPM bundle only so far as to check that the quote carries the
// session's nonce; the verdict is affirming unless -tier names another for the
// bundle's node. Its EAR is signed with -ear-key and carries the session
// nonce, as Veraison's is. It is a test fixture, not a verifier.
package main

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	tpm2 "github.com/google/go-tpm/tpm2"

	"github.com/veraison/services/scheme/tcg-tpm/bundle"
	"github.com/veraison/services/scheme/tcg-tpm/spire/internal/earsign"
)

type tiers map[string]string

func (t tiers) String() string { return fmt.Sprint(map[string]string(t)) }

func (t tiers) Set(v string) error {
	node, tier, ok := strings.Cut(v, "=")
	if !ok {
		return fmt.Errorf("want node=tier, got %q", v)
	}
	t[node] = tier
	return nil
}

type server struct {
	mu       sync.Mutex
	sessions map[string][]byte
	tiers    tiers
	earKey   *ecdsa.PrivateKey
}

func main() {
	listen := flag.String("listen", ":8443", "address")
	cert := flag.String("cert", "", "server certificate PEM")
	key := flag.String("key", "", "server key PEM")
	s := &server{sessions: map[string][]byte{}, tiers: tiers{}}
	flag.Var(s.tiers, "tier", "node=tier verdict override; repeatable")
	earKey := flag.String("ear-key", "", "EC P-256 private key PEM that signs EARs (ES256)")
	flag.Parse()

	var err error
	if s.earKey, err = loadECKey(*earKey); err != nil {
		log.Fatalf("-ear-key: %v", err)
	}

	pair, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /challenge-response/v1/newSession", s.newSession)
	mux.HandleFunc("POST /challenge-response/v1/session/{id}", s.appraise)
	srv := &http.Server{
		Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}},
	}
	log.Printf("fakeveraison listening on %s, tier overrides %v", *listen, s.tiers)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

func (s *server) newSession(w http.ResponseWriter, _ *http.Request) {
	nonce, id := make([]byte, 32), make([]byte, 8)
	_, _ = rand.Read(nonce)
	_, _ = rand.Read(id)
	sid := hex.EncodeToString(id)
	s.mu.Lock()
	s.sessions[sid] = nonce
	s.mu.Unlock()
	w.Header().Set("Location", "session/"+sid)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]string{"nonce": base64.RawURLEncoding.EncodeToString(nonce), "status": "waiting"})
}

func (s *server) appraise(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	nonce, ok := s.sessions[r.PathValue("id")]
	delete(s.sessions, r.PathValue("id"))
	s.mu.Unlock()
	if !ok {
		http.Error(w, "unknown session", http.StatusNotFound)
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	b, err := bundle.DecodeBundle(data)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	tier := "affirming"
	if t, ok := s.tiers[b.NodeID]; ok {
		tier = t
	}
	att, err := tpm2.DecodeAttestationData(b.Quote)
	if err != nil || string(att.ExtraData) != string(nonce) {
		tier = "contraindicated"
	}
	tok, err := earsign.Sign(s.earKey, nonce, map[string]string{"TCG-TPM": tier})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	log.Printf("appraised node %s: %s", b.NodeID, tier)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(earsign.Session(nonce, tok))
}

// loadECKey reads a PEM EC private key, SEC 1 or PKCS #8.
func loadECKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s holds no PEM block", path)
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s is not an EC key", path)
	}
	return ec, nil
}
