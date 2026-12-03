// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package submit

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSubmitMediaTypeAndFailureHandling(t *testing.T) {
	var gotCT, gotAccept string
	var gotBody []byte
	status := `{"status":"success"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != SubmitPath || r.Method != http.MethodPost {
			w.WriteHeader(404)
			return
		}
		gotCT = r.Header.Get("Content-Type")
		gotAccept = r.Header.Get("Accept")
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", sessionMediaType)
		w.WriteHeader(201)
		_, _ = w.Write([]byte(status))
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL}
	if err := c.Submit(context.Background(), []byte("cose"), true, "tag:x,2026:p"); err != nil {
		t.Fatal(err)
	}
	if gotCT != `application/rim+cose; profile="tag:x,2026:p"` || gotAccept != sessionMediaType || string(gotBody) != "cose" {
		t.Fatalf("ct=%q accept=%q body=%q", gotCT, gotAccept, gotBody)
	}
	if err := c.Submit(context.Background(), []byte("cbor"), false, "p"); err != nil || !strings.HasPrefix(gotCT, "application/rim+cbor;") {
		t.Fatalf("unsigned: err=%v ct=%q", err, gotCT)
	}
	// A 2xx whose session says failed is a failure.
	status = `{"status":"failed","failure-reason":"profile mismatch"}`
	if err := c.Submit(context.Background(), []byte("x"), true, "p"); err == nil || !strings.Contains(err.Error(), "profile mismatch") {
		t.Fatalf("failed session not surfaced: %v", err)
	}
	if err := c.Submit(context.Background(), []byte("x"), true, ""); err == nil {
		t.Fatal("submit without profile accepted")
	}
}
