// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A question or a sign-in by POST is sent whole on every attempt: the first attempt consumes its body.
func TestARetrySendsTheBodyAgain(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		if got = append(got, string(b)); len(got) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	do := NewRetryDoer(srv.Client(), NewTokenBucket(0), DefaultRetry())
	do.sleep = func(context.Context, time.Duration) error { return nil }
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL, bytes.NewReader([]byte("question")))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := do.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	drainClose(resp)
	if resp.StatusCode != http.StatusOK || len(got) != 3 || got[0] != "question" || got[1] != "question" || got[2] != "question" {
		t.Errorf("status %d, bodies %q", resp.StatusCode, got)
	}
}
