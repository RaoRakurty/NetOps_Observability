// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package reports

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func converter() *Converter { c := NewConverter(); c.wait = time.Millisecond; return c }

func TestConvertRecoversFromABrowserThatDidNotStart(t *testing.T) {
	for _, tc := range []struct {
		name  string
		codes []int // answer per attempt; the last one repeats
		calls int32
		ok    bool
	}{
		{"first try", []int{200}, 1, true},
		{"the browser starts on the second", []int{503, 200}, 2, true},
		{"and on the third", []int{500, 503, 200}, 3, true},
		{"never", []int{503}, pdfAttempts, false},
		{"a refused document is not sent again", []int{400}, 1, false},
	} {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := int(calls.Add(1))
			if b, err := io.ReadAll(r.Body); err != nil || string(b) != "doc" {
				t.Errorf("%s: attempt %d sent %q (%v)", tc.name, n, b, err)
			}
			w.WriteHeader(tc.codes[min(n, len(tc.codes))-1])
			_, _ = io.WriteString(w, "%PDF-1.7")
		}))
		pdf, err := converter().Convert(context.Background(), srv.Client(), srv.URL, "text/plain", []byte("doc"))
		srv.Close()
		if (err == nil) != tc.ok || calls.Load() != tc.calls || tc.ok && string(pdf) != "%PDF-1.7" {
			t.Errorf("%s: %q, %v after %d calls", tc.name, pdf, err, calls.Load())
		}
	}
}

func TestConvertIsBoundedAndCancelled(t *testing.T) {
	var now, most atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := now.Add(1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		<-release
		now.Add(-1)
		_, _ = io.WriteString(w, "%PDF-1.7")
	}))
	defer srv.Close()
	c := converter()
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.Convert(context.Background(), srv.Client(), srv.URL, "text/plain", nil); err != nil {
				t.Error(err)
			}
		}()
	}
	for now.Load() < pdfParallel {
		time.Sleep(time.Millisecond)
	}
	// Both places are taken: a reader who leaves is let go at once.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := c.Convert(ctx, srv.Client(), srv.URL, "text/plain", nil); err == nil {
		t.Error("a cancelled request was converted")
	}
	close(release)
	wg.Wait()
	if most.Load() != pdfParallel {
		t.Errorf("%d documents at once, want %d", most.Load(), pdfParallel)
	}
	if _, err := c.Convert(context.Background(), srv.Client(), srv.URL, "text/plain", nil); err != nil {
		t.Errorf("a place was not given back: %v", err)
	}
}
