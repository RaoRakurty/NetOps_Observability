// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secoverview

// fetch.go — how the overview reads its sources.
//
// The overview adds NO data access path of its own. Every number on it comes
// from an existing tenant-scoped read API (/api/advisories, /api/config/drift,
// /api/security/findings, …), executed IN-PROCESS through the same router the
// browser reaches, under the caller's OWN request context — so the principal
// (tenant, cross, acting tenant, the operator-visibility restriction), the
// permission gate and the licence gate of each source apply exactly as they
// would to a direct call. The overview cannot widen a source's scope because it
// never re-implements one: a source that refuses the caller refuses the
// overview too, and the section says so instead of showing a zero.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Fetcher runs one GET against an existing read API as the caller.
type Fetcher interface {
	// Get decodes the JSON body of GET path into out when the source answers
	// 200, and returns the status the source answered. A source that panics,
	// overflows maxBytes or times out answers an error (status 0 or 500).
	Get(r *http.Request, path string, out any) (int, error)
}

// HandlerFetcher serves sub-requests from h (the API router) in-process.
type HandlerFetcher struct {
	H        http.Handler
	MaxBytes int64
	Timeout  time.Duration
}

// DefaultMaxSourceBytes bounds one source's body held in memory (§9): the
// advisory device view at a large estate is the biggest source.
const DefaultMaxSourceBytes = 48 << 20

// DefaultSourceTimeout bounds one source read.
const DefaultSourceTimeout = 20 * time.Second

var (
	errSourceTooLarge = errors.New("source answer exceeds the overview's size bound")
	errSourcePanicked = errors.New("source failed")
	errBadPath        = errors.New("source path must be an absolute /api/ path")
)

// Get implements Fetcher.
func (f HandlerFetcher) Get(r *http.Request, path string, out any) (status int, err error) {
	if f.H == nil {
		return 0, errors.New("secoverview: no source router")
	}
	if !strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, PathOverview) {
		return 0, errBadPath
	}
	max := f.MaxBytes
	if max <= 0 {
		max = DefaultMaxSourceBytes
	}
	timeout := f.Timeout
	if timeout <= 0 {
		timeout = DefaultSourceTimeout
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	sub, err := http.NewRequestWithContext(ctx, http.MethodGet, path, nil)
	if err != nil {
		return 0, fmt.Errorf("secoverview: build source request: %w", err)
	}
	// The same caller: headers (minus the body's), peer and TLS state. The
	// principal itself rides in ctx (set by the auth middleware) — the source
	// resolves it exactly as it would for the browser.
	sub.Header = r.Header.Clone()
	sub.Header.Del("Content-Length")
	sub.Header.Del("Content-Type")
	sub.RemoteAddr, sub.Host, sub.TLS = r.RemoteAddr, r.Host, r.TLS

	w := &boundedWriter{header: http.Header{}, max: max}
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				status, err = http.StatusInternalServerError, errSourcePanicked
			}
		}()
		f.H.ServeHTTP(w, sub)
	}()
	if err != nil {
		return status, err
	}
	if w.overflow {
		return http.StatusInternalServerError, errSourceTooLarge
	}
	if ctx.Err() != nil {
		return http.StatusGatewayTimeout, fmt.Errorf("secoverview: source timed out: %w", ctx.Err())
	}
	status = w.code()
	if status != http.StatusOK || out == nil {
		return status, nil
	}
	if err := json.Unmarshal(w.buf.Bytes(), out); err != nil {
		return status, fmt.Errorf("secoverview: source answer is not the expected JSON: %w", err)
	}
	return status, nil
}

// boundedWriter is an in-memory http.ResponseWriter with a hard size cap.
type boundedWriter struct {
	header   http.Header
	status   int
	buf      bytes.Buffer
	max      int64
	overflow bool
}

func (w *boundedWriter) Header() http.Header { return w.header }

func (w *boundedWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
}

func (w *boundedWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if int64(w.buf.Len())+int64(len(p)) > w.max {
		w.overflow = true
		return 0, errSourceTooLarge
	}
	return w.buf.Write(p)
}

func (w *boundedWriter) code() int {
	if w.status == 0 {
		return http.StatusOK
	}
	return w.status
}
