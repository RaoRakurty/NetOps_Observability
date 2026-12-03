// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package advsync

import (
	"errors"
	"net/http"
	"sync"
	"time"
)

// http.go — GET/POST /api/platform/advisory-sources: the platform-admin view of
// the sync (per source: state, last success/error, document count, freshness)
// and the "sync now" action.
//
// §3a: the corpus and its sync are platform-GLOBAL plumbing (public vendor
// data, one copy per install), so the gate is the platform owner
// (requirePlatformAdmin, injected as Authz). A tenant admin holds
// administration:admin too, so a scope-blind admin gate here would be a
// privilege leak; nothing on this surface is per-tenant.

// APIDeps are the injected collaborators.
type APIDeps struct {
	// Authz admits the platform owner only; it writes the refusal itself.
	Authz      func(w http.ResponseWriter, r *http.Request) bool
	Audit      func(r *http.Request, action string, detail map[string]any)
	WriteJSON  func(w http.ResponseWriter, status int, v any)
	WriteError func(w http.ResponseWriter, status int, err error)
	Now        func() time.Time
}

// API serves the status endpoint.
type API struct {
	s    *Syncer
	deps APIDeps

	mu       sync.Mutex
	lastKick time.Time
}

// syncNowGap bounds "sync now" (each forced run hits every vendor).
const syncNowGap = time.Minute

// NewAPI builds the handler.
func NewAPI(s *Syncer, deps APIDeps) *API {
	if deps.Now == nil {
		deps.Now = time.Now
	}
	return &API{s: s, deps: deps}
}

// Handle serves GET (status) and POST (sync now).
func (a *API) Handle(w http.ResponseWriter, r *http.Request) {
	if !a.deps.Authz(w, r) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		if err := rejectQuery(r); err != nil {
			a.deps.WriteError(w, http.StatusBadRequest, err)
			return
		}
		a.deps.WriteJSON(w, http.StatusOK, map[string]any{
			"enabled": a.s.enabled(),
			"sources": a.s.Status(r.Context()),
		})
	case http.MethodPost:
		if err := rejectQuery(r); err != nil {
			a.deps.WriteError(w, http.StatusBadRequest, err)
			return
		}
		if !a.s.enabled() {
			a.deps.WriteError(w, http.StatusConflict, errors.New("advisory sync is switched off on the Features page"))
			return
		}
		a.mu.Lock()
		now := a.deps.Now()
		if !a.lastKick.IsZero() && now.Sub(a.lastKick) < syncNowGap {
			a.mu.Unlock()
			w.Header().Set("Retry-After", "60")
			a.deps.WriteError(w, http.StatusTooManyRequests, errors.New("a sync was started less than a minute ago"))
			return
		}
		a.lastKick = now
		a.mu.Unlock()
		a.s.SyncNow()
		if a.deps.Audit != nil {
			a.deps.Audit(r, "advisory_sync_now", map[string]any{"sources": len(a.s.sources)})
		}
		a.deps.WriteJSON(w, http.StatusAccepted, map[string]any{"started": true})
	default:
		w.Header().Set("Allow", "GET, POST")
		a.deps.WriteError(w, http.StatusMethodNotAllowed, errors.New("GET or POST only"))
	}
}

// rejectQuery refuses query parameters (as_tenant, the platform convention,
// is admitted and meaningless here: the data is platform-global).
func rejectQuery(r *http.Request) error {
	for k := range r.URL.Query() {
		if k != "as_tenant" {
			return errors.New("unknown query parameter: " + k)
		}
	}
	return nil
}
