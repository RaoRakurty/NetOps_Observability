// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package rumcors is the API's ONE cross-origin (CORS) policy, and it is fixed:
// it applies to the two real-user ingest routes and to nothing else.
//
// The real-user tag (public/correlix-rum.js) runs on a customer's own web
// pages and POSTs to Correlix with fetch(mode:"cors", credentials:"omit") and
// an `Authorization: Bearer <ingest key>` header — a non-simple request, so the
// browser sends a preflight first. Those two routes must therefore answer CORS;
// every other route is used only by the dashboard, which nginx serves from the
// same origin, and gets no CORS headers at all.
//
// WHY ANY ORIGIN IS REFLECTED (owner decision 2026-12-09, replacing the
// platform "Cross-origin access" allowlist setting): the two routes are
// WRITE-ONLY. The ingest key is send-only by design — it is pasted into public
// pages, so anyone who views source holds it, and it grants no read on any
// surface (dem_ingest_isolation_test.go). The owner is stamped from the key, so
// a page on any site can only add events to the key's own tenant, which it
// could do from curl anyway. Credentials (cookies, HTTP auth) are NEVER allowed
// — Access-Control-Allow-Credentials is never sent — so a foreign page cannot
// ride a signed-in operator's session through these routes. An allowlist here
// only made customers file a platform change before their tag worked; it
// protected nothing a send-only key does not already bound.
//
// Outside those two paths this policy emits nothing and does NOT answer
// OPTIONS: a preflight elsewhere falls through to normal handling (auth, then
// the route's own method check), so the browser refuses any cross-origin call
// to the rest of the API.
package rumcors

import (
	"net/http"
	"net/url"
)

// The two real-user ingest routes — exact paths, no prefixes.
const (
	EventsPath         = "/api/dem/events"
	BusinessEventsPath = "/api/dem/business-events"
)

// The fixed response headers.
const (
	AllowMethods = "POST, OPTIONS"
	AllowHeaders = "Content-Type, Authorization"
	MaxAge       = "600"
)

// maxOriginLen bounds the Origin value we will reflect. A real origin is a
// scheme and a host name (≤ 253) with an optional port.
const maxOriginLen = 300

// Applies reports whether the fixed policy covers this path.
func Applies(path string) bool {
	return path == EventsPath || path == BusinessEventsPath
}

// ReflectableOrigin reports whether an Origin header value is a well-formed
// browser web origin we will echo back: http or https, a host, nothing else
// (no user info, path, query or fragment). "null" (sandboxed frames, file://)
// and anything malformed get no Access-Control-Allow-Origin, so the browser
// refuses the call — the input is attacker-controlled and is never echoed
// unvalidated (CLAUDE.md §3).
func ReflectableOrigin(origin string) bool {
	if origin == "" || len(origin) > maxOriginLen {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if u.Host == "" || u.User != nil || u.Path != "" || u.RawPath != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	// The string must be exactly scheme://host — url.Parse tolerates forms a
	// browser never sends, so compare the canonical rebuild.
	return origin == u.Scheme+"://"+u.Host
}

// Wrap applies the fixed policy in front of next. It must be the OUTERMOST
// handler: a browser preflight carries no Authorization header, so it has to be
// answered before the auth middleware would refuse it.
func Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !Applies(r.URL.Path) || (r.Method != http.MethodPost && r.Method != http.MethodOptions) {
			next.ServeHTTP(w, r)
			return
		}
		h := w.Header()
		h.Add("Vary", "Origin")
		if origin := r.Header.Get("Origin"); ReflectableOrigin(origin) {
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Access-Control-Allow-Methods", AllowMethods)
			h.Set("Access-Control-Allow-Headers", AllowHeaders)
			h.Set("Access-Control-Max-Age", MaxAge)
			// Never Access-Control-Allow-Credentials: the tag sends
			// credentials:"omit", and a credentialed cross-origin call to
			// these routes must stay impossible.
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
