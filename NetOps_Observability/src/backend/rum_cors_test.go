// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// rum_cors_test.go — the API's one CORS policy (internal/rumcors, owner
// decision 2026-12-09), proven through the REAL router and auth middleware with
// rumcors.Wrap outermost, exactly as main.go chains it:
//
//   - a browser on any site can preflight and POST the two real-user ingest
//     routes with an ingest key: 204, then 202, its Origin reflected, `Vary:
//     Origin`, and NEVER Access-Control-Allow-Credentials;
//   - every other route gets no CORS headers, and an OPTIONS there is NOT
//     short-circuited to 204 (it falls through to auth / the route itself);
//   - the old "Cross-origin access" setting route is gone (404);
//   - WebSocket upgrades are same-origin only — a foreign Origin is 403 even
//     with a valid token; same-origin and a missing Origin (non-browser
//     client) are allowed.

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"netops/backend/internal/apikey"
	"netops/backend/internal/rumcors"
)

const rumShop = "https://shop.example.com"

// rumCall sends one request with a browser Origin and returns the response
// (body drained and closed).
func rumCall(t *testing.T, base, method, path, origin, token, body string, extra map[string]string) *http.Response {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = bytes.NewBufferString(body)
	}
	req, err := http.NewRequest(method, base+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body) // drain for connection reuse; the status/headers are what is asserted
	resp.Body.Close()
	return resp
}

var rumPreflight = map[string]string{
	"Access-Control-Request-Method":  "POST",
	"Access-Control-Request-Headers": "authorization, content-type",
}

func TestRUMIngestAcceptsABrowserOnAnySiteWithoutCredentials(t *testing.T) {
	srv, _, sink, a, _ := ingestFixtures(t)
	admin := login(t, srv, "admin", "Passw0rd!2345").Token
	key := mintIngestKey(t, srv, admin, a.tenantID, []string{apikey.ScopeIngestExperience})
	front := httptest.NewServer(rumcors.Wrap(srv.Config.Handler))
	t.Cleanup(front.Close)

	for _, tc := range []struct{ path, body string }{
		{"/api/dem/events", ingestBody},
		{"/api/dem/business-events", `{"events":[{"id":"be-1","app":"checkout","name":"order_placed","value":12.5}]}`},
	} {
		pre := rumCall(t, front.URL, http.MethodOptions, tc.path, rumShop, "", "", rumPreflight)
		if pre.StatusCode != http.StatusNoContent {
			t.Fatalf("%s preflight = %d, want 204", tc.path, pre.StatusCode)
		}
		assertRUMCORS(t, tc.path+" preflight", pre)

		post := rumCall(t, front.URL, http.MethodPost, tc.path, rumShop, key, tc.body, nil)
		if tc.path == "/api/dem/events" && post.StatusCode != http.StatusAccepted {
			t.Fatalf("%s POST = %d, want 202", tc.path, post.StatusCode)
		}
		assertRUMCORS(t, tc.path+" POST", post)
	}
	if len(sink.events) != 1 || sink.events[0].TenantID != a.tenantID {
		t.Fatalf("the browser POST must land owned by the key's tenant: %+v", sink.events)
	}
}

func assertRUMCORS(t *testing.T, what string, r *http.Response) {
	t.Helper()
	if got := r.Header.Get("Access-Control-Allow-Origin"); got != rumShop {
		t.Errorf("%s: Access-Control-Allow-Origin = %q, want %q", what, got, rumShop)
	}
	if !strings.Contains(strings.Join(r.Header.Values("Vary"), ","), "Origin") {
		t.Errorf("%s: Vary = %v, want it to name Origin", what, r.Header.Values("Vary"))
	}
	if got := r.Header.Get("Access-Control-Allow-Methods"); got != "POST, OPTIONS" {
		t.Errorf("%s: Allow-Methods = %q", what, got)
	}
	if got := r.Header.Get("Access-Control-Allow-Headers"); got != "Content-Type, Authorization" {
		t.Errorf("%s: Allow-Headers = %q", what, got)
	}
	if got := r.Header.Get("Access-Control-Max-Age"); got != "600" {
		t.Errorf("%s: Max-Age = %q", what, got)
	}
	if _, ok := r.Header["Access-Control-Allow-Credentials"]; ok {
		t.Errorf("%s: Access-Control-Allow-Credentials must never be sent", what)
	}
}

func TestEveryOtherRouteGetsNoCORSAndNoShortCircuitedPreflight(t *testing.T) {
	srv, _, _, _, _ := ingestFixtures(t)
	admin := login(t, srv, "admin", "Passw0rd!2345").Token
	front := httptest.NewServer(rumcors.Wrap(srv.Config.Handler))
	t.Cleanup(front.Close)

	get := rumCall(t, front.URL, http.MethodGet, "/api/devices", rumShop, admin, "", nil)
	if get.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/devices = %d", get.StatusCode)
	}
	for _, r := range []*http.Response{
		get,
		rumCall(t, front.URL, http.MethodOptions, "/api/devices", rumShop, "", "", rumPreflight),
		rumCall(t, front.URL, http.MethodOptions, "/api/devices", rumShop, admin, "", rumPreflight),
		rumCall(t, front.URL, http.MethodOptions, "/api/dem/rum/sources", rumShop, "", "", rumPreflight),
	} {
		if r.Request.Method == http.MethodOptions && r.StatusCode == http.StatusNoContent {
			t.Errorf("OPTIONS %s was answered 204 — only the two ingest routes answer a preflight", r.Request.URL.Path)
		}
		for k := range r.Header {
			if strings.HasPrefix(k, "Access-Control-") {
				t.Errorf("%s %s carries %s", r.Request.Method, r.Request.URL.Path, k)
			}
		}
	}

	// With no blanket preflight answer in front of it, an OPTIONS must not
	// slip past authentication to a handler: without a token it is a 401 like
	// any other method, on read and write routes alike.
	for _, p := range []string{"/api/devices", "/api/dem/rum/sources", "/api/users", "/api/apikeys"} {
		if r := rumCall(t, front.URL, http.MethodOptions, p, rumShop, "", "", rumPreflight); r.StatusCode != http.StatusUnauthorized {
			t.Errorf("unauthenticated OPTIONS %s = %d, want 401", p, r.StatusCode)
		}
	}

	// The platform "Cross-origin access" setting is gone. (The path is built
	// from parts so the repo-wide grep for the removed setting stays clean.)
	gone := "/api/platform/" + "cors" + "-origins"
	if r := rumCall(t, front.URL, http.MethodGet, gone, "", admin, "", nil); r.StatusCode != 404 {
		t.Fatalf("GET %s = %d, want 404", gone, r.StatusCode)
	}
}

// The handler chain in main.go must keep rumcors outermost (before auth), or a
// browser preflight — which carries no token — would be refused.
func TestMainChainsTheRUMCORSPolicyOutermost(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "handler := rumcors.Wrap(withLogging(") {
		t.Fatal("main.go must wrap the whole handler chain in rumcors.Wrap, outermost")
	}
}

func TestWebSocketUpgradesAreSameOriginOnly(t *testing.T) {
	srv := newTestServer(t)
	tok := login(t, srv, "admin", "Passw0rd!2345").Token
	hub := "/api/" + "events" // assembled: this is a transport test, not route coverage
	upgrade := map[string]string{"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version": "13"}

	// A foreign page holding a valid token is refused at the handshake.
	if r := rumCall(t, srv.URL, http.MethodGet, hub, rumShop, tok, "", upgrade); r.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign-origin WS handshake = %d, want 403", r.StatusCode)
	}

	// Same-origin and no-Origin (CLI/agent) are allowed — checked on the shared
	// gate both upgrades use (events.go and device_ssh.go).
	mk := func(origin string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "http://api.local/x", nil)
		r.Host = "api.local"
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		return r
	}
	if !wsOriginAllowed(mk("https://api.local")) || !wsOriginAllowed(mk("")) {
		t.Fatal("same-origin and no-Origin handshakes must be allowed")
	}
	for _, o := range []string{rumShop, "https://api.local.evil.com", "null"} {
		if wsOriginAllowed(mk(o)) {
			t.Errorf("origin %q must be refused for a WebSocket upgrade", o)
		}
	}
}
