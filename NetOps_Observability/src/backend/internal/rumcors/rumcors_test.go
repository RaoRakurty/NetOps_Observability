// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rumcors

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// next records whether the request reached the wrapped handler.
type next struct{ hit bool }

func (n *next) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	n.hit = true
	w.WriteHeader(http.StatusTeapot)
}

func serve(method, path, origin string) (*httptest.ResponseRecorder, bool) {
	n := &next{}
	r := httptest.NewRequest(method, path, nil)
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	w := httptest.NewRecorder()
	Wrap(n).ServeHTTP(w, r)
	return w, n.hit
}

func TestPreflightOnTheIngestRoutesIsAnsweredWithTheFixedPolicy(t *testing.T) {
	for _, p := range []string{EventsPath, BusinessEventsPath} {
		w, hit := serve(http.MethodOptions, p, "https://shop.example.com")
		if hit {
			t.Fatalf("%s: preflight reached the API handler (auth would refuse it)", p)
		}
		if w.Code != http.StatusNoContent {
			t.Fatalf("%s: preflight = %d, want 204", p, w.Code)
		}
		h := w.Header()
		want := map[string]string{
			"Access-Control-Allow-Origin":  "https://shop.example.com",
			"Access-Control-Allow-Methods": "POST, OPTIONS",
			"Access-Control-Allow-Headers": "Content-Type, Authorization",
			"Access-Control-Max-Age":       "600",
			"Vary":                         "Origin",
		}
		for k, v := range want {
			if got := h.Get(k); got != v {
				t.Errorf("%s: %s = %q, want %q", p, k, got, v)
			}
		}
		if _, ok := h["Access-Control-Allow-Credentials"]; ok {
			t.Fatalf("%s: Access-Control-Allow-Credentials must never be sent", p)
		}
	}
}

func TestPostOnTheIngestRoutesReflectsAndPassesThrough(t *testing.T) {
	w, hit := serve(http.MethodPost, EventsPath, "http://localhost:3000")
	if !hit || w.Code != http.StatusTeapot {
		t.Fatalf("POST must reach the handler: hit=%v code=%d", hit, w.Code)
	}
	if w.Header().Get("Access-Control-Allow-Origin") != "http://localhost:3000" {
		t.Fatalf("ACAO = %q", w.Header().Get("Access-Control-Allow-Origin"))
	}
	if _, ok := w.Header()["Access-Control-Allow-Credentials"]; ok {
		t.Fatal("Access-Control-Allow-Credentials must never be sent")
	}
}

func TestEveryOtherPathAndMethodGetsNothing(t *testing.T) {
	cases := []struct{ method, path string }{
		{http.MethodOptions, "/api/devices"},
		{http.MethodGet, "/api/devices"},
		{http.MethodPost, "/api/auth/login"},
		{http.MethodOptions, "/api/dem/events/"},     // not the exact path
		{http.MethodOptions, "/api/dem/eventsx"},     // not the exact path
		{http.MethodOptions, "/api/dem/rum/sources"}, // a DEM READ route
		{http.MethodGet, EventsPath},                 // only POST/OPTIONS
		{http.MethodPut, BusinessEventsPath},
	}
	for _, c := range cases {
		w, hit := serve(c.method, c.path, "https://shop.example.com")
		if !hit {
			t.Errorf("%s %s was short-circuited; it must fall through to normal handling", c.method, c.path)
		}
		for k := range w.Header() {
			if len(k) > 15 && k[:15] == "Access-Control-" {
				t.Errorf("%s %s carries %s", c.method, c.path, k)
			}
		}
	}
}

func TestMalformedOrOpaqueOriginsAreNeverEchoed(t *testing.T) {
	for _, o := range []string{
		"null", "*", "file://", "chrome-extension://abc", "https://", "https://shop.example.com/",
		"https://shop.example.com/path", "https://u:p@shop.example.com", "https://shop.example.com?x",
		"https://shop.example.com#f", "https://shop.example.com\r\nSet-Cookie: x=1", "javascript:alert(1)",
		"HTTPS://SHOP.EXAMPLE.COM", "https://" + string(make([]byte, 400)),
	} {
		w, _ := serve(http.MethodOptions, EventsPath, o)
		if w.Code != http.StatusNoContent {
			t.Errorf("origin %q: preflight = %d, want 204 (still answered, just not allowed)", o, w.Code)
		}
		if got := w.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Errorf("origin %q was echoed as %q", o, got)
		}
	}
	for _, o := range []string{"https://shop.example.com", "https://shop.example.com:8443", "http://[::1]:5173"} {
		if !ReflectableOrigin(o) {
			t.Errorf("origin %q must be reflectable", o)
		}
	}
}

func TestPreflightWithoutOriginIsStillAnsweredButAllowsNothing(t *testing.T) {
	w, hit := serve(http.MethodOptions, EventsPath, "")
	if hit || w.Code != http.StatusNoContent {
		t.Fatalf("hit=%v code=%d", hit, w.Code)
	}
	if w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("no Origin, nothing to reflect")
	}
}
