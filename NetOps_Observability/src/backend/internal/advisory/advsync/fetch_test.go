// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package advsync

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// tlsServer starts an https test server and a Fetcher wired to it (no real
// sleeping: the politeness gap and backoff are recorded, not waited).
func tlsServer(t *testing.T, h http.Handler, opt FetcherOptions) (*httptest.Server, *Fetcher, *[]time.Duration) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	c := srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var slept []time.Duration
	opt.Sleep = func(ctx context.Context, d time.Duration) error {
		if d > 0 {
			slept = append(slept, d)
		}
		return ctx.Err()
	}
	return srv, NewFetcher(c, opt), &slept
}

func TestFetchConditionalGET(t *testing.T) {
	var hits atomic.Int32
	srv, f, _ := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Last-Modified", "Wed, 02 Dec 2026 20:18:32 GMT")
		_, _ = w.Write([]byte("2026/a.json,2026-12-01T00:00:00Z\n")) // #nosec G104 -- test server
	}), FetcherOptions{})
	pre := []string{srv.URL + "/csaf/"}
	r1, err := f.Get(context.Background(), Request{URL: srv.URL + "/csaf/changes.csv", Prefixes: pre, Expect: ExpectText})
	if err != nil || r1.NotModified || r1.ETag != `"v1"` || r1.LastModified == "" {
		t.Fatalf("first GET: %+v %v", r1, err)
	}
	r2, err := f.Get(context.Background(), Request{URL: srv.URL + "/csaf/changes.csv", Prefixes: pre, ETag: r1.ETag, Expect: ExpectText})
	if err != nil || !r2.NotModified || r2.ETag != `"v1"` {
		t.Fatalf("conditional GET must be a 304: %+v %v", r2, err)
	}
	if hits.Load() != 2 {
		t.Fatalf("hits = %d", hits.Load())
	}
}

func TestFetch403AndChallengeAreUnreachable(t *testing.T) {
	srv, f, _ := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/d/forbidden.json":
			w.WriteHeader(http.StatusForbidden)
		case "/d/challenge.json":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<!DOCTYPE html><html><body>Checking your browser…</body></html>")) // #nosec G104 -- test server
		case "/d/challenge.csv":
			_, _ = w.Write([]byte("<html><title>Access denied</title></html>")) // #nosec G104 -- test server
		case "/d/feed.xml":
			_, _ = w.Write([]byte("<html><body>login</body></html>")) // #nosec G104 -- test server
		case "/d/listing.json":
			// Cisco serves its JSON listing as text/html: sniffed by body, not header.
			w.Header().Set("Content-Type", "text/html;charset=UTF-8")
			_, _ = w.Write([]byte(`[{"identifier":"x"}]`)) // #nosec G104 -- test server
		}
	}), FetcherOptions{MaxAttempts: 1})
	pre := []string{srv.URL + "/d/"}
	for path, exp := range map[string]Expect{"/d/forbidden.json": ExpectJSON, "/d/challenge.json": ExpectJSON,
		"/d/challenge.csv": ExpectText, "/d/feed.xml": ExpectXML} {
		_, err := f.Get(context.Background(), Request{URL: srv.URL + path, Prefixes: pre, Expect: exp})
		if ClassOf(err) != ClassUnreachable {
			t.Errorf("%s: class %q (%v), want unreachable — never 'no advisories'", path, ClassOf(err), err)
		}
	}
	if _, err := f.Get(context.Background(), Request{URL: srv.URL + "/d/listing.json", Prefixes: pre, Expect: ExpectJSON}); err != nil {
		t.Fatalf("JSON served as text/html must be accepted on its body: %v", err)
	}
}

func TestFetchOversizeIsRefusedNotTruncated(t *testing.T) {
	srv, f, _ := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"a":"` + strings.Repeat("x", 4096) + `"}`)) // #nosec G104 -- test server
	}), FetcherOptions{})
	_, err := f.Get(context.Background(), Request{URL: srv.URL + "/d/big.json", Prefixes: []string{srv.URL + "/d/"}, MaxBytes: 1024, Expect: ExpectJSON})
	if ClassOf(err) != ClassTooLarge {
		t.Fatalf("oversize: %v", err)
	}
}

func TestFetchRedirects(t *testing.T) {
	srv, f, _ := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/d/moved.json":
			http.Redirect(w, r, "/d/real.json", http.StatusFound)
		case "/d/escape.json":
			http.Redirect(w, r, "/elsewhere/evil.json", http.StatusFound)
		case "/d/offsite.json":
			http.Redirect(w, r, "https://169.254.169.254/latest/meta-data", http.StatusFound)
		case "/d/plain.json":
			http.Redirect(w, r, "http://"+r.Host+"/d/real.json", http.StatusFound)
		case "/d/real.json":
			_, _ = w.Write([]byte(`{"ok":true}`)) // #nosec G104 -- test server
		case "/elsewhere/evil.json":
			t.Error("a redirect outside fetch_prefixes was followed")
		}
	}), FetcherOptions{})
	pre := []string{srv.URL + "/d/"}
	r, err := f.Get(context.Background(), Request{URL: srv.URL + "/d/moved.json", Prefixes: pre, Expect: ExpectJSON})
	if err != nil || !strings.HasSuffix(r.FinalURL, "/d/real.json") {
		t.Fatalf("in-prefix redirect: %+v %v", r, err)
	}
	for _, p := range []string{"/d/escape.json", "/d/offsite.json", "/d/plain.json"} {
		if _, err := f.Get(context.Background(), Request{URL: srv.URL + p, Prefixes: pre, Expect: ExpectJSON}); ClassOf(err) != ClassRefused {
			t.Errorf("%s: %v, want refused", p, err)
		}
	}
}

func TestAllowedPrefixes(t *testing.T) {
	pre := []string{"https://www.example.com/.well-known/csaf/"}
	for u, want := range map[string]bool{
		"https://www.example.com/.well-known/csaf/2026/a.json":       true,
		"https://WWW.example.com/.well-known/csaf/2026/a.json":       true,
		"http://www.example.com/.well-known/csaf/2026/a.json":        false,
		"https://www.example.com.evil.net/.well-known/csaf/a.json":   false,
		"https://www.example.com/.well-known/csaf/../../etc/passwd":  false,
		"https://www.example.com/.well-known/csaf/%2e%2e/secret":     false,
		"https://www.example.com/.well-known/csaf/a%2Fb.json":        false,
		"https://user:pw@www.example.com/.well-known/csaf/2026/a.js": false,
		"https://www.example.com/other/a.json":                       false,
		"not a url":                                                  false,
	} {
		if got := Allowed(u, pre); got != want {
			t.Errorf("Allowed(%q) = %v, want %v", u, got, want)
		}
	}
	if _, err := NewFetcher(http.DefaultClient, FetcherOptions{}).Get(context.Background(),
		Request{URL: "https://internal.local/x.json", Prefixes: pre}); ClassOf(err) != ClassRefused {
		t.Fatalf("a URL outside the prefixes must be refused before any request: %v", err)
	}
}

func TestFetchRetriesTransientWithBackoff(t *testing.T) {
	var n atomic.Int32
	srv, f, slept := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if n.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{}`)) // #nosec G104 -- test server
	}), FetcherOptions{MinInterval: time.Millisecond, BaseBackoff: time.Second, MaxBackoff: 4 * time.Second})
	if _, err := f.Get(context.Background(), Request{URL: srv.URL + "/d/x.json", Prefixes: []string{srv.URL + "/d/"}, Expect: ExpectJSON}); err != nil {
		t.Fatalf("third attempt should succeed: %v", err)
	}
	backoffs := 0
	for _, d := range *slept {
		if d >= 500*time.Millisecond {
			backoffs++
			if d > 4*time.Second {
				t.Errorf("backoff %s over the cap", d)
			}
		}
	}
	if backoffs != 2 {
		t.Fatalf("want 2 backoff sleeps, got %v", *slept)
	}
	// A 403 is not retried.
	var m atomic.Int32
	srv2, f2, _ := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		m.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}), FetcherOptions{})
	_, err := f2.Get(context.Background(), Request{URL: srv2.URL + "/d/x.json", Prefixes: []string{srv2.URL + "/d/"}})
	if ClassOf(err) != ClassUnreachable || m.Load() != 1 {
		t.Fatalf("403: %v after %d attempts", err, m.Load())
	}
}

func TestRobotsCrawlDelay(t *testing.T) {
	body := []byte("User-agent: googlebot\nCrawl-delay: 99\n\nUser-agent: *\nDisallow: /x\nCrawl-delay: 7\n")
	if d := ParseCrawlDelay(body); d != 7*time.Second {
		t.Fatalf("crawl delay = %s", d)
	}
	if d := ParseCrawlDelay([]byte("User-agent: *\nDisallow: /\n")); d != 0 {
		t.Fatalf("no crawl delay = %s", d)
	}
	srv, f, slept := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/robots.txt" {
			_, _ = w.Write(body) // #nosec G104 -- test server
			return
		}
		_, _ = w.Write([]byte(`{}`)) // #nosec G104 -- test server
	}), FetcherOptions{Robots: true, MinInterval: 10 * time.Millisecond})
	for i := 0; i < 3; i++ {
		if _, err := f.Get(context.Background(), Request{URL: srv.URL + "/d/x.json", Prefixes: []string{srv.URL + "/d/"}}); err != nil {
			t.Fatal(err)
		}
	}
	host := strings.TrimPrefix(srv.URL, "https://")
	if got := f.HostInterval(host); got != 7*time.Second {
		t.Fatalf("host interval = %s, want the robots Crawl-delay", got)
	}
	waited := 0
	for _, d := range *slept {
		if d > 6*time.Second {
			waited++
		}
	}
	if waited < 2 {
		t.Fatalf("requests 2 and 3 must wait out the crawl delay: %v", *slept)
	}
}

func TestClassOf(t *testing.T) {
	if ClassOf(nil) != "" || ClassOf(errors.New("x")) != ClassInvalid || ClassOf(context.Canceled) != ClassUnreachable {
		t.Fatal("ClassOf")
	}
}
