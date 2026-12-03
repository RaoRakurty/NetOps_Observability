// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package advsync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"netops/backend/internal/advisory/jsonguard"
	"netops/backend/safehttp"
)

// fetch.go — the ONE outbound path of the advisory sync (§3, §8, §9).
//
// Every request goes through Fetcher.Get, which enforces, in order:
//
//   - the URL (and every redirect hop) is https and starts with one of the
//     source's fetch_prefixes — a link read out of a feed is attacker-
//     influenceable, so it is never fetched just because a feed named it
//     (SSRF guard; the dialer underneath is safehttp's, which also refuses
//     private addresses after DNS resolution);
//   - a per-host politeness gap (default 500 ms ≈ 2 req/s, raised to the
//     host's robots.txt Crawl-delay where one is published);
//   - a bounded body (jsonguard.ReadBounded — over the cap is refused, never
//     truncated);
//   - retries with exponential backoff + full jitter for transient failures
//     only (network, 429, 5xx), honouring Retry-After;
//   - classification: a 401/403/challenge/HTML page where data was expected is
//     UNREACHABLE — never "no advisories".

// Error classes a sync failure is reported under (status + metric label).
const (
	ClassUnreachable = "unreachable" // network failure, 401/403/429/5xx, challenge/HTML page
	ClassNotFound    = "not_found"   // 404/410 for one document (the source itself is fine)
	ClassRefused     = "refused"     // URL or redirect outside fetch_prefixes / not https
	ClassTooLarge    = "too_large"   // body over the cap
	ClassInvalid     = "invalid"     // body could not be parsed / failed validation
	ClassStorage     = "storage"     // the local corpus or state could not be written
)

// FetchError is a classified fetch failure.
type FetchError struct {
	Class  string
	Status int
	URL    string
	Reason string
}

func (e *FetchError) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("advsync: %s: %s (HTTP %d): %s", e.Class, redactURL(e.URL), e.Status, e.Reason)
	}
	return fmt.Sprintf("advsync: %s: %s: %s", e.Class, redactURL(e.URL), e.Reason)
}

// ClassOf returns the class of err ("" for nil, ClassInvalid for an
// unclassified error).
func ClassOf(err error) string {
	if err == nil {
		return ""
	}
	var fe *FetchError
	if errors.As(err, &fe) {
		return fe.Class
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return ClassUnreachable
	}
	return ClassInvalid
}

// redactURL drops the query string from a URL before it reaches a log or the
// status page (no source carries secrets, but a query is never needed there).
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(unparseable url)"
	}
	u.RawQuery, u.Fragment, u.User = "", "", nil
	return u.String()
}

// Expect is the body shape a request expects; it drives challenge detection.
type Expect int

// Body shapes.
const (
	ExpectAny Expect = iota
	ExpectJSON
	ExpectXML
	ExpectText // CSV / index.txt / sidecars
)

// Doer is the injected HTTP transport (production: NewHTTPClient; tests: an
// httptest client). It must NOT follow redirects itself — Fetcher follows
// them so every hop is checked against the prefixes.
type Doer interface {
	Do(req *http.Request) (*http.Response, error)
}

// NewHTTPClient is the production transport: safehttp's dialer (refuses
// private/loopback/link-local addresses after DNS, so DNS rebinding cannot
// aim the sync inward), proxy from the environment, an overall per-request
// timeout, and NO automatic redirects.
func NewHTTPClient(timeout time.Duration) *http.Client {
	c := safehttp.Client(timeout)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

// Request is one GET.
type Request struct {
	URL          string
	Prefixes     []string // the URL and every redirect must start with one
	ETag         string   // conditional GET validators ("" = unconditional)
	LastModified string
	MaxBytes     int64
	Expect       Expect
}

// Response is a successful (200 or 304) answer.
type Response struct {
	Status       int
	Body         []byte
	ETag         string
	LastModified string
	NotModified  bool
	FinalURL     string
}

// FetcherOptions tune a Fetcher; zero values take the defaults.
type FetcherOptions struct {
	UserAgent    string        // "" = the Go default UA (catalog ua: go_default)
	MinInterval  time.Duration // per-host gap, default 500ms
	MaxAttempts  int           // default 3
	BaseBackoff  time.Duration // default 2s
	MaxBackoff   time.Duration // default 30s
	MaxRedirects int           // default 3
	MaxCrawlGap  time.Duration // cap on a robots Crawl-delay, default 30s
	// Robots, when true, fetches https://<host>/robots.txt once per host per
	// RobotsTTL and honours its Crawl-delay for User-agent: *.
	Robots    bool
	RobotsTTL time.Duration // default 24h
	// Sleep waits d or until ctx ends (tests inject a fake clock).
	Sleep func(ctx context.Context, d time.Duration) error
	Now   func() time.Time
}

// Fetcher performs the guarded GETs.
type Fetcher struct {
	doer Doer
	opt  FetcherOptions

	mu    sync.Mutex
	hosts map[string]*hostPolicy
}

type hostPolicy struct {
	interval  time.Duration
	next      time.Time
	robotsAt  time.Time
	robotsSet bool
}

// NewFetcher builds a Fetcher over doer.
func NewFetcher(doer Doer, opt FetcherOptions) *Fetcher {
	if opt.MinInterval <= 0 {
		opt.MinInterval = 500 * time.Millisecond
	}
	if opt.MaxAttempts <= 0 {
		opt.MaxAttempts = 3
	}
	if opt.BaseBackoff <= 0 {
		opt.BaseBackoff = 2 * time.Second
	}
	if opt.MaxBackoff <= 0 {
		opt.MaxBackoff = 30 * time.Second
	}
	if opt.MaxRedirects <= 0 {
		opt.MaxRedirects = 3
	}
	if opt.MaxCrawlGap <= 0 {
		opt.MaxCrawlGap = 30 * time.Second
	}
	if opt.RobotsTTL <= 0 {
		opt.RobotsTTL = 24 * time.Hour
	}
	if opt.Sleep == nil {
		opt.Sleep = sleepCtx
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	return &Fetcher{doer: doer, opt: opt, hosts: map[string]*hostPolicy{}}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Allowed reports whether raw is an https URL under one of prefixes. A prefix
// match is on the parsed, cleaned form: scheme+host must be equal and the
// path must start with the prefix path, so "https://a.example/x/../../y"
// cannot escape and "https://a.example.evil/" does not match "https://a.example".
func Allowed(raw string, prefixes []string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" {
		return false
	}
	if strings.Contains(u.Path, "..") || strings.Contains(u.EscapedPath(), "%2e%2e") || strings.Contains(strings.ToLower(u.EscapedPath()), "%2f") {
		return false
	}
	for _, p := range prefixes {
		pu, err := url.Parse(p)
		if err != nil || pu.Scheme != "https" || pu.Host == "" {
			continue
		}
		if !strings.EqualFold(pu.Host, u.Host) {
			continue
		}
		pp := pu.Path
		if pp == "" {
			pp = "/"
		}
		path := u.Path
		if path == "" {
			path = "/"
		}
		if strings.HasPrefix(path, pp) {
			return true
		}
	}
	return false
}

// Get performs one guarded GET.
func (f *Fetcher) Get(ctx context.Context, r Request) (*Response, error) {
	if r.MaxBytes <= 0 {
		r.MaxBytes = 16 << 20
	}
	if !Allowed(r.URL, r.Prefixes) {
		return nil, &FetchError{Class: ClassRefused, URL: r.URL, Reason: "URL is not under the source's fetch_prefixes"}
	}
	var lastErr error
	for attempt := 0; attempt < f.opt.MaxAttempts; attempt++ {
		if attempt > 0 {
			if err := f.opt.Sleep(ctx, f.backoff(attempt, lastErr)); err != nil {
				return nil, &FetchError{Class: ClassUnreachable, URL: r.URL, Reason: "cancelled: " + err.Error()}
			}
		}
		resp, err := f.follow(ctx, r)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		if !transient(err) {
			return nil, err
		}
	}
	return nil, lastErr
}

// retryAfterErr carries a server-requested delay.
type retryAfterErr struct {
	*FetchError
	after time.Duration
}

func (e *retryAfterErr) Unwrap() error { return e.FetchError }

func transient(err error) bool {
	var fe *FetchError
	if !errors.As(err, &fe) {
		return false
	}
	if fe.Class != ClassUnreachable {
		return false
	}
	switch {
	case fe.Status == 0: // network
		return !strings.HasPrefix(fe.Reason, "cancelled")
	case fe.Status == http.StatusTooManyRequests, fe.Status >= 500 && fe.Status <= 504:
		return true
	}
	return false
}

func (f *Fetcher) backoff(attempt int, last error) time.Duration {
	var ra *retryAfterErr
	if errors.As(last, &ra) && ra.after > 0 {
		return min(ra.after, 2*f.opt.MaxBackoff)
	}
	d := f.opt.BaseBackoff << (attempt - 1)
	if d > f.opt.MaxBackoff || d <= 0 {
		d = f.opt.MaxBackoff
	}
	// Full jitter in [d/2, d): spreads retries from many installs that failed
	// together without ever waiting less than half the step.
	return d/2 + time.Duration(rand.Int64N(int64(d/2)+1)) // #nosec G404 -- jitter, not a secret
}

// follow runs one attempt, following redirects manually (each hop checked).
func (f *Fetcher) follow(ctx context.Context, r Request) (*Response, error) {
	cur := r.URL
	for hop := 0; ; hop++ {
		resp, loc, err := f.once(ctx, r, cur)
		if err != nil {
			return nil, err
		}
		if loc == "" {
			resp.FinalURL = cur
			return resp, nil
		}
		if hop >= f.opt.MaxRedirects {
			return nil, &FetchError{Class: ClassUnreachable, URL: r.URL, Reason: "too many redirects"}
		}
		base, err := url.Parse(cur)
		if err != nil {
			return nil, &FetchError{Class: ClassRefused, URL: cur, Reason: "unparseable URL"}
		}
		next, err := base.Parse(loc)
		if err != nil || !Allowed(next.String(), r.Prefixes) {
			return nil, &FetchError{Class: ClassRefused, URL: r.URL, Reason: "redirect leaves the source's fetch_prefixes"}
		}
		cur = next.String()
	}
}

// once performs one HTTP exchange. A redirect returns its Location.
func (f *Fetcher) once(ctx context.Context, r Request, raw string) (*Response, string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, "", &FetchError{Class: ClassRefused, URL: raw, Reason: "unparseable URL"}
	}
	if err := f.politeness(ctx, u); err != nil {
		return nil, "", &FetchError{Class: ClassUnreachable, URL: raw, Reason: "cancelled: " + err.Error()}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, "", &FetchError{Class: ClassRefused, URL: raw, Reason: "request: " + err.Error()}
	}
	if f.opt.UserAgent != "" {
		req.Header.Set("User-Agent", f.opt.UserAgent)
	}
	switch r.Expect {
	case ExpectJSON:
		req.Header.Set("Accept", "application/json, */*;q=0.5")
	case ExpectXML:
		req.Header.Set("Accept", "application/rss+xml, application/xml, text/xml, */*;q=0.5")
	}
	if r.ETag != "" {
		req.Header.Set("If-None-Match", r.ETag)
	}
	if r.LastModified != "" {
		req.Header.Set("If-Modified-Since", r.LastModified)
	}
	resp, err := f.doer.Do(req)
	if err != nil {
		reason := "network: " + scrubNetErr(err)
		if ctx.Err() != nil {
			reason = "cancelled: " + ctx.Err().Error()
		}
		return nil, "", &FetchError{Class: ClassUnreachable, URL: raw, Reason: reason}
	}
	defer func() {
		// Drain a little so the connection can be reused, then close. A
		// failure here loses only connection reuse; the answer is already read.
		if _, derr := io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10)); derr != nil {
			_ = resp.Body.Close() // #nosec G104 -- best-effort close after a failed drain; nothing to recover
			return
		}
		_ = resp.Body.Close() // #nosec G104 -- the body was fully consumed; a close error carries no information
	}()
	switch {
	case resp.StatusCode == http.StatusNotModified:
		return &Response{Status: resp.StatusCode, NotModified: true,
			ETag: firstNonEmpty(resp.Header.Get("ETag"), r.ETag), LastModified: firstNonEmpty(resp.Header.Get("Last-Modified"), r.LastModified)}, "", nil
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		loc := resp.Header.Get("Location")
		if loc == "" {
			return nil, "", &FetchError{Class: ClassUnreachable, Status: resp.StatusCode, URL: raw, Reason: "redirect without Location"}
		}
		return nil, loc, nil
	case resp.StatusCode == http.StatusNotFound, resp.StatusCode == http.StatusGone:
		return nil, "", &FetchError{Class: ClassNotFound, Status: resp.StatusCode, URL: raw, Reason: "not found"}
	case resp.StatusCode == http.StatusNoContent:
		return &Response{Status: resp.StatusCode, Body: []byte{}, ETag: resp.Header.Get("ETag"), LastModified: resp.Header.Get("Last-Modified")}, "", nil
	case resp.StatusCode != http.StatusOK:
		fe := &FetchError{Class: ClassUnreachable, Status: resp.StatusCode, URL: raw, Reason: statusReason(resp.StatusCode)}
		if ra := retryAfter(resp.Header.Get("Retry-After"), f.opt.Now()); ra > 0 {
			return nil, "", &retryAfterErr{FetchError: fe, after: ra}
		}
		return nil, "", fe
	}
	if resp.ContentLength > r.MaxBytes {
		return nil, "", &FetchError{Class: ClassTooLarge, Status: resp.StatusCode, URL: raw, Reason: fmt.Sprintf("Content-Length %d over the %d-byte cap", resp.ContentLength, r.MaxBytes)}
	}
	body, err := jsonguard.ReadBounded(resp.Body, r.MaxBytes)
	if err != nil {
		if errors.Is(err, jsonguard.ErrTooLarge) {
			return nil, "", &FetchError{Class: ClassTooLarge, Status: resp.StatusCode, URL: raw, Reason: fmt.Sprintf("body over the %d-byte cap", r.MaxBytes)}
		}
		return nil, "", &FetchError{Class: ClassUnreachable, Status: resp.StatusCode, URL: raw, Reason: "read: " + scrubNetErr(err)}
	}
	if why := challenge(body, r.Expect); why != "" {
		// A login wall, bot challenge or error page served with 200 is the
		// vendor refusing us — the source is UNREACHABLE, never "empty".
		return nil, "", &FetchError{Class: ClassUnreachable, Status: resp.StatusCode, URL: raw, Reason: why}
	}
	return &Response{Status: resp.StatusCode, Body: body, ETag: resp.Header.Get("ETag"), LastModified: resp.Header.Get("Last-Modified")}, "", nil
}

func statusReason(code int) string {
	switch code {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusProxyAuthRequired, http.StatusUnavailableForLegalReasons:
		return "refused by the vendor (" + http.StatusText(code) + ")"
	case http.StatusTooManyRequests:
		return "rate limited by the vendor"
	}
	if t := http.StatusText(code); t != "" {
		return t
	}
	return "unexpected status"
}

// retryAfter parses a Retry-After header (seconds or HTTP date).
func retryAfter(h string, now time.Time) time.Duration {
	h = strings.TrimSpace(h)
	if h == "" {
		return 0
	}
	if n, err := strconv.Atoi(h); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(h); err == nil && t.After(now) {
		return t.Sub(now)
	}
	return 0
}

// scrubNetErr keeps a network error's message short and free of the query.
func scrubNetErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	s := err.Error()
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// challenge reports why body is not the expected shape but an HTML page
// ("" when it is fine).
func challenge(body []byte, e Expect) string {
	head := bytes.TrimLeft(body, " \t\r\n\ufeff") // whitespace and a UTF-8 BOM
	low := bytes.ToLower(head[:min(len(head), 4096)])
	isHTML := bytes.HasPrefix(low, []byte("<!doctype html")) || bytes.Contains(low, []byte("<html"))
	switch e {
	case ExpectJSON:
		if len(head) == 0 {
			return "empty body where JSON was expected"
		}
		if head[0] != '{' && head[0] != '[' {
			if isHTML || head[0] == '<' {
				return "an HTML page (login wall or bot challenge) was served where JSON was expected"
			}
			return "body is not JSON"
		}
	case ExpectXML:
		if isHTML {
			return "an HTML page (login wall or bot challenge) was served where a feed was expected"
		}
		if !bytes.Contains(low, []byte("<rss")) && !bytes.Contains(low, []byte("<feed")) && !bytes.Contains(low, []byte("<rdf")) {
			return "body is not an RSS/Atom feed"
		}
	case ExpectText:
		if len(head) > 0 && head[0] == '<' {
			return "an HTML page (login wall or bot challenge) was served where a text index was expected"
		}
	}
	return ""
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

// politeness waits for the host's next slot, learning its robots.txt
// Crawl-delay on first contact (per RobotsTTL).
func (f *Fetcher) politeness(ctx context.Context, u *url.URL) error {
	host := strings.ToLower(u.Host)
	f.mu.Lock()
	hp, ok := f.hosts[host]
	if !ok {
		hp = &hostPolicy{interval: f.opt.MinInterval}
		f.hosts[host] = hp
	}
	needRobots := f.opt.Robots && (!hp.robotsSet || f.opt.Now().Sub(hp.robotsAt) > f.opt.RobotsTTL)
	if needRobots {
		hp.robotsSet, hp.robotsAt = true, f.opt.Now()
	}
	f.mu.Unlock()
	if needRobots {
		d := f.crawlDelay(ctx, u)
		f.mu.Lock()
		hp.interval = max(f.opt.MinInterval, min(d, f.opt.MaxCrawlGap))
		f.mu.Unlock()
	}
	f.mu.Lock()
	now := f.opt.Now()
	slot := hp.next
	if slot.Before(now) {
		slot = now
	}
	hp.next = slot.Add(hp.interval)
	f.mu.Unlock()
	return f.opt.Sleep(ctx, slot.Sub(now))
}

// HostInterval reports the politeness gap currently applied to host.
func (f *Fetcher) HostInterval(host string) time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	if hp, ok := f.hosts[strings.ToLower(host)]; ok {
		return hp.interval
	}
	return f.opt.MinInterval
}

// crawlDelay fetches https://<host>/robots.txt and returns the Crawl-delay of
// the User-agent: * group (0 when absent or unreadable — a missing robots.txt
// is not a reason to stop, only to keep the default gap).
func (f *Fetcher) crawlDelay(ctx context.Context, u *url.URL) time.Duration {
	robots := (&url.URL{Scheme: "https", Host: u.Host, Path: "/robots.txt"}).String()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, robots, nil)
	if err != nil {
		return 0
	}
	if f.opt.UserAgent != "" {
		req.Header.Set("User-Agent", f.opt.UserAgent)
	}
	resp, err := f.doer.Do(req)
	if err != nil {
		return 0
	}
	defer func() { _ = resp.Body.Close() }() // #nosec G104 -- read-only advisory fetch; close error carries nothing
	if resp.StatusCode != http.StatusOK {
		return 0
	}
	body, err := jsonguard.ReadBounded(resp.Body, 512<<10)
	if err != nil {
		return 0
	}
	return ParseCrawlDelay(body)
}

// ParseCrawlDelay returns the Crawl-delay (seconds, fractional allowed) of the
// "User-agent: *" group of a robots.txt, or 0.
func ParseCrawlDelay(body []byte) time.Duration {
	inStar, sawRule := false, false
	for _, line := range strings.Split(string(body), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch k {
		case "user-agent":
			if sawRule { // a new group starts after rules
				inStar, sawRule = false, false
			}
			if v == "*" {
				inStar = true
			}
		case "crawl-delay":
			sawRule = true
			if inStar {
				if s, err := strconv.ParseFloat(v, 64); err == nil && s > 0 && s < 3600 {
					return time.Duration(s * float64(time.Second))
				}
			}
		default:
			sawRule = true
		}
	}
	return 0
}
