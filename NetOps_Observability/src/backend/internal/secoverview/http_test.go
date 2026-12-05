// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secoverview

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// ── HandlerFetcher ───────────────────────────────────────────────────────────

type ctxKey struct{}

func TestHandlerFetcherRunsTheSourceAsTheCaller(t *testing.T) {
	var seen string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/x", func(w http.ResponseWriter, r *http.Request) {
		seen, _ = r.Context().Value(ctxKey{}).(string)
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer tok" || r.URL.Query().Get("a") != "1" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"n":7}`))
	})
	f := HandlerFetcher{H: mux}
	r := httptest.NewRequest(http.MethodGet, "/api/security/overview", nil)
	r.Header.Set("Authorization", "Bearer tok")
	r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, "principal-A"))
	var out struct{ N int }
	st, err := f.Get(r, "/api/x?a=1", &out)
	if err != nil || st != 200 || out.N != 7 {
		t.Fatalf("get = %d %v %+v", st, err, out)
	}
	if seen != "principal-A" {
		t.Fatalf("the source must see the caller's own context, saw %q", seen)
	}
}

func TestHandlerFetcherBoundsAndRecovers(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/panic", func(http.ResponseWriter, *http.Request) { panic("boom") })
	mux.HandleFunc("/api/big", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(bytes.Repeat([]byte("x"), 2048)) })
	mux.HandleFunc("/api/denied", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
	mux.HandleFunc("/api/notjson", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) })
	mux.HandleFunc("/api/slow", func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	f := HandlerFetcher{H: mux, MaxBytes: 1024, Timeout: 50 * time.Millisecond}
	r := httptest.NewRequest(http.MethodGet, "/api/security/overview", nil)
	var out map[string]any
	if st, err := f.Get(r, "/api/panic", &out); !errors.Is(err, errSourcePanicked) || stateOf(st, err) != SourceUnavailable {
		t.Fatalf("panic = %d %v", st, err)
	}
	if _, err := f.Get(r, "/api/big", &out); !errors.Is(err, errSourceTooLarge) {
		t.Fatalf("overflow = %v", err)
	}
	if st, err := f.Get(r, "/api/denied", &out); err != nil || stateOf(st, err) != SourceDenied {
		t.Fatalf("denied = %d %v", st, err)
	}
	if st, err := f.Get(r, "/api/nope", &out); err != nil || stateOf(st, err) != SourceOff {
		t.Fatalf("absent route = %d %v", st, err)
	}
	if _, err := f.Get(r, "/api/notjson", &out); err == nil {
		t.Fatal("a non-JSON answer must be an error")
	}
	if st, err := f.Get(r, "/api/slow", &out); err == nil || stateOf(st, err) != SourceUnavailable {
		t.Fatalf("timeout = %d %v", st, err)
	}
	for _, p := range []string{"http://evil/api/x", "/healthz", PathOverview, PathOverview + "?x=1"} {
		if _, err := f.Get(r, p, &out); !errors.Is(err, errBadPath) {
			t.Fatalf("%s must be refused: %v", p, err)
		}
	}
	if _, err := (HandlerFetcher{}).Get(r, "/api/x", &out); err == nil {
		t.Fatal("a fetcher with no router must fail")
	}
}

// ── API ──────────────────────────────────────────────────────────────────────

// fakeFetch answers by path prefix with canned JSON or a status.
type fakeFetch struct {
	mu    sync.Mutex
	paths []string
	body  map[string]any
	code  map[string]int
}

func (f *fakeFetch) Get(_ *http.Request, path string, out any) (int, error) {
	f.mu.Lock()
	f.paths = append(f.paths, path)
	f.mu.Unlock()
	base := path
	if i := strings.Index(path, "?"); i >= 0 {
		base = path[:i]
	}
	if c, ok := f.code[base]; ok {
		return c, nil
	}
	b, ok := f.body[base]
	if !ok {
		return http.StatusNotFound, nil
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return 0, err
	}
	return http.StatusOK, json.Unmarshal(raw, out)
}

type harness struct {
	api    *API
	fetch  *fakeFetch
	logged []string
	viewer Viewer
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	in := fullInputs()
	h := &harness{fetch: &fakeFetch{code: map[string]int{}, body: map[string]any{
		PathAdvisories:     in.Adv,
		PathDrift:          in.Drift[0],
		PathBackupLogin:    in.Login,
		PathFindings:       FindingsPage{Items: in.Failing},
		PathPosture:        in.Posture,
		PathAdvisoryDetail: map[string]any{"remediations": []map[string]string{{"category": "vendor_fix", "text": "Upgrade to 17.9.5"}}},
		PathEpisodes: EpisodeList{Episodes: []Episode{
			{ID: "e1", Type: "telnet_enabled", Severity: "critical", State: "open", OpenedAt: t0.Add(-time.Hour),
				Summary: "Telnet enabled on edge-1 by alice", Notified: "sent", AckedBy: "u_123", AckedAt: t0},
			{ID: "e2", Type: "cert_expiring_7d", Severity: "warning", State: "open", OpenedAt: t0.Add(-2 * time.Hour), Notified: "weird"},
		}},
	}}}
	api, err := NewAPI(Deps{
		Fetch: h.fetch,
		Authz: func(w http.ResponseWriter, r *http.Request) (Viewer, bool) { return h.viewer, true },
		ActorName: func(_ *http.Request, id string) string {
			if id == "u_123" {
				return "Alice Admin"
			}
			return ""
		},
		Redact:     func(s string) string { return strings.ReplaceAll(s, "alice", "a user") },
		WriteJSON:  func(w http.ResponseWriter, st int, v any) { w.WriteHeader(st); _ = json.NewEncoder(w).Encode(v) },
		WriteError: func(w http.ResponseWriter, st int, err error) { http.Error(w, err.Error(), st) },
		LogError:   func(msg string, _ map[string]any) { h.logged = append(h.logged, msg) },
		Now:        func() time.Time { return t0 },
	})
	if err != nil {
		t.Fatal(err)
	}
	h.api = api
	return h
}

func (h *harness) get(t *testing.T, path string) (int, Overview, string) {
	t.Helper()
	w := httptest.NewRecorder()
	h.api.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	var ov Overview
	if w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &ov); err != nil {
			t.Fatalf("decode: %v", err)
		}
	}
	return w.Code, ov, w.Body.String()
}

func TestOverviewUsernameGate(t *testing.T) {
	h := newHarness(t)
	_, ov, body := h.get(t, PathOverview)
	if len(ov.Notifications.Items) != 2 {
		t.Fatalf("items = %+v", ov.Notifications.Items)
	}
	first := ov.Notifications.Items[0]
	if first.AckedBy != MaskedActor || strings.Contains(body, "Alice") || strings.Contains(body, "u_123") || strings.Contains(body, "alice") {
		t.Fatalf("a caller behind the username gate must read %q and no name: %s", MaskedActor, body)
	}
	if first.What != "Telnet enabled on edge-1 by a user" || first.Delivered != DeliveredSent || first.AckedAt == nil {
		t.Fatalf("row = %+v", first)
	}
	if ov.Notifications.Items[1].Delivered != "" || ov.Notifications.Items[1].What != "Cert expiring 7d" {
		t.Fatalf("an unknown delivery code must not pass through; empty summary humanizes the type: %+v", ov.Notifications.Items[1])
	}
	h.viewer = Viewer{CanSeeUsernames: true}
	_, ov, _ = h.get(t, PathOverview)
	if ov.Notifications.Items[0].AckedBy != "Alice Admin" || !strings.Contains(ov.Notifications.Items[0].What, "alice") {
		t.Fatalf("an allowed viewer reads the name: %+v", ov.Notifications.Items[0])
	}
	// An id the resolver will not name (out of scope, removed) is never shown raw.
	h.fetch.body[PathEpisodes] = EpisodeList{Episodes: []Episode{{ID: "e9", Severity: "info", State: "open",
		OpenedAt: t0, AckedBy: "u_other_tenant", AckedAt: t0}}}
	_, ov, body = h.get(t, PathOverview)
	if ov.Notifications.Items[0].AckedBy != MaskedActor || strings.Contains(body, "u_other_tenant") {
		t.Fatalf("an unresolvable acknowledger must read %q: %s", MaskedActor, body)
	}
}

func TestOverviewReadsEverySourceAndFillsFixes(t *testing.T) {
	h := newHarness(t)
	code, ov, _ := h.get(t, PathOverview)
	if code != 200 {
		t.Fatalf("code = %d", code)
	}
	seen := map[string]bool{}
	for _, p := range h.fetch.paths {
		base := p
		if i := strings.Index(p, "?"); i >= 0 {
			base = p[:i]
		}
		seen[base] = true
	}
	for _, p := range SourcePaths() {
		if !seen[p] {
			t.Fatalf("source %s was never read (read: %v)", p, h.fetch.paths)
		}
	}
	for _, f := range ov.Fixes.Items {
		if f.Kind == FixAdvisory && (f.FixKind != FixTextUpgrade || f.FixText != "Upgrade to 17.9.5") {
			t.Fatalf("advisory fix not filled from the vendor text: %+v", f)
		}
	}
	if !ov.Advisories.OK() || !ov.Configuration.Drift.OK() || !ov.Configuration.Hardening.OK() || !ov.Notifications.OK() {
		t.Fatalf("every source answered: %+v", ov)
	}
	if len(h.logged) != 0 {
		t.Fatalf("no failure, nothing logged: %v", h.logged)
	}
}

func TestOverviewSourceFailureIsUnavailableAndObservable(t *testing.T) {
	h := newHarness(t)
	h.fetch.code[PathAdvisories] = http.StatusInternalServerError
	h.fetch.code[PathDrift] = http.StatusNotFound
	h.fetch.code[PathFindings] = http.StatusPaymentRequired
	h.fetch.code[PathEpisodes] = http.StatusForbidden
	_, ov, _ := h.get(t, PathOverview)
	if ov.Advisories.State != SourceUnavailable || ov.Configuration.Drift.State != SourceOff ||
		ov.Configuration.Hardening.State != SourceUnlicensed || ov.Notifications.State != SourceDenied {
		t.Fatalf("states = %s %s %s %s", ov.Advisories.State, ov.Configuration.Drift.State, ov.Configuration.Hardening.State, ov.Notifications.State)
	}
	if len(ov.Notifications.Items) != 0 {
		t.Fatal("an unreadable notifications source must list nothing")
	}
	// Only the FAILURE is logged and counted; off/denied/unlicensed are states.
	if len(h.logged) != 1 {
		t.Fatalf("logged = %v, want exactly the advisories failure", h.logged)
	}
	var b strings.Builder
	h.api.Metrics().Write(&b)
	if !strings.Contains(b.String(), `netops_security_overview_source_failures_total{source="advisories"} 1`) ||
		!strings.Contains(b.String(), "netops_security_overview_requests_total 1") {
		t.Fatalf("metrics:\n%s", b.String())
	}
}

func TestOverviewPagesBoundedly(t *testing.T) {
	h := newHarness(t)
	// Every findings page advertises a cursor: the walk must stop at its bound
	// and say the result is partial.
	h.fetch.body[PathFindings] = FindingsPage{Items: []Finding{failing("r", "R", "high", "d1", "x")}, NextCursor: sp("c")}
	h.fetch.body[PathDrift] = DriftPage{NextCursor: sp("d")}
	_, ov, _ := h.get(t, PathOverview)
	if !ov.Configuration.Hardening.Partial || !ov.Configuration.Drift.Partial {
		t.Fatalf("partial flags: hardening %v drift %v", ov.Configuration.Hardening.Partial, ov.Configuration.Drift.Partial)
	}
	f, d := 0, 0
	for _, p := range h.fetch.paths {
		if strings.HasPrefix(p, PathFindings+"?current=true&evidence_class=posture&status=fail") {
			f++
		}
		if strings.HasPrefix(p, PathDrift+"?") {
			d++
		}
	}
	if f != FindingsMaxPages || d != DriftMaxPages {
		t.Fatalf("pages read: findings %d (max %d), drift %d (max %d)", f, FindingsMaxPages, d, DriftMaxPages)
	}
}

func TestOverviewRejectsWritesAndUnknownParams(t *testing.T) {
	h := newHarness(t)
	w := httptest.NewRecorder()
	h.api.ServeHTTP(w, httptest.NewRequest(http.MethodPost, PathOverview, nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST = %d", w.Code)
	}
	if code, _, _ := h.get(t, PathOverview+"?tenant=globex"); code != http.StatusBadRequest {
		t.Fatalf("unknown param = %d", code)
	}
	if code, _, _ := h.get(t, PathOverview+"?as_tenant=globex"); code != http.StatusOK {
		t.Fatalf("as_tenant (applied upstream) = %d", code)
	}
	var nilAPI *API
	w = httptest.NewRecorder()
	nilAPI.ServeHTTP(w, httptest.NewRequest(http.MethodGet, PathOverview, nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("unbuilt API = %d", w.Code)
	}
	if _, err := NewAPI(Deps{}); err == nil {
		t.Fatal("incomplete deps must be refused")
	}
}

func TestOverviewRefusedByAuthzWritesNothingElse(t *testing.T) {
	h := newHarness(t)
	h.api.d.Authz = func(w http.ResponseWriter, _ *http.Request) (Viewer, bool) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return Viewer{}, false
	}
	w := httptest.NewRecorder()
	h.api.ServeHTTP(w, httptest.NewRequest(http.MethodGet, PathOverview, nil))
	if w.Code != http.StatusForbidden || len(h.fetch.paths) != 0 {
		t.Fatalf("refused caller: %d, sources read %v", w.Code, h.fetch.paths)
	}
}
