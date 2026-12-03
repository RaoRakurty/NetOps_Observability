// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package advsync

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"netops/backend/internal/advisory"
	"netops/backend/internal/advisory/corpus"
	"netops/backend/internal/vendorprofile"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "testdata", "psirt", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fakeVendor is a mutable vendor site: a CSAF directory, a KEV file and an
// RSS feed, with request counting and a switch that turns the site into a
// bot wall.
type fakeVendor struct {
	mu    sync.Mutex
	files map[string][]byte
	etags map[string]string
	hits  map[string]int
	wall  bool
	srv   *httptest.Server
}

func newFakeVendor(t *testing.T) *fakeVendor {
	v := &fakeVendor{files: map[string][]byte{}, etags: map[string]string{}, hits: map[string]int{}}
	v.srv = httptest.NewTLSServer(http.HandlerFunc(v.serve))
	t.Cleanup(v.srv.Close)
	return v
}

func (v *fakeVendor) serve(w http.ResponseWriter, r *http.Request) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.hits[r.URL.Path]++
	if v.wall {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	b, ok := v.files[r.URL.Path]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if et := v.etags[r.URL.Path]; et != "" {
		if r.Header.Get("If-None-Match") == et {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", et)
	}
	_, _ = w.Write(b) // #nosec G104 -- test server
}

func (v *fakeVendor) put(path string, b []byte, etag string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.files[path], v.etags[path] = b, etag
}

func (v *fakeVendor) count(path string) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.hits[path]
}

func (v *fakeVendor) client() *http.Client {
	c := v.srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

func noSleep(ctx context.Context, _ time.Duration) error { return ctx.Err() }

func newTestSyncer(t *testing.T, dir string, v *fakeVendor, srcs []Source) *Syncer {
	t.Helper()
	s, err := New(Options{Dir: dir, Registry: vendorprofile.Default(), Doer: v.client(), Sources: srcs,
		Now:     func() time.Time { return time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC) },
		Fetcher: FetcherOptions{Sleep: noSleep, MaxAttempts: 1}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func ciscoLike(v *fakeVendor) Source {
	base := v.srv.URL + "/.well-known/csaf/"
	return Source{ID: "cisco-csaf", Vendors: []string{"cisco"}, Kind: KindCSAF, Role: "primary", URL: base,
		Index: "changes_csv", Prefixes: []string{base}, Cadence: DefaultCadence, Corpus: advisory.SourceCiscoCSAF}
}

func kevLike(v *fakeVendor) Source {
	u := v.srv.URL + "/feeds/kev.json"
	return Source{ID: GlobalKEV, Kind: KindKEV, Role: "enrich", URL: u, Prefixes: []string{u}, Cadence: DefaultCadence}
}

func TestSourcesFromProfiles(t *testing.T) {
	srcs, err := Sources(vendorprofile.Default())
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Source{}
	for _, s := range srcs {
		by[s.ID] = s
		if s.Cadence != DefaultCadence && s.Kind != KindCVE5 {
			t.Errorf("%s cadence %s, want the 4h default", s.ID, s.Cadence)
		}
	}
	if srcs[0].ID != GlobalKEV || srcs[len(srcs)-1].ID != GlobalCVE5 {
		t.Fatalf("order: KEV first, CVE last: %v", srcs)
	}
	for id, corp := range map[string]string{"cisco-csaf": advisory.SourceCiscoCSAF, "fortinet-rss-csaf": advisory.SourceFortinetCSAF,
		"arista-csaf-rss": advisory.SourceAristaCSAF, "paloalto-csaf": advisory.SourcePaloAltoCSAF,
		"hpe-networking-csaf": advisory.SourceHPENetworkingCSAF} {
		if by[id].Corpus != corp {
			t.Errorf("%s → corpus %q, want %q", id, by[id].Corpus, corp)
		}
		if len(by[id].Prefixes) == 0 {
			t.Errorf("%s has no fetch prefixes", id)
		}
	}
	if by["cisco-listing"].Enriches != advisory.SourceCiscoCSAF {
		t.Errorf("listing enriches %q", by["cisco-listing"].Enriches)
	}
	if !by["arista-csaf-rss"].Robots {
		t.Error("RSS-indexed sources honour robots Crawl-delay")
	}
	if by["paloalto-csaf"].SweepEvery != 168*time.Hour {
		t.Errorf("PAN sweep = %s", by["paloalto-csaf"].SweepEvery)
	}
	if hp := by["hpe-networking-csaf"]; len(hp.Vendors) != 2 {
		t.Errorf("hpe-networking-csaf vendors = %v (aruba + hp via ref)", hp.Vendors)
	}
	cve := by[GlobalCVE5]
	if len(cve.CVE5) < 5 {
		t.Fatalf("cve5 selectors = %d", len(cve.CVE5))
	}
	for _, sel := range cve.CVE5 {
		if len(sel.Assigners) == 0 && len(sel.Vendors) == 0 {
			t.Errorf("selector %+v selects everything", sel)
		}
	}
	for _, s := range srcs {
		for _, p := range s.Prefixes {
			if !strings.HasPrefix(p, "https://") {
				t.Errorf("%s prefix %q is not https", s.ID, p)
			}
		}
	}
}

func TestCSAFDirectorySyncCursorAndSHA(t *testing.T) {
	v := newFakeVendor(t)
	doc := fixture(t, "cisco-sa-iosxe-tls-dos-tvgldezl.json")
	v.put("/.well-known/csaf/changes.csv", []byte("2026/cisco-sa-iosxe-tls-dos-tvgldezl.json,2026-11-14T02:33:23Z\n2019/cisco-sa-gone.json,2026-11-14T02:33:20Z\n"), `"c1"`)
	v.put("/.well-known/csaf/2026/cisco-sa-iosxe-tls-dos-tvgldezl.json", doc, "")
	v.put("/.well-known/csaf/2026/cisco-sa-iosxe-tls-dos-tvgldezl.json.sha512", fixture(t, "cisco-sa-iosxe-tls-dos-tvgldezl.json.sha512"), "")
	v.put("/feeds/kev.json", fixture(t, "cisa-kev-trimmed.json"), `"k1"`)
	dir := t.TempDir()
	s := newTestSyncer(t, dir, v, []Source{kevLike(v), ciscoLike(v)})
	ctx := context.Background()
	if err := s.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	advs, err := s.Store().List(ctx, advisory.SourceCiscoCSAF)
	if err != nil || len(advs) != 1 {
		t.Fatalf("corpus after first run: %d %v", len(advs), err)
	}
	if advs[0].Integrity.DigestState != corpus.DigestVerified || advs[0].Integrity.SignatureState != corpus.SignatureNotVerified {
		t.Fatalf("integrity = %+v", advs[0].Integrity)
	}
	if advs[0].KEVCatalog != "2026.11.30" {
		t.Errorf("new documents are built KEV-joined: catalog %q", advs[0].KEVCatalog)
	}
	st := s.state.Get("cisco-csaf")
	if st.LastRun.Failed != 1 || st.LastRun.Written != 1 || st.Seen["2026/cisco-sa-iosxe-tls-dos-tvgldezl.json"] == "" {
		t.Fatalf("state after run: %+v", st)
	}

	// A fresh process over the same directory: the cursor survives, the index
	// answers 304 and no document is fetched again.
	s2 := newTestSyncer(t, dir, v, []Source{kevLike(v), ciscoLike(v)})
	before := v.count("/.well-known/csaf/2026/cisco-sa-iosxe-tls-dos-tvgldezl.json")
	if err := s2.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if after := v.count("/.well-known/csaf/2026/cisco-sa-iosxe-tls-dos-tvgldezl.json"); after != before {
		t.Fatalf("an unchanged document was re-fetched (%d → %d)", before, after)
	}
	if got := s2.state.Get("cisco-csaf"); got.LastRun.Fetched != 0 || got.LastSuccess.IsZero() {
		t.Fatalf("second run: %+v", got)
	}

	// A re-stamped row is due again; the content is unchanged, so nothing is
	// rewritten.
	v.put("/.well-known/csaf/changes.csv", []byte("2026/cisco-sa-iosxe-tls-dos-tvgldezl.json,2026-12-02T00:00:00Z\n"), `"c2"`)
	if err := s2.RunOnce(ctx, "cisco-csaf"); err != nil {
		t.Fatal(err)
	}
	if got := s2.state.Get("cisco-csaf"); got.LastRun.Fetched != 1 || got.LastRun.Written != 0 || got.LastRun.Skipped != 1 {
		t.Fatalf("re-stamped unchanged doc: %+v", got.LastRun)
	}
}

func TestDigestMismatchNeverEntersTheCorpus(t *testing.T) {
	v := newFakeVendor(t)
	v.put("/.well-known/csaf/changes.csv", []byte("2026/cisco-sa-iosxe-tls-dos-tvgldezl.json,2026-11-14T02:33:23Z\n"), "")
	v.put("/.well-known/csaf/2026/cisco-sa-iosxe-tls-dos-tvgldezl.json", fixture(t, "cisco-sa-iosxe-tls-dos-tvgldezl.json"), "")
	v.put("/.well-known/csaf/2026/cisco-sa-iosxe-tls-dos-tvgldezl.json.sha512", []byte(strings.Repeat("ab", 64)+"  x.json\n"), "")
	s := newTestSyncer(t, t.TempDir(), v, []Source{ciscoLike(v)})
	if err := s.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.Store().Count(context.Background(), advisory.SourceCiscoCSAF); n != 0 {
		t.Fatalf("a document failing its published SHA-512 was stored")
	}
	if st := s.state.Get("cisco-csaf"); st.LastRun.Failed != 1 {
		t.Fatalf("digest mismatch must be a recorded document failure: %+v", st.LastRun)
	}
}

func TestUnreachableSourceKeepsTheCorpus(t *testing.T) {
	v := newFakeVendor(t)
	v.put("/.well-known/csaf/changes.csv", []byte("2026/cisco-sa-iosxe-tls-dos-tvgldezl.json,2026-11-14T02:33:23Z\n"), "")
	v.put("/.well-known/csaf/2026/cisco-sa-iosxe-tls-dos-tvgldezl.json", fixture(t, "cisco-sa-iosxe-tls-dos-tvgldezl.json"), "")
	s := newTestSyncer(t, t.TempDir(), v, []Source{ciscoLike(v)})
	ctx := context.Background()
	if err := s.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	v.mu.Lock()
	v.wall = true
	v.mu.Unlock()
	if err := s.RunOnce(ctx); err == nil {
		t.Fatal("a 403 source must fail the run")
	}
	if n, _ := s.Store().Count(ctx, advisory.SourceCiscoCSAF); n != 1 {
		t.Fatalf("an unreachable source changed the corpus: %d records", n)
	}
	var row SourceStatus
	for _, r := range s.Status(ctx) {
		if r.ID == "cisco-csaf" {
			row = r
		}
	}
	if row.State != StatusUnreachable || row.Docs != 1 || row.LastSuccess == nil || row.ErrorClass != ClassUnreachable {
		t.Fatalf("status: %+v", row)
	}
	if st := s.state.Get("cisco-csaf"); st.NextDue.Sub(st.LastAttempt) > DefaultCadence || st.ConsecutiveFailures != 1 {
		t.Fatalf("failure backoff: %+v", st)
	}
}

func TestRSSCSAFFeed(t *testing.T) {
	v := newFakeVendor(t)
	docURL := v.srv.URL + "/psirt/csaf_fg-ir-26-193.json"
	rss := `<?xml version='1.0' encoding='UTF-8'?>
<rss xmlns:csaf="https://example/rss/ns/csaf" version="2.0"><channel><title>t</title>
<item><title>A</title><link>` + v.srv.URL + `/psirt/FG-IR-26-193</link><guid>` + v.srv.URL + `/psirt/FG-IR-26-193</guid>
<csaf:link>` + docURL + `</csaf:link></item>
<item><title>Evil</title><link>https://evil.example/x.json</link><csaf:link>https://evil.example/x.json</csaf:link></item>
</channel></rss>`
	v.put("/rss/ir.xml", []byte(rss), `"r1"`)
	v.put("/psirt/csaf_fg-ir-26-193.json", fixture(t, "fortinet-csaf-fg-ir-26-193.json"), "")
	src := Source{ID: "fortinet-rss-csaf", Vendors: []string{"fortinet"}, Kind: KindRSSCSAF, URL: v.srv.URL + "/rss/ir.xml",
		Index: "rss", Prefixes: []string{v.srv.URL + "/psirt/"}, Cadence: DefaultCadence, Corpus: advisory.SourceFortinetCSAF}
	s := newTestSyncer(t, t.TempDir(), v, []Source{src})
	ctx := context.Background()
	if err := s.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	st := s.state.Get("fortinet-rss-csaf")
	if st.LastRun.Listed != 2 || st.LastRun.Written != 1 || st.LastRun.Skipped != 1 {
		t.Fatalf("rss run: %+v (the off-prefix item must be skipped, never fetched)", st.LastRun)
	}
	if n, _ := s.Store().Count(ctx, advisory.SourceFortinetCSAF); n != 1 {
		t.Fatalf("fortinet corpus = %d", n)
	}
	if err := s.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if v.count("/psirt/csaf_fg-ir-26-193.json") != 1 {
		t.Fatal("an unchanged feed item was re-fetched")
	}
}

func TestIndexTxtSweep(t *testing.T) {
	v := newFakeVendor(t)
	base := v.srv.URL + "/.well-known/csaf/"
	v.put("/.well-known/csaf/index.txt", []byte("2024/cve-2024-3400.json\n"), `"i1"`)
	v.put("/.well-known/csaf/2024/cve-2024-3400.json", fixture(t, "paloalto-csaf-cve-2024-3400.json"), "")
	src := Source{ID: "paloalto-csaf", Kind: KindCSAF, URL: base, Index: "index_txt", Prefixes: []string{base},
		Cadence: DefaultCadence, SweepEvery: 168 * time.Hour, Corpus: advisory.SourcePaloAltoCSAF}
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	mk := func() *Syncer {
		s, err := New(Options{Dir: dir(t), Registry: vendorprofile.Default(), Doer: v.client(), Sources: []Source{src},
			Now: func() time.Time { return now }, Fetcher: FetcherOptions{Sleep: noSleep, MaxAttempts: 1}})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := mk()
	ctx := context.Background()
	if err := s.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.Store().Count(ctx, advisory.SourcePaloAltoCSAF); n != 1 {
		t.Fatalf("pan corpus = %d", n)
	}
	// Four hours later the index is unchanged: no document fetched.
	now = now.Add(4 * time.Hour)
	if err := s.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if v.count("/.well-known/csaf/2024/cve-2024-3400.json") != 1 {
		t.Fatal("index.txt re-fetched a known document before its sweep was due")
	}
	// A week later the sweep re-checks every listed document.
	now = now.Add(168 * time.Hour)
	if err := s.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if v.count("/.well-known/csaf/2024/cve-2024-3400.json") != 2 {
		t.Fatal("the weekly sweep did not re-check the document")
	}
}

var testDirs sync.Map

// dir returns one temp dir per test (so mk() in a test reuses it).
func dir(t *testing.T) string {
	if d, ok := testDirs.Load(t.Name()); ok {
		return d.(string)
	}
	d := t.TempDir()
	testDirs.Store(t.Name(), d)
	return d
}

func TestBackfillWindowAndContinuation(t *testing.T) {
	v := newFakeVendor(t)
	doc := fixture(t, "cisco-sa-iosxe-tls-dos-tvgldezl.json")
	var csv strings.Builder
	// Two recent rows, two old ones; the documents themselves are 404 (each
	// is a recorded document failure) — the test is about ORDER and budget.
	for _, p := range []string{"2018/old-a.json", "2026/new-a.json", "2017/old-b.json", "2025/new-b.json"} {
		csv.WriteString(p + ",2026-11-14T02:33:23Z\n")
	}
	v.put("/.well-known/csaf/changes.csv", []byte(csv.String()), "")
	v.put("/.well-known/csaf/2026/new-a.json", doc, "")
	s, err := New(Options{Dir: t.TempDir(), Registry: vendorprofile.Default(), Doer: v.client(), Sources: []Source{ciscoLike(v)},
		MaxDocsPerRun: 2, Now: func() time.Time { return time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC) },
		Fetcher: FetcherOptions{Sleep: noSleep, MaxAttempts: 1}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if v.count("/.well-known/csaf/2018/old-a.json") != 0 || v.count("/.well-known/csaf/2025/new-b.json") != 1 {
		t.Fatal("the recent window must be fetched before older documents")
	}
	st := s.state.Get("cisco-csaf")
	if st.Backlog != 2 || st.LastRun.DeferredRecent != 0 {
		t.Fatalf("backlog: %+v", st)
	}
	if d := st.NextDue.Sub(st.LastSuccess); d != oldContinuation {
		t.Fatalf("older backlog continues lazily: next in %s", d)
	}
	if err := s.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if v.count("/.well-known/csaf/2018/old-a.json") != 1 || s.state.Get("cisco-csaf").Backlog != 0 {
		t.Fatal("the continuation run must work off the backlog")
	}
}

func TestStatusAPI(t *testing.T) {
	v := newFakeVendor(t)
	s := newTestSyncer(t, t.TempDir(), v, []Source{ciscoLike(v)})
	allow := true
	api := NewAPI(s, APIDeps{
		Authz: func(w http.ResponseWriter, _ *http.Request) bool {
			if !allow {
				w.WriteHeader(http.StatusForbidden)
			}
			return allow
		},
		WriteJSON: func(w http.ResponseWriter, st int, v any) {
			w.WriteHeader(st)
			_ = json.NewEncoder(w).Encode(v) // #nosec G104 -- test recorder
		},
		WriteError: func(w http.ResponseWriter, st int, err error) { http.Error(w, err.Error(), st) },
	})
	do := func(method, url string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		api.Handle(w, httptest.NewRequest(method, url, nil))
		return w
	}
	if w := do(http.MethodGet, "/api/platform/advisory-sources"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"never_synced"`) {
		t.Fatalf("GET: %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodGet, "/api/platform/advisory-sources?x=1"); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown query: %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/platform/advisory-sources"); w.Code != http.StatusAccepted {
		t.Fatalf("POST: %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/platform/advisory-sources"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("second POST within a minute: %d", w.Code)
	}
	allow = false
	if w := do(http.MethodGet, "/api/platform/advisory-sources"); w.Code != http.StatusForbidden {
		t.Fatalf("non-owner: %d", w.Code)
	}
}

func TestSwitchOffStopsTheSchedule(t *testing.T) {
	v := newFakeVendor(t)
	v.put("/.well-known/csaf/changes.csv", []byte(""), "")
	s, err := New(Options{Dir: t.TempDir(), Registry: vendorprofile.Default(), Doer: v.client(), Sources: []Source{ciscoLike(v)},
		Enabled: func() bool { return false }, Fetcher: FetcherOptions{Sleep: noSleep}})
	if err != nil {
		t.Fatal(err)
	}
	s.tick(context.Background())
	if v.count("/.well-known/csaf/changes.csv") != 0 {
		t.Fatal("the switch is off: nothing may be fetched")
	}
	if st := s.Status(context.Background()); st[0].State != StatusDisabled {
		t.Fatalf("status = %s", st[0].State)
	}
}

func TestCVE5DeltaSelectsProfiledVendors(t *testing.T) {
	v := newFakeVendor(t)
	base := v.srv.URL + "/cves/"
	rec := fixture(t, "cverecord-CVE-2024-21591.json")
	delta := `{"fetchTime":"2026-12-03T09:59:00Z","new":[{"cveId":"CVE-2024-21591","githubLink":"` + base + `2024/21xxx/CVE-2024-21591.json","dateUpdated":"2024-10-25T20:23:00.384Z"}],
	"updated":[{"cveId":"CVE-2024-0001","githubLink":"` + base + `2024/0xxx/CVE-2024-0001.json","dateUpdated":"2024-01-01T00:00:00Z"},
	{"cveId":"CVE-2024-9999","githubLink":"https://evil.example/CVE-2024-9999.json","dateUpdated":"2024-01-01T00:00:00Z"}]}`
	v.put("/cves/delta.json", []byte(delta), `"d1"`)
	v.put("/cves/2024/21xxx/CVE-2024-21591.json", rec, "")
	other := strings.Replace(string(rec), `"assignerShortName": "juniper"`, `"assignerShortName": "someoneelse"`, 1)
	other = strings.ReplaceAll(other, "CVE-2024-21591", "CVE-2024-0001")
	v.put("/cves/2024/0xxx/CVE-2024-0001.json", []byte(other), "")
	src := Source{ID: GlobalCVE5, Kind: KindCVE5, URL: base + "delta.json", Prefixes: []string{base}, Cadence: CVE5Cadence,
		Corpus: advisory.SourceCVERecord, CVE5: []CVE5Selector{{Vendor: "juniper", Assigners: []string{"juniper"},
			Vendors: []string{"Juniper Networks"}, Products: []string{"Junos OS"}}}}
	s := newTestSyncer(t, t.TempDir(), v, []Source{src})
	ctx := context.Background()
	if err := s.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	st := s.state.Get(GlobalCVE5)
	if st.LastRun.Written != 1 || st.LastRun.Skipped != 1 || st.LastRun.Failed != 1 || st.Cursor != "2026-12-03T09:59:00Z" {
		t.Fatalf("cve5 run: %+v cursor %q", st.LastRun, st.Cursor)
	}
	if _, ok, _ := s.Store().Get(ctx, advisory.SourceCVERecord, "CVE-2024-21591"); !ok {
		t.Fatal("the profiled vendor's record was not stored")
	}
	if _, ok, _ := s.Store().Get(ctx, advisory.SourceCVERecord, "CVE-2024-0001"); ok {
		t.Fatal("a record of an unprofiled assigner was stored")
	}
	// The record is REJECTED later: it leaves the corpus.
	rej := strings.Replace(string(rec), `"state": "PUBLISHED"`, `"state": "REJECTED"`, 1)
	v.put("/cves/2024/21xxx/CVE-2024-21591.json", []byte(rej), "")
	v.put("/cves/delta.json", []byte(`{"fetchTime":"2026-12-03T10:09:00Z","new":[],"updated":[{"cveId":"CVE-2024-21591","githubLink":"`+base+`2024/21xxx/CVE-2024-21591.json","dateUpdated":"2026-12-03T10:00:00Z"}]}`), `"d2"`)
	if err := s.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Store().Get(ctx, advisory.SourceCVERecord, "CVE-2024-21591"); ok {
		t.Fatal("a REJECTED record must leave the corpus")
	}
}

func TestKEVRejoinAndListingEnrich(t *testing.T) {
	v := newFakeVendor(t)
	v.put("/.well-known/csaf/changes.csv", []byte("2026/cisco-sa-phpaftershell-nov-2026-kt9pl4xe.json,2026-11-14T02:33:23Z\n"), "")
	v.put("/.well-known/csaf/2026/cisco-sa-phpaftershell-nov-2026-kt9pl4xe.json", fixture(t, "cisco-sa-phpaftershell-nov-2026-kt9pl4xe.json"), "")
	listingURL := v.srv.URL + "/security/center/publicationService.x?limit=100&offset=0"
	v.put("/security/center/publicationService.x", fixture(t, "cisco-publication-listing.json"), "")
	listing := Source{ID: "cisco-listing", Kind: KindCiscoListing, URL: listingURL, Prefixes: []string{v.srv.URL + "/security/center/publicationService.x"},
		Cadence: DefaultCadence, Enriches: advisory.SourceCiscoCSAF}
	s := newTestSyncer(t, t.TempDir(), v, []Source{ciscoLike(v), listing})
	ctx := context.Background()
	// CSAF first (no listing yet), then the listing run enriches the stored record.
	if err := s.RunOnce(ctx, "cisco-csaf"); err != nil {
		t.Fatal(err)
	}
	if err := s.RunOnce(ctx, "cisco-listing"); err != nil {
		t.Fatal(err)
	}
	a, ok, err := s.Store().Get(ctx, advisory.SourceCiscoCSAF, "cisco-sa-phpaftershell-nov-2026-kT9pL4Xe")
	if err != nil || !ok {
		t.Fatalf("stored: %v %v", ok, err)
	}
	if a.VendorRating == "" || a.SeverityBasis != corpus.BasisVendorSIR {
		t.Fatalf("listing did not enrich: rating %q basis %q", a.VendorRating, a.SeverityBasis)
	}
	// KEV arrives later and is re-joined into the stored record.
	kevDoc := strings.Replace(string(fixture(t, "cisa-kev-trimmed.json")), "CVE-2024-3400", a.CVEs[0], 1)
	v.put("/feeds/kev.json", []byte(kevDoc), "")
	s2 := newTestSyncer(t, s.Store().Dir(), v, []Source{kevLike(v)})
	if err := s2.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	b, _, _ := s2.Store().Get(ctx, advisory.SourceCiscoCSAF, a.ID)
	if !b.KEV || !b.Critical || b.KEVCatalog == "" {
		t.Fatalf("KEV re-join: kev=%v critical=%v catalog=%q", b.KEV, b.Critical, b.KEVCatalog)
	}
	if st := s2.state.Get(GlobalKEV); st.LastRun.Written != 1 {
		t.Fatalf("kev run: %+v", st.LastRun)
	}
}
