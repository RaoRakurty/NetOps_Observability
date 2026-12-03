// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package advmatch

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"netops/backend/internal/advisory"
	"netops/backend/internal/advisory/corpus"
)

var t0 = time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

// fakeAssessor answers from a table keyed by version; err forces a failure.
type fakeAssessor struct {
	mu    sync.Mutex
	stamp string
	err   error
	calls int
	by    map[string]Verdict // version → verdict
}

func (f *fakeAssessor) Name() string            { return advisory.SourceVendorPSIRT }
func (f *fakeAssessor) Owns(source string) bool { return source == advisory.SourceCiscoCSAF }
func (f *fakeAssessor) Stamp(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stamp, nil
}
func (f *fakeAssessor) Assess(_ context.Context, d Device) (Verdict, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return Verdict{}, f.err
	}
	if d.Version == "" {
		return Verdict{State: VerdictUnassessed, Reason: corpus.ReasonNoVersion}, nil
	}
	if v, ok := f.by[d.Version]; ok {
		return v, nil
	}
	return Verdict{State: VerdictNotAffected}, nil
}

func cand(id string, cvss float64) Candidate {
	return Candidate{Source: advisory.SourceCiscoCSAF, AdvisoryID: id, Title: "Title " + id, CVEs: []string{"CVE-2026-0001"},
		Severity: "high", CVSS: cvss, MatchedVersion: "17.3.2", Platform: "iosxe"}
}

func TestReconcileStateMachine(t *testing.T) {
	d := Device{ID: "r1", TenantID: "Acme", Vendor: "cisco", Product: "IOS-XE", Version: "17.3.2"}
	// affected → two new rows.
	w, _, tc := Reconcile(d, Verdict{State: VerdictAffected, Candidates: []Candidate{cand("sa-1", 7.5), cand("sa-2", 9.8)}}, nil, t0)
	if len(w) != 2 || len(tc) != 0 {
		t.Fatalf("new rows: %d writes %d touches", len(w), len(tc))
	}
	for _, m := range w {
		if m.State != StateAffectedExposureNotChecked || m.TenantID != "acme" || !m.FirstSeen.Equal(t0) {
			t.Fatalf("row: %+v (no feature predicates yet → affected_exposure_not_checked; tenant from the device)", m)
		}
	}
	stored := w
	// Same verdict again: nothing written, both touched.
	w, _, tc = Reconcile(d, Verdict{State: VerdictAffected, Candidates: []Candidate{cand("sa-1", 7.5), cand("sa-2", 9.8)}}, stored, t0.Add(time.Hour))
	if len(w) != 0 || len(tc) != 2 {
		t.Fatalf("unchanged verdict must not write: %d writes %d touches", len(w), len(tc))
	}
	// Version becomes unknown: affected rows become UNASSESSED, never not_affected.
	nov := d
	nov.Version = ""
	w, _, _ = Reconcile(nov, Verdict{State: VerdictUnassessed, Reason: corpus.ReasonNoVersion}, stored, t0.Add(2*time.Hour))
	if len(w) != 2 {
		t.Fatalf("unassessed transition: %d writes", len(w))
	}
	for _, m := range w {
		if m.State != StateUnassessed || m.Reason != corpus.ReasonNoVersion || !m.FirstSeen.Equal(t0) {
			t.Fatalf("no version must be unassessed, first_seen kept: %+v", m)
		}
	}
	// Upgraded: one advisory still applies, the other is resolved.
	up := d
	up.Version = "17.9.4"
	still := cand("sa-2", 9.8)
	still.MatchedVersion = up.Version
	w, _, _ = Reconcile(up, Verdict{State: VerdictAffected, Candidates: []Candidate{still}}, stored, t0.Add(3*time.Hour))
	got := map[string]string{}
	for _, m := range w {
		got[m.AdvisoryID] = m.State
	}
	if got["sa-1"] != StateNotAffected || got["sa-2"] != StateAffectedExposureNotChecked {
		t.Fatalf("upgrade transitions: %v", got)
	}
	// Not affected at all: every stored row resolves, none is created.
	w, _, _ = Reconcile(up, Verdict{State: VerdictNotAffected}, nil, t0)
	if len(w) != 0 {
		t.Fatal("not_affected must never CREATE rows")
	}
}

func newEval(t *testing.T, st Store, a Assessor, devs *[]Device) *Evaluator {
	t.Helper()
	now := t0
	e, err := NewEvaluator(Deps{Store: st, Assessors: []Assessor{a}, Devices: func() []Device { return *devs },
		Now: func() time.Time { now = now.Add(time.Minute); return now }})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestEvaluatorWritesOnlyOnChangeAndNeverClearsOnError(t *testing.T) {
	ctx := context.Background()
	st := NewFileStore(filepath.Join(t.TempDir(), "m.json"))
	fa := &fakeAssessor{stamp: "s1", by: map[string]Verdict{
		"17.3.2": {State: VerdictAffected, Candidates: []Candidate{cand("sa-1", 9.1)}},
	}}
	devs := []Device{
		{ID: "r1", TenantID: "acme", Vendor: "cisco", Product: "IOS-XE", Version: "17.3.2"},
		{ID: "r2", TenantID: "globex", Vendor: "cisco", Product: "IOS-XE", Version: "17.3.2"},
		{ID: "v1", TenantID: "acme", Vendor: "cisco", Product: "", Version: ""},
	}
	e := newEval(t, st, fa, &devs)
	res, err := e.Pass(ctx)
	if err != nil || res.Written != 2 || res.Evaluated != 3 {
		t.Fatalf("first pass: %+v %v", res, err)
	}
	// Nothing changed: no device is even re-assessed.
	calls := fa.calls
	res, err = e.Pass(ctx)
	if err != nil || res.Evaluated != 0 || res.Written != 0 || fa.calls != calls {
		t.Fatalf("idle pass must do nothing: %+v (assess calls %d → %d)", res, calls, fa.calls)
	}
	// The corpus changes (new stamp) but the assessor now FAILS — an
	// unreachable vendor or unreadable store must leave the rows alone.
	fa.mu.Lock()
	fa.stamp, fa.err = "s2", errors.New("corpus unreadable")
	fa.mu.Unlock()
	if _, err := e.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	rows, _ := st.TenantRows(ctx, "acme")
	if len(rows) != 1 || rows[0].State != StateAffectedExposureNotChecked {
		t.Fatalf("an assessor failure changed the register: %+v", rows)
	}
	// It recovers: the devices are re-evaluated (their key never advanced).
	fa.mu.Lock()
	fa.err = nil
	fa.mu.Unlock()
	res, _ = e.Pass(ctx)
	if res.Evaluated != 3 || res.Written != 0 || res.Touched != 2 {
		t.Fatalf("recovery pass: %+v", res)
	}
	// r1 loses its version: unassessed, not cleared.
	devs[0].Version = ""
	if _, err := e.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	rows, _ = st.TenantRows(ctx, "acme")
	if rows[0].State != StateUnassessed {
		t.Fatalf("no version → %s, want unassessed", rows[0].State)
	}
	if vs := e.Verdicts("acme", "v1"); len(vs) != 1 || vs[0].State != VerdictUnassessed {
		t.Fatalf("v1 verdict: %+v", vs)
	}
}

func TestFileStoreTenantScope(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "m.json")
	st := NewFileStore(path)
	row := func(tenant, dev string) Match {
		return Match{TenantID: tenant, DeviceID: dev, Source: advisory.SourceCiscoCSAF, AdvisoryID: "sa-1",
			State: StateAffectedExposureNotChecked, FirstSeen: t0, LastEvaluated: t0, UpdatedAt: t0}
	}
	if err := st.Apply(ctx, "acme", []Match{row("acme", "r1")}); err != nil {
		t.Fatal(err)
	}
	if err := st.Apply(ctx, "globex", []Match{row("globex", "r2")}); err != nil {
		t.Fatal(err)
	}
	if err := st.Apply(ctx, "acme", []Match{row("globex", "r9")}); err == nil {
		t.Fatal("a batch for acme carrying a globex row must be refused")
	}
	got, _ := st.List(ctx, Principal{Tenant: "acme"}, Filter{})
	if len(got) != 1 || got[0].DeviceID != "r1" {
		t.Fatalf("acme sees %+v", got)
	}
	if got, _ := st.List(ctx, Principal{Tenant: "global", Cross: true, ExcludeTenants: []string{"globex"}}, Filter{}); len(got) != 1 {
		t.Fatalf("restricted cross view: %+v", got)
	}
	if got, _ := st.List(ctx, Principal{Tenant: "acme", Deny: true}, Filter{}); len(got) != 0 {
		t.Fatal("a denied principal sees nothing")
	}
	// Touch can only name its own tenant's rows.
	if err := st.Touch(ctx, "acme", []Key{{TenantID: "globex", DeviceID: "r2", Source: advisory.SourceCiscoCSAF, AdvisoryID: "sa-1"}}, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	g, _ := st.TenantRows(ctx, "globex")
	if !g[0].LastEvaluated.Equal(t0) {
		t.Fatal("a touch for acme stamped a globex row")
	}
	// Survives a reload.
	if back, _ := NewFileStore(path).TenantRows(ctx, "acme"); len(back) != 1 {
		t.Fatalf("reload: %+v", back)
	}
}

// ── HTTP ─────────────────────────────────────────────────────────────────────

type fakeCorpus struct{ adv corpus.Advisory }

func (f fakeCorpus) Get(_ context.Context, source, id string) (corpus.Advisory, bool, error) {
	if source == f.adv.Source && id == f.adv.ID {
		return f.adv, true, nil
	}
	return corpus.Advisory{}, false, nil
}

func httpFixture(t *testing.T) (*API, Store) {
	t.Helper()
	ctx := context.Background()
	st := NewFileStore("")
	fa := &fakeAssessor{stamp: "s1", by: map[string]Verdict{"17.3.2": {State: VerdictAffected, Candidates: []Candidate{cand("sa-1", 9.8)}}}}
	devs := []Device{
		{ID: "acme-r1", Name: "acme-r1", TenantID: "acme", Vendor: "cisco", Product: "IOS-XE", Version: "17.3.2"},
		{ID: "globex-r1", Name: "globex-r1", TenantID: "globex", Vendor: "cisco", Product: "IOS-XE", Version: "17.3.2"},
		{ID: "acme-v1", Name: "acme-v1", TenantID: "acme", Vendor: "cisco"},
	}
	e := newEval(t, st, fa, &devs)
	if _, err := e.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	api := NewAPI(APIDeps{
		Authz: func(_ http.ResponseWriter, r *http.Request) (Principal, bool) {
			ten := r.Header.Get("X-Tenant")
			return Principal{Tenant: ten, Cross: ten == "global"}, true
		},
		Devices: func(_ *http.Request, p Principal) []Device {
			var out []Device
			for _, d := range devs {
				if p.Admits(d.TenantID) {
					out = append(out, d)
				}
			}
			return out
		},
		Store: st,
		Corpus: fakeCorpus{adv: corpus.Advisory{Source: advisory.SourceCiscoCSAF, ID: "sa-1", Title: "TLS DoS",
			Remediations: []corpus.Remediation{{Category: "workaround", Text: "<script>alert(1)</script> disable the HTTP server"}}}},
		Verdicts: e.Verdicts,
		Sync:     func(context.Context) SyncSummary { return SyncSummary{State: "ok"} },
		WriteJSON: func(w http.ResponseWriter, s int, v any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(s)
			_ = json.NewEncoder(w).Encode(v) // #nosec G104 -- test recorder
		},
		WriteError: func(w http.ResponseWriter, s int, err error) { http.Error(w, err.Error(), s) },
		LogError:   func(string, map[string]any) {},
	})
	return api, st
}

func call(h http.HandlerFunc, tenant, url string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, url, nil)
	r.Header.Set("X-Tenant", tenant)
	w := httptest.NewRecorder()
	h(w, r)
	return w
}

func TestHTTPListIsTenantScoped(t *testing.T) {
	api, _ := httpFixture(t)
	w := call(api.HandleList, "acme", "/api/advisories")
	if w.Code != http.StatusOK {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, "acme-r1") || strings.Contains(body, "globex") {
		t.Fatalf("acme list leaked or empty: %s", body)
	}
	var out struct {
		Summary    Summary        `json:"summary"`
		Advisories []AdvisoryItem `json:"advisories"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Summary.Devices != 2 || out.Summary.AffectedDevices != 1 || out.Summary.VersionUnknown != 1 ||
		out.Summary.CriticalAdvisories != 1 || len(out.Advisories) != 1 || !out.Advisories[0].Critical {
		t.Fatalf("summary/advisories: %+v %+v", out.Summary, out.Advisories)
	}
	w = call(api.HandleList, "acme", "/api/advisories?view=device")
	if !strings.Contains(w.Body.String(), corpus.ReasonNoVersion) {
		t.Fatalf("device view must say why acme-v1 is unassessed: %s", w.Body.String())
	}
	if w := call(api.HandleList, "acme", "/api/advisories?bogus=1"); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown query: %d", w.Code)
	}
	if w := call(api.HandleList, "global", "/api/advisories"); !strings.Contains(w.Body.String(), "globex-r1") {
		t.Fatalf("the cross-tenant view sees both: %s", w.Body.String())
	}
}

func TestHTTPDeviceCrossTenantIs404(t *testing.T) {
	api, _ := httpFixture(t)
	if w := call(api.HandleDevice, "acme", "/api/advisories/device?id=acme-r1"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "sa-1") {
		t.Fatalf("own device: %d %s", w.Code, w.Body.String())
	}
	for _, u := range []string{"/api/advisories/device?id=globex-r1", "/api/advisories/device?id=globex-r1&as_tenant=globex", "/api/advisories/device?id=nope"} {
		if w := call(api.HandleDevice, "acme", u); w.Code != http.StatusNotFound {
			t.Fatalf("%s: %d, want 404 (foreign and absent are indistinguishable)", u, w.Code)
		}
	}
}

func TestHTTPDetailScopesDevicesAndCarriesVendorText(t *testing.T) {
	api, _ := httpFixture(t)
	w := call(api.HandleDetail, "acme", "/api/advisories/detail?source=cisco-csaf&id=sa-1")
	if w.Code != http.StatusOK {
		t.Fatalf("detail: %d", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "acme-r1") || strings.Contains(body, "globex-r1") {
		t.Fatalf("detail devices not scoped: %s", body)
	}
	// Vendor text is DATA: JSON-escaped, never interpreted.
	if strings.Contains(body, "<script>") || !strings.Contains(body, `\u003cscript\u003e`) {
		t.Fatalf("vendor text must be returned escaped as data: %s", body)
	}
	if w := call(api.HandleDetail, "acme", "/api/advisories/detail?source=cisco-csaf&id=unknown"); w.Code != http.StatusNotFound {
		t.Fatalf("unknown advisory: %d", w.Code)
	}
}

// The real corpus assessor: a version-checked advisory is affected; one that
// names the product WITHOUT versions (Cisco's vEdge advisories) is recorded
// unassessed with the reason, never counted as affected; a device with no
// version is unassessed.
func TestCorpusAssessorStrictOnVersion(t *testing.T) {
	ctx := context.Background()
	cs, err := corpus.NewFileStore(t.TempDir(), corpus.FileStoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []corpus.Advisory{
		{Source: advisory.SourceCiscoCSAF, ID: "sa-exact", Title: "exact", Vulnerabilities: []corpus.Vulnerability{{CVE: "CVE-2026-1",
			CVSS: 9.1, Platforms: []corpus.Platform{{Key: "sdwan", Vendor: "Cisco", Product: "Cisco SD-WAN vEdge Router", Versions: []string{"20.6.1"}}}}}},
		{Source: advisory.SourceCiscoCSAF, ID: "sa-noversions", Title: "no versions", Vulnerabilities: []corpus.Vulnerability{{CVE: "CVE-2026-2",
			CVSS: 7.5, Platforms: []corpus.Platform{{Key: "sdwan", Vendor: "Cisco", Product: "Cisco SD-WAN vEdge Cloud", AllVersions: true}}}}},
		{Source: advisory.SourceCiscoCSAF, ID: "sa-other", Title: "other version", Vulnerabilities: []corpus.Vulnerability{{CVE: "CVE-2026-3",
			CVSS: 5, Platforms: []corpus.Platform{{Key: "sdwan", Vendor: "Cisco", Product: "Cisco SD-WAN vEdge Router", Versions: []string{"18.4.1"}}}}}},
	} {
		if err := cs.Put(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	ca, err := NewCorpusAssessor(cs, labIdentity(t))
	if err != nil {
		t.Fatal(err)
	}
	st := NewFileStore("")
	devs := []Device{
		{ID: "vedge-51", TenantID: "lab", Vendor: "cisco", Product: "viptela", Version: "20.6.1"},
		{ID: "vedge-52", TenantID: "lab", Vendor: "cisco", Product: "viptela", Version: ""},
	}
	e := newEval(t, st, ca, &devs)
	if _, err := e.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	rows, _ := st.TenantRows(ctx, "lab")
	got := map[string]Match{}
	for _, r := range rows {
		got[r.DeviceID+"/"+r.AdvisoryID] = r
	}
	if len(rows) != 2 {
		t.Fatalf("rows: %+v", rows)
	}
	if m := got["vedge-51/sa-exact"]; m.State != StateAffectedExposureNotChecked || !m.Critical {
		t.Fatalf("exact match: %+v", m)
	}
	if m := got["vedge-51/sa-noversions"]; m.State != StateUnassessed || m.Reason != ReasonVersionNotListed {
		t.Fatalf("a version-less advisory must be unassessed with its reason: %+v", m)
	}
	if vs := e.Verdicts("lab", "vedge-52"); len(vs) != 1 || vs[0].State != VerdictUnassessed || vs[0].Reason != corpus.ReasonNoVersion {
		t.Fatalf("no-version device: %+v", vs)
	}
}

func TestStrictProviderDropsVersionlessMatches(t *testing.T) {
	m := advisory.NewMockProvider(advisory.SourceVendorPSIRT).
		Add("cisco", "viptela", advisory.Advisory{CVE: "CVE-1", AffectedVersion: advisory.VersionConstraint{Exact: "20.6.1"}})
	got, err := StrictProvider{P: m}.AdvisoriesFor(context.Background(), advisory.Query{Vendor: "cisco", Platform: "viptela", Version: "20.6.1"})
	if err != nil || len(got) != 1 {
		t.Fatalf("version-checked match: %v %v", got, err)
	}
	none := versionless{}
	if _, err := (StrictProvider{P: none}).AdvisoriesFor(context.Background(), advisory.Query{Version: "20.6.1"}); !errors.Is(err, advisory.ErrNotCovered) {
		t.Fatalf("only version-less matches must read as not covered (unassessed): %v", err)
	}
}

type versionless struct{}

func (versionless) Name() string { return "v" }
func (versionless) AdvisoriesFor(context.Context, advisory.Query) ([]advisory.Advisory, error) {
	return []advisory.Advisory{{CVE: "CVE-2"}}, nil
}
