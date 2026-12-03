// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package advmatch

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"netops/backend/internal/advisory"
)

// exposure_test.go — the A4 state machine: affected rows split into
// affected_exposed / affected_feature_not_configured / not checked, by the
// injected checker's answer, under the honesty rules.

func withExposure(c Candidate, r ExposureResult) Candidate {
	c.Exposure = &r
	return c
}

func exposedRes(line string) ExposureResult {
	return ExposureResult{Outcome: ExposureExposed, Exposure: Exposure{Method: MethodConfig, PredicateID: "p", PredicateVersion: 1,
		Confidence: "high", ConfigSHA: "abc", Evidence: []EvidenceLine{{Line: 12, Text: line}}}}
}

func TestReconcileExposureStates(t *testing.T) {
	d := Device{ID: "r1", TenantID: "acme", Vendor: "cisco", Product: "IOS-XE", Version: "17.3.2"}
	notCfg := ExposureResult{Outcome: ExposureNotConfigured, Exposure: Exposure{Method: MethodConfig, PredicateID: "q", PredicateVersion: 1}}
	noBackup := ExposureResult{Outcome: ExposureNotAssessed, Reason: "no configuration backup is available for this device, so the feature check could not run",
		Exposure: Exposure{PredicateID: "r", PredicateVersion: 1}}
	v := Verdict{State: VerdictAffected, Candidates: []Candidate{
		withExposure(cand("sa-exp", 9.8), exposedRes("ip http secure-server")),
		withExposure(cand("sa-off", 7.5), notCfg),
		withExposure(cand("sa-nobak", 7.5), noBackup),
		cand("sa-none", 5.0), // no checker answer at all
	}}
	w, _, _ := Reconcile(d, v, nil, t0)
	by := map[string]Match{}
	for _, m := range w {
		by[m.AdvisoryID] = m
	}
	if m := by["sa-exp"]; m.State != StateAffectedExposed || m.Reason != ReasonExposedDefault || len(m.Exposure.Evidence) != 1 ||
		m.Exposure.CheckedAt == nil || !m.Exposure.CheckedAt.Equal(t0) {
		t.Errorf("exposed row = %+v", m)
	}
	if m := by["sa-off"]; m.State != StateAffectedFeatureNotConfigured {
		t.Errorf("not configured row = %+v", m)
	}
	// Owner rule: no backup → NOT CHECKED, never "not configured".
	if m := by["sa-nobak"]; m.State != StateAffectedExposureNotChecked || !strings.Contains(m.Reason, "no configuration backup") {
		t.Errorf("no-backup row = %+v", m)
	}
	if m := by["sa-none"]; m.State != StateAffectedExposureNotChecked || m.Reason != "" || !m.Exposure.IsZero() {
		t.Errorf("unchecked row = %+v", m)
	}
	stored := w

	// Same answer an hour later: no write (CheckedAt is not a change).
	w, _, tc := Reconcile(d, v, stored, t0.Add(time.Hour))
	if len(w) != 0 || len(tc) != 4 {
		t.Fatalf("unchanged exposure must not write: %d writes, %d touches", len(w), len(tc))
	}

	// A failed re-check (transient) NEVER downgrades: exposed and not
	// configured stay, marked stale; the not-checked row stays not checked.
	fail := ExposureResult{Outcome: ExposureTransient, Reason: "the configuration backup could not be read just now"}
	vf := Verdict{State: VerdictAffected, Candidates: []Candidate{
		withExposure(cand("sa-exp", 9.8), fail), withExposure(cand("sa-off", 7.5), fail),
		withExposure(cand("sa-nobak", 7.5), fail), cand("sa-none", 5.0),
	}}
	w, _, _ = Reconcile(d, vf, stored, t0.Add(2*time.Hour))
	by = map[string]Match{}
	for _, m := range w {
		by[m.AdvisoryID] = m
	}
	if m := by["sa-exp"]; m.State != StateAffectedExposed || !m.ExposureStale || len(m.Exposure.Evidence) != 1 {
		t.Errorf("transient on exposed = %+v", m)
	}
	if m := by["sa-off"]; m.State != StateAffectedFeatureNotConfigured || !m.ExposureStale {
		t.Errorf("transient on not configured = %+v", m)
	}
	if m, ok := by["sa-nobak"]; ok && m.State != StateAffectedExposureNotChecked {
		t.Errorf("transient on not checked = %+v", m)
	}
	// Apply and recover: the stale flag clears when the check runs again.
	next := mergeRows(stored, w)
	w, _, _ = Reconcile(d, v, next, t0.Add(3*time.Hour))
	by = map[string]Match{}
	for _, m := range w {
		by[m.AdvisoryID] = m
	}
	if m := by["sa-exp"]; m.State != StateAffectedExposed || m.ExposureStale {
		t.Errorf("recovered exposed = %+v", m)
	}

	// A deferred check keeps everything as it was, stale flag included.
	def := ExposureResult{Outcome: ExposureDeferred}
	w, _, _ = Reconcile(d, Verdict{State: VerdictAffected, Candidates: []Candidate{withExposure(cand("sa-exp", 9.8), def)}}, stored, t0.Add(4*time.Hour))
	for _, m := range w {
		if m.AdvisoryID == "sa-exp" {
			t.Errorf("a deferred check rewrote the row: %+v", m)
		}
	}

	// A version that is no longer affected clears the exposure evidence.
	w, _, _ = Reconcile(d, Verdict{State: VerdictNotAffected}, stored, t0.Add(5*time.Hour))
	for _, m := range w {
		if m.State != StateNotAffected || !m.Exposure.IsZero() || m.ExposureStale {
			t.Errorf("not affected row keeps exposure: %+v", m)
		}
	}
	// A version that becomes unknown: unassessed, evidence dropped.
	w, _, _ = Reconcile(d, Verdict{State: VerdictUnassessed, Reason: "version unknown"}, stored, t0.Add(6*time.Hour))
	for _, m := range w {
		if m.State != StateUnassessed || !m.Exposure.IsZero() {
			t.Errorf("unassessed row keeps exposure: %+v", m)
		}
	}
}

func TestReconcileNewRowWithTransientCheckIsNotChecked(t *testing.T) {
	d := Device{ID: "r1", TenantID: "acme", Version: "17.3.2"}
	w, _, _ := Reconcile(d, Verdict{State: VerdictAffected, Candidates: []Candidate{
		withExposure(cand("sa-1", 9.8), ExposureResult{Outcome: ExposureTransient, Reason: "the read-only show command could not be run on the device just now"}),
	}}, nil, t0)
	if len(w) != 1 || w[0].State != StateAffectedExposureNotChecked || w[0].ExposureStale {
		t.Fatalf("a first check that failed = %+v", w)
	}
}

func TestExposureEvidenceIsBounded(t *testing.T) {
	e := Exposure{Method: MethodConfig, PredicateID: strings.Repeat("p", 500), Command: strings.Repeat("c", 900)}
	for i := 0; i < 40; i++ {
		e.Evidence = append(e.Evidence, EvidenceLine{Line: i, Text: strings.Repeat("x", 2000)})
	}
	n := normalizeExposure(e)
	if len(n.Evidence) != MaxExposureEvidence || len(n.Evidence[0].Text) > maxEvidenceTextBytes ||
		len(n.PredicateID) > maxExposureFieldBytes || len(n.Command) > maxExposureCommandBytes {
		t.Fatalf("exposure not bounded: %d lines, %d bytes", len(n.Evidence), len(n.Evidence[0].Text))
	}
	b, _ := json.Marshal(n)
	if len(b) > 16384 {
		t.Fatalf("normalized exposure is %d bytes, over the 0086 CHECK bound", len(b))
	}
}

func mergeRows(stored, writes []Match) []Match {
	by := map[string]Match{}
	for _, m := range stored {
		by[m.AdvisoryID] = m
	}
	for _, m := range writes {
		by[m.AdvisoryID] = m
	}
	out := make([]Match, 0, len(by))
	for _, m := range by {
		out = append(out, m)
	}
	return out
}

// fakeChecker answers per advisory id from a table.
type fakeChecker struct {
	mu      sync.Mutex
	stamp   string
	devGen  map[string]string
	answers map[string]ExposureResult
	calls   int
}

func (f *fakeChecker) Stamp() string { return f.stamp }
func (f *fakeChecker) DeviceStamp(d Device) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.devGen[d.ID]
}
func (f *fakeChecker) Check(_ context.Context, _ Device, cands []Candidate) map[string]ExposureResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	out := map[string]ExposureResult{}
	for _, c := range cands {
		if r, ok := f.answers[c.AdvisoryID]; ok {
			out[c.Source+"\x00"+c.AdvisoryID] = r
		}
	}
	return out
}

func TestEvaluatorReEvaluatesOnNewConfigAndRetriesTransient(t *testing.T) {
	st := NewFileStore("")
	fa := &fakeAssessor{stamp: "s1", by: map[string]Verdict{"17.3.2": {State: VerdictAffected,
		Candidates: []Candidate{cand("sa-1", 9.8), cand("sa-2", 7.0)}}}}
	devs := []Device{{ID: "r1", TenantID: "acme", Vendor: "cisco", Product: "IOS-XE", Version: "17.3.2"}}
	fc := &fakeChecker{stamp: "p1", devGen: map[string]string{"r1": "0"}, answers: map[string]ExposureResult{
		"sa-1": exposedRes("ip http server"),
		"sa-2": {Outcome: ExposureNotConfigured, Exposure: Exposure{Method: MethodConfig, PredicateID: "q", PredicateVersion: 1}},
	}}
	e, err := NewEvaluator(Deps{Store: st, Assessors: []Assessor{fa}, Devices: func() []Device { return devs }, Exposure: fc,
		Now: func() time.Time { return t0 }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if r, err := e.Pass(ctx); err != nil || r.Written != 2 {
		t.Fatalf("first pass: %+v %v", r, err)
	}
	// Nothing changed: no re-check at all.
	if r, _ := e.Pass(ctx); r.Evaluated != 0 || fc.calls != 1 {
		t.Fatalf("idle pass re-evaluated: %+v (checker calls %d)", r, fc.calls)
	}
	// A new configuration version (device stamp) re-evaluates the device; the
	// feature was turned off.
	fc.mu.Lock()
	fc.devGen["r1"] = "1"
	fc.answers["sa-1"] = ExposureResult{Outcome: ExposureNotConfigured, Exposure: Exposure{Method: MethodConfig, PredicateID: "p", PredicateVersion: 1}}
	fc.mu.Unlock()
	if r, _ := e.Pass(ctx); r.Evaluated != 1 || r.Written != 1 {
		t.Fatalf("new config pass: %+v", r)
	}
	rows, _ := st.TenantRows(ctx, "acme")
	for _, m := range rows {
		if m.State != StateAffectedFeatureNotConfigured {
			t.Fatalf("after the change: %+v", m)
		}
	}
	// A transient failure keeps the rows and retries the device next pass
	// (it is not marked seen).
	fc.mu.Lock()
	fc.devGen["r1"] = "2"
	fc.answers["sa-1"] = ExposureResult{Outcome: ExposureTransient}
	fc.mu.Unlock()
	e.Pass(ctx)
	r, _ := e.Pass(ctx)
	if r.Evaluated != 1 {
		t.Fatalf("a transient failure was not retried: %+v", r)
	}
	rows, _ = st.TenantRows(ctx, "acme")
	for _, m := range rows {
		if m.AdvisoryID == "sa-1" && (m.State != StateAffectedFeatureNotConfigured || !m.ExposureStale) {
			t.Fatalf("transient downgraded or did not mark stale: %+v", m)
		}
	}
	// Predicate data change (checker stamp) re-evaluates every device.
	fc.mu.Lock()
	fc.answers["sa-1"] = exposedRes("ip http server")
	fc.stamp = "p2"
	fc.mu.Unlock()
	e.Pass(ctx)
	rows, _ = st.TenantRows(ctx, "acme")
	for _, m := range rows {
		if m.AdvisoryID == "sa-1" && (m.State != StateAffectedExposed || m.ExposureStale) {
			t.Fatalf("after recovery: %+v", m)
		}
	}
}

// TestHTTPCarriesExposureAndCounts — the page's data: per-device exposure on
// the advisory view, the split counts, and still §3a-scoped.
func TestHTTPCarriesExposureAndCounts(t *testing.T) {
	api, st := httpFixture(t)
	ctx := context.Background()
	m := Match{TenantID: "acme", DeviceID: "acme-r1", Source: advisory.SourceCiscoCSAF, AdvisoryID: "sa-web",
		State: StateAffectedExposed, Severity: "critical", CVSS: 10, Critical: true, Title: "web",
		Exposure: Exposure{Method: MethodConfig, PredicateID: "p", PredicateVersion: 1, ConfigSHA: "abc",
			Evidence: []EvidenceLine{{Line: 3, Text: "ip http secure-server"}}},
		FirstSeen: t0, LastEvaluated: t0, UpdatedAt: t0}
	m2 := m
	m2.AdvisoryID, m2.State, m2.Exposure, m2.ExposureStale = "sa-off", StateAffectedFeatureNotConfigured, Exposure{Method: MethodConfig, PredicateID: "q", PredicateVersion: 1}, true
	other := m
	other.TenantID, other.DeviceID = "globex", "globex-r1"
	if err := st.Apply(ctx, "acme", []Match{m, m2}); err != nil {
		t.Fatal(err)
	}
	if err := st.Apply(ctx, "globex", []Match{other}); err != nil {
		t.Fatal(err)
	}
	rr := call(api.HandleList, "acme", "/api/advisories?view=advisory")
	if rr.Code != http.StatusOK {
		t.Fatalf("list: %d %s", rr.Code, rr.Body)
	}
	var body struct {
		Summary    Summary        `json:"summary"`
		Advisories []AdvisoryItem `json:"advisories"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Summary.ByExposure[StateAffectedExposed] != 1 || body.Summary.ByExposure[StateAffectedFeatureNotConfigured] != 1 ||
		body.Summary.ByExposure[StateAffectedExposureNotChecked] != 1 || body.Summary.ExposedDevices != 1 {
		t.Fatalf("summary = %+v", body.Summary)
	}
	var web *AdvisoryItem
	for i := range body.Advisories {
		if body.Advisories[i].AdvisoryID == "sa-web" {
			web = &body.Advisories[i]
		}
		for _, dref := range body.Advisories[i].Devices {
			if dref.DeviceID == "globex-r1" {
				t.Fatal("another tenant's device leaked onto the advisory view")
			}
		}
	}
	if web == nil || web.Exposed != 1 || len(web.Devices) != 1 || web.Devices[0].Exposure == nil ||
		web.Devices[0].Exposure.Evidence[0].Text != "ip http secure-server" {
		t.Fatalf("advisory item = %+v", web)
	}
	if body.Advisories[0].AdvisoryID != "sa-web" {
		t.Fatalf("an exposed critical advisory does not sort first: %s", body.Advisories[0].AdvisoryID)
	}
	if !strings.Contains(rr.Body.String(), `"exposure_stale":true`) {
		t.Fatal("stale flag not on the wire")
	}
}
