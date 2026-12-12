// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package dataprotect

// truth_test.go — every state the Data Protection page shows must be TRUE
// (owner, 2026-12-09: "Page has lots of drill failed and red text … make sure
// all the items make sense"). Each test below pins one of the false signals the
// page used to show, and the state code that now replaces it:
//
//   - a restore test against an index still taking writes is NOT a failure
//     (not_comparable), and the probe now avoids such indices;
//   - a probe that could not run never counts as a failed restore test;
//   - one deliberately-off schedule is "off by choice", with who and why;
//   - a schedule that is on but that nothing on the host enforces is amber;
//   - a covered device-configuration store carries its real capture date;
//   - schema-only ClickHouse tables make the bundle "partial", never "ok".

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// fixedClock pins "now" so age arithmetic is deterministic.
type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

// testNow is shortly after the fixture's newest snapshot (2026-09-03T01:33Z).
var testNow = time.Date(2026, 9, 3, 9, 0, 0, 0, time.UTC)

func withClock(t time.Time) func(*Deps) {
	return func(d *Deps) { d.Clock = fixedClock{t: t} }
}

func coverageRow(t *testing.T, h *harness, id string) EngineCoverage {
	t.Helper()
	st, b := h.do(t, "GET", "/api/system/backup/coverage", nil)
	if st != http.StatusOK {
		t.Fatalf("coverage: %d %s", st, b)
	}
	var view BackupCoverageView
	if err := json.Unmarshal(b, &view); err != nil {
		t.Fatalf("decode coverage: %v", err)
	}
	for _, r := range view.Engines {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("no %s row", id)
	return EngineCoverage{}
}

// ── B1: the probe never compares against an index still taking writes ───────

func TestProbeSkipsTodaysIndexAndComparesAnOlderOne(t *testing.T) {
	stub := newOSStub()
	// The snapshot started 2026-09-03; today's daily index is the SMALLEST
	// live index (a couple of hours old, still growing) — the one the old probe
	// picked, and the reason most nights read "Drill failed".
	stub.snapshots[0]["indices"] = []string{"netops-syslog-2026.09.03", "netops-flows-2026.09.02"}
	stub.liveDocs = map[string]int64{"netops-syslog-2026.09.03": 7, "netops-flows-2026.09.02": 900}
	stub.probeCount = 900
	h := newHarness(t, stub)

	res, err := h.svc.RunRestorabilityProbe(t.Context(), "", func(string) {})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if res.Index != "netops-flows-2026.09.02" {
		t.Fatalf("probed %q — an index dated on the snapshot day may still be taking writes and must not be compared", res.Index)
	}
	if res.Outcome != VerifyOutcomePass || !res.Match {
		t.Errorf("outcome=%q match=%v, want pass/true", res.Outcome, res.Match)
	}
}

func TestProbeWithOnlyWriteIndicesIsNotComparable(t *testing.T) {
	stub := newOSStub()
	// Everything live is either dated on the snapshot day or undated: there is
	// no fair comparison anywhere in this snapshot.
	stub.snapshots[0]["indices"] = []string{"netops-syslog-2026.09.03", "netops-audit"}
	stub.liveDocs = map[string]int64{"netops-syslog-2026.09.03": 7, "netops-audit": 3}
	stub.probeCount = 5 // differs from both live counts — must still NOT read as a mismatch
	h := newHarness(t, stub, withClock(testNow))

	st, b := h.do(t, "POST", "/api/system/backup/snapshots/verify", map[string]any{})
	if st != http.StatusAccepted {
		t.Fatalf("verify: %d %s", st, b)
	}
	op := h.waitForOperation(t, h.operationFrom(t, b).ID)
	if op.Verify == nil || op.Verify.Outcome != VerifyOutcomeNotComparable || op.Verify.Match {
		t.Fatalf("verify result: %+v — want not_comparable, match=false", op.Verify)
	}
	if op.Verify.SourceDocs != -1 {
		t.Errorf("no comparable source means SourceDocs=-1, got %d", op.Verify.SourceDocs)
	}
	if op.State != OpStateSucceeded || op.Error != "" {
		t.Errorf("a restore that ran to completion is not a failed operation: state=%s error=%q", op.State, op.Error)
	}
	if !strings.Contains(op.Verify.Detail, "on or after the day the snapshot") {
		t.Errorf("the detail must say why it could not be compared: %q", op.Verify.Detail)
	}
	// Default-closed on the metric (not proven), but NOT a failed-restore
	// timestamp: the alert text says a non-zero stamp means the restore failed.
	if restorable, at, _ := h.svc.Metrics().Snapshot(); restorable || !at.IsZero() {
		t.Errorf("metric: restorable=%v at=%v — want false and zero", restorable, at)
	}
	row := coverageRow(t, h, "opensearch")
	if row.VerifyState != VerifyNotComparable || row.LastVerified != nil {
		t.Errorf("coverage: verify_state=%q last_verified=%+v — want not_comparable and nil", row.VerifyState, row.LastVerified)
	}
	if row.VerifyAt == "" {
		t.Error("a not-comparable verdict is dated")
	}
	// The list view: unproven (nil), never "false", with the outcome code.
	_, lb := h.do(t, "GET", "/api/system/backup/snapshots/list", nil)
	var list SnapshotListView
	if err := json.Unmarshal(lb, &list); err != nil {
		t.Fatal(err)
	}
	if list.Snapshots[0].RestorableVerified != nil || list.Snapshots[0].RestorableOutcome != VerifyOutcomeNotComparable {
		t.Errorf("list: verified=%v outcome=%q", list.Snapshots[0].RestorableVerified, list.Snapshots[0].RestorableOutcome)
	}
	if list.Snapshots[1].RestorableOutcome != VerifyNever {
		t.Errorf("an unprobed snapshot's outcome is never: %q", list.Snapshots[1].RestorableOutcome)
	}
	// Not retried: a not-comparable verdict is a real result for this snapshot.
	before := len(h.svc.Operations())
	var last time.Time
	h.svc.ProbeTick(t.Context(), time.Nanosecond, &last)
	if after := len(h.svc.Operations()); after != before {
		t.Errorf("ProbeTick re-probed a not-comparable snapshot (%d → %d operations)", before, after)
	}
}

// B2: no source index at all → not_comparable, never a mismatch.
func TestProbeWithNoLiveSourceIsNotComparable(t *testing.T) {
	stub := newOSStub()
	stub.liveDocs = map[string]int64{}
	h := newHarness(t, stub)
	res, err := h.svc.RunRestorabilityProbe(t.Context(), "", func(string) {})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if res.Outcome != VerifyOutcomeNotComparable || res.Match {
		t.Errorf("outcome=%q match=%v — no live source is not comparable", res.Outcome, res.Match)
	}
	h.svc.recordProbeVerdict(res, nil)
	v := h.svc.verdicts.all()[res.Snapshot]
	if v.Verified || v.Inconclusive || v.outcome() != VerifyOutcomeNotComparable || !v.verdictAt().IsZero() {
		t.Errorf("persisted verdict %+v — want an unproven, dated-zero not_comparable", v)
	}
}

// An unreadable live list is an attempt, not a verdict. Recorded as
// not_comparable (2026-12-05 to 12-12) it was never retried, so the
// not-restorable page could not clear.
func TestProbeWithUnreadableLiveListIsRetried(t *testing.T) {
	stub := newOSStub()
	stub.failLiveList = true
	h := newHarness(t, stub, withClock(testNow))

	var last time.Time
	h.svc.ProbeTick(t.Context(), time.Hour, &last)
	name := h.svc.Operations()[0].Target.Snapshot
	v := h.svc.verdicts.all()[name]
	if v.outcome() != VerifyOutcomeCouldNotRun || !v.Inconclusive || v.Attempts != 1 {
		t.Fatalf("verdict %+v — want could_not_run, attempt 1", v)
	}
	if !strings.Contains(v.Detail, "live index list could not be read") {
		t.Errorf("the detail must name what could not be read: %q", v.Detail)
	}

	stub.mu.Lock()
	stub.failLiveList = false
	stub.mu.Unlock()
	h.svc.ProbeTick(t.Context(), time.Hour, &last)
	if v := h.svc.verdicts.all()[name]; !v.proven() {
		t.Fatalf("verdict after the list came back %+v — want pass", v)
	}
	if restorable, at, _ := h.svc.Metrics().Snapshot(); !restorable || at.IsZero() {
		t.Errorf("metric: restorable=%v at=%v — want true and dated", restorable, at)
	}
}

// A genuine count difference on a past-dated index is still a failure.
func TestProbeMismatchOnAComparableIndexIsAFailure(t *testing.T) {
	stub := newOSStub()
	stub.probeCount = 41 // the fixture's smallest comparable index holds 42
	h := newHarness(t, stub, withClock(testNow))
	st, b := h.do(t, "POST", "/api/system/backup/snapshots/verify", map[string]any{})
	if st != http.StatusAccepted {
		t.Fatalf("verify: %d %s", st, b)
	}
	op := h.waitForOperation(t, h.operationFrom(t, b).ID)
	if op.State != OpStateFailed || op.Verify == nil || op.Verify.Outcome != VerifyOutcomeMismatch {
		t.Fatalf("a real mismatch must fail: state=%s verify=%+v", op.State, op.Verify)
	}
	if row := coverageRow(t, h, "opensearch"); row.VerifyState != VerifyFail || row.LastVerified == nil || row.LastVerified.Result != "fail" {
		t.Errorf("coverage: verify_state=%q last_verified=%+v", row.VerifyState, row.LastVerified)
	}
}

// ── B3: could_not_run never counts as failed ────────────────────────────────

func TestCouldNotRunNeverCountsAsAFailedRestoreTest(t *testing.T) {
	stub := newOSStub()
	stub.failRestore = true
	h := newHarness(t, stub, withClock(testNow))

	st, b := h.do(t, "POST", "/api/system/backup/snapshots/verify", map[string]any{})
	if st != http.StatusAccepted {
		t.Fatalf("verify: %d %s", st, b)
	}
	op := h.waitForOperation(t, h.operationFrom(t, b).ID)
	if op.Verify == nil || op.Verify.Outcome != VerifyOutcomeCouldNotRun || op.Verify.Match {
		t.Fatalf("verify result: %+v — want could_not_run", op.Verify)
	}
	row := coverageRow(t, h, "opensearch")
	if row.VerifyState != VerifyCouldNotRun {
		t.Errorf("verify_state=%q, want could_not_run", row.VerifyState)
	}
	if row.LastVerified != nil {
		t.Errorf("a probe that never ran must not appear as a verdict: %+v", row.LastVerified)
	}
	_, lb := h.do(t, "GET", "/api/system/backup/snapshots/list", nil)
	var list SnapshotListView
	if err := json.Unmarshal(lb, &list); err != nil {
		t.Fatal(err)
	}
	if p := list.Snapshots[0]; p.RestorableVerified != nil || p.RestorableOutcome != VerifyOutcomeCouldNotRun {
		t.Errorf("list: verified=%v outcome=%q", p.RestorableVerified, p.RestorableOutcome)
	}
	if _, at, _ := h.svc.Metrics().Snapshot(); !at.IsZero() {
		t.Errorf("a probe that never ran must not stamp the failed-restore timestamp: %v", at)
	}
}

func TestVerifyOperationOutcomeMapping(t *testing.T) {
	for _, tc := range []struct {
		outcome string
		err     error
		want    string
	}{
		{VerifyOutcomePass, nil, OpStateSucceeded},
		{VerifyOutcomeNotComparable, nil, OpStateSucceeded},
		{VerifyOutcomeMismatch, nil, OpStateFailed},
		{VerifyOutcomeCouldNotRun, jsonError("cluster restarting"), OpStateFailed},
	} {
		got, msg := verifyOperationOutcome(VerifyResult{Outcome: tc.outcome}, tc.err)
		if got != tc.want {
			t.Errorf("%s: state %s, want %s", tc.outcome, got, tc.want)
		}
		if got == OpStateFailed && msg == "" {
			t.Errorf("%s: a failed operation must say why", tc.outcome)
		}
	}
}

func TestLegacyVerdictsKeepTheirMeaning(t *testing.T) {
	for _, tc := range []struct {
		v    snapshotVerdict
		want string
	}{
		{snapshotVerdict{Verified: true}, VerifyOutcomePass},
		{snapshotVerdict{Verified: false}, VerifyOutcomeMismatch},
		{snapshotVerdict{Inconclusive: true}, VerifyOutcomeCouldNotRun},
		{snapshotVerdict{Outcome: VerifyOutcomeNotComparable}, VerifyOutcomeNotComparable},
	} {
		if got := tc.v.outcome(); got != tc.want {
			t.Errorf("%+v → %s, want %s", tc.v, got, tc.want)
		}
	}
}

func TestIndexAndSnapshotDays(t *testing.T) {
	for name, want := range map[string]string{
		"netops-syslog-acme-2026.09.02": "2026-09-02",
		"netops-flows-2026-09-02":       "2026-09-02",
		"netops-audit":                  "",
		"netops-x-2026.13.40":           "", // not a calendar date
		"netops-rollover-000001":        "",
	} {
		d, ok := indexDay(name)
		got := ""
		if ok {
			got = d.Format("2006-01-02")
		}
		if got != want {
			t.Errorf("indexDay(%q) = %q, want %q", name, got, want)
		}
	}
	if d, ok := snapshotDay(osSnapshotDoc{StartTimeMs: 1788399000000}); !ok || d.Format("2006-01-02") != "2026-09-03" {
		t.Errorf("snapshotDay: %v %v", d, ok)
	}
	if _, ok := snapshotDay(osSnapshotDoc{}); ok {
		t.Error("a snapshot with no times has no day")
	}
}

// ── B4: off by choice, and a schedule nothing on the host enforces ──────────

func TestBundleScheduleOffByChoiceIsRecordedWithWhoAndWhy(t *testing.T) {
	h := newHarness(t, newOSStub(), withClock(testNow))

	// A plain "off" with no reason is NOT anyone's choice.
	if st, b := h.do(t, "PUT", "/api/system/backup", map[string]any{"schedule_enabled": false}); st != 200 {
		t.Fatalf("put: %d %s", st, b)
	}
	if row := coverageRow(t, h, "system_bundle"); row.ScheduleState != ScheduleOff || row.ScheduleOffBy != "" {
		t.Errorf("no reason recorded: schedule_state=%q by=%q", row.ScheduleState, row.ScheduleOffBy)
	}

	// Off WITH a reason: who comes from the token, never the body.
	st, b := h.do(t, "PUT", "/api/system/backup", map[string]any{
		"schedule_enabled":         false,
		"schedule_disabled_reason": "development lab — scheduled off-host backups not required",
		"schedule_disabled_by":     "mallory", // forged; must be ignored
		"schedule_disabled_at":     "2020-01-01T00:00:00Z",
	})
	if st != 200 {
		t.Fatalf("put: %d %s", st, b)
	}
	for _, id := range []string{"system_bundle", "postgres", "clickhouse", "victoriametrics", "secrets_tls"} {
		row := coverageRow(t, h, id)
		if row.ScheduleState != ScheduleOffByChoice {
			t.Errorf("%s: schedule_state=%q, want off_by_choice", id, row.ScheduleState)
		}
		if row.ScheduleOffBy != "admin" || row.ScheduleOffAt != testNow.Format(time.RFC3339) ||
			!strings.HasPrefix(row.ScheduleOffReason, "development lab") {
			t.Errorf("%s: by=%q at=%q reason=%q", id, row.ScheduleOffBy, row.ScheduleOffAt, row.ScheduleOffReason)
		}
	}
	// The audit trail carries the reason.
	evs := h.audit.all()
	if got := evs[len(evs)-1].Detail["schedule_disabled_reason"]; got != "development lab — scheduled off-host backups not required" {
		t.Errorf("audit reason: %v", got)
	}

	// Re-saving the destination (no reason sent) keeps the record untouched.
	later := newHarnessClockless(h, testNow.Add(time.Hour))
	if st, b := later.do(t, "PUT", "/api/system/backup", map[string]any{"schedule_enabled": false, "remote_url": "/mnt/nas"}); st != 200 {
		t.Fatalf("put: %d %s", st, b)
	}
	if cfg := h.cfg.Get(); cfg.ScheduleDisabledBy != "admin" || !cfg.ScheduleDisabledAt.Equal(testNow) {
		t.Errorf("an unrelated edit must not drop or re-stamp the decision: %+v", cfg)
	}

	// Turning the schedule on clears the decision.
	if st, b := h.do(t, "PUT", "/api/system/backup", map[string]any{"schedule_enabled": true, "remote_url": "/mnt/nas"}); st != 200 {
		t.Fatalf("put: %d %s", st, b)
	}
	if cfg := h.cfg.Get(); cfg.ScheduleDisabledBy != "" || cfg.ScheduleDisabledReason != "" || !cfg.ScheduleDisabledAt.IsZero() {
		t.Errorf("enabling must clear the stop record: %+v", cfg)
	}
}

// newHarnessClockless re-points the harness service's clock (same store, same
// routes) so a second PUT can land at a later instant.
func newHarnessClockless(h *harness, at time.Time) *harness {
	h.svc.deps.Clock = fixedClock{t: at}
	return h
}

func TestBundleDisabledReasonIsBounded(t *testing.T) {
	h := newHarness(t, newOSStub())
	for _, bad := range []string{strings.Repeat("x", 201), "line one\nline two"} {
		if st, _ := h.do(t, "PUT", "/api/system/backup", map[string]any{
			"schedule_enabled": false, "schedule_disabled_reason": bad,
		}); st != http.StatusBadRequest {
			t.Errorf("reason %q: status %d, want 400", bad[:10], st)
		}
	}
}

func writeHeartbeat(t *testing.T, path string, at time.Time, state string) {
	t.Helper()
	body := `{"at":"` + at.UTC().Format(time.RFC3339) + `","state":"` + state + `"}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestScheduleOnWithoutAHostApplierIsNotApplied(t *testing.T) {
	var hbPath string
	h := newHarness(t, newOSStub(), withClock(testNow), func(d *Deps) {
		d.ApplierHeartbeatPath = t.TempDir() + "/backup-applier.heartbeat.json"
		hbPath = d.ApplierHeartbeatPath
	})
	if st, b := h.do(t, "PUT", "/api/system/backup", map[string]any{"schedule_enabled": true, "remote_url": "/mnt/nas"}); st != 200 {
		t.Fatalf("put: %d %s", st, b)
	}
	for _, tc := range []struct {
		name  string
		write func()
		want  string
	}{
		{"no heartbeat ever", func() {}, ScheduleNotApplied},
		{"fresh ok heartbeat", func() { writeHeartbeat(t, hbPath, testNow.Add(-2*time.Minute), "ok") }, ScheduleOn},
		{"stale heartbeat", func() { writeHeartbeat(t, hbPath, testNow.Add(-30*time.Minute), "ok") }, ScheduleNotApplied},
		{"applier failing", func() { writeHeartbeat(t, hbPath, testNow.Add(-time.Minute), "failed") }, ScheduleApplyFailed},
		{"garbled heartbeat", func() {
			if err := os.WriteFile(hbPath, []byte("not json"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, ScheduleNotApplied},
	} {
		tc.write()
		if got := coverageRow(t, h, "system_bundle").ScheduleState; got != tc.want {
			t.Errorf("%s: schedule_state=%q, want %q", tc.name, got, tc.want)
		}
	}
}

// ── one missing job is one fact, not five red rows ──────────────────────────

func TestNoBundleReportIsNeverRunNotFailed(t *testing.T) {
	h := newHarness(t, newOSStub(), withClock(testNow))
	for _, id := range []string{"system_bundle", "postgres", "clickhouse", "victoriametrics", "secrets_tls"} {
		row := coverageRow(t, h, id)
		if row.CopyState != CopyNever {
			t.Errorf("%s: copy_state=%q — no report means never run, not failed", id, row.CopyState)
		}
		if row.VerifyState != VerifyNever {
			t.Errorf("%s: verify_state=%q", id, row.VerifyState)
		}
		if row.Where != WhereNone {
			t.Errorf("%s: where=%q — nothing was ever copied anywhere", id, row.Where)
		}
	}
	comps := coverageRow(t, h, "system_bundle").Components
	if len(comps) != 4 {
		t.Fatalf("components: %+v", comps)
	}
	for _, c := range comps {
		if c.State != ComponentNever {
			t.Errorf("component %s: %q", c.ID, c.State)
		}
	}
}

// D5: schema-only ClickHouse tables make the bundle partial, never ok.
func TestSchemaOnlyClickHouseMakesTheBundlePartial(t *testing.T) {
	h := newHarness(t, newOSStub(), withClock(testNow))
	writeBackupReport(t, h.dir, `{"status":"success","ended":"2026-09-03T02:31:00Z","size_bytes":10,
		"duration_seconds":60,"failures":0,
		"components":{"postgres":"pass","clickhouse":"partial","victoriametrics":"pass","sealed_material":"pass"},
		"remote":{"configured":true,"pushed":true,"verified_at":"2026-09-03T02:40:00Z"}}`)

	bundle := coverageRow(t, h, "system_bundle")
	if bundle.CopyState != CopyPartial {
		t.Errorf("bundle copy_state=%q, want partial", bundle.CopyState)
	}
	want := map[string]string{"postgres": ComponentOK, "clickhouse": ComponentPartial, "victoriametrics": ComponentOK, "secrets_tls": ComponentOK}
	for _, c := range bundle.Components {
		if want[c.ID] != c.State {
			t.Errorf("component %s=%q, want %q", c.ID, c.State, want[c.ID])
		}
	}
	if bundle.Where != WhereOffHostVerified {
		t.Errorf("where=%q, want off_host_verified", bundle.Where)
	}
	if ch := coverageRow(t, h, "clickhouse"); ch.CopyState != CopyPartial {
		t.Errorf("clickhouse copy_state=%q, want partial", ch.CopyState)
	}
	if pg := coverageRow(t, h, "postgres"); pg.CopyState != CopyOK {
		t.Errorf("postgres copy_state=%q, want ok (6h old against a 24h objective)", pg.CopyState)
	}
}

func TestStaleAndFailedBundleCopies(t *testing.T) {
	h := newHarness(t, newOSStub(), withClock(testNow.Add(72*time.Hour)))
	writeBackupReport(t, h.dir, `{"status":"success","ended":"2026-09-03T02:31:00Z","size_bytes":10,"duration_seconds":60,"failures":0,
		"components":{"postgres":"pass","clickhouse":"pass","victoriametrics":"pass","sealed_material":"pass"}}`)
	if row := coverageRow(t, h, "system_bundle"); row.CopyState != CopyStale || row.Where != WhereThisHost {
		t.Errorf("3-day-old bundle: copy_state=%q where=%q", row.CopyState, row.Where)
	}
	writeBackupReport(t, h.dir, `{"status":"failed","ended":"2026-09-05T02:31:00Z","size_bytes":0,"duration_seconds":12,"failures":3}`)
	if row := coverageRow(t, h, "system_bundle"); row.CopyState != CopyFailed {
		t.Errorf("failed bundle: copy_state=%q", row.CopyState)
	}
}

// A skipped drill leg ran nothing: could_not_run, never a pass or a failure.
func TestDrillLegStates(t *testing.T) {
	h := newHarness(t, newOSStub(), withClock(testNow))
	writeDrillReport(t, h.dir, `{"drill_id":"d1","started":"2026-09-03T03:00:00Z","ended":"2026-09-03T03:20:00Z",
		"result":"fail","assertions_passed":3,"assertions_failed":1,
		"legs":{"postgres":{"result":"pass"},"clickhouse":{"result":"fail"},"victoriametrics":{"result":"skip"}}}`)
	want := map[string]string{
		"system_bundle": VerifyFail, "postgres": VerifyPass, "clickhouse": VerifyFail,
		"victoriametrics": VerifyCouldNotRun, "secrets_tls": VerifyNever,
	}
	for id, w := range want {
		if got := coverageRow(t, h, id).VerifyState; got != w {
			t.Errorf("%s: verify_state=%q, want %q", id, got, w)
		}
	}
}

// ── B5: device configurations carry their real capture date ─────────────────

func TestDeviceConfigRowCarriesTheCaptureDate(t *testing.T) {
	base := DeviceConfigFacts{Interval: 24 * time.Hour, KeepVersions: 30, HasCounters: true, HasCaptureTimes: true}
	for _, tc := range []struct {
		name        string
		mutate      func(*DeviceConfigFacts)
		wantCopy    string
		wantSuccess bool
	}{
		{"healthy fleet", func(f *DeviceConfigFacts) {
			f.LastSuccess, f.Devices = testNow.Add(-2*time.Hour), 5
		}, CopyOK, true},
		{"part of the fleet failing (tracker 247)", func(f *DeviceConfigFacts) {
			f.LastSuccess, f.LastFailure, f.Devices, f.DevicesFailing = testNow.Add(-2*time.Hour), testNow.Add(-time.Hour), 7, 5
		}, CopyPartial, true},
		{"every device failing", func(f *DeviceConfigFacts) {
			f.LastSuccess, f.LastFailure, f.Devices, f.DevicesFailing = testNow.Add(-50*time.Hour), testNow.Add(-time.Hour), 3, 3
		}, CopyFailed, true},
		{"nothing captured yet", func(f *DeviceConfigFacts) {}, CopyNever, false},
		{"older than two intervals", func(f *DeviceConfigFacts) {
			f.LastSuccess, f.Devices = testNow.Add(-72*time.Hour), 2
		}, CopyStale, true},
		{"register unreadable", func(f *DeviceConfigFacts) { f.HasCaptureTimes = false }, CopyUnknown, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			facts := base
			tc.mutate(&facts)
			h := newHarness(t, newOSStub(), withClock(testNow), func(d *Deps) {
				d.DeviceConfigs = stubDeviceConfigs{on: true, facts: facts}
			})
			row := coverageRow(t, h, "device_configs")
			if row.CopyState != tc.wantCopy {
				t.Errorf("copy_state=%q, want %q", row.CopyState, tc.wantCopy)
			}
			if (row.LastSuccessAt != "") != tc.wantSuccess {
				t.Errorf("last_success_at=%q", row.LastSuccessAt)
			}
			if tc.wantSuccess && (row.RPOHours == nil || *row.RPOHours <= 0) {
				t.Errorf("a dated capture must carry its age: %v", row.RPOHours)
			}
			if row.ScheduleState != ScheduleOn || row.Where != WhereThisHost || row.VerifyState != VerifyNotApplicable {
				t.Errorf("schedule=%q where=%q verify=%q", row.ScheduleState, row.Where, row.VerifyState)
			}
			if facts.HasCaptureTimes && (row.Devices == nil || *row.Devices != facts.Devices ||
				row.DevicesFailing == nil || *row.DevicesFailing != facts.DevicesFailing) {
				t.Errorf("fleet counts: %v / %v", row.Devices, row.DevicesFailing)
			}
			if !facts.HasCaptureTimes && (row.Devices != nil || !strings.Contains(row.RPODetail, "not measured")) {
				t.Errorf("an unreadable register is not measured, not never: %q", row.RPODetail)
			}
		})
	}
}
