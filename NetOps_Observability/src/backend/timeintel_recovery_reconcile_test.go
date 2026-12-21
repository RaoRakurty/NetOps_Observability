// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// timeintel_recovery_reconcile_test.go — governance policy 5, P5-3 PR 2: the
// reconcile phase answers a queued case only from its own evidence, only once
// it is final, never from an expired or unread source, and only in the case's
// own tenant; a re-fold then carries the answer into the snapshot.

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"netops/backend/timeintel"
)

const chTS = "2006-01-02 15:04:05"

func recSig(kind, ts string, attached bool, extra map[string]any) map[string]any {
	sig := map[string]any{
		"signal_id": "s-" + kind + "-" + ts, "kind": kind, "modality_class": "active_probe",
		"observer_id": "prober", "entity_type": "path", "entity_id": "p->x",
		"severity": "high", "ts": ts, "attached": attached,
		"value": float64(0), "baseline": float64(0), "metric_name": "", "attrs": "{}",
		"probe_scope": "customer_path", "clear_ts": "",
	}
	for k, v := range extra {
		sig[k] = v
	}
	return sig
}

// verifiedSlice is a closed case whose end-to-end probe failed at +2m and +4m
// and recovered at +10m: a telemetry-verified service restoration.
func verifiedSlice(tenant string, ws time.Time, version int) recoverySlice {
	f := func(d time.Duration) string { return ws.Add(d).UTC().Format(chTS) }
	return recoverySlice{
		meta: map[string]any{
			"version": float64(version), "tenant_id": tenant, "state": "closed", "verdict_tier": "suspected",
			"top_hypothesis": "undetermined", "top_confidence": 0.5,
			"window_start": f(0), "window_end": f(20 * time.Minute),
			"hypotheses": "{}", "affected": "{}", "app_impact": "{}", "evidence_missing": "[]",
		},
		signals: []map[string]any{
			recSig("probe_loss", f(2*time.Minute), true, nil),
			recSig("probe_loss", f(4*time.Minute), true, nil),
			recSig("probe_loss_clear", f(10*time.Minute), false, map[string]any{"severity": "info", "clear_ts": f(10 * time.Minute)}),
		},
	}
}

type fakeReader struct {
	mu    sync.Mutex
	calls []string
	fn    func(tenant, id string, version int64) (recoverySlice, int, error)
}

func (f *fakeReader) read(_ context.Context, tenant, id string, version int64, _ time.Time) (recoverySlice, int, error) {
	f.mu.Lock()
	f.calls = append(f.calls, tenant+"/"+id)
	f.mu.Unlock()
	return f.fn(tenant, id, version)
}

func reconcilePolicy() timeintel.ReconcilePolicy {
	p := timeintel.DefaultReconcilePolicy(24*time.Hour, 30*24*time.Hour)
	p.Pace = 0
	return p
}

func queue(t *testing.T, rs timeintel.RecoveryStore, rows ...timeintel.PendingRecovery) {
	t.Helper()
	if _, err := rs.MarkPending(context.Background(), rows, timeintel.ReconVersion); err != nil {
		t.Fatal(err)
	}
}

func storedOf(t *testing.T, rs timeintel.RecoveryStore, tenant, id string) timeintel.StoredRecovery {
	t.Helper()
	k := timeintel.RecoveryKey{TenantID: tenant, CorrelationID: id}
	got, err := rs.GetMany(context.Background(), tenant, false, []timeintel.RecoveryKey{k}, timeintel.ReconVersion)
	if err != nil {
		t.Fatal(err)
	}
	return got[k]
}

func clockAt(t time.Time) func() time.Time { return func() time.Time { return t } }

// afterQueueing is the phase's clock: the fold queues a case at wall-clock
// time and the phase runs later.
func afterQueueing() time.Time { return time.Now().UTC().Add(time.Hour).Truncate(time.Second) }

func half() float64 { return 0.5 }

// End to end: queued by the fold, reconciled from its evidence, re-folded —
// the snapshot carries ttr_service and the counters move.
func TestReconcileAnswersAFinalCaseAndRefoldsIt(t *testing.T) {
	useTimeIntelKV(t)
	ctx := context.Background()
	now := afterQueueing()
	ws := now.Add(-72 * time.Hour)
	const id = "55555555-5555-4555-8555-555555555555"
	newSynthCH(t, []synthCorr{{tenant: "acme", id: id, version: 3, created: ws, state: "closed", windowEnd: ws.Add(20 * time.Minute)}})
	m, rs := timeintel.NewMemMetricsStore(), timeintel.NewMemRecoveryStore()
	s := &server{incidentTimeMetrics: m, incidentRecovery: rs}
	if _, err := s.backfillIncidentTimeMetrics(ctx, timeIntelBackfillLookback); err != nil {
		t.Fatal(err)
	}
	if r := storedOf(t, rs, "acme", id); r.Outcome != timeintel.OutcomePending {
		t.Fatalf("fold did not queue: %+v", r)
	}
	fr := &fakeReader{fn: func(tenant, _ string, version int64) (recoverySlice, int, error) {
		if version != 3 {
			t.Errorf("read version %d, want the queued 3", version)
		}
		return verifiedSlice(tenant, ws, 3), 0, nil
	}}
	res, err := s.reconcileIncidentRecoveries(ctx, reconcilePolicy(), fr.read, clockAt(now), half)
	if err != nil || res.Due != 1 || res.Reconciled != 1 || res.Refolded != 1 {
		t.Fatalf("phase %+v %v", res, err)
	}
	if len(fr.calls) != 1 || fr.calls[0] != "acme/"+id {
		t.Fatalf("reads %v: must read at the case's own tenant", fr.calls)
	}
	r := storedOf(t, rs, "acme", id)
	if r.Outcome != timeintel.OutcomeReconciled || !r.ServiceVerified || !r.RecoveredAt.Equal(ws.Add(10*time.Minute)) ||
		!r.FirstObserved.Equal(ws.Add(2*time.Minute)) || r.SliceVersion != 3 {
		t.Fatalf("stored %+v", r)
	}
	svc := metricNamed(snapshotOf(t, m, "acme", id), timeintel.MetricTTRService)
	if !svc.Complete || svc.DurationMs != (8*time.Minute).Milliseconds() {
		t.Fatalf("snapshot ttr_service %+v", svc)
	}
	if s.timeIntelRecoveryReconciled.Load() != 1 {
		t.Fatalf("reconciled counter %d", s.timeIntelRecoveryReconciled.Load())
	}
	// Done is done: a second phase has nothing due.
	if res, _ := s.reconcileIncidentRecoveries(ctx, reconcilePolicy(), fr.read, clockAt(now), half); res.Due != 0 {
		t.Fatalf("a reconciled case came due again: %+v", res)
	}
}

// Negative: silence and an unverified link are stored as reconciled, but give
// no ttr_service — the store records the answer, not a better one.
func TestReconcileUnverifiedRecoveryGivesNoServiceTime(t *testing.T) {
	useTimeIntelKV(t)
	ctx := context.Background()
	now := afterQueueing()
	ws := now.Add(-72 * time.Hour)
	const id = "66666666-6666-4666-8666-666666666666"
	newSynthCH(t, []synthCorr{{tenant: "acme", id: id, version: 1, created: ws, state: "closed", windowEnd: ws.Add(20 * time.Minute)}})
	m, rs := timeintel.NewMemMetricsStore(), timeintel.NewMemRecoveryStore()
	s := &server{incidentTimeMetrics: m, incidentRecovery: rs}
	if _, err := s.backfillIncidentTimeMetrics(ctx, timeIntelBackfillLookback); err != nil {
		t.Fatal(err)
	}
	fr := &fakeReader{fn: func(tenant, _ string, _ int64) (recoverySlice, int, error) {
		sl := verifiedSlice(tenant, ws, 1)
		sl.signals = sl.signals[:2] // the probe never recovered: silence
		return sl, 0, nil
	}}
	if res, err := s.reconcileIncidentRecoveries(ctx, reconcilePolicy(), fr.read, clockAt(now), half); err != nil || res.Reconciled != 1 {
		t.Fatalf("phase %+v %v", res, err)
	}
	r := storedOf(t, rs, "acme", id)
	if r.Outcome != timeintel.OutcomeReconciled || r.ServiceVerified || !r.RecoveredAt.IsZero() {
		t.Fatalf("silence stored as a recovery: %+v", r)
	}
	if metricNamed(snapshotOf(t, m, "acme", id), timeintel.MetricTTRService).Complete {
		t.Fatal("silence produced a service restoration time")
	}
}

func TestReconcileExpiryAndFinality(t *testing.T) {
	ctx := context.Background()
	now := afterQueueing()
	const (
		fresh   = "a0000000-0000-4000-8000-000000000001" // window ended 2 h ago: not final
		old     = "a0000000-0000-4000-8000-000000000002" // 29 d + 1 s: later evidence may be dropping
		gone    = "a0000000-0000-4000-8000-000000000003" // the object no longer reads
		noSlice = "a0000000-0000-4000-8000-000000000004" // the archive was dropped
	)
	rs := timeintel.NewMemRecoveryStore()
	pend := func(id string, we time.Time) timeintel.PendingRecovery {
		return timeintel.PendingRecovery{TenantID: "acme", CorrelationID: id, CaseVersion: 1, CaseWritten: we.Add(time.Minute), CaseState: "closed", WindowEnd: we}
	}
	queue(t, rs, pend(fresh, now.Add(-2*time.Hour)), pend(old, now.Add(-29*24*time.Hour-time.Second)),
		pend(gone, now.Add(-48*time.Hour)), pend(noSlice, now.Add(-47*time.Hour)))
	fr := &fakeReader{fn: func(tenant, id string, _ int64) (recoverySlice, int, error) {
		switch id {
		case gone:
			return recoverySlice{}, http.StatusNotFound, errors.New("correlation object not found")
		case noSlice:
			return recoverySlice{meta: map[string]any{"tenant_id": tenant, "version": float64(1)}}, 0, nil
		}
		t.Errorf("read %s: must not be read", id)
		return recoverySlice{}, 0, errors.New("unexpected")
	}}
	s := &server{incidentTimeMetrics: timeintel.NewMemMetricsStore(), incidentRecovery: rs}
	res, err := s.reconcileIncidentRecoveries(ctx, reconcilePolicy(), fr.read, clockAt(now), half)
	if err != nil || res.Due != 3 || res.Expired != 3 || res.Reconciled != 0 {
		t.Fatalf("phase %+v %v", res, err)
	}
	for id, want := range map[string]timeintel.ExpiredReason{
		old: timeintel.ExpiredLaterHorizonPassed, gone: timeintel.ExpiredObjectGone, noSlice: timeintel.ExpiredArchiveGone,
	} {
		if r := storedOf(t, rs, "acme", id); r.Outcome != timeintel.OutcomeEvidenceExpired || r.ExpiredReason != want || r.Facts() != nil {
			t.Errorf("%s: %+v, want expired %s", id, r, want)
		}
	}
	if r := storedOf(t, rs, "acme", fresh); r.Outcome != timeintel.OutcomePending || r.Attempts != 0 {
		t.Errorf("a case still inside its recovery horizon was worked: %+v", r)
	}
	for _, c := range fr.calls {
		if strings.HasSuffix(c, old) {
			t.Error("the expired-horizon case was read: an empty answer there is not 'no recovery'")
		}
	}
}

// A failed read is never an answer: pending, backed off, retried later; five
// failures in a row stop the phase before it burns the rest of the batch.
func TestReconcileReadFailuresRetryAndStop(t *testing.T) {
	ctx := context.Background()
	now := afterQueueing()
	rs := timeintel.NewMemRecoveryStore()
	var rows []timeintel.PendingRecovery
	for i := 0; i < 8; i++ {
		we := now.Add(-48*time.Hour - time.Duration(i)*time.Minute)
		rows = append(rows, timeintel.PendingRecovery{TenantID: "acme", CorrelationID: "b0000000-0000-4000-8000-00000000000" + string(rune('0'+i)),
			CaseVersion: 1, CaseWritten: we, CaseState: "closed", WindowEnd: we})
	}
	queue(t, rs, rows...)
	fr := &fakeReader{fn: func(string, string, int64) (recoverySlice, int, error) {
		return recoverySlice{}, http.StatusBadGateway, errors.New("clickhouse: code 159 timeout")
	}}
	s := &server{incidentTimeMetrics: timeintel.NewMemMetricsStore(), incidentRecovery: rs}
	res, err := s.reconcileIncidentRecoveries(ctx, reconcilePolicy(), fr.read, clockAt(now), half)
	if err != nil || res.Retried != 5 || res.Stopped != "consecutive read failures" || len(fr.calls) != 5 {
		t.Fatalf("phase %+v %v reads=%d", res, err, len(fr.calls))
	}
	retried := 0
	for _, r := range rows {
		got := storedOf(t, rs, "acme", r.CorrelationID)
		if got.Outcome != timeintel.OutcomePending || got.Facts() != nil {
			t.Fatalf("a failed read became an answer: %+v", got)
		}
		if got.Attempts == 1 {
			retried++
			if !got.NextAttemptAt.Equal(now.Add(15*time.Minute)) || !strings.Contains(got.LastError, "159") {
				t.Fatalf("retry bookkeeping %+v", got)
			}
		}
	}
	if retried != 5 || s.timeIntelRecoveryFailures.Load() != 5 {
		t.Fatalf("retried %d, failures %d", retried, s.timeIntelRecoveryFailures.Load())
	}
	// Backed off: not due again five minutes later; due after the backoff.
	fr.calls = nil
	if res, _ := s.reconcileIncidentRecoveries(ctx, reconcilePolicy(), fr.read, clockAt(now.Add(5*time.Minute)), half); res.Due != 3 {
		t.Fatalf("backed-off cases came due early: %+v", res)
	}
}

// §3a: a queued case whose evidence names another tenant is refused; nothing
// is saved as an answer, and the mismatch is counted.
func TestReconcileRefusesATenantMismatch(t *testing.T) {
	ctx := context.Background()
	now := afterQueueing()
	const id = "c0000000-0000-4000-8000-000000000001"
	ws := now.Add(-72 * time.Hour)
	rs := timeintel.NewMemRecoveryStore()
	queue(t, rs, timeintel.PendingRecovery{TenantID: "org-a", CorrelationID: id, CaseVersion: 1, CaseWritten: ws, CaseState: "closed", WindowEnd: ws.Add(20 * time.Minute)})
	fr := &fakeReader{fn: func(string, string, int64) (recoverySlice, int, error) {
		return verifiedSlice("org-b", ws, 1), 0, nil
	}}
	s := &server{incidentTimeMetrics: timeintel.NewMemMetricsStore(), incidentRecovery: rs}
	res, err := s.reconcileIncidentRecoveries(ctx, reconcilePolicy(), fr.read, clockAt(now), half)
	if err != nil || res.Mismatch != 1 || res.Reconciled != 0 || s.timeIntelRecoveryMismatch.Load() != 1 {
		t.Fatalf("phase %+v %v", res, err)
	}
	if r := storedOf(t, rs, "org-a", id); r.Outcome != timeintel.OutcomePending || r.ServiceVerified || r.Facts() != nil {
		t.Fatalf("TENANT LEAK: org-b's evidence answered org-a's case: %+v", r)
	}
	if fr.calls[0] != "org-a/"+id {
		t.Fatalf("read at %s, want the queued tenant", fr.calls[0])
	}
}

// The case is persisted again while it is being read: the answer is for an
// older persist and the conditional save discards it.
func TestReconcileDiscardsAnAnswerForAnOlderPersist(t *testing.T) {
	ctx := context.Background()
	now := afterQueueing()
	const id = "d0000000-0000-4000-8000-000000000001"
	ws := now.Add(-72 * time.Hour)
	rs := timeintel.NewMemRecoveryStore()
	p := timeintel.PendingRecovery{TenantID: "acme", CorrelationID: id, CaseVersion: 1, CaseWritten: ws, CaseState: "closed", WindowEnd: ws.Add(20 * time.Minute)}
	queue(t, rs, p)
	fr := &fakeReader{fn: func(tenant, _ string, _ int64) (recoverySlice, int, error) {
		np := p
		np.CaseVersion, np.CaseWritten = 2, ws.Add(time.Hour)
		queue(t, rs, np) // the fold saw a newer persist meanwhile
		return verifiedSlice(tenant, ws, 1), 0, nil
	}}
	s := &server{incidentTimeMetrics: timeintel.NewMemMetricsStore(), incidentRecovery: rs}
	res, err := s.reconcileIncidentRecoveries(ctx, reconcilePolicy(), fr.read, clockAt(now), half)
	if err != nil || res.Superseded != 1 || res.Reconciled != 0 {
		t.Fatalf("phase %+v %v", res, err)
	}
	if r := storedOf(t, rs, "acme", id); r.Outcome != timeintel.OutcomePending || r.CaseVersion != 2 || r.ServiceVerified {
		t.Fatalf("the older persist's answer was stored: %+v", r)
	}
}

func TestReconcileHonoursBudgetDeadlineAndGauges(t *testing.T) {
	ctx := context.Background()
	now := afterQueueing()
	rs := timeintel.NewMemRecoveryStore()
	for i := 0; i < 6; i++ {
		we := now.Add(-48*time.Hour - time.Duration(i)*time.Hour)
		queue(t, rs, timeintel.PendingRecovery{TenantID: "acme", CorrelationID: "e0000000-0000-4000-8000-00000000000" + string(rune('0'+i)),
			CaseVersion: 1, CaseWritten: we, CaseState: "closed", WindowEnd: we})
	}
	fr := &fakeReader{fn: func(tenant string, _ string, _ int64) (recoverySlice, int, error) {
		return recoverySlice{}, http.StatusNotFound, errors.New("gone")
	}}
	s := &server{incidentTimeMetrics: timeintel.NewMemMetricsStore(), incidentRecovery: rs}
	p := reconcilePolicy()
	if err := s.refreshRecoveryGauges(ctx, p, now); err != nil {
		t.Fatal(err)
	}
	if s.timeIntelRecoveryPending.Load() != 6 || s.timeIntelRecoveryOldestFinal.Load() != int64((53*time.Hour)/time.Second) {
		t.Fatalf("gauges pending=%d oldest=%d", s.timeIntelRecoveryPending.Load(), s.timeIntelRecoveryOldestFinal.Load())
	}
	p.Budget = 2
	if res, _ := s.reconcileIncidentRecoveries(ctx, p, fr.read, clockAt(now), half); res.Due != 2 || res.Expired != 2 {
		t.Fatalf("budget: %+v", res)
	}
	// Oldest first: the two oldest windows went.
	if r := storedOf(t, rs, "acme", "e0000000-0000-4000-8000-000000000005"); r.Outcome != timeintel.OutcomeEvidenceExpired {
		t.Fatalf("not oldest first: %+v", r)
	}
	p.Budget, p.Pace, p.Deadline = 10, 50*time.Millisecond, 20*time.Millisecond
	res, _ := s.reconcileIncidentRecoveries(ctx, p, fr.read, clockAt(now), half)
	if res.Stopped != "deadline" || res.Expired != 1 {
		t.Fatalf("deadline: %+v", res)
	}
	if err := s.refreshRecoveryGauges(ctx, reconcilePolicy(), now); err != nil || s.timeIntelRecoveryPending.Load() != 3 {
		t.Fatalf("gauges after: %d %v", s.timeIntelRecoveryPending.Load(), err)
	}
}

type failingDueStore struct{ timeintel.RecoveryStore }

func (failingDueStore) DuePending(context.Context, time.Time, time.Time, string, int) ([]timeintel.StoredRecovery, error) {
	return nil, errors.New("pg down")
}

func TestReconcileWorklistFailureIsAnErrorNotAnEmptyQueue(t *testing.T) {
	s := &server{incidentTimeMetrics: timeintel.NewMemMetricsStore(), incidentRecovery: failingDueStore{timeintel.NewMemRecoveryStore()}}
	fr := &fakeReader{fn: func(string, string, int64) (recoverySlice, int, error) { return recoverySlice{}, 0, nil }}
	if _, err := s.reconcileIncidentRecoveries(context.Background(), reconcilePolicy(), fr.read, clockAt(time.Now()), half); err == nil {
		t.Fatal("a worklist read failure was reported as nothing to do")
	}
	if s.timeIntelRecoveryFailures.Load() != 1 {
		t.Fatal("not counted")
	}
}

// Failures that are not consecutive never stop the phase: a success resets the
// count, so one flaky read in every two does not starve the batch.
func TestReconcileFailureCountResetsOnSuccess(t *testing.T) {
	ctx := context.Background()
	now := afterQueueing()
	rs := timeintel.NewMemRecoveryStore()
	for i := 0; i < 10; i++ {
		we := now.Add(-48*time.Hour - time.Duration(i)*time.Minute)
		queue(t, rs, timeintel.PendingRecovery{TenantID: "acme", CorrelationID: "f0000000-0000-4000-8000-00000000000" + string(rune('0'+i)),
			CaseVersion: 1, CaseWritten: we, CaseState: "closed", WindowEnd: we})
	}
	n := 0
	fr := &fakeReader{fn: func(string, string, int64) (recoverySlice, int, error) {
		n++
		if n%2 == 1 {
			return recoverySlice{}, http.StatusBadGateway, errors.New("flaky")
		}
		return recoverySlice{}, http.StatusNotFound, errors.New("gone")
	}}
	s := &server{incidentTimeMetrics: timeintel.NewMemMetricsStore(), incidentRecovery: rs}
	res, err := s.reconcileIncidentRecoveries(ctx, reconcilePolicy(), fr.read, clockAt(now), half)
	if err != nil || res.Stopped != "" || res.Retried != 5 || res.Expired != 5 || len(fr.calls) != 10 {
		t.Fatalf("phase %+v %v reads=%d", res, err, len(fr.calls))
	}
}
