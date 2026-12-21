// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// timeintel_recovery_fold_test.go — governance policy 5, P5-3 PR 1: the
// backfill fold reads each case's stored reconciled recovery, so a fleet
// snapshot carries ttr_service exactly when the case's own evidence verified a
// service restoration, and records every other case for the reconcile phase.

import (
	"context"
	"errors"
	"testing"
	"time"

	"netops/backend/timeintel"
)

func metricNamed(row incidentTimeMetricRow, name timeintel.MetricName) timeintel.TimeMetric {
	for _, m := range row.Metrics {
		if m.Name == name {
			return m
		}
	}
	return timeintel.TimeMetric{}
}

func snapshotOf(t *testing.T, m timeintel.MetricsStore, tenant, id string) incidentTimeMetricRow {
	t.Helper()
	rows, err := m.List(context.Background(), tenant, false, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.CorrelationID == id {
			return r
		}
	}
	t.Fatalf("no snapshot for %s/%s: %+v", tenant, id, rows)
	return incidentTimeMetricRow{}
}

func refold(t *testing.T, s *server, keys ...timeIntelBackfillKey) error {
	t.Helper()
	rows, err := s.timeIntelFetchPage(context.Background(), keys)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	_, err = s.foldTimeIntelPage(context.Background(), rows, func(string, string, time.Time) bool { return false }, time.Now().UTC())
	return err
}

func TestTimeIntelFoldUsesTheStoredReconciledRecovery(t *testing.T) {
	useTimeIntelKV(t)
	ctx := context.Background()
	base := time.Now().UTC().Add(-3 * time.Hour).Truncate(time.Millisecond)
	const (
		closed = "11111111-1111-4111-8111-111111111111"
		merged = "22222222-2222-4222-8222-222222222222"
	)
	f := newSynthCH(t, []synthCorr{
		{tenant: "acme", id: closed, version: 2, created: base, state: "closed", windowEnd: base.Add(7 * time.Minute)},
		{tenant: "acme", id: merged, version: 1, created: base.Add(time.Minute), state: "merged", windowEnd: base.Add(3 * time.Minute)},
	})
	m := timeintel.NewMemMetricsStore()
	rs := timeintel.NewMemRecoveryStore()
	s := &server{incidentTimeMetrics: m, incidentRecovery: rs}
	if _, err := s.backfillIncidentTimeMetrics(ctx, timeIntelBackfillLookback); err != nil {
		t.Fatalf("backfill: %v", err)
	}

	// 1. The first fold records the closed case as pending, at this persist.
	got, err := rs.GetMany(ctx, "acme", false, []timeintel.RecoveryKey{{TenantID: "acme", CorrelationID: closed}, {TenantID: "acme", CorrelationID: merged}}, timeintel.ReconVersion)
	if err != nil {
		t.Fatal(err)
	}
	pend := got[timeintel.RecoveryKey{TenantID: "acme", CorrelationID: closed}]
	if pend.Outcome != timeintel.OutcomePending || !pend.CaseWritten.Equal(base) || pend.CaseVersion != 2 ||
		pend.CaseState != "closed" || !pend.WindowEnd.Equal(base.Add(7*time.Minute)) {
		t.Fatalf("pending row %+v", pend)
	}
	if mg := got[timeintel.RecoveryKey{TenantID: "acme", CorrelationID: merged}]; mg.Outcome != timeintel.OutcomeMerged {
		t.Fatalf("a merged case must be stored as merged, not queued: %+v", mg)
	}
	snap := snapshotOf(t, m, "acme", closed)
	if metricNamed(snap, timeintel.MetricTTRService).Complete || !snap.WindowEnd.Equal(base.Add(7*time.Minute)) {
		t.Fatalf("before reconciling: %+v", snap)
	}

	// 2. A reconciled, verified restoration for this persist feeds ttr_service.
	rec := pend
	rec.Outcome, rec.ReconciledAt = timeintel.OutcomeReconciled, time.Now().UTC()
	rec.FirstObserved, rec.RecoveredAt, rec.ServiceVerified = base.Add(-time.Minute), base.Add(5*time.Minute), true
	rec.ComponentRecoveredAt, rec.ComponentState = base.Add(4*time.Minute), "explicitly_confirmed"
	if ok, err := rs.Save(ctx, rec); err != nil || !ok {
		t.Fatalf("save: %v %v", ok, err)
	}
	key := timeIntelBackfillKey{TenantID: "acme", CorrelationID: closed, Version: 2, CreatedAt: base}
	if err := refold(t, s, key); err != nil {
		t.Fatal(err)
	}
	snap = snapshotOf(t, m, "acme", closed)
	svc := metricNamed(snap, timeintel.MetricTTRService)
	if !svc.Complete || svc.DurationMs != (6*time.Minute).Milliseconds() || svc.EndClass != timeintel.ProvTelemetryVerified {
		t.Fatalf("ttr_service = %+v", svc)
	}
	if comp := metricNamed(snap, timeintel.MetricTTRComponent); !comp.Complete || comp.DurationMs != (5*time.Minute).Milliseconds() {
		t.Fatalf("ttr_component = %+v", comp)
	}
	// …and the rollup counts it: a closed case with a restoration is not excluded.
	if durs, excluded := timeintel.RollupDurations(snap.Metrics, snap.State); excluded || durs[timeintel.MetricTTRService] != svc.DurationMs {
		t.Fatalf("rollup durations %v excluded=%v", durs, excluded)
	}

	// 3. The case is persisted again: the stored answer no longer describes it.
	f.mu.Lock()
	f.objs[0].version, f.objs[0].created = 3, base.Add(20*time.Minute)
	f.mu.Unlock()
	if err := refold(t, s, timeIntelBackfillKey{TenantID: "acme", CorrelationID: closed, Version: 3, CreatedAt: base.Add(20 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	snap = snapshotOf(t, m, "acme", closed)
	if metricNamed(snap, timeintel.MetricTTRService).Complete {
		t.Fatal("a re-persisted case kept the recovery reconciled for its older version")
	}
	got, _ = rs.GetMany(ctx, "acme", false, []timeintel.RecoveryKey{{TenantID: "acme", CorrelationID: closed}}, timeintel.ReconVersion)
	if r := got[timeintel.RecoveryKey{TenantID: "acme", CorrelationID: closed}]; r.Outcome != timeintel.OutcomePending || r.CaseVersion != 3 {
		t.Fatalf("the re-persist was not queued again: %+v", r)
	}
}

// TestTimeIntelFoldNeverBorrowsAnotherTenantsRecovery: §3a — the join key is
// (tenant, case). A reconciled row stored under another tenant for the same
// case id must not reach this tenant's snapshot.
func TestTimeIntelFoldNeverBorrowsAnotherTenantsRecovery(t *testing.T) {
	useTimeIntelKV(t)
	ctx := context.Background()
	base := time.Now().UTC().Add(-3 * time.Hour).Truncate(time.Millisecond)
	const id = "33333333-3333-4333-8333-333333333333"
	newSynthCH(t, []synthCorr{{tenant: "org-a", id: id, version: 1, created: base, state: "closed", windowEnd: base.Add(time.Minute)}})
	rs := timeintel.NewMemRecoveryStore()
	if _, err := rs.MarkPending(ctx, []timeintel.PendingRecovery{{TenantID: "org-b", CorrelationID: id, CaseWritten: base, CaseState: "closed", WindowEnd: base.Add(time.Minute)}}, timeintel.ReconVersion); err != nil {
		t.Fatal(err)
	}
	got, _ := rs.GetMany(ctx, "org-b", false, []timeintel.RecoveryKey{{TenantID: "org-b", CorrelationID: id}}, timeintel.ReconVersion)
	b := got[timeintel.RecoveryKey{TenantID: "org-b", CorrelationID: id}]
	b.Outcome, b.ReconciledAt, b.ServiceVerified = timeintel.OutcomeReconciled, time.Now().UTC(), true
	b.FirstObserved, b.RecoveredAt = base, base.Add(30*time.Second)
	if ok, _ := rs.Save(ctx, b); !ok {
		t.Fatal("seed b")
	}
	m := timeintel.NewMemMetricsStore()
	s := &server{incidentTimeMetrics: m, incidentRecovery: rs}
	if _, err := s.backfillIncidentTimeMetrics(ctx, timeIntelBackfillLookback); err != nil {
		t.Fatal(err)
	}
	if metricNamed(snapshotOf(t, m, "org-a", id), timeintel.MetricTTRService).Complete {
		t.Fatal("TENANT LEAK: org-a's snapshot used org-b's reconciled recovery")
	}
	got, _ = rs.GetMany(ctx, "org-a", false, []timeintel.RecoveryKey{{TenantID: "org-a", CorrelationID: id}}, timeintel.ReconVersion)
	if r := got[timeintel.RecoveryKey{TenantID: "org-a", CorrelationID: id}]; r.Outcome != timeintel.OutcomePending {
		t.Fatalf("org-a's own case was not queued under org-a: %+v", r)
	}
}

type failingRecoveryStore struct {
	timeintel.RecoveryStore
	getErr, markErr error
}

func (f failingRecoveryStore) GetMany(context.Context, string, bool, []timeintel.RecoveryKey, string) (map[timeintel.RecoveryKey]timeintel.StoredRecovery, error) {
	return nil, f.getErr
}

func (f failingRecoveryStore) MarkPending(context.Context, []timeintel.PendingRecovery, string) (int, error) {
	return 0, f.markErr
}

// TestTimeIntelFoldFailsThePageWhenTheRecoveryStoreFails: a store that cannot
// answer stops the page, so the cursor is not advanced and no snapshot is
// rewritten without the recovery it already had.
func TestTimeIntelFoldFailsThePageWhenTheRecoveryStoreFails(t *testing.T) {
	useTimeIntelKV(t)
	base := time.Now().UTC().Add(-3 * time.Hour).Truncate(time.Millisecond)
	const id = "44444444-4444-4444-8444-444444444444"
	newSynthCH(t, []synthCorr{{tenant: "acme", id: id, version: 1, created: base, state: "closed", windowEnd: base.Add(time.Minute)}})
	key := timeIntelBackfillKey{TenantID: "acme", CorrelationID: id, Version: 1, CreatedAt: base}
	boom := errors.New("pg down")
	for name, st := range map[string]failingRecoveryStore{
		"read fails":  {getErr: boom},
		"queue fails": {markErr: boom},
	} {
		m := timeintel.NewMemMetricsStore()
		s := &server{incidentTimeMetrics: m, incidentRecovery: st}
		if err := refold(t, s, key); !errors.Is(err, boom) {
			t.Fatalf("%s: fold error %v", name, err)
		}
		if name == "read fails" {
			if rows, _ := m.List(context.Background(), "acme", false, 10); len(rows) != 0 {
				t.Fatalf("%s: a snapshot was written without its recovery: %+v", name, rows)
			}
		}
	}
	// No recovery store at all (a server built without one): the fold works as before.
	m := timeintel.NewMemMetricsStore()
	if err := refold(t, &server{incidentTimeMetrics: m}, key); err != nil {
		t.Fatal(err)
	}
}
