// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package timeintel

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A grounded incident: onset → correlation completed, evidence ready, ISP-owned.
func backfillFacts() CorrTimeFacts {
	base := time.Date(2026, 6, 24, 12, 0, 0, 0, time.UTC)
	return CorrTimeFacts{
		WindowStart:     base,
		CreatedAt:       base.Add(90 * time.Second),
		VerdictTier:     "suspected",
		Owner:           "isp",
		EvidenceMissing: false,
		Confidence:      0.8,
	}
}

func TestDeriveIncidentTimeMetricRow(t *testing.T) {
	now := time.Date(2026, 6, 24, 12, 30, 0, 0, time.UTC)
	facts := backfillFacts()
	group := map[string]string{"provider": "isp", "device": "wan-r2"}

	row := DeriveMetricRow("ACME", "corr-1", "ti-1", facts, group, "DIA", "OPEN", true, now)

	if !row.Maintenance {
		t.Errorf("maintenance stamp must survive derivation: %+v", row)
	}

	if row.TenantID != "acme" { // normalized
		t.Errorf("tenant not normalized: %q", row.TenantID)
	}
	if row.CorrelationID != "corr-1" || row.CalcVersion != "ti-1" {
		t.Errorf("identity wrong: %+v", row)
	}
	if row.SeamType != "DIA" {
		t.Errorf("seam_type = %q, want DIA", row.SeamType)
	}
	if !row.OccurredAt.Equal(facts.WindowStart) {
		t.Errorf("occurred_at = %v, want %v", row.OccurredAt, facts.WindowStart)
	}
	if len(row.Metrics) == 0 {
		t.Error("expected computed phase metrics, got none")
	}
	// The persisted derivation must equal the live derivation (no engine change).
	wantDomain, _ := ClassifyOwnerDomain(facts.Owner, group)
	if row.OwnerDomain != string(wantDomain) {
		t.Errorf("owner_domain = %q, want %q (must match live classification)", row.OwnerDomain, wantDomain)
	}
	if row.Bottleneck == "" {
		t.Error("expected a current-bottleneck driver")
	}
	// Rollup-source fields (migration 0027): the snapshot must carry everything
	// the reliability rollups need to read it instead of a live scan.
	if row.Owner != "isp" {
		t.Errorf("owner = %q, want isp", row.Owner)
	}
	if row.State != "open" { // normalized lowercase
		t.Errorf("state = %q, want open", row.State)
	}
	_, wantInternal := ClassifyOwnerDomain(facts.Owner, group)
	if row.Internal != wantInternal {
		t.Errorf("internal = %v, want %v (must match live classification)", row.Internal, wantInternal)
	}
	if row.Group["device"] != "wan-r2" || row.Group["provider"] != "isp" {
		t.Errorf("group keys not persisted: %+v", row.Group)
	}
	// Snapshot is JSON-serializable and never leaks the tenant id.
	b, err := json.Marshal(row)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if got := string(b); strings.Contains(got, "acme") {
		t.Errorf("serialized row must not carry tenant id: %s", got)
	}
}

func TestMemIncidentTimeMetricsIsolation(t *testing.T) {
	m := NewMemMetricsStore()
	ctx := context.Background()
	now := time.Now().UTC()

	mk := func(tenant, corr string, ts time.Time) MetricRow {
		return MetricRow{TenantID: tenant, CorrelationID: corr, CalcVersion: "ti-1", OccurredAt: ts}
	}
	_ = m.Upsert(ctx, mk("acme", "c1", now.Add(-2*time.Hour)))
	_ = m.Upsert(ctx, mk("acme", "c2", now.Add(-1*time.Hour)))
	_ = m.Upsert(ctx, mk("globex", "c3", now))

	// Default-closed: a tenant sees ONLY its own snapshots.
	acme, _ := m.List(ctx, "acme", false, 0)
	if len(acme) != 2 {
		t.Fatalf("acme should see 2 own rows, got %d", len(acme))
	}
	for _, r := range acme {
		if r.TenantID != "acme" {
			t.Fatalf("cross-tenant leak: acme saw %q", r.TenantID)
		}
	}
	// Newest-first ordering.
	if acme[0].CorrelationID != "c2" {
		t.Errorf("expected newest (c2) first, got %q", acme[0].CorrelationID)
	}
	globex, _ := m.List(ctx, "globex", false, 0)
	if len(globex) != 1 || globex[0].CorrelationID != "c3" {
		t.Fatalf("globex isolation wrong: %+v", globex)
	}
	// Cross-tenant (platform) sees everything.
	all, _ := m.List(ctx, "", true, 0)
	if len(all) != 3 {
		t.Fatalf("cross view should see 3, got %d", len(all))
	}
	// Idempotent upsert: re-writing the same PK doesn't duplicate.
	_ = m.Upsert(ctx, mk("acme", "c1", now))
	if acme2, _ := m.List(ctx, "acme", false, 0); len(acme2) != 2 {
		t.Fatalf("upsert must be idempotent on PK, got %d rows", len(acme2))
	}
}

// TestDeriveMetricRowClosedObjectIsNotARecovery is the snapshot half of the
// v3 mapping (governance policy 5): the row the backfill persists for a closed
// case without a reconciled recovery carries NO complete recovery metric, and
// the driver still says what happened rather than "workflow not connected".
func TestDeriveMetricRowClosedObjectIsNotARecovery(t *testing.T) {
	now := time.Date(2026, 6, 24, 12, 30, 0, 0, time.UTC)
	facts := backfillFacts()
	facts.WindowEnd = facts.WindowStart.Add(6 * time.Minute)
	group := map[string]string{"provider": "isp", "device": "wan-r2"}

	row := DeriveMetricRow("acme", "corr-closed", "ti-2", facts, group, "DIA", "CLOSED", false, now)
	if row.State != "closed" {
		t.Fatalf("state must be normalized onto the row: %q", row.State)
	}
	for _, m := range row.Metrics {
		if (m.Name == MetricTTRRecovery || m.Name == MetricTTRService || m.Name == MetricTTRComponent) && m.Complete {
			t.Fatalf("a closed window completed %s: %+v", m.Name, m)
		}
	}
	if row.Bottleneck == string(DriverWorkflow) {
		t.Fatalf("a closed case must not persist the workflow_not_connected driver: %q", row.Bottleneck)
	}

	// With a reconciled, verified recovery the snapshot carries ttr_service.
	facts.Recovery = &RecoveryFacts{FirstObserved: facts.WindowStart, RecoveredAt: facts.WindowStart.Add(4 * time.Minute), ServiceVerified: true}
	row = DeriveMetricRow("acme", "corr-restored", "ti-2", facts, group, "DIA", "closed", false, now)
	var svc TimeMetric
	for _, m := range row.Metrics {
		if m.Name == MetricTTRService {
			svc = m
		}
	}
	if !svc.Complete || svc.DurationMs != (4*time.Minute).Milliseconds() || svc.EndClass != ProvTelemetryVerified {
		t.Fatalf("ttr_service = %+v", svc)
	}
	// `state` is the single source: the same facts on a MERGED case stamp nothing.
	merged := DeriveMetricRow("acme", "corr-merged", "ti-2", facts, group, "DIA", "merged", false, now)
	for _, m := range merged.Metrics {
		if m.Complete && (m.Name == MetricTTRService || m.Name == MetricTTRComponent) {
			t.Fatalf("a MERGED case persisted %s", m.Name)
		}
	}
}

// TestRollupNeverCountsAnInferredRecovery: closed objects whose recovery was
// only the case window closing (the backfill derives no other recovery) put
// NOTHING into the recovery stats — the scorecard reads "Not measured" — and the
// rollup says how many were left out (RCA v3 R2c). The other phases still count.
func TestRollupNeverCountsAnInferredRecovery(t *testing.T) {
	now := time.Date(2026, 6, 24, 12, 30, 0, 0, time.UTC)
	var incs []IncidentSummary
	for i := 1; i <= 4; i++ {
		facts := backfillFacts()
		facts.WindowStart = facts.WindowStart.Add(time.Duration(i) * time.Hour)
		facts.CreatedAt = facts.WindowStart.Add(90 * time.Second)
		facts.WindowEnd = facts.WindowStart.Add(time.Duration(i) * time.Minute)
		row := DeriveMetricRow("acme", "c"+strconv.Itoa(i), "ti-2", facts,
			map[string]string{"device": "wan-r2"}, "DIA", "closed", false, now)
		incs = append(incs, SummariesFromSnapshots([]MetricRow{row}, Filters{}, false)...)
	}
	// A ti-1 row persisted before policy 5 carries the old inferred recovery:
	// it is excluded the same way.
	old := backfillFacts()
	oldEnd := old.WindowStart.Add(3 * time.Minute)
	incs = append(incs, SummariesFromSnapshots([]MetricRow{{
		TenantID: "acme", CorrelationID: "old", CalcVersion: "ti-1", OccurredAt: old.WindowStart, State: "closed",
		Metrics: []TimeMetric{{Name: MetricTTRRecovery, Complete: true, StartedAt: &old.WindowStart, EndedAt: &oldEnd,
			DurationMs: 180000, StartEvent: EvImpactStarted, EndEvent: EvRecovered, EndSource: SrcInferred}},
	}}, Filters{}, false)...)
	ro := Rollup(incs)
	if st, ok := ro.Metrics[MetricTTRRecovery]; ok {
		t.Fatalf("an inferred recovery must never reach the recovery stats: %+v", st)
	}
	if ro.InferredRecoveryExcluded != 5 {
		t.Fatalf("inferred_recovery_excluded = %d, want 5 (4 closed windows + 1 old inferred row)", ro.InferredRecoveryExcluded)
	}
	if _, ok := ro.Metrics[MetricTTRService]; ok {
		t.Fatal("a closed window reached the telemetry MTTR")
	}
	if _, ok := ro.Metrics[MetricTTC]; !ok {
		t.Fatal("phases with a measured end must still count")
	}
	for _, d := range RollupByDomain(incs) {
		if d.RecoveryP90ms != 0 {
			t.Fatalf("the per-domain recovery p90 must not use an inferred recovery: %+v", d)
		}
	}
}
