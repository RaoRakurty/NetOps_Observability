// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package timeintel

import (
	"testing"
	"time"
)

func lcAt(base time.Time) Lifecycle {
	return Lifecycle{
		EvImpactStarted:        {At: base, Source: SrcObserved, Confidence: 1},
		EvFirstSignal:          {At: base, Source: SrcObserved, Confidence: 1},
		EvCorrelationCompleted: {At: base.Add(time.Minute), Source: SrcObserved, Confidence: 1},
	}
}

// TestEndSourceStamped: each complete metric says how both of its ends were
// obtained, so a rollup can tell an inferred start from an inferred end.
func TestEndSourceStamped(t *testing.T) {
	base := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	lc := lcAt(base)
	delete(lc, EvImpactStarted) // first signal stands in, flagged inferred
	lc[EvRecovered] = EventStamp{At: base.Add(9 * time.Minute), Source: SrcUserEntered, Confidence: 1}
	for _, m := range ComputeTimeMetrics(lc, "ti-1", base) {
		if m.Name != MetricTTRRecovery {
			continue
		}
		if !m.Complete || m.StartSource != SrcInferred || m.EndSource != SrcUserEntered || !m.IsInferred {
			t.Fatalf("ttr_recovery sources wrong: %+v", m)
		}
		return
	}
	t.Fatal("no ttr_recovery metric")
}

// TestRollupDurationsKeepsOnlyMeasuredEnds is the R2c rule: an inferred or
// synthetic END is never a duration; an inferred START is; a legacy row with no
// source drops only its recovery (always the inferred proxy); TTD never counts.
func TestRollupDurationsKeepsOnlyMeasuredEnds(t *testing.T) {
	recC := func(start, end TimestampSource, class ProvenanceClass) TimeMetric {
		return TimeMetric{Name: MetricTTRRecovery, Complete: true, DurationMs: 600000,
			StartEvent: EvImpactStarted, EndEvent: EvRecovered, StartSource: start, EndSource: end, EndClass: class}
	}
	rec := func(start, end TimestampSource) TimeMetric { return recC(start, end, "") }
	ttc := TimeMetric{Name: MetricTTC, Complete: true, DurationMs: 60000, EndEvent: EvCorrelationCompleted}
	ttd := TimeMetric{Name: MetricTTD, Complete: true, DurationMs: 1000, EndEvent: EvDetected, EndSource: SrcObserved}
	cases := []struct {
		name     string
		in       []TimeMetric
		wantRec  bool
		excluded bool
	}{
		{"inferred end is dropped", []TimeMetric{rec(SrcObserved, SrcInferred)}, false, true},
		{"synthetic end is dropped", []TimeMetric{rec(SrcObserved, SrcSynthetic)}, false, true},
		{"operator-confirmed end counts", []TimeMetric{recC(SrcObserved, SrcUserEntered, ProvOperatorConfirmed)}, true, false},
		{"inferred start with a measured end counts", []TimeMetric{recC(SrcInferred, SrcUserEntered, ProvOperatorConfirmed)}, true, false},
		{"itsm restoration field counts", []TimeMetric{recC(SrcObserved, SrcITSM, ProvOperatorConfirmed)}, true, false},
		{"verifiable import counts", []TimeMetric{recC(SrcObserved, SrcImported, ProvExternallyMeasured)}, true, false},
		// Governance policy 5: only a measured class feeds an MTTR.
		{"manual entry without an actor is not a measurement", []TimeMetric{recC(SrcObserved, SrcUserEntered, ProvUnknown)}, false, false},
		{"unverifiable import is not a measurement", []TimeMetric{recC(SrcObserved, SrcImported, ProvUnknown)}, false, false},
		{"administrative end is not a recovery", []TimeMetric{recC(SrcObserved, SrcITSM, ProvAdministrative)}, false, false},
		{"a telemetry-class end is the service figure, not ttr_recovery", []TimeMetric{recC(SrcObserved, SrcObserved, ProvTelemetryVerified)}, false, false},
		{"no class fails closed", []TimeMetric{rec(SrcObserved, SrcITSM)}, false, false},
		{"legacy row: recovery without a source is dropped", []TimeMetric{rec("", "")}, false, true},
		{"legacy row: recovery with no end event recorded is dropped", []TimeMetric{{Name: MetricTTRRecovery, Complete: true, DurationMs: 1}}, false, true},
		{"incomplete recovery is neither counted nor excluded", []TimeMetric{{Name: MetricTTRRecovery, EndEvent: EvRecovered}}, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			durs, excluded := RollupDurations(append(c.in, ttc, ttd), "open")
			if _, ok := durs[MetricTTRRecovery]; ok != c.wantRec {
				t.Fatalf("recovery counted = %v, want %v", ok, c.wantRec)
			}
			if excluded != c.excluded {
				t.Fatalf("excluded = %v, want %v", excluded, c.excluded)
			}
			if durs[MetricTTC] != 60000 {
				t.Fatal("a legacy metric with a non-recovery end must still count")
			}
			if _, ok := durs[MetricTTD]; ok {
				t.Fatal("TTD never enters a rollup")
			}
		})
	}
}

// TestRollupDurationsClosedCaseWithoutRecoveryIsExcluded: governance policy 5
// — a closed case counts in the exclusions unless a measured recovery or a
// telemetry restoration is in its durations; open and merged cases never are.
func TestRollupDurationsClosedCaseWithoutRecoveryIsExcluded(t *testing.T) {
	svc := TimeMetric{Name: MetricTTRService, Complete: true, DurationMs: 5, EndEvent: EvServiceRestored, EndSource: SrcObserved, EndClass: ProvTelemetryVerified}
	opRec := TimeMetric{Name: MetricTTRRecovery, Complete: true, DurationMs: 5, EndEvent: EvRecovered, EndSource: SrcUserEntered, EndClass: ProvOperatorConfirmed}
	comp := TimeMetric{Name: MetricTTRComponent, Complete: true, DurationMs: 5, EndEvent: EvComponentRecovered, EndSource: SrcObserved, EndClass: ProvTelemetryVerified}
	anonRec := opRec
	anonRec.EndClass = ProvUnknown
	inferredSvc := svc
	inferredSvc.EndClass = ProvInferred
	cases := []struct {
		name  string
		state string
		in    []TimeMetric
		want  bool
	}{
		{"closed, nothing measured", "closed", nil, true},
		{"CLOSED, case-insensitive", " CLOSED ", nil, true},
		{"closed, component only", "closed", []TimeMetric{comp}, true},
		{"closed, service restored", "closed", []TimeMetric{svc}, false},
		{"closed, operator recovery", "closed", []TimeMetric{opRec}, false},
		{"closed, recovery entered by nobody", "closed", []TimeMetric{anonRec}, true},
		{"closed, service end not telemetry-verified", "closed", []TimeMetric{inferredSvc}, true},
		{"open, nothing measured", "open", nil, false},
		{"merged, nothing measured", "merged", nil, false},
	}
	for _, c := range cases {
		if _, got := RollupDurations(c.in, c.state); got != c.want {
			t.Errorf("%s: excluded = %v, want %v", c.name, got, c.want)
		}
	}
	if durs, _ := RollupDurations([]TimeMetric{svc, comp}, "closed"); durs[MetricTTRService] != 5 || durs[MetricTTRComponent] != 5 {
		t.Fatalf("measured telemetry durations must count: %v", durs)
	}
}

// TestNoMeasuredRecoveryOmitsMetric: the recovery stat exists only when at
// least one incident has a measured recovery, and counts only those.
func TestNoMeasuredRecoveryOmitsMetric(t *testing.T) {
	measured := IncidentSummary{CorrelationID: "a", Durations: map[MetricName]int64{MetricTTRRecovery: 120000}}
	quiet := IncidentSummary{CorrelationID: "b", Durations: map[MetricName]int64{}, InferredRecoveryExcluded: true}
	r := Rollup([]IncidentSummary{quiet})
	if _, ok := r.Metrics[MetricTTRRecovery]; ok || r.InferredRecoveryExcluded != 1 {
		t.Fatalf("only-quiet window: %+v", r)
	}
	r = Rollup([]IncidentSummary{measured, quiet})
	if st := r.Metrics[MetricTTRRecovery]; st.Count != 1 || st.P50ms != 120000 || r.InferredRecoveryExcluded != 1 {
		t.Fatalf("mixed window: %+v excluded=%d", st, r.InferredRecoveryExcluded)
	}
}

// TestMTTRFamiliesNeverMix: governance policy 5 — the telemetry, operator and
// external MTTRs are separate figures, an unverifiable recovery feeds none and
// is counted, and Metrics["ttr_recovery"] is the operator family alone.
func TestMTTRFamiliesNeverMix(t *testing.T) {
	m := func(name MetricName, ms int64, class ProvenanceClass) TimeMetric {
		end := EvRecovered
		if name == MetricTTRService {
			end = EvServiceRestored
		}
		return TimeMetric{Name: name, Complete: true, DurationMs: ms, EndEvent: end, EndSource: SrcITSM, EndClass: class}
	}
	rows := [][]TimeMetric{
		{m(MetricTTRService, 60_000, ProvTelemetryVerified)},
		{m(MetricTTRService, 120_000, ProvTelemetryVerified), m(MetricTTRRecovery, 900_000, ProvOperatorConfirmed)},
		{m(MetricTTRRecovery, 1_800_000, ProvOperatorConfirmed)},
		{m(MetricTTRRecovery, 7_200_000, ProvExternallyMeasured)},
		{m(MetricTTRRecovery, 99_000_000, ProvUnknown)},
	}
	var ins []IncidentSummary
	for _, r := range rows {
		durs, _ := RollupDurations(r, "closed")
		fam, unverified := RecoveryFamilyOf(r)
		ins = append(ins, IncidentSummary{Durations: durs, RecoveryFamily: fam, RecoveryUnverified: unverified})
	}
	ro := Rollup(ins)
	if s := ro.RecoveryByFamily[FamilyTelemetry]; s.Count != 2 || s.P50ms != 60_000 {
		t.Errorf("telemetry family %+v", s)
	}
	if s := ro.RecoveryByFamily[FamilyOperator]; s.Count != 2 || s.P90ms != 1_800_000 {
		t.Errorf("operator family %+v", s)
	}
	if s := ro.RecoveryByFamily[FamilyExternal]; s.Count != 1 || s.P50ms != 7_200_000 {
		t.Errorf("external family %+v", s)
	}
	if s := ro.Metrics[MetricTTRRecovery]; s.Count != 2 || s.P95ms != 1_800_000 {
		t.Errorf("ttr_recovery must be the operator family alone: %+v", s)
	}
	if ro.RecoveryUnverifiedExcluded != 1 {
		t.Errorf("unverified excluded %d, want 1", ro.RecoveryUnverifiedExcluded)
	}
	for fam, s := range ro.RecoveryByFamily {
		if s.P95ms >= 99_000_000 {
			t.Errorf("the unverifiable recovery reached the %s family", fam)
		}
	}
	if fam, unv := RecoveryFamilyOf(nil); fam != "" || unv {
		t.Error("no recovery: no family, nothing unverified")
	}
}
