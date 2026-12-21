// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package timeintel

import (
	"math/rand/v2"
	"testing"
	"time"
)

func svcMetric(class ProvenanceClass, complete bool) TimeMetric {
	return TimeMetric{Name: MetricTTRService, Complete: complete, EndClass: class, DurationMs: 60_000}
}

func TestClassifyRecoveryEveryReason(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	rec := func(mut func(*StoredRecovery)) *StoredRecovery {
		r := &StoredRecovery{Outcome: OutcomeReconciled, FirstObserved: t0, ReconciledAt: t0.Add(48 * time.Hour)}
		mut(r)
		return r
	}
	measured := []TimeMetric{svcMetric(ProvTelemetryVerified, true)}
	cases := []struct {
		name    string
		state   string
		rec     *StoredRecovery
		final   bool
		metrics []TimeMetric
		want    RecoveryReason
	}{
		// Positive.
		{"verified restoration", "closed", rec(func(r *StoredRecovery) { r.RecoveredAt, r.ServiceVerified = t0.Add(time.Hour), true }), true, measured, RecoveryMeasured},
		// Not finished.
		{"open", "open", nil, true, nil, RecoveryOpen},
		{"active", "active", nil, true, measured, RecoveryOpen},
		{"merged wins over a measurement", "merged", nil, true, measured, RecoveryMerged},
		{"superseded", "superseded", nil, true, nil, RecoveryMerged},
		// Missing evidence.
		{"not final, nothing stored", "closed", nil, false, nil, RecoveryNotFinal},
		{"final, nothing stored", "closed", nil, true, nil, RecoveryNotReconciled},
		{"final, still pending", "closed", &StoredRecovery{Outcome: OutcomePending}, true, nil, RecoveryNotReconciled},
		{"pending, not final", "closed", &StoredRecovery{Outcome: OutcomePending}, false, nil, RecoveryNotFinal},
		{"expired", "closed", &StoredRecovery{Outcome: OutcomeEvidenceExpired, ExpiredReason: ExpiredArchiveGone}, true, nil, RecoveryEvidenceExpired},
		{"stored merged", "closed", &StoredRecovery{Outcome: OutcomeMerged}, true, nil, RecoveryMerged},
		{"unknown outcome fails closed", "closed", &StoredRecovery{Outcome: "bogus"}, true, nil, RecoveryNotReconciled},
		// Negative: reconciled, no service time.
		{"no onset", "closed", rec(func(r *StoredRecovery) { r.FirstObserved = time.Time{}; r.RecoveredAt = t0 }), true, nil, RecoveryNoOnset},
		{"silence", "closed", rec(func(*StoredRecovery) {}), true, nil, RecoveryNoRecoveryEvidence},
		{"link back, no service check", "closed", rec(func(r *StoredRecovery) { r.RecoveredAt = t0.Add(time.Hour) }), true, nil, RecoveryNotVerified},
		{"components confirmed, service unchecked", "closed", rec(func(r *StoredRecovery) {
			r.RecoveredAt, r.ComponentState = t0.Add(time.Hour), "explicitly_confirmed"
		}), true, nil, RecoveryComponentOnly},
		{"component time only", "closed", rec(func(r *StoredRecovery) {
			r.ComponentState, r.ComponentRecoveredAt = "explicitly_confirmed", t0.Add(time.Hour)
		}), true, nil, RecoveryComponentOnly},
		{"partial", "closed", rec(func(r *StoredRecovery) { r.ComponentState = "partial" }), true, nil, RecoveryPartial},
		// Contradictory.
		{"recovery before onset", "closed", rec(func(r *StoredRecovery) {
			r.RecoveredAt, r.ServiceVerified = t0.Add(-time.Minute), true
		}), true, nil, RecoveryInvalidOrder},
		{"recovered then failed validation", "closed", rec(func(r *StoredRecovery) {
			r.RecoveredAt, r.ServiceState = t0.Add(time.Hour), "failed_validation"
		}), true, nil, RecoveryFailedValidation},
		{"component failed validation", "closed", rec(func(r *StoredRecovery) { r.ComponentState = "failed_validation" }), true, nil, RecoveryFailedValidation},
		// A service metric that is not telemetry-verified is not a measurement.
		{"inferred service end", "closed", nil, true, []TimeMetric{svcMetric(ProvInferred, true)}, RecoveryNotReconciled},
		{"incomplete service metric", "closed", nil, true, []TimeMetric{svcMetric(ProvTelemetryVerified, false)}, RecoveryNotReconciled},
		{"verified stored, refused by derive", "closed", rec(func(r *StoredRecovery) {
			r.RecoveredAt, r.ServiceVerified = t0.Add(time.Hour), true
		}), true, nil, RecoveryNoRecoveryEvidence},
	}
	seen := map[RecoveryReason]bool{}
	for _, c := range cases {
		got := ClassifyRecovery(c.state, c.rec, c.final, c.metrics)
		if got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
		seen[got] = true
	}
	for _, r := range AllRecoveryReasons {
		if !seen[r] {
			t.Errorf("reason %s is never produced by any case", r)
		}
	}
}

func TestReasonForSnapshotFailsClosed(t *testing.T) {
	measured := []TimeMetric{svcMetric(ProvTelemetryVerified, true)}
	for _, c := range []struct {
		name string
		row  MetricRow
		want RecoveryReason
	}{
		{"stored reason kept", MetricRow{State: "closed", RecoveryReason: "evidence_expired"}, RecoveryEvidenceExpired},
		{"a measured claim without the metric", MetricRow{State: "closed", RecoveryReason: "measured"}, RecoveryNotReconciled},
		{"a measured claim with it", MetricRow{State: "closed", RecoveryReason: "measured", Metrics: measured}, RecoveryMeasured},
		{"legacy closed row", MetricRow{State: "closed"}, RecoveryNotReconciled},
		{"legacy measured row", MetricRow{State: "closed", Metrics: measured}, RecoveryMeasured},
		{"legacy open row", MetricRow{State: "open"}, RecoveryOpen},
		{"legacy merged row", MetricRow{State: "merged", Metrics: measured}, RecoveryMerged},
		{"garbage reason", MetricRow{State: "closed", RecoveryReason: "trust me"}, RecoveryNotReconciled},
	} {
		if got := ReasonForSnapshot(c.row); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// measured + Σ excluded == eligible, whatever the mix — and Rollup and the
// owner-domain breakdown agree with CoverageOf.
func TestRecoveryCoverageAlwaysAddsUp(t *testing.T) {
	rng := rand.New(rand.NewPCG(20261220, 3))
	reasons := append(append([]RecoveryReason{}, AllRecoveryReasons...), "", "nonsense")
	domains := []OwnerDomain{DomainISP, DomainLAN, DomainSDWAN, DomainUnknown}
	for trial := 0; trial < 200; trial++ {
		n := rng.IntN(60)
		var ins []IncidentSummary
		measured := 0
		for i := 0; i < n; i++ {
			r := reasons[rng.IntN(len(reasons))]
			in := IncidentSummary{RecoveryReason: r, ComponentMeasured: rng.IntN(2) == 0, OwnerDomain: domains[rng.IntN(len(domains))],
				Durations: map[MetricName]int64{}}
			if r == RecoveryMeasured {
				measured++
				in.Durations[MetricTTRService] = int64(rng.IntN(3_600_000) + 1)
			}
			ins = append(ins, in)
		}
		c := Rollup(ins).RecoveryCoverage
		sum := c.Measured
		for r, k := range c.Excluded {
			if !ValidRecoveryReason(r) || r == RecoveryMeasured {
				t.Fatalf("trial %d: excluded under %q", trial, r)
			}
			sum += k
		}
		if c.Eligible != n || sum != n || c.Measured != measured {
			t.Fatalf("trial %d: eligible %d measured %d sum %d, want %d/%d", trial, c.Eligible, c.Measured, sum, n, measured)
		}
		dsum, dmeas := 0, 0
		for _, d := range RollupByDomain(ins) {
			dsum += d.RecoveryCoverage.Eligible
			dmeas += d.RecoveryCoverage.Measured
			if d.RecoveryCoverage.Eligible != d.IncidentCount {
				t.Fatalf("trial %d: domain %s coverage %d of %d incidents", trial, d.Domain, d.RecoveryCoverage.Eligible, d.IncidentCount)
			}
			if (d.ServiceRecoveryP90ms > 0) != (d.RecoveryCoverage.Measured > 0) {
				t.Fatalf("trial %d: domain %s p90 %d with %d measured", trial, d.Domain, d.ServiceRecoveryP90ms, d.RecoveryCoverage.Measured)
			}
		}
		if dsum != n || dmeas != measured {
			t.Fatalf("trial %d: domains cover %d/%d, want %d/%d", trial, dsum, dmeas, n, measured)
		}
	}
}

func TestDomainServiceRecoveryP90IsTheServiceFigure(t *testing.T) {
	ins := []IncidentSummary{
		{OwnerDomain: DomainISP, RecoveryReason: RecoveryMeasured, Durations: map[MetricName]int64{MetricTTRService: 60_000, MetricTTRRecovery: 900_000}},
		{OwnerDomain: DomainISP, RecoveryReason: RecoveryMeasured, Durations: map[MetricName]int64{MetricTTRService: 120_000}},
		{OwnerDomain: DomainISP, RecoveryReason: RecoveryNotVerified, Durations: map[MetricName]int64{MetricTTRComponent: 30_000}, ComponentMeasured: true},
	}
	d := RollupByDomain(ins)[0]
	if d.ServiceRecoveryP90ms != 120_000 || d.RecoveryP90ms != 900_000 {
		t.Fatalf("service p90 %d, operator p90 %d: the two families must not mix", d.ServiceRecoveryP90ms, d.RecoveryP90ms)
	}
	if d.RecoveryCoverage.Measured != 2 || d.RecoveryCoverage.ComponentMeasured != 1 || d.RecoveryCoverage.Excluded[RecoveryNotVerified] != 1 {
		t.Fatalf("coverage %+v", d.RecoveryCoverage)
	}
}

func TestIsFinal(t *testing.T) {
	p := DefaultReconcilePolicy(24*time.Hour, 30*24*time.Hour)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	if p.IsFinal(time.Time{}, now) {
		t.Error("an unknown window end is never final")
	}
	if p.IsFinal(now.Add(-25*time.Hour), now) || !p.IsFinal(now.Add(-25*time.Hour-time.Second), now) {
		t.Error("final strictly before now − horizon − slack")
	}
}
