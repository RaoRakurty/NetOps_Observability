// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package timeintel

import (
	"strings"
	"testing"
	"time"
)

var testPolicy = DefaultReconcilePolicy(24*time.Hour, 30*24*time.Hour)

func TestReconcileFinalAndExpiryEdges(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	if got := testPolicy.FinalBefore(now); !got.Equal(now.Add(-25 * time.Hour)) {
		t.Fatalf("final before %v", got)
	}
	// Expiry: at window_end + 30 d − 1 d and later; not a second before.
	edge := now.Add(-29 * 24 * time.Hour)
	if !testPolicy.LaterHorizonPassed(edge, now) {
		t.Error("exactly at the edge must count as passed")
	}
	if testPolicy.LaterHorizonPassed(edge.Add(time.Second), now) {
		t.Error("a second inside the horizon counted as passed")
	}
	if testPolicy.LaterHorizonPassed(now.Add(-26*time.Hour), now) {
		t.Error("a fresh final case counted as expired")
	}
}

func TestReconcileBackoffIsBoundedAndJittered(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		attempts int
		base     time.Duration
	}{{0, 15 * time.Minute}, {1, 15 * time.Minute}, {2, 30 * time.Minute}, {3, time.Hour}, {6, 8 * time.Hour}, {7, 12 * time.Hour}, {50, 12 * time.Hour}}
	for _, c := range cases {
		lo := testPolicy.NextAttempt(now, c.attempts, 0).Sub(now)
		mid := testPolicy.NextAttempt(now, c.attempts, 0.5).Sub(now)
		hi := testPolicy.NextAttempt(now, c.attempts, 0.9999999).Sub(now)
		if mid != c.base {
			t.Errorf("attempt %d: centre %v, want %v", c.attempts, mid, c.base)
		}
		if lo < time.Duration(float64(c.base)*0.8)-time.Second || hi > time.Duration(float64(c.base)*1.2)+time.Second || lo >= hi {
			t.Errorf("attempt %d: jitter range [%v, %v] for base %v", c.attempts, lo, hi, c.base)
		}
	}
	// Out-of-range draws are clamped, never a negative or runaway delay.
	if d := testPolicy.NextAttempt(now, 1, -5).Sub(now); d < 11*time.Minute {
		t.Errorf("negative draw gave %v", d)
	}
	if d := testPolicy.NextAttempt(now, 1, 7).Sub(now); d > 19*time.Minute {
		t.Errorf("draw above 1 gave %v", d)
	}
}

func TestReconcileRowTransitions(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	base := StoredRecovery{TenantID: "acme", CorrelationID: recA, ReconVersion: ReconVersion, CaseWritten: now.Add(-48 * time.Hour),
		CaseState: "closed", WindowEnd: now.Add(-47 * time.Hour), Outcome: OutcomePending}

	ans := CaseRecoveryAnswer{FirstObserved: now.Add(-48 * time.Hour), RecoveredAt: now.Add(-47 * time.Hour), ServiceVerified: true,
		ComponentState: "explicitly_confirmed", Incident: "recovered", Recovery: "explicitly_confirmed", RecoveryBasis: strings.Repeat("x", 1500)}
	r := WithReconciled(base, ans, 4, now)
	if err := validateStored(r); err != nil || r.Outcome != OutcomeReconciled || r.ReconciledAt.IsZero() || len(r.RecoveryBasis) != 1000 || r.SliceVersion != 4 {
		t.Fatalf("reconciled %+v %v", r, err)
	}
	if f := r.Facts(); f == nil || !f.ServiceVerified || !f.RecoveredAt.Equal(ans.RecoveredAt) {
		t.Fatalf("facts %+v", f)
	}

	x := WithExpired(r, ExpiredArchiveGone, now)
	if err := validateStored(x); err != nil || x.Outcome != OutcomeEvidenceExpired || x.ServiceVerified || !x.RecoveredAt.IsZero() || x.Facts() != nil {
		t.Fatalf("expired kept an answer: %+v %v", x, err)
	}

	p1 := WithRetry(r, testPolicy, "  clickhouse: timeout  "+strings.Repeat("y", 300), now, 0.5)
	if err := validateStored(p1); err != nil || p1.Outcome != OutcomePending || !p1.ReconciledAt.IsZero() || p1.Attempts != 1 ||
		!p1.NextAttemptAt.Equal(now.Add(15*time.Minute)) || len(p1.LastError) != 200 || p1.Facts() != nil || p1.ServiceVerified {
		t.Fatalf("retry %+v %v", p1, err)
	}
	p2 := WithRetry(p1, testPolicy, "again", now, 0.5)
	if p2.Attempts != 2 || !p2.NextAttemptAt.Equal(now.Add(30*time.Minute)) {
		t.Fatalf("second retry %+v", p2)
	}
	// A zero answer time stays zero, never 0001-01-01 written as a time.
	z := WithReconciled(base, CaseRecoveryAnswer{Incident: "no_longer_observed", Recovery: "inferred"}, 1, now)
	if !z.FirstObserved.IsZero() || !z.RecoveredAt.IsZero() || z.Facts() == nil || z.Facts().ServiceVerified {
		t.Fatalf("zero answer %+v", z)
	}
}
