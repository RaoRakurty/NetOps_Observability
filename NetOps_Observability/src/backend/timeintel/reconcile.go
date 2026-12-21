// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package timeintel

// reconcile.go — the pure half of the recovery reconcile phase (governance
// policy 5, P5-3 PR 2): when a case is final, when its evidence has expired,
// how a failed read is retried, and how each answer becomes a stored row. The
// backfill worker (package main) does the reads and calls these; nothing here
// does IO, so every rule is unit-tested without ClickHouse.

import (
	"strings"
	"time"
)

// ReconcilePolicy bounds and times the phase. Every value has a reason in
// DefaultReconcilePolicy; tests build their own.
type ReconcilePolicy struct {
	// Horizon is how long after a case's window recoveries are still looked
	// for (rca.RecoverySearchHorizon); IngestSlack is late ingest on top.
	// A case is final, and reconciled once, only after both.
	Horizon, IngestSlack time.Duration
	// LaterTTL is how long the evidence read after the window survives
	// (netops.corr_signals' TTL); LaterMargin keeps clear of its edge, where
	// parts are dropping and an empty answer would be wrong.
	LaterTTL, LaterMargin time.Duration
	// Budget is the most cases one pass reconciles; Deadline the phase's wall
	// clock; Pace the pause between cases.
	Budget   int
	Deadline time.Duration
	Pace     time.Duration
	// MaxConsecutiveFailures stops the phase after that many read failures
	// in a row: the store is unwell, and the rest would only fail too.
	MaxConsecutiveFailures int
	// Retry backoff: BaseBackoff·2^(attempts−1), at most MaxBackoff, ±Jitter.
	BaseBackoff, MaxBackoff time.Duration
	Jitter                  float64
}

// DefaultReconcilePolicy is the production policy. horizon is
// rca.RecoverySearchHorizon and laterTTL chschema.CorrSignalsTTLDays (passed
// in: timeintel imports neither package).
func DefaultReconcilePolicy(horizon, laterTTL time.Duration) ReconcilePolicy {
	return ReconcilePolicy{
		Horizon: horizon, IngestSlack: time.Hour,
		LaterTTL: laterTTL, LaterMargin: 24 * time.Hour,
		// ~6 reads a case: 1000 cases is ~6k bounded reads a pass, on the
		// background workload profile. About 96k cases a day at a 15 min tick.
		Budget: 1000, Deadline: 5 * time.Minute, Pace: 100 * time.Millisecond,
		MaxConsecutiveFailures: 5,
		BaseBackoff:            15 * time.Minute, MaxBackoff: 12 * time.Hour, Jitter: 0.2,
	}
}

// FinalBefore is the window-end cutoff: a case whose window ended before it
// is final.
func (p ReconcilePolicy) FinalBefore(now time.Time) time.Time {
	return now.Add(-p.Horizon - p.IngestSlack)
}

// LaterHorizonPassed reports that the evidence after the case's window may
// already be dropping: a read now could answer "nothing recovered" when the
// recovery simply expired. Such a case is never reconciled.
func (p ReconcilePolicy) LaterHorizonPassed(windowEnd, now time.Time) bool {
	return !now.Before(windowEnd.Add(p.LaterTTL - p.LaterMargin))
}

// NextAttempt is when a failed case is tried again. attempts counts this
// failure (1 = first); r is a uniform draw in [0,1) for the jitter.
func (p ReconcilePolicy) NextAttempt(now time.Time, attempts int, r float64) time.Time {
	if attempts < 1 {
		attempts = 1
	}
	d := p.BaseBackoff
	for i := 1; i < attempts && d < p.MaxBackoff; i++ {
		d *= 2
	}
	if d > p.MaxBackoff {
		d = p.MaxBackoff
	}
	if r < 0 {
		r = 0
	} else if r >= 1 {
		r = 0.999999
	}
	d = time.Duration(float64(d) * (1 + p.Jitter*(2*r-1)))
	return now.Add(d)
}

// CaseRecoveryAnswer is rca.CaseRecoveryOf's result, copied by the caller
// (timeintel cannot import internal/rca).
type CaseRecoveryAnswer struct {
	FirstObserved, LastAnomalous, RecoveredAt, ComponentRecoveredAt time.Time
	ServiceVerified                                                 bool
	ComponentState, ServiceState, Incident, Recovery, RecoveryBasis string
}

// WithReconciled is rec carrying a reconciled answer.
func WithReconciled(rec StoredRecovery, a CaseRecoveryAnswer, sliceVersion int64, now time.Time) StoredRecovery {
	rec.Outcome, rec.ExpiredReason = OutcomeReconciled, ""
	rec.FirstObserved, rec.LastAnomalous = a.FirstObserved.UTC(), a.LastAnomalous.UTC()
	rec.RecoveredAt, rec.ComponentRecoveredAt = a.RecoveredAt.UTC(), a.ComponentRecoveredAt.UTC()
	rec.ServiceVerified = a.ServiceVerified
	rec.ComponentState, rec.ServiceState = a.ComponentState, a.ServiceState
	rec.IncidentState, rec.RecoveryState = a.Incident, a.Recovery
	rec.RecoveryBasis = truncate(a.RecoveryBasis, 1000)
	rec.LaterUnread, rec.SliceVersion = false, sliceVersion
	rec.LastError, rec.ReconciledAt = "", now.UTC()
	return rec
}

// WithExpired is rec recording that its evidence is gone.
func WithExpired(rec StoredRecovery, why ExpiredReason, now time.Time) StoredRecovery {
	rec = clearAnswer(rec)
	rec.Outcome, rec.ExpiredReason, rec.ReconciledAt = OutcomeEvidenceExpired, why, now.UTC()
	return rec
}

// WithRetry is rec still pending after a failed read: attempts counted, next
// attempt backed off, the error kept (bounded). Never a final answer.
func WithRetry(rec StoredRecovery, p ReconcilePolicy, cause string, now time.Time, r float64) StoredRecovery {
	rec = clearAnswer(rec)
	rec.Outcome, rec.ReconciledAt = OutcomePending, time.Time{}
	rec.Attempts++
	rec.NextAttemptAt = p.NextAttempt(now, rec.Attempts, r).UTC()
	rec.LastError = truncate(strings.TrimSpace(cause), 200)
	return rec
}

func clearAnswer(rec StoredRecovery) StoredRecovery {
	rec.ExpiredReason = ""
	rec.FirstObserved, rec.LastAnomalous, rec.RecoveredAt, rec.ComponentRecoveredAt = time.Time{}, time.Time{}, time.Time{}, time.Time{}
	rec.ServiceVerified = false
	rec.ComponentState, rec.ServiceState, rec.IncidentState, rec.RecoveryState, rec.RecoveryBasis = "", "", "", "", ""
	rec.LaterUnread = false
	return rec
}
