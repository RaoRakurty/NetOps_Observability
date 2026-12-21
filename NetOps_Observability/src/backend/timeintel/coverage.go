// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package timeintel

// coverage.go — recovery coverage (governance policy 5, P5-3 PR 3). A fleet
// service-restoration time means little without how many cases it was
// measured on and why the others were not. Every case in a rollup gets exactly
// one reason: either it was measured, or the one thing that kept it out.
// measured + Σ excluded == eligible, always.

import "time"

// RecoveryReason says why a case's service restoration was, or was not,
// measured.
type RecoveryReason string

const (
	// RecoveryMeasured: a telemetry-verified service restoration (ttr_service).
	RecoveryMeasured RecoveryReason = "measured"

	// The case is not finished.
	RecoveryOpen   RecoveryReason = "open"   // still open
	RecoveryMerged RecoveryReason = "merged" // merged or superseded: it recovers in the case it joined

	// The case is finished, but not reconciled yet.
	RecoveryNotFinal      RecoveryReason = "not_final"      // within the recovery search horizon
	RecoveryNotReconciled RecoveryReason = "not_reconciled" // final, still queued (or never read)

	// The case could not be reconciled.
	RecoveryEvidenceExpired RecoveryReason = "evidence_expired" // its evidence expired before it was read

	// Reconciled, and the evidence says no measured restoration.
	RecoveryNoOnset            RecoveryReason = "no_onset"             // no qualifying anomaly to measure from
	RecoveryInvalidOrder       RecoveryReason = "invalid_order"        // the recovery precedes the onset: a damaged row
	RecoveryFailedValidation   RecoveryReason = "failed_validation"    // a recovery was seen, then failed validation
	RecoveryNotVerified        RecoveryReason = "not_verified"         // recovered, but no end-to-end check saw the service come back
	RecoveryComponentOnly      RecoveryReason = "component_only"       // the failed components recovered; the service was not checked
	RecoveryPartial            RecoveryReason = "partial"              // some scopes recovered, not all
	RecoveryNoRecoveryEvidence RecoveryReason = "no_recovery_evidence" // the symptoms stopped being seen; nothing recovered
)

// AllRecoveryReasons is every reason in display order (measured first).
var AllRecoveryReasons = []RecoveryReason{
	RecoveryMeasured, RecoveryOpen, RecoveryMerged, RecoveryNotFinal, RecoveryNotReconciled,
	RecoveryEvidenceExpired, RecoveryNoOnset, RecoveryInvalidOrder, RecoveryFailedValidation,
	RecoveryNotVerified, RecoveryComponentOnly, RecoveryPartial, RecoveryNoRecoveryEvidence,
}

// ValidRecoveryReason reports whether r is a known reason.
func ValidRecoveryReason(r RecoveryReason) bool {
	for _, x := range AllRecoveryReasons {
		if x == r {
			return true
		}
	}
	return false
}

const (
	stateFailedValidation = "failed_validation"
	statePartial          = "partial"
	stateConfirmed        = "explicitly_confirmed"
)

// ClassifyRecovery gives a case its one reason. state is the engine state;
// rec the stored recovery for this persist (nil when none, or stale); final
// whether the case's window is past the recovery search horizon; metrics the
// case's derived metrics. The first rule that applies wins.
func ClassifyRecovery(state string, rec *StoredRecovery, final bool, metrics []TimeMetric) RecoveryReason {
	switch {
	case engineMerged(state):
		return RecoveryMerged
	case !engineClosed(state):
		return RecoveryOpen
	case serviceMeasured(metrics):
		return RecoveryMeasured
	}
	if rec == nil || rec.Outcome == OutcomePending {
		if final {
			return RecoveryNotReconciled
		}
		return RecoveryNotFinal
	}
	switch rec.Outcome {
	case OutcomeEvidenceExpired:
		return RecoveryEvidenceExpired
	case OutcomeMerged:
		return RecoveryMerged
	case OutcomeReconciled:
	default:
		return RecoveryNotReconciled
	}
	return reconciledReason(rec)
}

// reconciledReason explains a reconciled case that produced no service time.
func reconciledReason(rec *StoredRecovery) RecoveryReason {
	recovered := !rec.RecoveredAt.IsZero()
	switch {
	case rec.FirstObserved.IsZero():
		return RecoveryNoOnset
	case recovered && rec.RecoveredAt.Before(rec.FirstObserved):
		return RecoveryInvalidOrder
	case rec.ServiceState == stateFailedValidation || rec.ComponentState == stateFailedValidation:
		return RecoveryFailedValidation
	case rec.ComponentState == statePartial || rec.ServiceState == statePartial:
		return RecoveryPartial
	case recovered && !rec.ServiceVerified:
		if rec.ComponentState == stateConfirmed {
			return RecoveryComponentOnly
		}
		return RecoveryNotVerified
	case !recovered && rec.ComponentState == stateConfirmed && !rec.ComponentRecoveredAt.IsZero():
		return RecoveryComponentOnly
	}
	// Verified and ordered, yet no ttr_service: the derivation refused the
	// boundary (an onset-less window, a merged persist). Nothing recovered that
	// it could measure.
	return RecoveryNoRecoveryEvidence
}

func serviceMeasured(metrics []TimeMetric) bool {
	for _, m := range metrics {
		if m.Name == MetricTTRService && m.Complete && m.EndClass == ProvTelemetryVerified {
			return true
		}
	}
	return false
}

// ReasonForSnapshot is the reason a snapshot row carries. A row written before
// coverage existed has none: a measured service time still says measured, and
// anything else is not reconciled (fail-closed: never a claim of measurement).
func ReasonForSnapshot(row MetricRow) RecoveryReason {
	if r := RecoveryReason(row.RecoveryReason); ValidRecoveryReason(r) {
		if r == RecoveryMeasured && !serviceMeasured(row.Metrics) {
			return RecoveryNotReconciled
		}
		return r
	}
	switch {
	case engineMerged(row.State):
		return RecoveryMerged
	case !engineClosed(row.State):
		return RecoveryOpen
	case serviceMeasured(row.Metrics):
		return RecoveryMeasured
	}
	return RecoveryNotReconciled
}

// RecoveryCoverage counts, for a set of cases, how many had a service
// restoration measured and why the rest did not.
type RecoveryCoverage struct {
	Eligible int `json:"eligible"`
	Measured int `json:"measured"`
	// ComponentMeasured counts cases with a component recovery time
	// (ttr_component), reported beside the service figure, never in it.
	ComponentMeasured int                    `json:"component_measured"`
	Excluded          map[RecoveryReason]int `json:"excluded"`
}

// Add counts one case.
func (c *RecoveryCoverage) Add(reason RecoveryReason, componentMeasured bool) {
	if c.Excluded == nil {
		c.Excluded = map[RecoveryReason]int{}
	}
	if !ValidRecoveryReason(reason) {
		reason = RecoveryNotReconciled
	}
	c.Eligible++
	if reason == RecoveryMeasured {
		c.Measured++
	} else {
		c.Excluded[reason]++
	}
	if componentMeasured {
		c.ComponentMeasured++
	}
}

// CoverageOf counts a set of incident summaries.
func CoverageOf(incidents []IncidentSummary) RecoveryCoverage {
	c := RecoveryCoverage{Excluded: map[RecoveryReason]int{}}
	for _, in := range incidents {
		c.Add(in.RecoveryReason, in.ComponentMeasured)
	}
	return c
}

// IsFinal reports whether a case whose window ended at windowEnd is past the
// recovery search horizon at now (the reconcile phase's own cutoff).
func (p ReconcilePolicy) IsFinal(windowEnd, now time.Time) bool {
	return !windowEnd.IsZero() && windowEnd.Before(p.FinalBefore(now))
}

func componentMeasured(metrics []TimeMetric) bool {
	for _, m := range metrics {
		if m.Name == MetricTTRComponent && m.Complete {
			return true
		}
	}
	return false
}

// ComponentMeasured reports whether metrics carry a complete component
// recovery time (exported for the live-scan path).
func ComponentMeasured(metrics []TimeMetric) bool { return componentMeasured(metrics) }
