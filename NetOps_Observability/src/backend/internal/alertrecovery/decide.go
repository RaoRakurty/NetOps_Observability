// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package alertrecovery decides when an OPEN threshold alert may resolve.
//
// Governance policy 1 (owner, 2026-12-20): silence, telemetry gaps and missing
// data are not recovery. An alert resolves only after its recovery has been
// validated. An empty evaluation result cannot prove that: a threshold rule
// returns nothing both when the condition cleared and when the data stopped.
// This package holds the one decision every alert path shares (the alert
// engine, the vmalert receiver). The paths gather the evidence and apply the
// verdict.
//
// The package is pure: no I/O, no clock, no globals. The caller supplies the
// time, the evaluation result and the probe result.
package alertrecovery

import (
	"time"
)

// Action is what the caller does with an open alert this tick.
type Action string

const (
	// ActionKeep: the condition still matches; the alert stays firing.
	ActionKeep Action = "keep"
	// ActionHold: the condition no longer matches but recovery is not
	// validated; the alert stays open, marked unverified, and nothing is sent.
	ActionHold Action = "hold"
	// ActionResolve: recovery is validated; send the resolve.
	ActionResolve Action = "resolve"
	// ActionClose: the alert's rule or subject is no longer monitored. The
	// alert ends WITHOUT a recovery claim; a resolve must say so.
	ActionClose Action = "close"
)

// State is what an open alert shows.
type State string

const (
	StateFiring     State = "firing"
	StateUnverified State = "unverified" // no longer observed, recovery not verified
)

// Reason tokens. The first two match the ticket resolution gate
// (internal/ticketing/resolution_gate.go), so an alert and a ticket that
// were held for the same cause say it with the same word.
const (
	ReasonRecoveryValidated   = "recovery_validated"
	ReasonRecoveryNotVerified = "recovery_not_verified"
	ReasonStillFiring         = "still_firing"
	ReasonEvaluationFailed    = "evaluation_failed"
	ReasonProbeFailed         = "probe_failed"
	ReasonNotObserved         = "not_observed"
	ReasonConfirming          = "confirming_recovery"
	ReasonManual              = "manual_recovery_required"
	ReasonNotMonitored        = "no_longer_monitored"
)

// RequiredClearTicks is how many consecutive validated clear evaluations
// resolve an alert. Two, so one lucky sample during a flap, or a probe that
// raced the evaluation, does not close an incident.
const RequiredClearTicks = 2

// StaleAfter is how long an alert may be held before it is marked stale.
// Stale changes how often the caller probes and what the UI shows. It never
// resolves anything: the policy has no maximum hold.
const StaleAfter = 7 * 24 * time.Hour

// Evidence is one tick's view of one open alert.
type Evidence struct {
	// Mode is the rule's recovery mode from the catalogue (ModeManual when
	// the rule has no entry).
	Mode Mode
	// Firing: the rule's condition matched this alert's series this tick.
	Firing bool
	// EvalFailed: the rule did not evaluate this tick, so nothing is known.
	EvalFailed bool
	// Removed: the rule was deleted, or the alert's subject left inventory.
	Removed bool
	// Probed: a probe ran for this rule this tick. False when the tick's
	// probe budget was spent before this rule.
	Probed bool
	// ProbeFailed: the probe query did not answer.
	ProbeFailed bool
	// Observed: the probe returned a series matching this alert. In presence
	// mode that means the subject is still reported; in recovery mode, that it
	// is reported in its recovered state.
	Observed bool
	// ClearStreak is the number of consecutive validated clear ticks before
	// this one (the previous Verdict's ClearStreak).
	ClearStreak int
	// HeldSince is when the alert was first held; zero when it was firing.
	HeldSince time.Time
	// Now is the evaluation time.
	Now time.Time
}

// Verdict is the decision for one open alert.
type Verdict struct {
	Action Action
	State  State
	Reason string
	// ClearStreak is carried into the next tick's Evidence.
	ClearStreak int
	// HeldSince is set while the alert is held; zero otherwise.
	HeldSince time.Time
	// Stale: held longer than StaleAfter.
	Stale bool
}

// Decide is the one recovery decision. Precedence, top first:
//
//  1. Firing: the condition matches. Nothing to decide.
//  2. Removed: close without claiming recovery (a deleted rule does not
//     evaluate, so its evaluation state says nothing).
//  3. EvalFailed: an unknown state is never "clear".
//  4. ModeManual: only an operator resolves it.
//  5. No probe, or the probe failed: hold.
//  6. Not observed: hold. Absence is not recovery.
//  7. Observed: one more validated clear tick; resolve at RequiredClearTicks.
//
// An unknown Mode is treated as ModeManual (fail closed).
func Decide(ev Evidence) Verdict {
	if ev.Firing {
		return Verdict{Action: ActionKeep, State: StateFiring, Reason: ReasonStillFiring}
	}
	if ev.Removed {
		return Verdict{Action: ActionClose, State: StateUnverified, Reason: ReasonNotMonitored}
	}
	hold := func(reason string) Verdict {
		since := ev.HeldSince
		if since.IsZero() {
			since = ev.Now
		}
		return Verdict{
			Action: ActionHold, State: StateUnverified, Reason: reason,
			HeldSince: since, Stale: !ev.Now.Before(since.Add(StaleAfter)),
		}
	}
	if ev.EvalFailed {
		return hold(ReasonEvaluationFailed)
	}
	switch ev.Mode {
	case ModePresence, ModeRecovery:
	default:
		return hold(ReasonManual)
	}
	if !ev.Probed || ev.ProbeFailed {
		return hold(ReasonProbeFailed)
	}
	if !ev.Observed {
		return hold(ReasonNotObserved)
	}
	streak := ev.ClearStreak + 1
	if streak >= RequiredClearTicks {
		return Verdict{Action: ActionResolve, State: StateUnverified, Reason: ReasonRecoveryValidated, ClearStreak: streak}
	}
	v := hold(ReasonConfirming)
	v.ClearStreak = streak
	return v
}
