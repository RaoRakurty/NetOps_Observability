// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package alertrecovery

import (
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func TestDecideTable(t *testing.T) {
	held := t0.Add(-time.Hour)
	cases := []struct {
		name   string
		ev     Evidence
		action Action
		state  State
		reason string
		streak int
	}{
		// Positive.
		{"presence observed twice resolves", Evidence{Mode: ModePresence, Probed: true, Observed: true, ClearStreak: 1, HeldSince: held, Now: t0},
			ActionResolve, StateUnverified, ReasonRecoveryValidated, 2},
		{"recovery observed twice resolves", Evidence{Mode: ModeRecovery, Probed: true, Observed: true, ClearStreak: 1, HeldSince: held, Now: t0},
			ActionResolve, StateUnverified, ReasonRecoveryValidated, 2},
		{"firing keeps", Evidence{Mode: ModePresence, Firing: true, Now: t0},
			ActionKeep, StateFiring, ReasonStillFiring, 0},
		// Negative.
		{"first clear tick only confirms", Evidence{Mode: ModePresence, Probed: true, Observed: true, Now: t0},
			ActionHold, StateUnverified, ReasonConfirming, 1},
		{"absent holds", Evidence{Mode: ModePresence, Probed: true, Observed: false, ClearStreak: 1, HeldSince: held, Now: t0},
			ActionHold, StateUnverified, ReasonNotObserved, 0},
		{"probe failed holds", Evidence{Mode: ModeRecovery, Probed: true, ProbeFailed: true, Observed: true, ClearStreak: 1, Now: t0},
			ActionHold, StateUnverified, ReasonProbeFailed, 0},
		{"probe skipped by budget holds", Evidence{Mode: ModeRecovery, Probed: false, Observed: true, ClearStreak: 1, Now: t0},
			ActionHold, StateUnverified, ReasonProbeFailed, 0},
		// Contradictory: the probe says recovered, the rule still matches.
		{"firing beats an observed recovery", Evidence{Mode: ModeRecovery, Firing: true, Probed: true, Observed: true, ClearStreak: 1, Now: t0},
			ActionKeep, StateFiring, ReasonStillFiring, 0},
		{"firing beats removal", Evidence{Mode: ModePresence, Firing: true, Removed: true, Now: t0},
			ActionKeep, StateFiring, ReasonStillFiring, 0},
		// Missing evidence.
		{"evaluation failed holds even with a recovery observed", Evidence{Mode: ModePresence, EvalFailed: true, Probed: true, Observed: true, ClearStreak: 1, Now: t0},
			ActionHold, StateUnverified, ReasonEvaluationFailed, 0},
		{"manual never resolves itself", Evidence{Mode: ModeManual, Probed: true, Observed: true, ClearStreak: 5, Now: t0},
			ActionHold, StateUnverified, ReasonManual, 0},
		{"unknown mode is manual", Evidence{Mode: "guess", Probed: true, Observed: true, ClearStreak: 5, Now: t0},
			ActionHold, StateUnverified, ReasonManual, 0},
		{"empty mode is manual", Evidence{Probed: true, Observed: true, ClearStreak: 5, Now: t0},
			ActionHold, StateUnverified, ReasonManual, 0},
		// Removal closes without a recovery claim, whatever else is known.
		{"removed closes", Evidence{Mode: ModeManual, Removed: true, EvalFailed: true, Now: t0},
			ActionClose, StateUnverified, ReasonNotMonitored, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := Decide(tc.ev)
			if v.Action != tc.action || v.State != tc.state || v.Reason != tc.reason || v.ClearStreak != tc.streak {
				t.Fatalf("got %+v, want action=%s state=%s reason=%s streak=%d", v, tc.action, tc.state, tc.reason, tc.streak)
			}
			if v.Action == ActionHold && v.HeldSince.IsZero() {
				t.Fatal("a hold must say since when")
			}
			if v.Action != ActionHold && !v.HeldSince.IsZero() {
				t.Fatalf("only a hold carries HeldSince: %+v", v)
			}
		})
	}
}

// A sequence of ticks, carried the way a caller carries them: a flap in the
// middle of a recovery restarts the confirmation, and a gap is not a clear.
func TestDecideSequence(t *testing.T) {
	type tick struct {
		firing, observed bool
		want             Action
	}
	seq := []tick{
		{firing: true, want: ActionKeep},
		{observed: false, want: ActionHold}, // vanished
		{observed: true, want: ActionHold},  // first clear: confirming
		{firing: true, want: ActionKeep},    // flap
		{observed: true, want: ActionHold},  // confirmation restarts
		{observed: false, want: ActionHold}, // gap resets the streak
		{observed: true, want: ActionHold},
		{observed: true, want: ActionResolve},
	}
	var prev Verdict
	now := t0
	var firstHeld time.Time
	for i, tk := range seq {
		v := Decide(Evidence{Mode: ModePresence, Firing: tk.firing, Probed: true, Observed: tk.observed,
			ClearStreak: prev.ClearStreak, HeldSince: prev.HeldSince, Now: now})
		if v.Action != tk.want {
			t.Fatalf("tick %d: got %+v, want %s", i, v, tk.want)
		}
		if i == 1 {
			firstHeld = v.HeldSince
		}
		if i == 2 && !v.HeldSince.Equal(firstHeld) {
			t.Fatalf("a continuing hold keeps its start: %v != %v", v.HeldSince, firstHeld)
		}
		prev = v
		now = now.Add(30 * time.Second)
	}
}

func TestDecideStale(t *testing.T) {
	held := t0.Add(-StaleAfter)
	v := Decide(Evidence{Mode: ModePresence, Probed: true, HeldSince: held, Now: t0})
	if v.Action != ActionHold || !v.Stale {
		t.Fatalf("held for StaleAfter is stale and still held: %+v", v)
	}
	v = Decide(Evidence{Mode: ModePresence, Probed: true, HeldSince: held.Add(time.Second), Now: t0})
	if v.Stale {
		t.Fatalf("one second short is not stale: %+v", v)
	}
	// No maximum hold resolves anything.
	v = Decide(Evidence{Mode: ModeManual, HeldSince: t0.Add(-365 * 24 * time.Hour), Now: t0})
	if v.Action != ActionHold || !v.Stale {
		t.Fatalf("a year-old manual hold is still held: %+v", v)
	}
}
