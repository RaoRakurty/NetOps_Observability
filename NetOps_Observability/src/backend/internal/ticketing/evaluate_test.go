// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ticketing

import (
	"strings"
	"testing"
	"time"
)

// Evaluate answers what DecideSweepAction does, and says which condition decided.
func TestEvaluateIsTheActualDecision(t *testing.T) {
	now := time.Date(2026, 7, 12, 18, 0, 0, 0, time.UTC)
	base := CorrFacts{Verdict: "suspected", PeakSeverity: "crit", HasAffectedEntity: true, ObjectState: "open", WindowStart: now.Add(-time.Hour), WindowEnd: now}
	pol := DefaultIncidentPolicy("t")
	for _, c := range []struct {
		name           string
		change         func(*CorrFacts)
		create, ifOpen bool
		reason, ifWhy  string
	}{
		{"open and critical", func(*CorrFacts) {}, true, true, "opening", "opening"},
		{"open, high only", func(f *CorrFacts) { f.PeakSeverity = "high" }, false, false, "below critical", "below critical"},
		{"open, contradicting itself", func(f *CorrFacts) { f.ConsistencyIssues = []string{"x"} }, false, false, "consistency check", "consistency check"},
		{"closed and critical", func(f *CorrFacts) { f.ObjectState = "closed" }, false, true, "the case is closed", "opening"},
		// The lab case: critical, closed, and closed before its last observation. Severity
		// did not hold it, and the contradiction is about the closing only.
		{"closed too early", func(f *CorrFacts) {
			f.ObjectState, f.ConsistencyIssues = "closed", []string{ClosingIssue + ": x"}
		}, false, true, "the case is closed", "opening"},
		{"closed, with counts that disagree", func(f *CorrFacts) {
			f.ObjectState, f.ConsistencyIssues = "closed", []string{ClosingIssue + ": x", "accounting_reconciliation_failed: y"}
		}, false, false, "the case is closed", "accounting"},
		{"closed, high only", func(f *CorrFacts) { f.ObjectState, f.PeakSeverity = "closed", "high" }, false, false, "the case is closed", "below critical"},
	} {
		f := base
		c.change(&f)
		e := Evaluate(f, pol, nil, now)
		if e.Create != c.create || e.IfOpen != c.ifOpen || !strings.Contains(e.Reason, c.reason) || !strings.Contains(e.IfOpenReason, c.ifWhy) {
			t.Errorf("%s: %+v", c.name, e)
		}
		if act := DecideSweepAction(f, pol, nil, now, func() Payload { return Payload{} }); (act.Kind == "create") != e.Create {
			t.Errorf("%s: the job does %q, the evaluation says %v", c.name, act.Kind, e.Create)
		}
	}
}
