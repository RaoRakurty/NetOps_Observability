// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ai

// case_fault_test.go — RCA claims C4-4c: Iris lists, counts and status badges
// word each case by its Fault claim (Problem.FaultState), never its tier. A
// confirmed tier is at most a confirmed FAULT, and only when the claims or the
// row's recorded Fault say so.

import (
	"context"
	"strings"
	"testing"
)

func TestFaultStateFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name string
		pr   Problem
		want string
	}{
		// positive: readable claims decide
		{"claims confirmed fault", Problem{Verdict: "confirmed", Claims: confirmedFaultClaims()}, ClaimFaultConfirmed},
		{"claims beat a recorded fault", Problem{Verdict: "confirmed", Fault: ClaimFaultObserved, Claims: confirmedFaultClaims()}, ClaimFaultConfirmed},
		// list row: recorded fault under the tier's ceiling
		{"recorded confirmed, confirmed tier", Problem{Verdict: "confirmed", Fault: ClaimFaultConfirmed}, ClaimFaultConfirmed},
		{"recorded observed, confirmed tier", Problem{Verdict: "confirmed", Fault: ClaimFaultObserved}, ClaimFaultObserved},
		// contradictory: a confirmed fault under a lesser tier is capped
		{"recorded confirmed, suspected tier", Problem{Verdict: "suspected", Fault: ClaimFaultConfirmed}, ClaimFaultSuspected},
		// missing: the tier's floor — a tier alone never confirms a fault
		{"no fault, confirmed tier", Problem{Verdict: "confirmed"}, ClaimFaultSuspected},
		{"no fault, suspected tier", Problem{Verdict: "suspected"}, ClaimFaultSuspected},
		{"no fault, undetermined", Problem{Verdict: "undetermined"}, ClaimFaultObserved},
		{"junk fault, confirmed tier", Problem{Verdict: "confirmed", Fault: "proven"}, ClaimFaultSuspected},
		// unreadable claims fall through to the row
		{"contradictory claims dropped", Problem{Verdict: "confirmed", Fault: ClaimFaultObserved, Claims: CaseClaims{Version: CaseClaimsVersion, Fault: ClaimFaultObserved, HeadlineKey: ClaimHeadlineConfirmedFault}}, ClaimFaultObserved},
	} {
		if got := tc.pr.FaultState(); got != tc.want {
			t.Errorf("%s: FaultState = %q, want %q", tc.name, got, tc.want)
		}
	}
	for fault, want := range map[string]string{ClaimFaultConfirmed: "Confirmed fault", ClaimFaultSuspected: "Suspected", ClaimFaultObserved: "Not confirmed", "": "Not confirmed"} {
		if got := FaultLabel(fault); got != want {
			t.Errorf("FaultLabel(%q) = %q, want %q", fault, got, want)
		}
	}
}

func TestComputeCountsCountsFaultsBesideTiers(t *testing.T) {
	probs := []Problem{
		{Verdict: "confirmed", Fault: ClaimFaultConfirmed}, // confirmed fault
		{Verdict: "confirmed"},                             // tier only → suspected fault
		{Verdict: "suspected", Fault: ClaimFaultConfirmed}, // contradictory → suspected
		{Verdict: "undetermined"},                          // observed
	}
	c := ComputeCounts(probs, false)
	if c.ConfirmedCount != 2 || c.SuspectedCount != 1 || c.UndeterminedCount != 1 {
		t.Fatalf("tier counts moved: %+v", c)
	}
	if c.ConfirmedFaultCount != 1 || c.SuspectedFaultCount != 2 || c.ObservedFaultCount != 1 {
		t.Fatalf("fault counts = %d/%d/%d, want 1/2/1", c.ConfirmedFaultCount, c.SuspectedFaultCount, c.ObservedFaultCount)
	}
}

func TestMaturitySentenceSpeaksTheClaims(t *testing.T) {
	for _, tc := range []struct {
		name   string
		pr     Problem
		want   string
		banned string
	}{
		{"established cause", Problem{Verdict: "confirmed", Claims: establishedCauseClaims()}, "established its cause", ""},
		{"confirmed fault", Problem{Verdict: "confirmed", Claims: confirmedFaultClaims()}, "has not determined its cause", "established its cause"},
		{"confirmed tier only", Problem{Verdict: "confirmed"}, "it is not confirmed and no cause is determined", "Correlix confirmed"},
		{"candidate", Problem{Verdict: "candidate"}, "candidate fault domain", "confirmed this"},
		{"thin", Problem{Verdict: "undetermined", SignalCount: 1, NodeCount: 1}, "only one signal", "confirmed"},
	} {
		got := MaturitySentence(tc.pr)
		if !strings.Contains(got, tc.want) || (tc.banned != "" && strings.Contains(got, tc.banned)) {
			t.Errorf("%s: %q (want %q, never %q)", tc.name, got, tc.want, tc.banned)
		}
	}
}

// listStripDS serves list rows the way the server does: no claims (only the
// recorded Fault), while GetProblem returns the full case.
type listStripDS struct{ *mockDS }

func (d listStripDS) ListActiveProblems(ctx context.Context, p Principal, n int) ([]Problem, error) {
	rows, err := d.mockDS.ListActiveProblems(ctx, p, n)
	for i := range rows {
		rows[i].Claims = CaseClaims{}
	}
	return rows, err
}

// The top incident is re-read as a single case, so its claims decide the
// wording; a list row alone would read "Suspected" for an established cause.
func TestTopIncidentReadsTheCaseClaims(t *testing.T) {
	ds := newMockDS()
	o := newOrch(listStripDS{ds})
	ans, err := o.Ask(context.Background(), tenantA(), "explain the top incident", nil)
	if err != nil {
		t.Fatal(err)
	}
	if ans.Problem == nil || ans.Problem.ProblemID != "pa" {
		t.Fatalf("expected the top incident pa, got %+v", ans.Problem)
	}
	if ans.Status != "Confirmed fault" || ans.Problem.Headline != "Confirmed cause: a WAN circuit flap" {
		t.Fatalf("the top incident must be worded from its claims: status=%q headline=%q", ans.Status, ans.Problem.Headline)
	}
	if strings.Contains(strings.Join(ans.Problem.WhyFirst, " "), "confirmed incident") {
		t.Fatalf("why-first must not word the tier: %v", ans.Problem.WhyFirst)
	}
}

// A tier-only confirmed row in a list line reads "Suspected", never
// "Confirmed"; a recorded confirmed fault reads "Confirmed fault".
func TestListLinesWordTheFaultNotTheTier(t *testing.T) {
	ds := newMockDS()
	ds.problems["t-a"] = map[string]*Problem{
		"p1": {ID: "p1", Title: "Optic loss on edge-1", Verdict: "confirmed", Fault: ClaimFaultConfirmed, SignalCount: 4, NodeCount: 2, Confidence: 0.9},
		"p2": {ID: "p2", Title: "BGP flap on edge-2", Verdict: "confirmed", SignalCount: 3, NodeCount: 2, Confidence: 0.8},
	}
	reg := Tools(listStripDS{ds})
	for _, tool := range []string{"get_active_major_incidents", "get_actionable_incidents"} {
		res := mustRun(t, reg, tool, ToolArgs{})
		joined := ""
		for _, it := range res.Items {
			joined += it.Text + " | "
		}
		if !strings.Contains(joined, "Optic loss on edge-1 (Confirmed fault") || !strings.Contains(joined, "BGP flap on edge-2 (Suspected") {
			t.Errorf("%s must word each row by its fault: %q", tool, joined)
		}
		if strings.Contains(joined, "(confirmed") || strings.Contains(joined, "(Confirmed)") || strings.Contains(joined, "%") {
			t.Errorf("%s leaked the tier or a percentage: %q", tool, joined)
		}
	}
}
