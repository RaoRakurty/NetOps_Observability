// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ai

import (
	"context"
	"strings"
	"testing"
)

func caseReportFixture() *CaseReport {
	return &CaseReport{Headline: "BGP session to 192.0.2.5 on wan-r2 dropped", Now: "wan-r2 reported it at 12 Jul 18:00 UTC.",
		Impact: "Not measured.", Team: "NOC", Check: "Read the state of the session", Outcomes: []string{"Up: Confirm the prefixes"}}
}

func TestRCAToolsRepeatTheReport(t *testing.T) {
	res := rcaFixture()
	res.Report = caseReportFixture()
	for tool, want := range map[string]string{
		"get_confidence_breakdown": "BGP session to 192.0.2.5 on wan-r2 dropped. wan-r2 reported it at 12 Jul 18:00 UTC. Impact: Not measured.",
		"get_owner":                "NOC: Read the state of the session. Up: Confirm the prefixes.",
		"get_blast_radius":         "Not measured.",
	} {
		if out := joinTexts(runRCATool(t, res, tool)); !strings.Contains(out, want) {
			t.Errorf("%s does not repeat the report: %s", tool, out)
		}
	}
}

// Without the report's words Iris puts nothing in their place.
func TestNoReportNoWords(t *testing.T) {
	var r *CaseReport
	if r.Lead() != "" || r.FirstCheck() != "" {
		t.Fatal("an unread report must be silent")
	}
	if out := joinTexts(runRCATool(t, rcaFixture(), "get_owner")); strings.Contains(out, "who checks first") {
		t.Fatalf("a first check without a report: %s", out)
	}
}

// reportDS is the mock store with the report's words read.
type reportDS struct{ *mockDS }

func (d reportDS) GetProblem(ctx context.Context, p Principal, id string) (*Problem, error) {
	pr, err := d.mockDS.GetProblem(ctx, p, id)
	if err != nil {
		return nil, err
	}
	c := *pr
	c.Report = caseReportFixture()
	return &c, nil
}

func TestExplanationOpensWithTheReport(t *testing.T) {
	ans, err := newOrch(reportDS{newMockDS()}).Ask(context.Background(), tenantA(), "explain this", map[string]string{"correlation_id": "pa"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ans.Problem.Summary, caseReportFixture().Lead()) || ans.Problem.Title != caseReportFixture().Headline {
		t.Fatalf("title %q summary %q", ans.Problem.Title, ans.Problem.Summary)
	}
	if len(ans.NextActions) == 0 || ans.NextActions[0] != caseReportFixture().FirstCheck() {
		t.Fatalf("first action %v", ans.NextActions)
	}
}
