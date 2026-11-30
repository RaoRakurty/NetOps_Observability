// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ai

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The obvious phrasings route on the add-on-off regex router to the arms the
// model planner selects (change_assist_route.go, tracker 337 residue).
func TestClassifyChangeAssistance(t *testing.T) {
	for q, want := range map[string]string{
		// change review
		"review this change":                                 intentChangeReview,
		"check this change plan":                             intentChangeReview,
		"Review my MOP for the core reload":                  intentChangeReview,
		"is CHG0012345 ready to go?":                         intentChangeReview,
		"does CHG0045678 have a backout plan?":               intentChangeReview,
		"sanity check the proposed change":                   intentChangeReview,
		"will this change on edge-1 conflict with anything?": intentChangeReview,
		// upgrade procedure
		"upgrade procedure for juniper":         intentUpgradeProcedure,
		"upgrade procedure for a Catalyst 9300": intentUpgradeProcedure,
		"how do I upgrade NX-OS on a Nexus":     intentUpgradeProcedure,
		"steps to upgrade arista eos":           intentUpgradeProcedure,
		// upgrade readiness
		"is edge-1 ready to upgrade to 17.12.4": intentUpgradeReadiness,
		"is it safe to upgrade spine1 tonight":  intentUpgradeReadiness,
		"pre-upgrade check on cedge-80":         intentUpgradeReadiness,
		"can edge-2 take the 17.9.4a upgrade":   intentUpgradeReadiness,
		// baselines
		"take a baseline of edge-1":                              "baseline_take",
		"compare baselines on edge-1":                            "baseline_compare",
		"capture a pre-upgrade snapshot of edge-1":               "baseline_take", // a baseline, not a readiness check
		"save the current state of pe-2 before we upgrade it":    "baseline_take",
		"post-change check on spine1":                            "baseline_compare",
		"did everything come back on cedge-80 after the change?": "baseline_compare",
	} {
		if got := Classify(q, nil).Intent; got != want {
			t.Errorf("Classify(%q) = %q, want %q", q, got, want)
		}
	}
	// Negative controls: no change-assistance rule may claim these.
	for _, q := range []string{
		"what changed on edge-1 in the last 24 hours",
		"show me the recent config changes",
		"which changes caused incidents",
		"who made the change on edge-1",
		"how do I upgrade Correlix",
		"why did my runbook stop running in Iris after an upgrade?",
		"our runbook needs a re-check after the upgrade",
		"how do I upgrade my licence to Enterprise",
		"upgrade the collector",
		"which devices need an upgrade",
		"why did BGP drop after the change on edge-1",
		"capture packets on edge-1 before the change",
		"what is the plan for the network",
		"what is the cpu baseline on edge-1",
	} {
		switch got := Classify(q, nil).Intent; got {
		case intentChangeReview, intentUpgradeProcedure, intentUpgradeReadiness, "baseline_take", "baseline_compare":
			t.Errorf("Classify(%q) = %q, want no change-assistance intent", q, got)
		}
	}
}

// A pasted plan is data: its own words ("take a baseline", "upgrade") never
// reroute the review, and only the lead of the question is read for routing.
func TestPastedPlanRoutesAsAReview(t *testing.T) {
	q := "review this change plan:\n" + completePlan + "\nTake a baseline of edge-1 first, then upgrade it."
	if got := Classify(q, nil).Intent; got != intentChangeReview {
		t.Fatalf("pasted plan routed to %q", got)
	}
	long := "Notes for the record " + strings.Repeat("x", changeAssistLead) + " review this change plan"
	if got := Classify(long, nil).Intent; got == intentChangeReview {
		t.Fatalf("a review cue past the lead must not route: %q", got)
	}
}

// With the add-on off (no model, ModelFirst false) the deterministic path
// answers each change-assistance ask through the planner's arm: no model call
// (failingLLM fails the test on one), the plan is not split as a compound
// question, and the answer says no action was executed.
func TestChangeAssistanceAnswersWithoutTheAddOn(t *testing.T) {
	calls := &reviewCalls{}
	o := reviewOrch(t, calls)
	var arms []string
	o.Routed = func(d RouteDecision) { arms = append(arms, d.Arm+":"+string(d.Mode)) }
	ans, err := o.Ask(context.Background(), tenantA(), "review this change plan:\n"+completePlan, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ans.Mode != ModeChangeReview || !strings.Contains(ans.Text, "Rollback: present") || !containsFold(ans.Disclaimers, NoActionNotice) {
		t.Fatalf("change review: mode %s arms %v\n%s\n%v", ans.Mode, arms, ans.Text, ans.Disclaimers)
	}
	if len(arms) != 1 || arms[0] != ArmClassic+":"+string(ModeChangeReview) {
		t.Fatalf("the review must be the only arm: %v", arms)
	}

	arms = nil
	ans, err = o.Ask(context.Background(), tenantA(), "upgrade procedure for a Catalyst 9300", nil)
	if err != nil {
		t.Fatal(err)
	}
	if ans.Mode != ModeUpgradeProcedure || len(ans.Citations) == 0 {
		t.Fatalf("upgrade procedure: mode %s arms %v cites %v\n%s", ans.Mode, arms, ans.Citations, ans.Text)
	}
}

// A caller without the RCA permission still gets the plan reviewed (the
// network is not read) — the same as the planner's arm, never an access
// refusal of the whole review.
func TestChangeAssistanceWithoutPermissionStillReviewsThePlan(t *testing.T) {
	calls := &reviewCalls{}
	o := reviewOrch(t, calls)
	ans, err := o.Ask(context.Background(), Principal{Tenant: "t-a", Perms: map[string]bool{}}, "check this change plan:\n"+completePlan, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ans.Mode != ModeChangeReview || len(calls.resolved) != 0 || calls.changes != 0 || calls.topo != 0 {
		t.Fatalf("mode %s, network read %+v\n%s", ans.Mode, calls, ans.Text)
	}
}

// Upgrade readiness runs the upgrade-readiness method, never another method
// that happens to share a word; with no method set loaded the question goes
// down the old unrecognised-question path (never "not available in this build").
func TestUpgradeReadinessWithoutTheAddOn(t *testing.T) {
	o := plannerOrch(nil)
	o.ModelFirst = false
	o.Skills = loadTestSkills(t)
	o.Tools = Tools(o.DS) // the production tools over the mock data: the method gathers
	var arm string
	o.Routed = func(d RouteDecision) {
		if arm == "" {
			arm = d.Arm
		}
	}
	// "readiness check before the software upgrade" scores the path-seam
	// method on keywords; the rule must still run upgrade readiness.
	ans, err := o.Ask(context.Background(), opsA(), "readiness check before the software upgrade on wan-edge-5", nil)
	if err != nil {
		t.Fatal(err)
	}
	if arm != ArmSkill || ans.Skill == nil || ans.Skill.Name != upgradeReadinessSkill {
		t.Fatalf("arm %q skill %+v, want the upgrade-readiness method\n%s", arm, ans.Skill, ans.Text)
	}

	o = plannerOrch(nil)
	o.ModelFirst = false // no skills loaded
	ans, err = o.Ask(context.Background(), opsA(), "is edge-1 ready to upgrade to 17.12.4", nil)
	if err != nil {
		t.Fatal(err)
	}
	if ans.Intent != "capability" || strings.Contains(ans.Text, "isn't available in this build") {
		t.Fatalf("no method: intent %q\n%s", ans.Intent, ans.Text)
	}
}

// routerChangeAssistFloorPath is the ratchet for the add-on-off router over the
// paraphrase corpus: the most phrasings of each change-assistance route the
// regex router may send elsewhere. Lower it when a change routes more; a
// change that raises any count fails. Measured 2026-11-30 at introduction:
// before these rules change_review 21 / upgrade_procedure 21 misrouted (to
// the upgrade-readiness method, the docs or the clarification).
var routerChangeAssistFloorPath = filepath.Join("testdata", "router_change_assist_floor.json")

// TestChangeAssistanceRouterRatchet routes every corpus phrasing of the five
// change-assistance routes on the deterministic router and counts the ones it
// sends elsewhere, and the ones that leave the operator with nothing
// (IsDeadEnd) on the add-on-off path — which must stay zero for a phrasing it
// does route.
func TestChangeAssistanceRouterRatchet(t *testing.T) {
	c := loadParaphrases(t)
	routes := []string{intentChangeReview, intentUpgradeProcedure, intentUpgradeReadiness, PlanRouteBaseline, PlanRouteCompare}
	raw, err := os.ReadFile(routerChangeAssistFloorPath)
	if err != nil {
		t.Fatalf("read the ratchet: %v", err)
	}
	var floor map[string]int
	if err := json.Unmarshal(raw, &floor); err != nil {
		t.Fatal(err)
	}
	sort.Strings(routes)
	sk := loadTestSkills(t)
	for _, route := range routes {
		if _, ok := floor[route]; !ok {
			t.Errorf("route %s has no ratchet entry", route)
		}
		miss := 0
		var examples []string
		for _, q := range c.Routes[route] {
			if deterministicRoute(q) == route {
				o := plannerOrch(nil)
				o.ModelFirst = false
				o.Skills = sk
				o.Tools = Tools(o.DS) // the production module tools, as the server wires them
				ans, err := o.Ask(context.Background(), deadEndPrincipal(), q, nil)
				if err != nil {
					t.Fatalf("%q: %v", q, err)
				}
				if IsDeadEnd(ans) {
					t.Errorf("route %s: %q is routed but dead-ends (mode %s)", route, q, ans.Mode)
				}
				continue
			}
			miss++
			if len(examples) < 3 {
				examples = append(examples, q)
			}
		}
		t.Logf("add-on-off router %-18s %2d/%2d routed", route, len(c.Routes[route])-miss, len(c.Routes[route]))
		if miss > floor[route] {
			t.Errorf("route %s: %d phrasings misrouted > ratchet %d (e.g. %q)", route, miss, floor[route], examples)
		} else if miss < floor[route] {
			t.Logf("route %s improved to %d misses (ratchet %d): lower %s", route, miss, floor[route], routerChangeAssistFloorPath)
		}
	}
}
