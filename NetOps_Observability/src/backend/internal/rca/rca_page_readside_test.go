// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_page_readside_test.go — significance PR 2 (2026-12-05). The RCA/Problem
// page stopped deriving two things on its own and now reads them from this
// report (frontend caseExtrasFromReport): the incident lifecycle
// (states.incident) and the evidence-gated next actions (next_actions). These
// tests pin the two report facts the page now depends on, on the lab shapes
// that exposed the page's own derivations:
//
//   - an open case is "recovering" only on a recovery about its OWN entities —
//     another device's clear in the time bounds leaves it "active";
//   - a below-floor template's first steps (OSPF EXSTART/MTU advice) never
//     reach next_actions on a case whose evidence is a configuration trap.

import (
	"regexp"
	"strings"
	"testing"
)

func TestPageReadsOpenCaseRecoveringOnlyFromOwnEntities(t *testing.T) {
	meta := testMeta("open", "suspected", "undetermined", nil)
	fault := testSig("link_state_change", "control_plane", "obs-1", "interface", "cedge-80:Gi1", "high", "2026-07-12 18:12:00", true, nil)
	clear := func(entity string) map[string]any {
		return testSig("link_state_change_clear", "control_plane", "obs-2", "interface", entity, "info", "2026-07-12 18:20:00", false,
			map[string]any{"clear_ts": "2026-07-12 18:20:00", "signal_id": "s-clear-" + entity})
	}

	other := buildTestReport(t, meta, []map[string]any{fault, clear("vedge-100:ge0/1")})
	if other.States.Incident != "active" {
		t.Fatalf("another device's clear made the open case %q, want active (recovery=%s)", other.States.Incident, other.States.Recovery)
	}

	own := buildTestReport(t, meta, []map[string]any{fault, clear("cedge-80:Gi1")})
	if own.States.Incident != "recovering" {
		t.Fatalf("the case's own clear left it %q, want recovering (recovery=%s)", own.States.Incident, own.States.Recovery)
	}
}

func TestPageNextActionsDropBelowFloorTemplateSteps(t *testing.T) {
	// The cEDGE-80 lab object: an OSPF template ranked first with none of its
	// required evidence seen, on a configuration trap, a CPU shift and a
	// controller-relayed admin event.
	ospf := map[string]any{
		"id": "sig.ent.access.ospf-adjacency-flap", "title": "OSPF adjacency flap",
		"confidence": 0.0, "coverage": 0.0, "confidence_label": "undetermined",
		"satisfied": []string{}, "missing": []string{"ospf_adjacency_change"}, "contradicted": false,
		"verdict": map[string]any{
			"verdict_tier": "undetermined", "owner": "netops",
			"first_steps": []string{
				"Identify the OSPF neighbor and the flap trigger (dead-timer expiry, MTU mismatch, area/auth change, interface bounce)",
				"Check the adjacency interface and the underlay link for the same window",
				"If the neighbor is stuck in EXSTART/EXCHANGE, verify ip mtu on both ends; stabilize the interface if it is flapping",
			},
		},
	}
	meta := testMeta("open", "undetermined", "undetermined", ospf)
	sigs := []map[string]any{
		testSig("controller_alarm", "management_plane", "ctl-vmanage-1", "device", "cedge-80", "info", "2026-07-12 18:12:00", true, nil),
		testSig("device_config_change", "control_plane", "cedge-80", "device", "cedge-80", "info", "2026-07-12 18:12:01", true, nil),
		testSig("device_resource_anomaly", "device_telemetry", "cedge-80", "device", "cedge-80", "warn", "2026-07-12 18:14:00", true, nil),
	}
	rep := buildTestReport(t, meta, sigs)
	t.Logf("title=%q actions=%+v", rep.Title, rep.Actions)

	template := regexp.MustCompile(`(?i)exstart|ospf|\bmtu\b|adjacency`)
	for _, a := range rep.Actions {
		if template.MatchString(a.Action) {
			t.Fatalf("a below-floor template step reached next_actions: %q (all: %+v)", a.Action, rep.Actions)
		}
	}
	for _, s := range rep.Document.DoNow {
		if template.MatchString(s) {
			t.Fatalf("a below-floor template step reached the document's What to do now: %q", s)
		}
	}
	if len(rep.Actions) == 0 {
		t.Fatal("the planner returned no action at all; the page would fall back to its generic check")
	}
	// The title names the observed kind, not the template or a routing word.
	if strings.Contains(strings.ToLower(rep.Title), "ospf") || strings.Contains(strings.ToLower(rep.Title), "routing") {
		t.Fatalf("title %q names the unobserved template or routing", rep.Title)
	}
}

// ---- tracker 533: the step gate needs a family the case has ------------------
//
// A first step whose wording names no evidence family used to pass the gate on
// any case (rcaStepFamilies → none → "applicable"). It now speaks for the
// leading template's own evidence, so it is shown only when that template has
// a satisfied REQUIRED clause.

// macFlapSteps — a MAC-move template's steps; their words name no family in
// rcaActionFamilies.
var macFlapSteps = []string{
	"Find the two ports the MAC address moves between",
	"Look for a loop or a dual-homed server bridging two VLANs",
}

func macFlapHyp(conf float64, satisfied, missing []string) map[string]any {
	return map[string]any{
		"id": "sig.ent.access.mac-flap", "title": "MAC flapping / move storm",
		"confidence": conf, "coverage": conf, "confidence_label": "suspected",
		"satisfied": satisfied, "missing": missing, "contradicted": false,
		"verdict": map[string]any{"verdict_tier": "suspected", "owner": "netops", "first_steps": macFlapSteps},
	}
}

func actionTexts(rep Report) []string {
	out := make([]string, 0, len(rep.Actions))
	for _, a := range rep.Actions {
		out = append(out, a.Action)
	}
	return out
}

func TestStepGateDropsFamilyLessStepsOfAnUnobservedLeader(t *testing.T) {
	// The leader saw none of its required evidence: its family-less steps
	// would otherwise reach next_actions on a case they say nothing about.
	meta := testMeta("open", "undetermined", "undetermined", macFlapHyp(0, []string{}, []string{"mac_flap"}))
	sigs := []map[string]any{
		testSig("device_config_change", "control_plane", "cedge-80", "device", "cedge-80", "info", "2026-07-12 18:12:01", true, nil),
	}
	rep := buildTestReport(t, meta, sigs)
	for _, step := range macFlapSteps {
		for _, a := range rep.Actions {
			if a.Action == step {
				t.Fatalf("a family-less step of an unobserved leader reached next_actions: %q (all: %v)", step, actionTexts(rep))
			}
		}
		for _, s := range rep.Document.DoNow {
			if s == step {
				t.Fatalf("a family-less step of an unobserved leader reached What to do now: %q", s)
			}
		}
	}
	if len(rep.Actions) == 0 {
		t.Fatal("the planner returned no action at all")
	}
}

func TestStepGateKeepsFamilyLessStepsOfAnObservedLeader(t *testing.T) {
	// The leader's required evidence was seen: its own steps are about this
	// case, even though their words name no family in the table.
	meta := testMeta("open", "suspected", "sig.ent.access.mac-flap", macFlapHyp(1, []string{"mac_flap"}, []string{}))
	sigs := []map[string]any{
		testSig("mac_flap", "control_plane", "sw-1", "device", "sw-1", "warn", "2026-07-12 18:12:01", true, nil),
	}
	got := actionTexts(buildTestReport(t, meta, sigs))
	// The brief's next check leads; the leader's own steps follow, in order.
	if len(got) < 3 || got[1] != macFlapSteps[0] || got[2] != macFlapSteps[1] {
		t.Fatalf("an observed leader's own steps were dropped: %v", got)
	}
}

func TestStepGateOptionalOnlyMatchIsNotAnAnchor(t *testing.T) {
	// k = 0 with one optional hit (coverage = the optional bonus, below the
	// 1/(|missing|+|satisfied|) bound): no required evidence was seen.
	meta := testMeta("open", "undetermined", "undetermined", macFlapHyp(0.1, []string{"device_alarm"}, []string{"mac_flap"}))
	sigs := []map[string]any{
		testSig("device_alarm", "control_plane", "sw-1", "device", "sw-1", "warn", "2026-07-12 18:12:01", true, nil),
	}
	rep := buildTestReport(t, meta, sigs)
	for _, a := range rep.Actions {
		if a.Action == macFlapSteps[0] || a.Action == macFlapSteps[1] {
			t.Fatalf("an optional-only match anchored a family-less step: %v", actionTexts(rep))
		}
	}
}

func TestStepGateFamilyStepNeedsItsFamilyEvenOnAnObservedLeader(t *testing.T) {
	// The family rule is unchanged: a step naming a family the case lacks is
	// dropped whatever the leader saw; one naming a family it has is kept.
	hyp := macFlapHyp(1, []string{"mac_flap"}, []string{})
	hyp["verdict"] = map[string]any{"verdict_tier": "suspected", "owner": "netops", "first_steps": []string{
		"Check the BGP session state on the upstream router",
		"Check the interface errors on both ports",
	}}
	meta := testMeta("open", "suspected", "sig.ent.access.mac-flap", hyp)
	sigs := []map[string]any{
		testSig("mac_flap", "control_plane", "sw-1", "device", "sw-1", "warn", "2026-07-12 18:12:01", true, nil),
	}
	got := actionTexts(buildTestReport(t, meta, sigs))
	for _, a := range got {
		if a == "Check the BGP session state on the upstream router" {
			t.Fatalf("a BGP step reached a case without BGP evidence: %v", got)
		}
	}
	if len(got) < 2 || got[1] != "Check the interface errors on both ports" {
		t.Fatalf("a step naming a family the case has (interface, via the control-plane lane) was dropped: %v", got)
	}
}

// ---- tracker 533: the observed-kind tie-break -----------------------------------

func TestObservedConditionTieBreakPrefersTheDevicesOwnObservation(t *testing.T) {
	ctl := testSig("controller_alarm", "management_plane", "ctl-vmanage-1", "device", "cedge-80", "info", "2026-07-12 18:12:00", true, nil)
	cfg := testSig("device_config_change", "control_plane", "cedge-80", "device", "cedge-80", "info", "2026-07-12 18:12:01", true, nil)
	cpu := testSig("device_resource_anomaly", "device_telemetry", "cedge-80", "device", "cedge-80", "warn", "2026-07-12 18:14:00", true, nil)
	var none rcaHypBlob
	// one each: the controller's relayed statement no longer names the case
	// (it did, alphabetically: "Controller alarm on cedge-80")
	for _, order := range [][]map[string]any{{ctl, cfg, cpu}, {cpu, cfg, ctl}, {cfg, ctl, cpu}} {
		if got := buildObservedCondition(none, rcaReportScope{}, order).Kind; got != "device_config_change" {
			t.Fatalf("tie pick = %q, want device_config_change (order-independent)", got)
		}
	}
	// a count still beats directness
	ctl2 := testSig("controller_alarm", "management_plane", "ctl-vmanage-1", "device", "cedge-80", "info", "2026-07-12 18:13:00", true, nil)
	if got := buildObservedCondition(none, rcaReportScope{}, []map[string]any{ctl, ctl2, cfg}).Kind; got != "controller_alarm" {
		t.Fatalf("count pick = %q, want controller_alarm", got)
	}
	// the headline's satisfied clauses still lead, with the same tie rule
	var hb rcaHypBlob
	hb.Ranking.Hypotheses = []rcaHypEntry{{Satisfied: []string{"controller_alarm|device_config_change"}}}
	if got := buildObservedCondition(hb, rcaReportScope{}, []map[string]any{ctl, cfg, cpu}).Kind; got != "device_config_change" {
		t.Fatalf("clause tie pick = %q, want device_config_change", got)
	}
}

func TestPageTitleOfTheConfigReadIsTheConfigChange(t *testing.T) {
	// The cEDGE-80 lab object end to end: the report's title (which the page
	// shows verbatim) names the configuration change.
	ospf := map[string]any{
		"id": "sig.ent.access.ospf-adjacency-flap", "title": "OSPF adjacency flap",
		"confidence": 0.0, "coverage": 0.0, "confidence_label": "undetermined",
		"satisfied": []string{}, "missing": []string{"ospf_adjacency_change"}, "contradicted": false,
		"verdict": map[string]any{"verdict_tier": "undetermined", "owner": "netops"},
	}
	rep := buildTestReport(t, testMeta("open", "undetermined", "undetermined", ospf), []map[string]any{
		testSig("controller_alarm", "management_plane", "ctl-vmanage-1", "device", "cedge-80", "info", "2026-07-12 18:12:00", true, nil),
		testSig("device_config_change", "control_plane", "cedge-80", "device", "cedge-80", "info", "2026-07-12 18:12:01", true, nil),
		testSig("device_resource_anomaly", "device_telemetry", "cedge-80", "device", "cedge-80", "warn", "2026-07-12 18:14:00", true, nil),
	})
	if !strings.HasPrefix(rep.Title, "Device config change") {
		t.Fatalf("title = %q, want it to name the configuration change", rep.Title)
	}
}

func TestStepAnchoredByLeader(t *testing.T) {
	cov := func(v float64) *float64 { return &v }
	cases := []struct {
		name string
		h    rcaHypEntry
		want bool
	}{
		{"fully satisfied", rcaHypEntry{Satisfied: []string{"mac_flap"}}, true},
		{"one of two required", rcaHypEntry{Satisfied: []string{"mac_flap"}, Missing: []string{"stp_topology_change"}, Coverage: cov(0.5)}, true},
		{"nothing satisfied", rcaHypEntry{Missing: []string{"mac_flap"}}, false},
		{"no clauses at all", rcaHypEntry{}, false},
		{"optional-only", rcaHypEntry{Satisfied: []string{"device_alarm"}, Missing: []string{"mac_flap"}, Coverage: cov(0.1)}, false},
	}
	for _, c := range cases {
		if got := rcaStepAnchoredByLeader(c.h); got != c.want {
			t.Errorf("%s: rcaStepAnchoredByLeader = %v, want %v", c.name, got, c.want)
		}
	}
}
