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
