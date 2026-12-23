// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ai

import (
	"context"
	"strings"
	"testing"
)

// verdict_honesty_test.go — the narrative may not claim more than the engine
// proved (verify.go enforceVerdictHonesty + orchestrator.go
// problemClosingInstruction). The structured fields have always been honest;
// these tests pin the PROSE to the same standard.

func TestProblemClosingInstructionIsClaimConditional(t *testing.T) {
	// Only an established cause may be narrated as the cause (C4-4b-2).
	cause := problemClosingInstruction(establishedCauseClaims())
	if !strings.Contains(cause, "the established root cause") {
		t.Errorf("an established cause must be asked for: %q", cause)
	}
	// A confirmed FAULT: the fault may be stated, the cause may not.
	fault := problemClosingInstruction(confirmedFaultClaims())
	for _, want := range []string{"CONFIRMED THE FAULT", "has NOT determined its cause", "what evidence is still missing", "possibly because of X (unconfirmed)", "Do NOT name, assert or imply a root cause"} {
		if !strings.Contains(fault, want) {
			t.Errorf("confirmed-fault instruction is missing %q: %q", want, fault)
		}
	}
	if strings.Contains(fault, "the established root cause") {
		t.Errorf("a confirmed fault must NOT ask for a root cause: %q", fault)
	}
	// No claims, or claims that do not validate: nothing is established.
	unread := confirmedFaultClaims()
	unread.HeadlineKey = ClaimHeadlineConfirmedCause // contradictory → dropped
	for name, c := range map[string]CaseClaims{"none": {}, "contradictory": unread} {
		got := problemClosingInstruction(c)
		if strings.Contains(got, "the established root cause") || strings.Contains(got, "CONFIRMED THE FAULT") {
			t.Errorf("%s claims must establish nothing: %q", name, got)
		}
		for _, want := range []string{"has NOT established a cause", "SYMPTOM", "what evidence is still missing", "possibly because of X (unconfirmed)"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s claims closing instruction is missing %q: %q", name, want, got)
			}
		}
	}
}

func TestOverclaimsVocabularyIsClosedAndHedgeAware(t *testing.T) {
	overclaiming := []string{
		"The root cause is a BGP session reset on core-1.",
		"The root cause was the uplink optic.",
		"Root cause identified: the access uplink.",
		"The outage was caused by a firewall policy change.",
		"The cause is congestion on the DIA circuit.",
		"This is confirmed as a provider fault.",
		"Correlix confirms a link fault on leaf-2.",
		"This is definitely an MTU blackhole.",
		"The mechanism is certainly a control-plane reset.",
		"A tunnel flap is the proven trigger.",
	}
	for _, s := range overclaiming {
		if !overclaims(s) {
			t.Errorf("must be flagged as an overclaim: %q", s)
		}
	}
	honest := []string{
		"The root cause has not been identified.",
		"Possibly because of an uplink fault (unconfirmed).",
		"The symptom may be caused by congestion, but no path evidence was collected.",
		"Nothing is confirmed yet — probe evidence is missing.",
		"edge-1 logged a BGP adjacency change [log:os:1].",
		"Two devices lost their uplink within the same minute.",
		"It is unclear whether the tunnel or the underlay degraded first.",
		"This could be caused by an MTU mismatch; a path MTU probe would show it.",
		"The engine cannot confirm a cause from one signal on one device.",
		// The RCA report's own hedged wording must survive untouched.
		"Root cause has not been identified — possibly because of a WAN routing session flap (unconfirmed best hypothesis).",
	}
	for _, s := range honest {
		if overclaims(s) {
			t.Errorf("honest sentence wrongly flagged: %q", s)
		}
	}
}

func TestSplitSentencesRoundTrips(t *testing.T) {
	in := "One. Two! Three?  Four without a stop"
	parts := splitSentences(in)
	if strings.Join(parts, "") != in {
		t.Errorf("splitSentences must be lossless: %q → %q", in, strings.Join(parts, ""))
	}
	if len(parts) != 4 {
		t.Errorf("expected 4 sentences, got %d: %q", len(parts), parts)
	}
}

func TestEnforceVerdictHonestyEstablishedCausePassesThrough(t *testing.T) {
	text := "The root cause is a BGP session reset on core-1 [log:os:1]. Next: check the peering link."
	got, badges, disc := enforceVerdictHonesty(text, "confirmed", establishedCauseClaims(), "fallback", nil, nil)
	if got != text || len(badges) != 0 || len(disc) != 0 {
		t.Errorf("an established cause must pass through untouched: %q badges=%v disc=%v", got, badges, disc)
	}
}

// C4-4b, owner policy 2: a confirmed fault confirms the FAULT. The narrative
// may say the fault is confirmed; a sentence asserting its cause is removed,
// and the disclosure says the fault is confirmed but the cause is not.
func TestEnforceVerdictHonestyConfirmedFaultKeepsTheFaultDropsTheCause(t *testing.T) {
	text := "The fault on core-1 is confirmed by two independent sources [log:os:1]. " +
		"The root cause is a BGP session reset on core-1. Next: check the peering link."
	got, badges, disc := enforceVerdictHonesty(text, "confirmed", confirmedFaultClaims(), "fallback", nil, nil)
	if !strings.Contains(got, "is confirmed by two independent sources") {
		t.Errorf("the confirmed-fault sentence must survive: %q", got)
	}
	if strings.Contains(got, "root cause is") {
		t.Errorf("a cause sentence must not survive a confirmed fault: %q", got)
	}
	if len(badges) != 1 || len(disc) != 1 || !strings.Contains(disc[0], "confirmed the fault but has not determined its cause") {
		t.Errorf("the removal must be disclosed as fault-confirmed, cause not: badges=%v disc=%v", badges, disc)
	}
}

// Contradictory / missing: a confirmed TIER with unread claims (missing, other
// version, unknown state) or a confirmed root cause over an unconfirmed fault
// is the strictest level — even "confirmed" goes.
func TestEnforceVerdictHonestyConfirmedTierWithoutClaimsIsStrict(t *testing.T) {
	text := "The fault on core-1 is confirmed by two independent sources [log:os:1]. " +
		"The root cause is a BGP session reset on core-1. Next: check the peering link on core-1 now."
	causeOverSuspected := establishedCauseClaims()
	causeOverSuspected.Fault = ClaimFaultSuspected
	bad := confirmedFaultClaims()
	bad.Fault = "certain"
	for name, c := range map[string]CaseClaims{"missing": {}, "unknown state": bad, "cause over suspected fault": causeOverSuspected} {
		got, _, disc := enforceVerdictHonesty(text, "confirmed", c, "fallback", nil, nil)
		if strings.Contains(got, "confirmed by") || strings.Contains(got, "root cause is") {
			t.Errorf("%s: certainty survived: %q", name, got)
		}
		if len(disc) != 1 || !strings.Contains(disc[0], "has not identified a root cause") {
			t.Errorf("%s: disclosure %v", name, disc)
		}
	}
}

func TestEnforceVerdictHonestyDropsTheOverclaimAndDiscloses(t *testing.T) {
	text := "edge-1 logged repeated BGP adjacency changes over 20 minutes and two probe paths degraded at the same time [log:os:1]. " +
		"The root cause is a BGP session reset on core-1. Next: verify the peering link."
	got, badges, disc := enforceVerdictHonesty(text, "undetermined", CaseClaims{}, "fallback summary", nil, nil)
	if strings.Contains(got, "root cause is") {
		t.Errorf("the overclaiming sentence survived: %q", got)
	}
	if !strings.Contains(got, "BGP adjacency changes") || !strings.Contains(got, "Next: verify the peering link") {
		t.Errorf("the honest sentences must survive: %q", got)
	}
	if len(badges) != 1 || badges[0] != "Verified" {
		t.Errorf("the change must carry a badge, got %v", badges)
	}
	if len(disc) != 1 || !strings.Contains(disc[0], "1 sentence claiming an established cause was removed") ||
		!strings.Contains(disc[0], "(status: Not confirmed)") {
		t.Errorf("the removal must be disclosed honestly, got %v", disc)
	}
}

func TestEnforceVerdictHonestyFallsBackWhenNothingHonestSurvives(t *testing.T) {
	text := "The root cause is a BGP session reset on core-1. This is confirmed."
	fallback := "Correlix detected a low-evidence incident on core-1. Correlix does not have enough evidence yet to determine a root cause."
	got, badges, disc := enforceVerdictHonesty(text, "undetermined", CaseClaims{}, fallback, nil, nil)
	if got != fallback {
		t.Errorf("expected the evidence-only summary, got %q", got)
	}
	if len(badges) != 1 || len(disc) != 1 || !strings.Contains(disc[0], "replaced with the evidence-only summary") {
		t.Errorf("the replacement must be disclosed: badges=%v disc=%v", badges, disc)
	}
}

// overclaimLLM is the worst case the review describes: a model that answers an
// undetermined incident with a confident cause.
type overclaimLLM struct{}

func (overclaimLLM) Complete(_ context.Context, _ string, _ []LLMMessage) (string, string, error) {
	return "The root cause is a BGP session reset on core-1 [log:os:1]. " +
		"edge-1 logged repeated adjacency changes across a 20-minute window [log:os:1]. " +
		"Next: verify the peering link.", "mock", nil
}

// TestUndeterminedVerdictNeverYieldsANarrativeNamingACause drives the real
// explain path end to end: the card badge says Undetermined / Not established,
// so the headline may not say a cause was found.
func TestUndeterminedVerdictNeverYieldsANarrativeNamingACause(t *testing.T) {
	ds := newMockDS()
	ds.problems["t-a"]["pu"] = &Problem{
		ID: "pu", Title: "Link flap on core-1", Verdict: "undetermined", Confidence: 0,
		Devices: []string{"core-1"}, MissingEvidence: []string{"probe_loss"}, SignalCount: 1, NodeCount: 1,
	}
	ds.evidence["pu"] = []EvidenceItem{{CitationID: "log:os:1", Kind: "log", Text: "core-1 %LINK-3-UPDOWN Ethernet1", Href: "#/explore/logs"}}
	o := &Orchestrator{DS: ds, Tools: Tools(ds), LLM: overclaimLLM{}, Flags: func(string) bool { return false }}

	ans, err := o.Ask(context.Background(), tenantA(), "explain problem pu", map[string]string{"problem_id": "pu"})
	if err != nil {
		t.Fatalf("ask: %v", err)
	}
	low := strings.ToLower(ans.Text)
	for _, forbidden := range []string{"root cause is", "is a bgp session reset"} {
		if strings.Contains(low, forbidden) {
			t.Errorf("an undetermined verdict named a cause: %q", ans.Text)
		}
	}
	if !strings.Contains(ans.Text, "adjacency changes") {
		t.Errorf("the honest, grounded sentence must survive: %q", ans.Text)
	}
	// The deterministic fields stay honest, and the change is disclosed.
	if ans.Problem == nil || ans.Problem.Verdict != "undetermined" {
		t.Fatalf("the engine verdict must be untouched: %+v", ans.Problem)
	}
	if ans.ConfidenceLabel != "Not established" {
		t.Errorf("confidence label = %q, want Not established", ans.ConfidenceLabel)
	}
	found := false
	for _, d := range ans.Disclaimers {
		if strings.Contains(d, "claiming an established cause was removed") {
			found = true
		}
	}
	if !found {
		t.Errorf("the removal must be disclosed to the operator, got %v", ans.Disclaimers)
	}
}

// TestConfirmedVerdictKeepsItsCauseNarrative is the other half: the guardrail
// must not blunt an answer the engine actually earned. Since N-B4 the cause
// sentence must name the engine's OWN cause — it cites the engine's
// correlation object — so the overclaim fixture's "BGP session reset on
// core-1", which only cites a log line, is the wrong cause and is removed
// even under the confirmed verdict (TestConfirmedVerdictForADifferentCause…).
func TestConfirmedVerdictKeepsItsCauseNarrative(t *testing.T) {
	ds := newMockDS() // "pa" is confirmed at 82%
	o := &Orchestrator{DS: ds, Tools: Tools(ds), LLM: &scriptLLM{fallback: "The root cause is the BGP peer down on edge-1 [problem:pa]. " +
		"edge-1 logged the adjacency change [log:os:1]. Next: verify the peering link."}, Flags: func(string) bool { return false }}
	ans, err := o.Ask(context.Background(), tenantA(), "explain problem pa", map[string]string{"problem_id": "pa"})
	if err != nil {
		t.Fatalf("ask: %v", err)
	}
	if !strings.Contains(strings.ToLower(ans.Text), "root cause is the bgp peer down on edge-1") {
		t.Errorf("a confirmed verdict must keep its cause narrative: %q", ans.Text)
	}
}

// TestConfirmedFaultNarrativeDropsTheCause (C4-4b, owner policy 2): the same
// incident, confirmed tier, but its claims confirm only the FAULT. The model's
// sentence naming the engine's own leading cause as THE root cause is removed
// end to end, the observation survives, the removal is disclosed, and the
// tier is untouched.
func TestConfirmedFaultNarrativeDropsTheCause(t *testing.T) {
	ds := newMockDS()
	ds.problems["t-a"]["pa"].Claims = confirmedFaultClaims()
	o := &Orchestrator{DS: ds, Tools: Tools(ds), LLM: &scriptLLM{fallback: "The root cause is the BGP peer down on edge-1 [problem:pa]. " +
		"edge-1 logged the adjacency change [log:os:1]. Next: verify the peering link."}, Flags: func(string) bool { return false }}
	ans, err := o.Ask(context.Background(), tenantA(), "explain problem pa", map[string]string{"problem_id": "pa"})
	if err != nil {
		t.Fatalf("ask: %v", err)
	}
	if strings.Contains(strings.ToLower(ans.Text), "root cause is") {
		t.Errorf("a confirmed fault must not be narrated as an established cause: %q", ans.Text)
	}
	if len(ans.Disclaimers) == 0 {
		t.Errorf("the removal must be disclosed: %+v", ans)
	}
	if ans.Problem == nil || ans.Problem.Verdict != "confirmed" {
		t.Errorf("the engine tier must be untouched: %+v", ans.Problem)
	}
}

// TestConfirmedVerdictForADifferentCauseDropsTheModelsCause closes the gap
// N-B3 left: a CONFIRMED verdict used to wave every cause sentence through.
// The overclaim fixture names "a BGP session reset on core-1" — a cause the
// engine never produced — citing only a log line.
func TestConfirmedVerdictForADifferentCauseDropsTheModelsCause(t *testing.T) {
	ds := newMockDS() // "pa" is confirmed at 82% for "BGP peer down on edge-1"
	o := &Orchestrator{DS: ds, Tools: Tools(ds), LLM: overclaimLLM{}, Flags: func(string) bool { return false }}
	ans, err := o.Ask(context.Background(), tenantA(), "explain problem pa", map[string]string{"problem_id": "pa"})
	if err != nil {
		t.Fatalf("ask: %v", err)
	}
	if strings.Contains(strings.ToLower(ans.Text), "bgp session reset on core-1") {
		t.Errorf("a cause the engine did not produce survived a confirmed verdict: %q", ans.Text)
	}
	if !strings.Contains(ans.Text, "adjacency changes") {
		t.Errorf("the grounded observation must survive: %q", ans.Text)
	}
	if !hasDisclaimer(ans.Disclaimers, "other than the one Correlix confirmed") {
		t.Errorf("the removal must be disclosed, got %v", ans.Disclaimers)
	}
	if ans.Problem == nil || ans.Problem.Verdict != "confirmed" || ans.Status != "Confirmed fault" {
		t.Errorf("the engine verdict must be untouched: %+v / %q", ans.Problem, ans.Status)
	}
}

// emptyReplyLLM is a provider that answers with nothing and no error — the
// failure mode the module-health path used to render as a blank headline.
type emptyReplyLLM struct{}

func (emptyReplyLLM) Complete(_ context.Context, _ string, _ []LLMMessage) (string, string, error) {
	return "   ", "mock", nil
}

func TestModuleHealthEmptyProviderReplyFallsBackToTheDeterministicSummary(t *testing.T) {
	ds := newMockDS()
	o := &Orchestrator{DS: ds, Tools: Tools(ds), LLM: emptyReplyLLM{}, Flags: func(string) bool { return false }}
	ans, err := o.Ask(context.Background(), opsA(), "show me the top talkers", nil)
	if err != nil {
		t.Fatalf("ask: %v", err)
	}
	if strings.TrimSpace(ans.Text) == "" {
		t.Fatal("an empty provider reply must never yield an empty headline")
	}
	if ans.Module == nil || strings.TrimSpace(ans.Module.Headline) == "" {
		t.Fatalf("the module headline must be filled deterministically: %+v", ans.Module)
	}
	if !ans.EvidenceOnly {
		t.Error("an unusable provider reply must be disclosed as evidence-only")
	}
	if ans.ProviderNote == "" {
		t.Error("the reason must reach the operator as a footer note")
	}
}
