// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_claims_gate_test.go — the claim rules of the report gate (governance
// policies 2+4, C2-2), plus the four older gate codes that had no test naming
// them. Each rule: it fires on an unsupported sentence, stays quiet when the
// claim supports it, and a hedged or negated sentence never fires.

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// gateBase is a confirmed fault with its recorded pair: claims Fault confirmed,
// RootCause possible, not localized, open — and a report that passes the gate.
func gateBase(t *testing.T) Report {
	t.Helper()
	h := testHyp("sig.ent.wan-edge.bgp-peer-down", 0.9, "confirmed", []string{"bgp_adjacency_change", "if_errors"}, nil, nil, "netops", false)
	v := h["verdict"].(map[string]any)
	v["independent_pair"] = []string{"wan-r2", "wan-r2-snmp"}
	v["modality_coverage"] = []string{"control_plane", "device_telemetry"}
	v["observer_coverage"] = []string{"wan-r2", "wan-r2-snmp"}
	sigs := []map[string]any{
		testSig("bgp_adjacency_change", "control_plane", "wan-r2", "device", "wan-r2", "crit", "2026-07-12 18:12:00", true, nil),
		testSig("if_errors", "device_telemetry", "wan-r2-snmp", "interface", "wan-r2:Gi1", "high", "2026-07-12 18:12:10", true, nil),
	}
	rep := buildTestReport(t, testMeta("open", "confirmed", "sig.ent.wan-edge.bgp-peer-down", h), sigs)
	if !rep.Quality.Passed || rep.Claims.Fault.State != FaultConfirmed || rep.Claims.RootCause.State != CausePossible ||
		rep.Claims.Localization.State == LocalizationLocalized {
		t.Fatalf("base fixture: quality %+v claims fault=%s cause=%s loc=%s", rep.Quality, rep.Claims.Fault.State,
			rep.Claims.RootCause.State, rep.Claims.Localization.State)
	}
	return rep
}

// asSuspected turns the base into a consistent suspected fault: the claim, the
// headline and every sentence that rested on the pair.
func asSuspected(r *Report) {
	r.Claims.Fault.State = FaultSuspected
	r.Claims.Headline = headlineFor(r.Claims)
	r.Document.Cause.Phrase = r.Claims.Headline.Phrase
	r.Evidence.VerdictReason = "Suspected."
	r.States.ConfidenceBasis = "two evidence classes align"
	r.Decision.Reason = "Open incident."
	r.Summary.Management = "A fault is suspected."
	r.AtAGlance.What = "Possibly a BGP peer down."
	r.RootCause.Statement = "Root cause has not been identified."
	r.Document.Cause.Statement = r.RootCause.Statement
	r.Document.WhatBroke = "A BGP peer went down."
	r.Brief.Boundary = slices.Clone(r.Brief.Boundary)
	r.Brief.Boundary[0].Text = "The fault is suspected. No second, independent source has confirmed it."
	if errs, _ := gateCodes(r); errs["independent_wording_without_pair"] {
		panic("asSuspected left an independence sentence behind")
	}
}

func gateCodes(rep *Report) (errs, warns map[string]bool) {
	q := validateRcaReport(rep, rcaTestNow)
	errs, warns = map[string]bool{}, map[string]bool{}
	for _, e := range q.Errors {
		errs[e.Code] = true
	}
	for _, w := range q.Warnings {
		warns[w.Code] = true
	}
	return errs, warns
}

func TestClaimGateRules(t *testing.T) {
	cases := []struct {
		name, code string
		mutate     func(*Report)
		fires      bool
	}{
		// (1) headline
		{"no claims at all", "headline_not_from_claims", func(r *Report) { r.Claims = Claims{} }, true},
		{"document phrase not the headline", "headline_not_from_claims", func(r *Report) { r.Document.Cause.Phrase = "Confirmed cause" }, true},
		{"headline edited away from the claims", "headline_not_from_claims", func(r *Report) {
			r.Claims.Headline.Phrase = "Likely cause"
			r.Document.Cause.Phrase = "Likely cause"
		}, true},
		{"stored headline differs from its own claims", "headline_not_from_claims", func(r *Report) {
			r.Claims.Headline.Secondary = ""
		}, true},
		{"headline is the claims'", "headline_not_from_claims", func(*Report) {}, false},
		// (2) cause wording
		{"confirmed cause in the summary", "cause_phrase_without_cause_claim", func(r *Report) {
			r.Summary.Management += " Confirmed cause: BGP peer down."
		}, true},
		{"root cause identified in the decision", "cause_phrase_without_cause_claim", func(r *Report) {
			r.Decision.Reason = "The root cause has been identified as the WAN edge."
		}, true},
		{"likely cause in at-a-glance", "cause_phrase_without_cause_claim", func(r *Report) { r.AtAGlance.What = "Likely cause: BGP peer down." }, true},
		{"likely cause allowed by a likely claim", "cause_phrase_without_cause_claim", func(r *Report) {
			r.Claims.RootCause.State = CauseLikely
			r.Claims.Headline = headlineFor(r.Claims)
			r.Document.Cause.Phrase = r.Claims.Headline.Phrase
			r.AtAGlance.What = "Likely cause: BGP peer down."
		}, false},
		{"negated root cause sentence", "cause_phrase_without_cause_claim", func(r *Report) {
			r.Decision.Reason = "It is not yet known whether the root cause is identified."
		}, false},
		// (3) localization
		{"localized to, unlocalized claim", "localized_wording_without_localization", func(r *Report) {
			r.RootCause.Statement = "The fault condition is confirmed and localized to wan-r2."
		}, true},
		{"has been localised (British)", "localized_wording_without_localization", func(r *Report) {
			r.Summary.Management += " The fault has been localised."
		}, true},
		{"localized claim allows it", "localized_wording_without_localization", func(r *Report) {
			r.Claims.Localization.State = LocalizationLocalized
			r.RootCause.Statement = "The fault condition is confirmed and localized to wan-r2."
		}, false},
		{"not localized", "localized_wording_without_localization", func(r *Report) {
			r.Summary.Management += " The fault is confirmed but not localized to a single object."
		}, false},
		// (4) independence
		{"independent evidence, no pair", "independent_wording_without_pair", func(r *Report) {
			asSuspected(r)
			r.Evidence.VerdictReason = "Confirmed by independent evidence."
		}, true},
		{"cross-checked, no pair", "independent_wording_without_pair", func(r *Report) {
			asSuspected(r)
			r.States.ConfidenceBasis = "cross-checked by 2 sources"
		}, true},
		{"no independent pair yet", "independent_wording_without_pair", func(r *Report) {
			asSuspected(r)
			r.Evidence.VerdictReason = "Suspected — sources agree, but no independent pair confirms the fault yet."
		}, false},
		{"impact sentence is not about the fault's pair", "independent_wording_without_pair", func(r *Report) {
			asSuspected(r)
			r.Summary.Management += " Customer impact is confirmed by independent evidence, including real user traffic."
		}, false},
		{"pair recorded allows it", "independent_wording_without_pair", func(r *Report) {
			r.Evidence.VerdictReason = "Confirmed by independent evidence."
		}, false},
		// (6) closed worded as recovered
		{"closed, not recovered, says recovered", "closed_worded_as_recovered", func(r *Report) {
			r.Claims.Case.State = CaseClosed
			r.Decision.Reason = "The condition has recovered."
		}, true},
		{"closed, recovered claim", "closed_worded_as_recovered", func(r *Report) {
			r.Claims.Case.State = CaseClosed
			r.Claims.Recovery.State = RecoveryRecovered
			r.Decision.Reason = "The condition has recovered."
		}, false},
		{"closed, not recovered, says so", "closed_worded_as_recovered", func(r *Report) {
			r.Claims.Case.State = CaseClosed
			r.Decision.Reason = "The condition was no longer observed; it has not recovered as far as the evidence shows."
		}, false},
		{"closed, partial count", "closed_worded_as_recovered", func(r *Report) {
			r.Claims.Case.State = CaseClosed
			r.Claims.Recovery.State = RecoveryPartial
			r.Summary.Management += " 1 of 2 service faults recovered."
		}, false},
	}
	for _, c := range cases {
		rep := gateBase(t)
		c.mutate(&rep)
		errs, _ := gateCodes(&rep)
		if errs[c.code] != c.fires {
			t.Errorf("%s: %s fired=%v, want %v (errors %v)", c.name, c.code, errs[c.code], c.fires, errs)
		}
	}
}

// Rule 5 is a WARNING: a confirmed tier recorded without its coverage is
// flagged on the record; C2-1 already words it as suspected, so the document
// is not held.
func TestConfirmedTierWithoutCoverageIsWarned(t *testing.T) {
	rep := gateBase(t)
	if _, w := gateCodes(&rep); w["confirmed_verdict_without_recorded_coverage"] {
		t.Fatal("a confirmed tier with its pair, 2 modalities and 2 observers was warned")
	}
	for name, cov := range map[string]rcaVerdictCoverage{
		"no pair": {Pair: 0, Modalities: 2, Observers: 2}, "one modality": {Pair: 2, Modalities: 1, Observers: 2},
		"one observer": {Pair: 2, Modalities: 2, Observers: 1},
	} {
		r := gateBase(t)
		r.verdictCoverage = cov
		errs, w := gateCodes(&r)
		if !w["confirmed_verdict_without_recorded_coverage"] || errs["confirmed_verdict_without_recorded_coverage"] {
			t.Errorf("%s: warned=%v errored=%v", name, w["confirmed_verdict_without_recorded_coverage"], errs["confirmed_verdict_without_recorded_coverage"])
		}
	}
	// Built from a record: P-D96E4C is exactly that, and is warned, not held.
	pd := buildFixturePD96E4C(t)
	if _, w := gateCodes(&pd); !w["confirmed_verdict_without_recorded_coverage"] {
		t.Error("P-D96E4C (confirmed, no recorded pair) must carry the warning")
	}
	if !pd.Quality.Passed {
		t.Errorf("P-D96E4C is held by errors: %+v", pd.Quality.Errors)
	}
	// A suspected tier is never warned.
	r := gateBase(t)
	r.States.Analysis = "suspected"
	r.verdictCoverage = rcaVerdictCoverage{}
	if _, w := gateCodes(&r); w["confirmed_verdict_without_recorded_coverage"] {
		t.Error("a suspected tier was warned for coverage")
	}
}

// The gate only downgrades: a held report changes its type and subtitle, and
// nothing else — no state, no claim, no headline.
func TestClaimGateOnlyDowngrades(t *testing.T) {
	rep := gateBase(t)
	rep.RootCause.Statement = "The fault condition is confirmed and localized to wan-r2."
	before := rep
	applyReportQualityGate(&rep, rcaTestNow)
	if rep.Quality.Passed || rep.ReportType != "Draft Incident Assessment — Consistency Review" ||
		!strings.Contains(rep.Subtitle, "held this document at draft") {
		t.Fatalf("not held: %q / %q / %+v", rep.ReportType, rep.Subtitle, rep.Quality)
	}
	if !reflect.DeepEqual(rep.States, before.States) || !reflect.DeepEqual(rep.Claims, before.Claims) || rep.Claims.Headline != before.Claims.Headline || rep.Claims.Fault.State != before.Claims.Fault.State ||
		rep.RootCause.Statement != before.RootCause.Statement || rep.Document.Cause.Phrase != before.Document.Cause.Phrase {
		t.Fatal("the gate rewrote the report; it may only downgrade")
	}
	// A validation report held at draft keeps its class.
	v := gateBase(t)
	v.Validation = true
	v.RootCause.Statement = "Localized to wan-r2."
	applyReportQualityGate(&v, rcaTestNow)
	if !strings.Contains(v.ReportType, "Validation") || !strings.Contains(v.ReportType, "Nonproduction") ||
		strings.Contains(v.ReportType, "Incident Analysis") {
		t.Fatalf("validation draft type %q lost its class", v.ReportType)
	}
}

// The four older codes, each named by a test (C2-2 audit gap).
func TestOlderGateCodesFire(t *testing.T) {
	cases := map[string]func(*Report){
		"closed_without_recovery": func(r *Report) { r.States.Incident, r.States.Recovery = "closed", "not_observed" },
		"rca_title_without_confirmed_root_cause": func(r *Report) {
			r.ReportType = "Root Cause Analysis"
			r.States.RootCauseState = "under_investigation"
		},
		"root_cause_without_mechanism_and_object": func(r *Report) {
			r.States.RootCauseState = "confirmed"
			r.RootCause.Mechanism, r.RootCause.Object = "", ""
		},
		"recovery_claim_without_evidence": func(r *Report) {
			r.Decision.Reason = "The condition has recovered."
			r.States.Recovery = "not_observed"
		},
	}
	for code, mutate := range cases {
		rep := gateBase(t)
		mutate(&rep)
		if errs, _ := gateCodes(&rep); !errs[code] {
			t.Errorf("%s did not fire (errors %v)", code, errs)
		}
	}
}
