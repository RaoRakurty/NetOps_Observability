// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_claims_test.go — the canonical claim model (governance policies 2 and 4,
// C1). Positive, negative, contradictory and missing-evidence cases; the
// report and the object row agree; each input moves only its own claim.

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// claimHyp is a ranked hypothesis with an explicit verdict block.
func claimHyp(id, label string, pair []string, satisfied []string, contradicted bool) map[string]any {
	h := testHyp(id, 0.8, label, satisfied, nil, nil, "netops", contradicted)
	v := h["verdict"].(map[string]any)
	if pair != nil {
		v["independent_pair"] = pair
	}
	return h
}

func claimMeta(state, tier string, hyps ...map[string]any) map[string]any {
	m := testMeta(state, tier, "", nil)
	if len(hyps) > 0 {
		list := make([]any, len(hyps))
		for i, h := range hyps {
			list[i] = h
		}
		b, _ := json.Marshal(map[string]any{"ranking": map[string]any{"hypotheses": list}})
		m["hypotheses"] = string(b)
		m["top_hypothesis"] = hyps[0]["id"]
	}
	return m
}

const (
	causalSig  = "sig.ent.wan-edge.ipsec-rekey-mismatch"
	stateSig   = "sig.ent.cloud.ipsec-tunnel-down"
	symptomSig = "sig.ent.app.experience-degraded"
)

func TestClaimsFromMeta(t *testing.T) {
	pair := []string{"leaf1", "probe-agent-dallas"}
	cases := []struct {
		name                   string
		meta                   map[string]any
		fault, mech, cause     string
		headline, headlineText string
	}{
		// positive: a confirmed fault with a causal explanation is a confirmed
		// FAULT; the cause stays possible, said on its own line.
		{"confirmed fault, causal explanation", claimMeta("open", "confirmed", claimHyp(causalSig, "confirmed", pair, []string{"ipsec_negotiation_fail|ipsec_sa_rekey_fail"}, false)),
			FaultConfirmed, CausePossible, CausePossible, HeadlineConfirmedFault, PhraseConfirmedFault},
		{"suspected fault, causal explanation", claimMeta("open", "suspected", claimHyp(causalSig, "suspected", nil, []string{"ipsec_negotiation_fail|ipsec_sa_rekey_fail"}, false)),
			FaultSuspected, CausePossible, CausePossible, HeadlinePossibleCause, "Possibly because of "},
		{"likely label on a suspected tier stays a suspected fault", claimMeta("open", "suspected", claimHyp(causalSig, "likely", nil, []string{"ipsec_negotiation_fail|ipsec_sa_rekey_fail"}, false)),
			FaultSuspected, CausePossible, CausePossible, HeadlinePossibleCause, "Possibly because of "},
		// negative: a symptom classification names what was seen, never a cause.
		{"confirmed symptom only", claimMeta("open", "confirmed", claimHyp(symptomSig, "confirmed", pair, []string{"http_latency"}, false)),
			FaultConfirmed, CauseNotDetermined, CauseNotDetermined, HeadlineConfirmedFault, PhraseConfirmedFault},
		{"suspected symptom only", claimMeta("open", "suspected", claimHyp(symptomSig, "suspected", nil, []string{"http_latency"}, false)),
			FaultSuspected, CauseNotDetermined, CauseNotDetermined, HeadlineNotDetermined, "Cause not determined"},
		// negative: "tunnel down" from a tunnel reported down is the fault itself.
		// Failed checks alone name no cause: loss to a target fits every fault on the way
		// (owner review 2026-12-25; until then this row was a possible cause).
		{"confirmed state, seen directly", claimMeta("open", "confirmed", claimHyp(stateSig, "confirmed", pair, []string{"ipsec_tunnel_status", "probe_loss"}, false)),
			FaultConfirmed, CauseNotDetermined, CauseNotDetermined, HeadlineConfirmedFault, PhraseConfirmedFault},
		{"suspected state, not seen", claimMeta("open", "suspected", claimHyp(stateSig, "suspected", nil, []string{"probe_loss|probe_rtt_anomaly"}, false)),
			FaultSuspected, CauseNotDetermined, CauseNotDetermined, HeadlineNotDetermined, "Cause not determined"},
		{"suspected state, checks and one device record", claimMeta("open", "suspected", claimHyp(causalSig, "suspected", nil, []string{"probe_loss|probe_rtt_anomaly", "if_errors"}, false)),
			FaultSuspected, CausePossible, CausePossible, HeadlinePossibleCause, "Possibly because of "},
		// contradictory: confirmed without a recorded pair is downgraded; a
		// fully ruled-out ranking reaches no verdict at all.
		{"confirmed tier, no recorded pair", claimMeta("open", "confirmed", claimHyp(causalSig, "confirmed", nil, []string{"ipsec_negotiation_fail|ipsec_sa_rekey_fail"}, false)),
			FaultSuspected, CausePossible, CausePossible, HeadlinePossibleCause, "Possibly because of "},
		{"confirmed tier, a pair of one repeated observer", claimMeta("open", "confirmed", claimHyp(causalSig, "confirmed", []string{"leaf1", "leaf1"}, []string{"ipsec_negotiation_fail|ipsec_sa_rekey_fail"}, false)),
			FaultSuspected, CausePossible, CausePossible, HeadlinePossibleCause, "Possibly because of "},
		{"every explanation ruled out", claimMeta("open", "suspected", claimHyp(causalSig, "suspected", nil, nil, true)),
			FaultObserved, CauseNotDetermined, CauseNotDetermined, HeadlineNotDetermined, "Cause not determined"},
		{"likely label on a record with no tier", func() map[string]any {
			h := claimHyp(causalSig, "likely", nil, []string{"ipsec_negotiation_fail|ipsec_sa_rekey_fail"}, false)
			h["verdict"].(map[string]any)["verdict_tier"] = ""
			return claimMeta("open", "", h)
		}(), FaultSuspected, CausePossible, CausePossible, HeadlinePossibleCause, "Possibly because of "},
		// an undetermined verdict with a live explanation: the cause is possible,
		// but with no fault verdict the headline does not name it.
		{"undetermined verdict, live explanation", func() map[string]any {
			h := claimHyp(causalSig, "", nil, []string{"ipsec_negotiation_fail|ipsec_sa_rekey_fail"}, false)
			h["verdict"].(map[string]any)["verdict_tier"] = "undetermined"
			return claimMeta("open", "undetermined", h)
		}(), FaultObserved, CausePossible, CausePossible, HeadlineNotDetermined, "Cause not determined"},
		// missing evidence
		{"no ranking at all", claimMeta("open", "undetermined"),
			FaultObserved, CauseNotDetermined, CauseNotDetermined, HeadlineNotDetermined, "Cause not determined"},
		{"empty row", map[string]any{},
			FaultObserved, CauseNotDetermined, CauseNotDetermined, HeadlineNotDetermined, "Cause not determined"},
		{"malformed ranking blob", func() map[string]any { m := claimMeta("open", "confirmed"); m["hypotheses"] = "{not json"; return m }(),
			FaultObserved, CauseNotDetermined, CauseNotDetermined, HeadlineNotDetermined, "Cause not determined"},
	}
	for _, c := range cases {
		got := ClaimsFromMeta(c.meta)
		if got.Version != ClaimsVersion {
			t.Errorf("%s: version %q", c.name, got.Version)
		}
		if got.Fault.State != c.fault || got.Mechanism.State != c.mech || got.RootCause.State != c.cause {
			t.Errorf("%s: fault/mechanism/cause = %s/%s/%s, want %s/%s/%s (%s)", c.name,
				got.Fault.State, got.Mechanism.State, got.RootCause.State, c.fault, c.mech, c.cause, got.Fault.Basis)
		}
		if got.Headline.Key != c.headline || !strings.HasPrefix(got.Headline.Phrase, c.headlineText) {
			t.Errorf("%s: headline = %+v, want %s %q", c.name, got.Headline, c.headline, c.headlineText)
		}
		// Policy 2: nothing in today's record reaches a confirmed or likely cause.
		for _, cl := range []Claim{got.Mechanism, got.RootCause} {
			if cl.State == CauseConfirmed || cl.State == CauseLikely {
				t.Errorf("%s: %s without causal evidence", c.name, cl.State)
			}
		}
		if strings.Contains(got.Headline.Phrase, "Confirmed cause") || strings.Contains(got.Headline.Phrase, "Likely cause") {
			t.Errorf("%s: headline %q claims a cause", c.name, got.Headline.Phrase)
		}
		if got.Fault.State == FaultConfirmed && len(got.Fault.Evidence) != 2 {
			t.Errorf("%s: a confirmed fault must name its pair, got %v", c.name, got.Fault.Evidence)
		}
	}
}

// The unconfirmed cause under a confirmed fault is a second line, never part
// of the headline phrase.
func TestConfirmedFaultCarriesThePossibleCauseApart(t *testing.T) {
	c := ClaimsFromMeta(claimMeta("open", "confirmed", claimHyp(causalSig, "confirmed", []string{"a", "b"}, []string{"ipsec_negotiation_fail|ipsec_sa_rekey_fail"}, false)))
	if c.Headline.Phrase != PhraseConfirmedFault {
		t.Fatalf("phrase = %q", c.Headline.Phrase)
	}
	if !strings.HasPrefix(c.Headline.Secondary, "Possibly because of ") || !strings.HasSuffix(c.Headline.Secondary, " (unconfirmed)") {
		t.Fatalf("secondary = %q", c.Headline.Secondary)
	}
	if c.RootCause.Subject == "" || c.Headline.Cause != c.RootCause.Subject {
		t.Fatalf("cause %q vs subject %q", c.Headline.Cause, c.RootCause.Subject)
	}
	// No possible cause → no second line.
	s := ClaimsFromMeta(claimMeta("open", "confirmed", claimHyp(symptomSig, "confirmed", []string{"a", "b"}, []string{"http_latency"}, false)))
	if s.Headline.Secondary != "" || s.Headline.Cause != "" {
		t.Fatalf("symptom-only headline = %+v", s.Headline)
	}
}

// Policy 2: corroborating the SAME fault again never raises the cause claim.
func TestCorroborationNeverRaisesTheCause(t *testing.T) {
	weak := ClaimsFromMeta(claimMeta("open", "suspected", claimHyp(causalSig, "suspected", nil, []string{"ipsec_negotiation_fail|ipsec_sa_rekey_fail"}, false)))
	strong := claimHyp(causalSig, "confirmed", []string{"leaf1", "probe-agent"}, []string{"ipsec_negotiation_fail|ipsec_sa_rekey_fail", "probe_loss", "bgp_session_down"}, false)
	v := strong["verdict"].(map[string]any)
	v["modality_coverage"] = []string{"control_plane", "active_probe", "device_telemetry"}
	v["observer_coverage"] = []string{"leaf1", "probe-agent", "spine2"}
	hard := ClaimsFromMeta(claimMeta("open", "confirmed", strong))
	if hard.Fault.State != FaultConfirmed {
		t.Fatalf("fault = %s", hard.Fault.State)
	}
	if hard.RootCause.State != weak.RootCause.State || hard.Mechanism.State != weak.Mechanism.State {
		t.Fatalf("corroboration moved the cause: %s/%s → %s/%s", weak.RootCause.State, weak.Mechanism.State,
			hard.RootCause.State, hard.Mechanism.State)
	}
}

// The report and the object row apply ONE verdict rule.
func TestReportClaimsAgreeWithTheRow(t *testing.T) {
	for _, meta := range []map[string]any{
		claimMeta("open", "confirmed", claimHyp(causalSig, "confirmed", []string{"leaf1", "prober"}, []string{"ipsec_negotiation_fail|ipsec_sa_rekey_fail"}, false)),
		claimMeta("open", "confirmed", claimHyp(causalSig, "confirmed", nil, []string{"ipsec_negotiation_fail|ipsec_sa_rekey_fail"}, false)),
		claimMeta("closed", "suspected", claimHyp(symptomSig, "suspected", nil, []string{"http_latency"}, false)),
		claimMeta("open", "undetermined"),
	} {
		row := ClaimsFromMeta(meta)
		rep := buildTestReport(t, meta, []map[string]any{
			testSig("ipsec_negotiation_fail|ipsec_sa_rekey_fail", "control_plane", "leaf1", "seam", "sm-1", "crit", "2026-07-12 18:12:00", true, nil),
		})
		got := rep.Claims
		for name, pair := range map[string][2]Claim{
			"fault": {row.Fault, got.Fault}, "mechanism": {row.Mechanism, got.Mechanism},
			"root_cause": {row.RootCause, got.RootCause}, "case": {row.Case, got.Case},
		} {
			if pair[0].State != pair[1].State || pair[0].Subject != pair[1].Subject {
				t.Errorf("%v %s: row %+v vs report %+v", meta["verdict_tier"], name, pair[0], pair[1])
			}
		}
	}
}

func TestLifecycleClaims(t *testing.T) {
	// A link that recovered at component level: recovered, service not verified.
	rep := recoveredLinkReport(t, rcaTestNow)
	c := rep.Claims
	if c.Case.State != CaseClosed || c.Observation.State != ObservationGone {
		t.Fatalf("case/observation = %s/%s", c.Case.State, c.Observation.State)
	}
	if c.Recovery.State != RecoveryRecovered || c.Service.State != ServiceNotVerified {
		t.Fatalf("recovery/service = %s/%s", c.Recovery.State, c.Service.State)
	}
	// An end-to-end check that recovered: the service is restored.
	verified := buildTestReport(t, testMeta("closed", "suspected", "undetermined", nil), []map[string]any{
		testSig("probe_loss", "active_probe", "prober", "path", "p->x", "high", "2026-07-12 18:12:00", true, nil),
		testSig("probe_loss_clear", "active_probe", "prober", "path", "p->x", "info", "2026-07-12 18:20:00", true, nil),
	})
	if verified.Claims.Recovery.State != RecoveryRecovered || verified.Claims.Service.State != ServiceRestored {
		t.Fatalf("verified: %s/%s", verified.Claims.Recovery.State, verified.Claims.Service.State)
	}
	// Closed by silence: no longer observed, and NOT recovered (policy 4).
	quiet := buildTestReport(t, testMeta("closed", "suspected", "undetermined", nil), []map[string]any{
		recDown("link_state_change", recA, "18:12:00"),
	})
	q := quiet.Claims
	if q.Observation.State != ObservationGone || q.Recovery.State != RecoveryNotObserved || q.Service.State != ServiceNotApplicable {
		t.Fatalf("quiet close: %s/%s/%s", q.Observation.State, q.Recovery.State, q.Service.State)
	}
	if !strings.Contains(q.Observation.Basis, "not recovery") {
		t.Fatalf("observation basis = %q", q.Observation.Basis)
	}
	// Still failing: open and still observed.
	open := buildTestReport(t, testMeta("open", "suspected", "undetermined", nil), []map[string]any{
		recDown("link_state_change", recA, "18:12:00"),
	})
	if open.Claims.Observation.State != ObservationStill || open.Claims.Case.State != CaseOpen {
		t.Fatalf("open: %+v", open.Claims.Observation)
	}
	// Merged: the survivor carries it.
	if got := caseClaim("merged"); got.State != CaseMerged {
		t.Fatalf("merged = %+v", got)
	}
}

func TestFinishClaimsLocalizationAndService(t *testing.T) {
	confirmed := ClaimsFromMeta(claimMeta("open", "confirmed", claimHyp(causalSig, "confirmed", []string{"a", "b"}, []string{"ipsec_negotiation_fail|ipsec_sa_rekey_fail"}, false)))
	suspected := ClaimsFromMeta(claimMeta("open", "suspected", claimHyp(causalSig, "suspected", nil, []string{"ipsec_negotiation_fail|ipsec_sa_rekey_fail"}, false)))
	symptom := ClaimsFromMeta(claimMeta("open", "confirmed", claimHyp(symptomSig, "confirmed", []string{"a", "b"}, []string{"http_latency"}, false)))
	loc := FaultLocalization{Localized: true, Object: "sm-1", Evidence: []string{"ipsec_negotiation_fail|ipsec_sa_rekey_fail"}}
	cases := []struct {
		name string
		c    Claims
		in   claimInputs
		want string
	}{
		{"confirmed + converging evidence → localized", confirmed, claimInputs{loc: loc}, LocalizationLocalized},
		{"confirmed but no single object → suspected domain", confirmed, claimInputs{}, LocalizationSuspected},
		{"suspected fault, even with a locus → not localized as fact", suspected, claimInputs{loc: loc}, LocalizationSuspected},
		{"symptom only never localizes", symptom, claimInputs{loc: loc, topIsSymptom: true}, LocalizationNone},
		{"no fault verdict", ClaimsFromMeta(claimMeta("open", "undetermined")), claimInputs{loc: loc}, LocalizationNone},
		{"a fault with no cause named → no domain to suspect",
			Claims{Fault: Claim{State: FaultSuspected}, RootCause: Claim{State: CauseNotDetermined}}, claimInputs{}, LocalizationNone},
		{"a possible cause but no fault verdict → not localized",
			Claims{Fault: Claim{State: FaultObserved}, RootCause: Claim{State: CausePossible, Subject: "x"}}, claimInputs{}, LocalizationNone},
	}
	for _, c := range cases {
		got := finishClaims(c.c, c.in)
		if got.Localization.State != c.want {
			t.Errorf("%s: localization = %s, want %s", c.name, got.Localization.State, c.want)
		}
		if got.Localization.State == LocalizationLocalized && got.Localization.Subject != "sm-1" {
			t.Errorf("%s: subject = %q", c.name, got.Localization.Subject)
		}
	}
	// Only an identified mechanism + object confirms the cause.
	if got := finishClaims(confirmed, claimInputs{rootIdentified: true}); got.RootCause.State != CauseConfirmed || got.Headline.Key != HeadlineConfirmedCause {
		t.Fatalf("identified root = %s / %s", got.RootCause.State, got.Headline.Key)
	}
	if got := finishClaims(confirmed, claimInputs{}); got.RootCause.State != CausePossible {
		t.Fatalf("unidentified root = %s", got.RootCause.State)
	}
	// Recovery states map onto the claim; partial recovery never claims service.
	for _, rc := range []struct{ state, want string }{
		{"explicitly_confirmed", RecoveryRecovered}, {"component_only", RecoveryPartial}, {"partial", RecoveryPartial},
		{"failed_validation", RecoveryPartial}, {"inferred", RecoveryNotObserved}, {"not_observed", RecoveryNotObserved}, {"", RecoveryNotObserved},
	} {
		got := finishClaims(suspected, claimInputs{recoveryState: rc.state})
		if got.Recovery.State != rc.want {
			t.Errorf("recovery %q → %s, want %s", rc.state, got.Recovery.State, rc.want)
		}
		if got.Service.State == ServiceRestored {
			t.Errorf("recovery %q claimed service restored with no verified end-to-end check", rc.state)
		}
		if rc.want == RecoveryNotObserved && got.Service.State != ServiceNotApplicable {
			t.Errorf("recovery %q: service = %s", rc.state, got.Service.State)
		}
	}
}

// Each input moves only its own claim: the case state never touches the
// verdict claims, and the verdict never touches the lifecycle claims.
func TestClaimsMoveIndependently(t *testing.T) {
	h := claimHyp(causalSig, "confirmed", []string{"a", "b"}, []string{"ipsec_negotiation_fail|ipsec_sa_rekey_fail"}, false)
	open := ClaimsFromMeta(claimMeta("open", "confirmed", h))
	closed := ClaimsFromMeta(claimMeta("closed", "confirmed", h))
	if !reflect.DeepEqual(open.Fault, closed.Fault) || !reflect.DeepEqual(open.RootCause, closed.RootCause) || open.Headline != closed.Headline {
		t.Fatal("the case state moved a verdict claim")
	}
	if open.Case.State == closed.Case.State || open.Observation.State == closed.Observation.State {
		t.Fatal("the case state did not move the lifecycle claims")
	}
	susp := ClaimsFromMeta(claimMeta("open", "suspected", h))
	if !reflect.DeepEqual(susp.Case, open.Case) || !reflect.DeepEqual(susp.Observation, open.Observation) {
		t.Fatal("the verdict moved a lifecycle claim")
	}
}

func TestGovernanceFixtureClaims(t *testing.T) {
	// P-D96E4C: marked confirmed with no recorded pair → a suspected fault,
	// never "Confirmed cause"; not localized as fact.
	d := buildFixturePD96E4C(t).Claims
	if d.Fault.State != FaultSuspected || d.Headline.Key == HeadlineConfirmedCause || d.Localization.State == LocalizationLocalized {
		t.Fatalf("P-D96E4C claims: fault %s, headline %+v, localization %s", d.Fault.State, d.Headline, d.Localization.State)
	}
	// The cause is named by what the hypothesis proposes, never by catalog prose
	// that narrates impact ("every application … lost …").
	if strings.Contains(d.Headline.Phrase, "every application") || strings.Contains(d.RootCause.Subject, "every application") {
		t.Fatalf("P-D96E4C cause words carry impact prose: %q", d.Headline.Phrase)
	}
	// P-3335CF: its only hypothesis is a symptom classification → one answer:
	// cause not determined, mechanism not determined.
	p := buildFixtureP3335CF(t).Claims
	if p.RootCause.State != CauseNotDetermined || p.Mechanism.State != CauseNotDetermined || p.Headline.Key != HeadlineNotDetermined {
		t.Fatalf("P-3335CF claims: cause %s mechanism %s headline %+v", p.RootCause.State, p.Mechanism.State, p.Headline)
	}
}

// Every signature that only names a state is a real one, and its event is one of
// the kinds the product labels.
func TestStateOnlySignaturesAreKnown(t *testing.T) {
	for id, kind := range stateOnlySignatures {
		if !restatesFault(rcaHypEntry{ID: id, Satisfied: []string{"other|" + kind, "probe_loss"}}) {
			t.Errorf("%s: its own event is not recognized", id)
		}
		if restatesFault(rcaHypEntry{ID: id, Satisfied: []string{"probe_loss"}}) || restatesFault(rcaHypEntry{ID: id}) {
			t.Errorf("%s: a state nothing reported is not an observed fault", id)
		}
	}
}

// The ranking lists its best guesses also when the engine names none of them. The report
// may show what was observed, and must not turn the first guess into a cause.
func TestAnUndeterminedCaseNamesNoCause(t *testing.T) {
	h := testHyp("sig.ent.wan-edge.bgp-peer-flap", 0.2, "suspected", []string{"bgp_adjacency_change"}, []string{"if_oper_down"}, nil, "carrier", false)
	h["title"] = "BGP peer flap"
	rep := buildTestReport(t, testMeta("open", "undetermined", "undetermined", h), []map[string]any{
		testSig("bgp_adjacency_change", "control_plane", "r1", "device", "r1", "crit", "2026-07-12 18:12:00", true, nil)})
	if rep.States.Analysis != "observed" || rep.Claims.Fault.State != FaultObserved || rep.Claims.RootCause.State != CauseNotDetermined {
		t.Errorf("analysis=%s fault=%s cause=%s", rep.States.Analysis, rep.Claims.Fault.State, rep.Claims.RootCause.State)
	}
	if c := rep.Document.Cause; c.Level != "undetermined" || c.Cause != "" || c.Secondary != "" {
		t.Errorf("the document names a cause: %+v", c)
	}
	if !strings.Contains(rep.Title, "BGP") || !strings.Contains(rep.Title, "r1") {
		t.Errorf("the title still says what was observed: %q", rep.Title)
	}
}
