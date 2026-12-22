// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// ticketing_claims_test.go — RCA claims C5: a ticket words the fault and its
// cause from the case's claims, end to end (object row → path view → payload →
// the text a person reads), never from the verdict tier and never with a
// percentage; the tier stays the priority input.

import (
	"encoding/json"
	"strings"
	"testing"

	"netops/backend/internal/rca"
	"netops/backend/internal/ticketing"
)

func TestTicketingClaimVocabularyMatchesRCA(t *testing.T) {
	for name, p := range map[string][2]string{
		"fault observed":       {ticketing.ClaimFaultObserved, rca.FaultObserved},
		"fault suspected":      {ticketing.ClaimFaultSuspected, rca.FaultSuspected},
		"fault confirmed":      {ticketing.ClaimFaultConfirmed, rca.FaultConfirmed},
		"cause not determined": {ticketing.ClaimCauseNotDetermined, rca.CauseNotDetermined},
		"cause possible":       {ticketing.ClaimCausePossible, rca.CausePossible},
		"cause likely":         {ticketing.ClaimCauseLikely, rca.CauseLikely},
		"cause confirmed":      {ticketing.ClaimCauseConfirmed, rca.CauseConfirmed},
		"head confirmed cause": {"confirmed_cause", rca.HeadlineConfirmedCause},
		"head likely cause":    {"likely_cause", rca.HeadlineLikelyCause},
		"head confirmed fault": {"confirmed_fault", rca.HeadlineConfirmedFault},
	} {
		if p[0] != p[1] {
			t.Errorf("%s: ticketing %q, claim model %q", name, p[0], p[1])
		}
	}
}

func ticketClaimsBlob(t *testing.T, pair, contradicted bool) string {
	t.Helper()
	v := map[string]any{"verdict_tier": "confirmed"}
	if pair {
		v["independent_pair"] = []string{"snmp:edge-1", "probe:vantage-2"}
	}
	b, err := json.Marshal(map[string]any{"ranking": map[string]any{"hypotheses": []map[string]any{{
		"id": "sig.ent.wan-edge.circuit-flap", "title": "WAN circuit flap", "confidence": 0.83,
		"satisfied": []string{"clause.a"}, "contradicted": contradicted, "verdict": v,
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ticketFor builds the ticket exactly as the sweeper does, from one object row.
func ticketFor(t *testing.T, tier, blob string) ticketing.Payload {
	t.Helper()
	meta := map[string]any{"verdict_tier": tier, "state": "open", "top_confidence": 0.83,
		"affected": `{"devices":["edge-1"]}`}
	if blob != "" {
		meta["hypotheses"] = blob
	}
	id := "11111111-2222-4333-8444-555555555555"
	view := rca.BuildPathView(id, meta, nil, nil)
	facts := buildCorrTicketFacts(meta, nil, view)
	return buildTicketPayload(view, facts, ticketing.DefaultIncidentPolicy("t_a"), "https://x")
}

func assertNoPercentOrTierWording(t *testing.T, p ticketing.Payload) {
	t.Helper()
	for name, s := range map[string]string{"lead": p.LeadLine(), "claims": p.ClaimsLine(), "title": p.Title} {
		if strings.Contains(s, "%") || strings.Contains(s, "83") {
			t.Errorf("%s carries the confidence: %q", name, s)
		}
		if strings.Contains(s, "Confirmed cause") || strings.Contains(s, "Likely cause") {
			t.Errorf("%s states a cause no evidence established: %q", name, s)
		}
	}
}

// Positive: confirmed tier + independent pair → a confirmed fault, cause not
// determined, the possible cause named as unconfirmed. Urgency still follows
// the tier (P3 owns priority).
func TestTicketFromClaimsConfirmedFault(t *testing.T) {
	p := ticketFor(t, "confirmed", ticketClaimsBlob(t, true, false))
	if p.FaultClaim != rca.FaultConfirmed || p.ClaimsVersion != rca.ClaimsVersion || p.HeadlineKey != rca.HeadlineConfirmedFault {
		t.Fatalf("claims: %+v", p)
	}
	if !strings.HasPrefix(p.LeadLine(), rca.PhraseConfirmedFault) || !strings.Contains(p.LeadLine(), "(unconfirmed)") {
		t.Fatalf("lead = %q", p.LeadLine())
	}
	if !strings.HasPrefix(p.ClaimsLine(), "Fault: Confirmed (independent sources) · Cause: Possibly") {
		t.Fatalf("claims line = %q", p.ClaimsLine())
	}
	assertNoPercentOrTierWording(t, p)
	if p.Verdict != "confirmed" || p.Urgency != 1 {
		t.Fatalf("the tier stays the priority input: verdict %q urgency %d", p.Verdict, p.Urgency)
	}
}

// Negative: the same confirmed tier with no independent pair (the engine's
// verdict floor) is never a confirmed fault in any ticket text.
func TestTicketFromClaimsConfirmedTierWithoutPair(t *testing.T) {
	p := ticketFor(t, "confirmed", ticketClaimsBlob(t, false, false))
	if p.FaultClaim != rca.FaultSuspected {
		t.Fatalf("FaultClaim = %q", p.FaultClaim)
	}
	for _, s := range []string{p.LeadLine(), p.ClaimsLine(), p.Title} {
		if strings.Contains(s, "Confirmed fault") || strings.Contains(s, "Confirmed (independent") || strings.HasPrefix(s, "Confirmed") {
			t.Fatalf("an unpaired confirmed tier worded as confirmed: %q", s)
		}
	}
	assertNoPercentOrTierWording(t, p)
}

// Contradictory: a suspected tier whose blob records a pair stays suspected
// (a recorded pair never lifts the tier); a ruled-out top names no cause.
func TestTicketFromClaimsContradictory(t *testing.T) {
	p := ticketFor(t, "suspected", ticketClaimsBlob(t, true, false))
	if p.FaultClaim != rca.FaultSuspected || strings.Contains(p.ClaimsLine(), "Confirmed") {
		t.Fatalf("suspected tier with a pair: %q / %q", p.FaultClaim, p.ClaimsLine())
	}
	q := ticketFor(t, "confirmed", ticketClaimsBlob(t, true, true))
	if q.FaultClaim == rca.FaultConfirmed || q.Cause != "" || !strings.HasSuffix(q.ClaimsLine(), "Cause: Not determined") {
		t.Fatalf("ruled-out top: fault %q cause %q line %q", q.FaultClaim, q.Cause, q.ClaimsLine())
	}
	assertNoPercentOrTierWording(t, q)
}

// Missing: no blob, or a malformed one → a suspected fault at most, cause not
// determined.
func TestTicketFromClaimsMissingBlob(t *testing.T) {
	for name, blob := range map[string]string{"no blob": "", "malformed": "{not json"} {
		p := ticketFor(t, "confirmed", blob)
		if p.FaultClaim == rca.FaultConfirmed || p.CauseWords() != "Not determined" || p.HeadlineKey != rca.HeadlineNotDetermined {
			t.Errorf("%s: fault %q cause %q key %q", name, p.FaultClaim, p.CauseWords(), p.HeadlineKey)
		}
		assertNoPercentOrTierWording(t, p)
	}
}
