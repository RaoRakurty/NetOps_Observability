// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ticketing

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// claimsPayload is a confirmed fault with a possible cause: what the claim
// model gives a case the engine confirmed with an independent pair.
func claimsPayload() Payload {
	return Payload{
		CorrObjectID: "11111111-2222-4333-8444-555555555555", Title: "Confirmed fault on edge-1",
		Verdict: "confirmed", Confidence: 0.83, Summary: "Fault confirmed by independent sources.",
		ClaimsVersion: "claims/1", HeadlineKey: "confirmed_fault",
		Headline:   "Confirmed fault — cause not determined. Possibly because of a WAN circuit flap (unconfirmed).",
		FaultClaim: ClaimFaultConfirmed, CauseClaim: ClaimCausePossible, Cause: "a WAN circuit flap",
		AffectedScope: "edge-1", RecommendedAction: "Check the circuit.", RCAURL: "https://x/rca",
	}
}

// renderedTexts is every human-read text a destination gets for p.
func renderedTexts(t *testing.T, p Payload) map[string]string {
	t.Helper()
	slack, err := json.Marshal(slackTicketMessage("opened", p))
	if err != nil {
		t.Fatal(err)
	}
	teams, err := json.Marshal(teamsTicketMessage("opened", p))
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"servicenow description": snowDescription(p),
		"slack":                  string(slack),
		"teams":                  string(teams),
	}
}

// Positive: a confirmed fault says so, says the cause is not determined, names
// the possible cause as unconfirmed, and shows no percentage anywhere.
func TestTicketTextConfirmedFaultFromClaims(t *testing.T) {
	p := claimsPayload()
	if got := p.ClaimsLine(); got != "Fault: Confirmed (independent sources) · Cause: Possibly a WAN circuit flap (unconfirmed)" {
		t.Fatalf("ClaimsLine = %q", got)
	}
	for dest, text := range renderedTexts(t, p) {
		if !strings.Contains(text, "Confirmed (independent sources)") || !strings.Contains(text, "(unconfirmed)") {
			t.Errorf("%s: claims missing:\n%s", dest, text)
		}
		if strings.Contains(text, "%") || strings.Contains(text, "83") {
			t.Errorf("%s: a confidence percentage or rank leaked:\n%s", dest, text)
		}
		if strings.Contains(text, "Verdict") {
			t.Errorf("%s: worded from the verdict tier:\n%s", dest, text)
		}
		if strings.Contains(text, "Confirmed cause") || strings.Contains(text, "Confirmed: a WAN") {
			t.Errorf("%s: a confirmed fault worded as a confirmed cause:\n%s", dest, text)
		}
	}
	if !strings.HasPrefix(snowDescription(p), "Correlix Problem: P-") ||
		!strings.Contains(snowDescription(p), "Confirmed fault — cause not determined.") {
		t.Fatalf("description must lead with the claim model's headline:\n%s", snowDescription(p))
	}
}

// Negative: the confirmed tier with a suspected Fault claim (no independent
// pair, e.g. the verdict floor) never reads as a confirmed fault.
func TestTicketTextConfirmedTierWithoutPairIsSuspected(t *testing.T) {
	p := claimsPayload()
	p.FaultClaim, p.HeadlineKey = ClaimFaultSuspected, "possible_cause"
	p.Headline = "Possibly because of a WAN circuit flap"
	for dest, text := range renderedTexts(t, p) {
		if strings.Contains(text, "Confirmed (independent sources)") || strings.Contains(text, "Confirmed fault —") {
			t.Errorf("%s: an unpaired confirmed tier worded as a confirmed fault:\n%s", dest, text)
		}
		if !strings.Contains(text, "Suspected") {
			t.Errorf("%s: fault should read Suspected:\n%s", dest, text)
		}
	}
}

// Contradictory: a headline or cause stronger than the fault claim is never
// shown as such. A confirmed-cause headline over a suspected fault falls back
// to the claims line, and the cause reads as possible.
func TestTicketTextContradictoryClaimsFailClosed(t *testing.T) {
	p := claimsPayload()
	p.FaultClaim, p.CauseClaim = ClaimFaultSuspected, ClaimCauseConfirmed
	p.HeadlineKey, p.Headline = "confirmed_cause", "Confirmed cause: a WAN circuit flap"
	if got := p.LeadLine(); strings.Contains(got, "Confirmed cause") {
		t.Fatalf("LeadLine kept a cause headline over a suspected fault: %q", got)
	}
	if got := p.CauseWords(); got != "Possibly a WAN circuit flap (unconfirmed)" {
		t.Fatalf("CauseWords = %q", got)
	}
	// A confirmed-fault headline over a suspected claim is dropped too.
	p.HeadlineKey, p.Headline, p.CauseClaim = "confirmed_fault", "Confirmed fault — cause not determined.", ClaimCausePossible
	if strings.Contains(p.LeadLine(), "Confirmed fault") {
		t.Fatalf("LeadLine = %q", p.LeadLine())
	}
	// Both confirmed: the cause is stated.
	p.FaultClaim, p.CauseClaim, p.HeadlineKey, p.Headline = ClaimFaultConfirmed, ClaimCauseConfirmed, "confirmed_cause", "Confirmed cause: a WAN circuit flap"
	if p.CauseWords() != "Confirmed: a WAN circuit flap" || p.LeadLine() != "Confirmed cause: a WAN circuit flap" {
		t.Fatalf("both confirmed: %q / %q", p.CauseWords(), p.LeadLine())
	}
}

// Missing: an outbox item queued before C5 carries no claims. A confirmed tier
// then reads as a suspected fault (what the tier establishes without the pair)
// and the cause as not determined; an unknown state is the same.
func TestTicketTextMissingClaimsFailClosed(t *testing.T) {
	for name, p := range map[string]Payload{
		"pre-C5 payload": {Verdict: "confirmed", Confidence: 0.9, Title: "x", CorrObjectID: "y"},
		"unknown states": {Verdict: "confirmed", FaultClaim: "certain", CauseClaim: "proven", Cause: "z"},
	} {
		if p.FaultWords() != "Suspected" || p.CauseWords() != "Not determined" {
			t.Errorf("%s: %q / %q", name, p.FaultWords(), p.CauseWords())
		}
		if p.LeadLine() != p.ClaimsLine() {
			t.Errorf("%s: LeadLine %q", name, p.LeadLine())
		}
	}
	if (Payload{Verdict: "undetermined"}).FaultWords() != "Observed, not confirmed" {
		t.Fatal("undetermined tier with no claims")
	}
	// A possible cause with no named subject is not a cause.
	if (Payload{FaultClaim: ClaimFaultConfirmed, CauseClaim: ClaimCausePossible}).CauseWords() != "Not determined" {
		t.Fatal("unnamed cause")
	}
}

// One update note per change of claims: the claims are in the payload hash, so
// a claims change is a new update; the same claims re-rendered are not.
func TestPayloadHashMovesWithTheClaims(t *testing.T) {
	a, b := claimsPayload(), claimsPayload()
	if PayloadHash(a) != PayloadHash(b) {
		t.Fatal("same claims, different hash")
	}
	b.FaultClaim = ClaimFaultSuspected
	if PayloadHash(a) == PayloadHash(b) {
		t.Fatal("a Fault claim change must be a new update")
	}
	c := claimsPayload()
	c.ClaimsVersion = "claims/2"
	if PayloadHash(a) == PayloadHash(c) {
		t.Fatal("a claims version change must be a new update")
	}
}

// Operator-text rewriting (device ids → hostnames) reaches the headline and the
// cause too, never the ids.
func TestWithOperatorTextRewritesClaims(t *testing.T) {
	p := claimsPayload()
	p.Cause, p.Headline = "a fault on dev-1", "Confirmed fault — cause not determined. Possibly because of a fault on dev-1 (unconfirmed)."
	q := p.WithOperatorText(func(s string) string { return strings.ReplaceAll(s, "dev-1", "edge-host") })
	if !strings.Contains(q.Cause, "edge-host") || !strings.Contains(q.Headline, "edge-host") {
		t.Fatalf("claims text not rewritten: %+v", q)
	}
	if q.FaultClaim != p.FaultClaim || q.ClaimsVersion != p.ClaimsVersion || q.CorrObjectID != p.CorrObjectID {
		t.Fatal("machine fields must not be rewritten")
	}
}

// PagerDuty: the responder reads headline / fault / cause; the tier stays a
// machine value; no confidence is sent.
func TestPagerDutyDetailsCarryClaimsNotConfidence(t *testing.T) {
	f := newFakePD()
	defer f.srv.Close()
	p := claimsPayload()
	if _, err := f.adapter().CreateIncident(context.Background(), f.cfg("t_a"), p); err != nil {
		t.Fatalf("create: %v", err)
	}
	evs := f.all()
	if len(evs) != 1 {
		t.Fatalf("events: %d", len(evs))
	}
	got := evs[0]
	details, _ := got["payload"].(map[string]any)["custom_details"].(map[string]any)
	if details == nil {
		t.Fatalf("no custom_details: %v", got)
	}
	if _, has := details["confidence"]; has {
		t.Fatalf("confidence must not be sent: %v", details)
	}
	if details["fault"] != "Confirmed (independent sources)" || details["claims_version"] != "claims/1" ||
		!strings.HasPrefix(details["headline"].(string), "Confirmed fault — cause not determined.") {
		t.Fatalf("details: %v", details)
	}
	if details["verdict"] != "confirmed" {
		t.Fatalf("the tier stays a machine value: %v", details["verdict"])
	}
}
