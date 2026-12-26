// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"strings"
	"testing"
	"time"

	"netops/backend/internal/ticketing"
)

// ticket_effect_test.go — what naming the affected object may and may not do to a
// ticket (owner approval 2026-12-25, section 5).

func serviceCase(verdict string) (map[string]any, []map[string]any) {
	meta := testMeta("open", verdict, "sig.ent.cloud.lb-target-health-failure", nil)
	meta["affected"] = `{"services":["shop-lb"]}`
	return meta, []map[string]any{testSig("lb_target_unhealthy", "control_plane", "cloud-api", "service", "shop-lb", "warn", "2026-07-12 18:00:00", true, nil)}
}

func factsOf(meta map[string]any, sigs []map[string]any) ticketing.CorrFacts {
	return TicketFacts(meta, sigs, BuildPathView("a4249340-0000-4000-8000-000000000000", meta, sigs, nil))
}

// A named object makes a ticket possible. It says nothing about customers.
func TestAnIdentifiedObjectIsNotCustomerImpact(t *testing.T) {
	meta, sigs := serviceCase("suspected")
	f := factsOf(meta, sigs)
	if !f.HasAffectedEntity || !strings.Contains(f.AffectedScope, "shop-lb") {
		t.Fatalf("the service is not named: %+v", f)
	}
	if f.PeakSeverity != "warn" {
		t.Errorf("naming an object changed the severity to %q", f.PeakSeverity)
	}
	// The same case with and without the name: nothing measured has changed.
	impact := func(affected string) (string, string) {
		m := testMeta("open", "suspected", "sig.ent.cloud.lb-target-health-failure", nil)
		m["affected"] = affected
		b := BuildReport(ReportInput{ID: "a4249340-0000-4000-8000-000000000000", Meta: m, Signals: sigs,
			Policy: ticketing.DefaultIncidentPolicy("t1"), Now: time.Date(2026, 7, 12, 20, 0, 0, 0, time.UTC)}).Brief
		return b.Incident.CustomerImpact, b.Impact.Text
	}
	named, namedText := impact(`{"services":["shop-lb"]}`)
	unnamed, unnamedText := impact(`{}`)
	if named != unnamed || namedText != unnamedText || named == "confirmed" {
		t.Errorf("customer impact changed with the name: %s %q, was %s %q", named, namedText, unnamed, unnamedText)
	}
	// The default policy still holds a suspected fault that is not critical.
	if d := ticketing.EvalDecision(f, ticketing.DefaultIncidentPolicy("t1"), nil, f.WindowEnd); d.Create {
		t.Errorf("a suspected fault opened a ticket because its object has a name: %s", d.Reason)
	}
}

// One case, one ticket: a repeat, a flap and a recent close open nothing more.
func TestAnIdentifiedObjectOpensOneTicketOnly(t *testing.T) {
	f := factsOf(serviceCase("suspected"))
	f.Verdict = "confirmed"
	pol, now := ticketing.DefaultIncidentPolicy("t1"), time.Date(2026, 7, 12, 18, 10, 0, 0, time.UTC)
	build := func() ticketing.Payload { return ticketing.Payload{Title: "x"} }
	if a := ticketing.DecideSweepAction(f, pol, nil, now, build); a.Kind != "create" {
		t.Fatalf("a confirmed fault on a named service opened nothing: %+v", a)
	}
	hash := ticketing.PayloadHash(build())
	for _, status := range []string{"open", "updated", "cleared"} {
		link := &ticketing.Link{Status: status, TicketNumber: "INC1", LastPayloadHash: hash, LastSyncedAt: &now}
		for i := range 5 { // the sweep sees the same case every minute
			if a := ticketing.DecideSweepAction(f, pol, link, now.Add(time.Duration(i)*time.Minute), build); a.Kind != "" {
				t.Errorf("%s ticket, sweep %d: %q", status, i, a.Kind)
			}
		}
	}
	pol.SuppressFlappingSeconds, pol.RequirePersistenceSeconds = 900, 0
	resolved := &ticketing.Link{Status: "resolved", LastSyncedAt: &now, LastPayloadHash: hash}
	if a := ticketing.DecideSweepAction(f, pol, resolved, now.Add(5*time.Minute), build); a.Kind != "" {
		t.Errorf("a flap within the suppression window opened a second ticket")
	}
	if a := ticketing.DecideSweepAction(f, pol, resolved, now.Add(20*time.Minute), build); a.Kind != "create" {
		t.Errorf("the window never ends: %+v", a)
	}
}

// Behind a leader that only names the symptom, a runner-up short of its own
// evidence is not printed as the cause.
func TestARunnerUpWithoutItsEvidenceIsNotTheCause(t *testing.T) {
	hyps := []rcaHypothesis{
		{ID: "a", Type: "symptom classification", CandidacyState: "active"},
		{ID: "ipsec", CandidacyState: "active", Missing: []string{"ipsec_tunnel_status"}},
		{ID: "optics", CandidacyState: "active"},
	}
	if h := firstLiveCauseHypothesis(hyps); h == nil || h.ID != "optics" {
		t.Errorf("got %+v, want the one whose evidence is complete", h)
	}
	if h := firstLiveCauseHypothesis(hyps[:2]); h != nil {
		t.Errorf("%s was named with its required observation missing", h.ID)
	}
	hyps[1].Type = "cause"
	if h := firstLiveCauseHypothesis(hyps[1:]); h == nil || h.ID != "ipsec" {
		t.Error("the leading explanation itself is still named, with what it lacks")
	}
}

// The reasons a check does not support a fault reach the reader in plain words.
func TestCheckDoubtsReachTheReport(t *testing.T) {
	for _, s := range []string{
		"confirming observations not related: the path of this check varies: recent traces do not all cross wan-r2, so the failed packets may have taken another way",
		"confirming observations not related: checks from probe-hq also failed toward 3 destinations whose measured paths cross no reported fault, so the checking point itself may be at fault",
	} {
		got := rcaHumanEvidenceMissing("sig.ent.x.y: "+s, rcaHypBlob{})
		if !strings.Contains(got, "may ") || strings.Contains(got, "connects them") || strings.Contains(got, "sig.ent") {
			t.Errorf("%q became %q", s, got)
		}
		t.Log(got)
	}
	// The engine quotes the same reason twice, and names the pair it then refused.
	left := "the traffic of this check had left wan-r2 before the check failed"
	got := FriendlyReasons([]string{"independent confirming pair: prober-dal ⟂ wan-r2 across 2 source classes (both trusted, non-fate-shared)", left,
		"no authoritative edge: this object is held together only by " + left + " — an observed path/endpoint/flow relationship is required to confirm (contract §3/§4)"})
	if len(got) != 1 || got[0] != "The traffic of this check had left wan-r2 before the check failed. The two observations do not confirm one fault." {
		t.Errorf("reasons = %q", got)
	}
	if got := FriendlyReasons([]string{"no authoritative edge: this object is held together only by candidate (shared-token / name-similarity) relationships"}); !strings.HasPrefix(got[0], "Nothing observed joins") {
		t.Errorf("reason = %q", got)
	}
}

// A case that loses its confirmation keeps its assessment: no document is made
// automatically, but the evidence, the possible cause and the first check stay.
func TestADowngradedCaseKeepsItsAssessment(t *testing.T) {
	c := readingCases(t)[0] // interface errors and packet loss, joined by a measured path
	before := BuildReport(c.in)
	c.in.Edges = nil // nothing observed joins the two any more
	after := BuildReport(c.in)
	if before.Claims.Fault.State != FaultConfirmed || after.Claims.Fault.State != FaultSuspected {
		t.Fatalf("fault %s, then %s", before.Claims.Fault.State, after.Claims.Fault.State)
	}
	if !strings.HasPrefix(after.Brief.Incident.Established, "Fault suspected, not confirmed.") {
		t.Errorf("established: %q", after.Brief.Incident.Established)
	}
	if after.Claims.RootCause.Subject != before.Claims.RootCause.Subject || after.Claims.RootCause.Subject == "" {
		t.Errorf("the possible cause was %q, now %q", before.Claims.RootCause.Subject, after.Claims.RootCause.Subject)
	}
	if after.Brief.Headline.Text != before.Brief.Headline.Text ||
		// "Also recorded" becomes "On the same device": the link is gone, the error count is not.
		!strings.Contains(after.Brief.Finding.Text, "errors increased on Gi0/0/1 of wan-r4 at 19:41 UTC") ||
		after.Brief.Next.Check != before.Brief.Next.Check || len(after.Brief.Next.Outcomes) == 0 ||
		len(after.Brief.Evidence) != len(before.Brief.Evidence) {
		t.Error("the downgrade removed what an engineer needs")
	}
	if len(after.Quality.Errors) > 0 {
		t.Errorf("held as a draft: %+v", after.Quality.Errors)
	}
}
