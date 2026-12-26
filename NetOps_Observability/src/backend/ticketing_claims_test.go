// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// ticketing_claims_test.go — RCA claims C5: a ticket words the fault and its
// cause from the case's claims, end to end (object row → path view → payload →
// the text a person reads), never from the verdict tier and never with a
// percentage; the tier stays the priority input.

import (
	"context"
	"encoding/json"
	"html"
	"os"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/credscrub"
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

// TestTicketsSayWhatTheReportSays builds tickets from cases as the sweeper does
// and checks them against the RCA report of the same case. The payloads feed the
// per-destination rendering test (internal/ticketing/brief_text_test.go).
func TestTicketsSayWhatTheReportSays(t *testing.T) {
	sig := func(id, kind, lane, observer, typ, entity, ts, attrs string) map[string]any {
		return map[string]any{"signal_id": id, "kind": kind, "modality_class": lane, "observer_id": observer, "entity_type": typ,
			"entity_id": entity, "severity": "crit", "ts": ts, "attached": true, "value": float64(0), "baseline": float64(0), "attrs": attrs}
	}
	meta := func(tier, hyp string, pair []string, devices string) map[string]any {
		v := map[string]any{"verdict_tier": tier, "owner": "netops"}
		if pair != nil {
			v["independent_pair"] = pair
		}
		b, err := json.Marshal(map[string]any{"ranking": map[string]any{"hypotheses": []map[string]any{{"id": hyp, "title": "Provider edge fault", "confidence": 0.5, "satisfied": []string{"x"}, "verdict": v}}}})
		if err != nil {
			t.Fatal(err)
		}
		if hyp == "" {
			b = []byte("{}")
		}
		return map[string]any{"verdict_tier": tier, "state": "open", "top_hypothesis": hyp, "tenant_id": "t_a", "affected": devices, "hypotheses": string(b),
			"window_start": "2026-07-12 18:00:00", "window_end": "2026-07-12 18:10:00"}
	}
	bgp := sig("s1", "bgp_adjacency_change", "control_plane", "wan-r2", "device", "wan-r2:192.0.2.5", "2026-07-12 18:00:00", `{"peer":"192.0.2.5","state":"down"}`)
	probe := sig("s2", "probe_loss", "active_probe", "prober-dal", "path", "prober-dal->10.60.10.10", "2026-07-12 18:05:00", `{"probe_kind":"icmp"}`)
	clear := sig("s3", "bgp_adjacency_change_clear", "control_plane", "wan-r2", "device", "wan-r2:192.0.2.5", "2026-07-12 18:20:00", `{"peer":"192.0.2.5","state":"established"}`)
	// The engine confirms a routing session with a check only when the measured
	// path of that check crosses the device (src/correlation/test_report_example_verdicts.py
	// pins it), and it records that relation as an edge.
	crosses := []map[string]any{{"from_node": "device:wan-r2:192.0.2.5:bgp_adjacency_change", "to_node": "path:prober-dal->10.60.10.10:probe_loss", "grounding_kind": "topo", "grounding_ref": "path:obs-1"}}
	const egress = "sig.ent.middle-mile.dia-egress-corroborated"
	cases := map[string]rca.ReportInput{
		"1 BGP session down on the path of a failed check":    {Meta: meta("confirmed", egress, []string{"wan-r2", "prober-dal"}, `{"devices":["wan-r2"]}`), Signals: []map[string]any{bgp, probe}, Edges: crosses},
		"4 stored as confirmed, but nothing connects the two": {Meta: meta("confirmed", egress, []string{"wan-r2", "prober-dal"}, `{"devices":["wan-r2"]}`), Signals: []map[string]any{bgp, probe}},
		"2 the same session, recovered later":                 {Meta: meta("suspected", egress, nil, `{"devices":["wan-r2"]}`), Signals: []map[string]any{bgp}, LaterRecoveries: []map[string]any{clear}},
		"3 one failed check, nothing else seen":               {Meta: meta("suspected", "", nil, `{"paths":["prober-dal->10.60.10.10"]}`), Signals: []map[string]any{probe}},
	}
	now := time.Date(2026, 7, 12, 19, 0, 0, 0, time.UTC)
	got := map[string]ticketing.Payload{}
	for name, in := range cases {
		in.ID, in.Now, in.Policy = "11111111-2222-4333-8444-555555555555", now, ticketing.DefaultIncidentPolicy("t_a")
		view := rca.BuildPathView(in.ID, in.Meta, in.Signals, in.Edges)
		facts := buildCorrTicketFacts(in.Meta, in.Signals, view)
		p := buildTicketPayload(view.WithBrief(rca.BuildCaseBrief(in)), facts, in.Policy, "https://correlix.example")
		rep := rca.BuildReport(in)
		if p.Title != rep.Brief.Subject || p.Brief.Finding != rep.Brief.Finding.Text || p.Brief.Location != rep.Brief.Location.Text || p.Brief.Now != rep.Brief.Now.Text || p.Brief.Impact != rep.Brief.Impact.Text ||
			p.Brief.Check != rep.Brief.Next.Check || p.Brief.Team != rep.Brief.Next.Owner || p.FaultClaim != rep.Claims.Fault.State || p.CauseClaim != rep.Claims.RootCause.State {
			t.Errorf("%s: the ticket and the report disagree:\n%+v\n%+v", name, p.Brief, rep.Brief)
		}
		// The document (browser print and PDF, appendix included) and Iris repeat the
		// same sentences.
		doc, err := rca.RenderReportHTML(rep)
		if err != nil {
			t.Fatal(err)
		}
		iris := aiCaseReport(rep.Brief)
		for what, s := range map[string]string{"finding": p.Brief.Finding, "current state": p.Brief.Now, "impact": p.Brief.Impact, "first check": p.Brief.Check} {
			if !strings.Contains(string(doc), html.EscapeString(s)) {
				t.Errorf("%s: the document does not print the ticket's %s: %q", name, what, s)
			}
		}
		if iris == nil || iris.Finding != p.Brief.Finding || iris.Now != p.Brief.Now || iris.Impact != p.Brief.Impact || iris.Check != p.Brief.Check || iris.Team != p.Brief.Team {
			t.Errorf("%s: Iris and the ticket disagree:\n%+v\n%+v", name, iris, p.Brief)
		}
		if len(rep.Actions) == 0 || rep.Actions[0].Action != p.Brief.Check {
			t.Errorf("%s: the report's first action is not the ticket's first check", name)
		}
		got[name] = p
	}
	if r := got["2 the same session, recovered later"].Brief.Now; !strings.Contains(r, "18:20") {
		t.Errorf("a recovery the report shows is missing from the ticket: %q", r)
	}
	b, err := json.MarshalIndent(got, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	const file = "internal/ticketing/testdata/brief_payloads.golden.json"
	if os.Getenv("RCA_UPDATE_SNAPSHOTS") == "1" {
		if err := os.MkdirAll("internal/ticketing/testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(want)) != string(b) {
		t.Fatalf("ticket payloads drifted from %s; regenerate with RCA_UPDATE_SNAPSHOTS=1, then the ticketing golden", file)
	}
}

// A ticket leaves the platform, so a configured credential inside an evidence
// attribute never reaches its text.
func TestTicketBriefMasksConfiguredCredentials(t *testing.T) {
	const community = "s3cretC0mmunity"
	s := aiCfgTestServer(t)
	s.credScrub = credscrub.New(func(context.Context) ([]credscrub.Value, error) {
		return []credscrub.Value{{Tenant: "t_a", Text: community}}, nil
	})
	if err := s.credScrub.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	claimsCH(t, nil)
	meta := map[string]any{"verdict_tier": "suspected", "state": "open", "tenant_id": "t_a", "window_start": "2026-07-12 18:00:00", "window_end": "2026-07-12 18:10:00"}
	sigs := []map[string]any{{"signal_id": "s1", "kind": "bgp_adjacency_change", "modality_class": "control_plane", "observer_id": "wan-r2", "entity_type": "device",
		"entity_id": "wan-r2", "severity": "crit", "ts": "2026-07-12 18:00:00", "attached": true, "attrs": `{"peer":"192.0.2.5","state":"down","reason":"` + community + `"}`}}
	b, err := json.Marshal(s.ownerCaseBrief(context.Background(), claimsOwnID, meta, sigs, nil, time.Date(2026, 7, 12, 19, 0, 0, 0, time.UTC)))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), community) {
		t.Fatalf("a credential reached the ticket text: %s", b)
	}
	if !strings.Contains(string(b), "192.0.2.5") {
		t.Fatalf("the evidence itself is missing: %s", b)
	}
}
