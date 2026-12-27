// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"encoding/json"
	"maps"
	"os"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/rca"
	"netops/backend/internal/ticketing"
)

// rca_chain_test.go: the second half of src/correlation/test_rca_chain.py. The rows
// are what the engine stores for real collected events; from there this test runs the
// recovery logic, the report, the drawn path and the ticket.

type chainTrace struct {
	ID, At, Protocol string
	Reached          bool
	Port             int
	Routers          []string
}

type chainCase struct {
	Object  map[string]any   `json:"object"`
	Edges   []map[string]any `json:"edges"`
	Signals []map[string]any `json:"signals"`
}

func (c chainCase) input(traces []chainTrace, extra ...map[string]any) rca.ReportInput {
	sigs := append(append([]map[string]any{}, c.Signals...), extra...)
	rca.MergeTimelineEvidence(sigs, nil, c.Edges, asString(c.Object["trigger_signal"]))
	meta := rca.SettleConfirmation(c.Object, sigs, c.Edges)
	var cands []rca.PathCandidate
	for _, tr := range traces {
		at, _ := time.Parse(time.RFC3339, tr.At)
		p := rca.PathCandidate{ObservationID: tr.ID, VantageID: "prober-dal", Destination: "10.60.10.10", Method: "traceroute_" + tr.Protocol,
			Protocol: tr.Protocol, Port: tr.Port, ObservedAt: at, Reached: tr.Reached}
		for i, r := range tr.Routers {
			p.Hops = append(p.Hops, rca.MeasuredHop{TTL: i + 1, Name: r, Address: "10.0.0." + r, Replied: true})
		}
		cands = append(cands, p)
	}
	return rca.ReportInput{ID: asString(c.Object["correlation_id"]), Meta: meta, Signals: sigs, Edges: c.Edges,
		Policy: ticketing.DefaultIncidentPolicy("t1"), Now: rcaChainNow, PathFinding: rca.BuildPathFinding(sigs, cands, false, rca.TopologyContext{})}
}

var rcaChainNow = time.Date(2026, 12, 25, 20, 0, 0, 0, time.UTC)

// chainTicket is the ticket the sweeper would open, with its reason.
func chainTicket(in rca.ReportInput) (ticketing.Decision, ticketing.Payload) {
	view := rca.BuildPathView(in.ID, in.Meta, in.Signals, in.Edges)
	facts := buildCorrTicketFacts(in.Meta, in.Signals, view)
	return ticketing.EvalDecision(facts, in.Policy, nil, in.Now),
		buildTicketPayload(view.WithBrief(rca.BuildCaseBrief(in)), facts, in.Policy, "https://x")
}

func readChain(t *testing.T) map[string]struct {
	Cases  []chainCase                 `json:"cases"`
	Traces []chainTrace                `json:"traces"`
	Later  map[string][]map[string]any `json:"later"`
} {
	t.Helper()
	raw, err := os.ReadFile("testdata/rca_chain.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]struct {
		Cases  []chainCase                 `json:"cases"`
		Traces []chainTrace                `json:"traces"`
		Later  map[string][]map[string]any `json:"later"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// caseWith is the case of `name` that holds an event of this kind.
func caseWith(t *testing.T, name, kind string) (chainCase, []chainTrace) {
	t.Helper()
	doc, ok := readChain(t)[name]
	if !ok {
		t.Fatalf("no chain case %q", name)
	}
	// The case this kind of evidence opened; else the case that lists it under a cause.
	for _, c := range doc.Cases {
		for _, s := range c.Signals {
			if s["signal_id"] == c.Object["trigger_signal"] && s["kind"] == kind {
				return c, doc.Traces
			}
		}
	}
	for _, c := range doc.Cases {
		if strings.Contains(asString(c.Object["hypotheses"]), kind) {
			return c, doc.Traces
		}
	}
	t.Fatalf("%s: no case holds %s", name, kind)
	return chainCase{}, nil
}

func TestChainFromEventsToTicket(t *testing.T) {
	for name, want := range map[string]struct {
		fault, path, shown string
		opens              bool
		urgency            int
	}{
		"same-service": {rca.FaultConfirmed, rca.PathLocationUnknown, "own", true, 1},
		"two-services": {rca.FaultConfirmed, rca.PathLocationUnknown, "own", true, 1},
		// The check ran to a private address, and one failed check names no cause. Until
		// 3.20.0 these two read "possible internet provider" (owner review 2026-12-27).
		"other-port-traced": {rca.FaultObserved, rca.PathRelated, "other", false, 2},
		"icmp-traced":       {rca.FaultObserved, rca.PathRelated, "other", false, 2},
		// Not confirmed, so not urgent. They open because the policy opens a ticket for a
		// critical suspected fault with a named object.
		"moved-after-the-fault": {rca.FaultSuspected, rca.PathOtherTime, "new", true, 2},
		"left-before-the-fault": {rca.FaultSuspected, rca.PathOtherTime, "new", true, 2},
		"alternating-paths":     {rca.FaultSuspected, rca.PathConflict, "", true, 2},
	} {
		t.Run(name, func(t *testing.T) {
			c, traces := caseWith(t, name, "probe_loss")
			in := c.input(traces)
			rep := rca.BuildReport(in)
			dec, tick := chainTicket(in)
			f := rep.PathFinding
			t.Logf("fault=%s cause=%s path=%s ticket=%v (%s) urgency=%d | %s | %s | %s", rep.Claims.Fault.State, rep.Claims.RootCause.State,
				f.State, dec.Create, dec.Reason, tick.Urgency, rep.Brief.Headline.Text, rep.Brief.Finding.Text, rep.Brief.Location.Text)
			if rep.Claims.Fault.State != want.fault || tick.FaultClaim != want.fault {
				t.Errorf("fault: report %s, ticket %s, want %s", rep.Claims.Fault.State, tick.FaultClaim, want.fault)
			}
			if f.State != want.path || f.Path == nil || want.shown != "" && f.Path.ObservationID != want.shown {
				t.Errorf("path: %s %+v, want %s %s", f.State, f.Path, want.path, want.shown)
			}
			if dec.Create != want.opens || tick.Urgency != want.urgency {
				t.Errorf("ticket opens = %v (%s) urgency %d, want %v %d", dec.Create, dec.Reason, tick.Urgency, want.opens, want.urgency)
			}
			if rep.Claims.RootCause.State == rca.CauseConfirmed || rep.Brief.Incident.LocationVerified {
				t.Errorf("no record proves a cause or a location: %+v %+v", rep.Claims.RootCause, rep.Brief.Incident)
			}
			if tick.Brief.Finding != rep.Brief.Finding.Text || tick.Brief.Check != rep.Brief.Next.Check {
				t.Errorf("the ticket and the report disagree")
			}
			page, err := rca.RenderReportHTML(rep)
			if err != nil {
				t.Fatal(err)
			}
			for _, bad := range []string{"⟂", "contract §", "authoritative edge"} {
				if strings.Contains(string(page), bad) {
					t.Errorf("the document prints the engine's words: %q", bad)
				}
			}
			if named := strings.Contains(string(page), "Two independent sources measured the same fault ("); named && want.fault != rca.FaultConfirmed {
				t.Errorf("the document names a confirming pair for a suspected fault")
			}
			if len(rep.Quality.Errors) > 0 {
				t.Errorf("held as a draft: %+v", rep.Quality.Errors)
			}
		})
	}
}

// What a failed ping behind a tunnel may say (owner review 2026-12-27): one failure names no
// cause, all failures together name the part the checks share, and neither opens a ticket.
func TestChainChecksThroughATunnel(t *testing.T) {
	doc := readChain(t)
	for name, want := range map[string]struct{ fault, signature, headline string }{
		"one-remote-check": {rca.FaultObserved, "undetermined", "Packet loss of 100 % measured from site-a to 10.20.30.101"},
		"every-check":      {rca.FaultSuspected, "sig.ent.access.checking-side", "8 checks from site-a failed at about the same time"},
	} {
		t.Run(name, func(t *testing.T) {
			if n := len(doc[name].Cases); n != 1 {
				t.Fatalf("%d cases, want 1", n)
			}
			c := doc[name].Cases[0]
			in := c.input(nil)
			rep := rca.BuildReport(in)
			dec, tick := chainTicket(in)
			page, err := rca.RenderReportHTML(rep)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%s | %s | %s | %s", rep.Brief.Headline.Text, rep.Brief.Finding.Text, rep.Brief.Next.Text, dec.Reason)
			if top := asString(c.Object["top_hypothesis"]); top != want.signature || rep.Claims.Fault.State != want.fault {
				t.Errorf("signature %s fault %s, want %s %s", top, rep.Claims.Fault.State, want.signature, want.fault)
			}
			if dec.Create || rep.Brief.Incident.LocationVerified || rep.Claims.RootCause.State == rca.CauseConfirmed {
				t.Errorf("one checking point proves no cause and no location: %+v %+v", dec, rep.Brief.Incident)
			}
			if rep.Brief.Headline.Text != want.headline || tick.Title != want.headline {
				t.Errorf("headline %q, ticket %q, want %q", rep.Brief.Headline.Text, tick.Title, want.headline)
			}
			said := string(page) + tick.Title + tick.Cause + tick.Summary
			for _, bad := range []string{"IPsec", "internet provider", "ISP", "SaaS"} {
				if strings.Contains(said, bad) {
					t.Errorf("a failed ping names %q", bad)
				}
			}
		})
	}
}

// Recovery on the same rows: 8443 answers again, then 443 does.
func TestChainRecoveryIsPerService(t *testing.T) {
	c, traces := caseWith(t, "same-service", "probe_loss")
	clear := func(target string, port int) map[string]any {
		attrs, _ := json.Marshal(map[string]any{"probe_kind": "tcp", "target": target, "dst_port": port})
		return map[string]any{"signal_id": "clear-" + target, "kind": "probe_rtt_anomaly_clear", "modality_class": "active_probe", "observer_id": "prober-dal",
			"entity_type": "path", "entity_id": "prober-dal->10.60.10.10", "severity": "info", "ts": c.Signals[len(c.Signals)-1]["ts"], "attrs": string(attrs)}
	}
	state := func(extra ...map[string]any) string {
		for _, x := range extra {
			ts, err := time.Parse(time.RFC3339, asString(x["ts"]))
			if err != nil {
				t.Fatal(err)
			}
			x["ts"] = ts.Add(5 * time.Minute).Format("2006-01-02T15:04:05.000Z")
		}
		return rca.BuildReport(c.input(traces, extra...)).Brief.Now.Text
	}
	none, other, same := state(), state(clear("10.60.10.10:8443", 8443)), state(clear("10.60.10.10:443", 443))
	if other != none {
		t.Errorf("TCP/8443 answers, and the case of TCP/443 changes from %q to %q", none, other)
	}
	if same == none {
		t.Errorf("TCP/443 answers again and the case still says %q", same)
	}
}

// From the results of a check to the report, the ticket and the notification: three healthy
// intervals bring the service back, and never the BGP session that failed.
func TestChainAfterTheCase(t *testing.T) {
	c, traces := caseWith(t, "same-service", "probe_loss")
	later := readChain(t)["same-service"].Later
	before := rca.BuildReport(c.input(traces)).Brief
	for name, want := range map[string]struct {
		state, recovery string
		said, unsaid    []string
	}{
		"two-passes-only":  {"open", "not_observed", nil, []string{"check from prober-dal recovered"}},
		"other-port-back":  {"open", "not_observed", nil, []string{"check from prober-dal recovered"}},
		"other-place-back": {"open", "not_observed", nil, []string{"check from prober-dal recovered"}},
		"check-silent":     {"unknown", "not_observed", []string{"The check has sent no result since, so the present state is unknown."}, []string{"check from prober-dal recovered", "ecovered at"}},
		"service-back":     {"partial", "partial", []string{"The TCP/443 check from prober-dal recovered at 24 Dec 09:01:50 UTC. The path in use now is not verified. Recovery of the BGP session on wan-r2 remains unverified"}, []string{"Recovered:"}},
		"all-back":         {"recovered", "explicitly_confirmed", []string{"Recovered"}, []string{"not verified."}},
	} {
		t.Run(name, func(t *testing.T) {
			rows, ok := later[name]
			if !ok {
				t.Fatal("not in the golden file")
			}
			in := c.input(traces)
			in.LaterRecoveries = rca.LaterRecoveries(rows)
			rep := rca.BuildReport(in)
			_, tick := chainTicket(in)
			t.Logf("%s | %s | %s | %s", rep.Brief.Incident.State, rep.Brief.Subject, rep.Brief.Now.Text, rep.States.RecoveryBasis)
			if rep.Brief.Incident.State != want.state || rep.States.Recovery != want.recovery {
				t.Errorf("state %q recovery %q, want %q %q", rep.Brief.Incident.State, rep.States.Recovery, want.state, want.recovery)
			}
			if name == "all-back" {
				const says = "Recovered. The BGP session and connectivity check recovered. Monitor for recurrence. The underlying cause remains undetermined."
				if d := rep.Decision; d.Decision != "Monitor" || !strings.HasPrefix(d.Reason, says) {
					t.Errorf("decision %q: %q, want Monitor: %q", d.Decision, d.Reason, says)
				}
			}
			for _, w := range want.said {
				if !strings.Contains(rep.Brief.Now.Text, w) {
					t.Errorf("%q is not in %q", w, rep.Brief.Now.Text)
				}
			}
			for _, w := range want.unsaid {
				if strings.Contains(rep.Brief.Now.Text+rep.Brief.Subject, w) {
					t.Errorf("%q must not be in %q", w, rep.Brief.Now.Text)
				}
			}
			if tick.Brief.Now != rep.Brief.Now.Text {
				t.Errorf("the ticket says %q, the report %q", tick.Brief.Now, rep.Brief.Now.Text)
			}
			// PagerDuty is resolved, and "recovered" is sent, only when everything came back.
			closed := in
			closed.Meta = maps.Clone(in.Meta)
			closed.Meta["state"] = "closed"
			if v := recoveryVerdictOf(rca.BuildReport(closed)); v.Recovered != (name == "all-back") {
				t.Errorf("the gate that resolves a page reads recovered = %v", v.Recovered)
			}
			// A ticket is updated when a fault ends, and not for another result of the check.
			if changed := rep.Brief.Key != before.Key; changed != (want.recovery != "not_observed") {
				t.Errorf("ticket update = %v for state %q", changed, want.state)
			}
		})
	}
}
