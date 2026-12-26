// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"strings"
	"testing"
	"time"

	"netops/backend/internal/rca"
	"netops/backend/internal/ticketing"
)

// ticket_objects_test.go: what a case about a service, a cloud object or an access
// point does to its ticket, from the stored case to the ticket fields (owner spec
// 2026-12-25, section 7). Urgency 1 is the ticket field, never "P1".

type ticketOutcome struct {
	action            string
	urgency, impact   int
	severity          string
	customer, subject string
	payload           ticketing.Payload
	facts             ticketing.CorrFacts
}

var ticketNow = time.Date(2026, 7, 12, 18, 10, 0, 0, time.UTC)

func ticketOf(t *testing.T, tier, affected string, link *ticketing.Link, sigs ...map[string]any) ticketOutcome {
	t.Helper()
	const id = "a4249340-0000-4000-8000-000000000000"
	meta := testMeta("open", tier, "sig.ent.x.y", nil)
	meta["affected"] = affected
	if tier == "confirmed" { // the two sources and the relation the engine stored
		meta = testMeta("open", tier, "sig.ent.wan-edge.bgp-peer-down", map[string]any{"id": "sig.ent.wan-edge.bgp-peer-down", "title": "BGP session down",
			"confidence": 0.9, "satisfied": []string{"bgp_adjacency_change", "probe_loss"},
			"verdict": map[string]any{"verdict_tier": tier, "owner": "netops", "independent_pair": []string{"wan-r2", "prober-dal"}}})
		meta["affected"] = affected
	}
	edges := []map[string]any{{"from_node": "device:wan-r2:bgp_adjacency_change", "to_node": "path:prober-dal->10.60.10.10:probe_loss", "grounding_kind": "topo", "grounding_ref": "path:obs-1"}}
	in := rca.ReportInput{ID: id, Meta: meta, Signals: sigs, Edges: edges, Policy: ticketing.DefaultIncidentPolicy("t1"), Now: ticketNow}
	view := rca.BuildPathView(id, meta, sigs, edges)
	facts := buildCorrTicketFacts(meta, sigs, view)
	brief := rca.BuildCaseBrief(in)
	build := func() ticketing.Payload { return buildTicketPayload(view.WithBrief(brief), facts, in.Policy, "") }
	p := build()
	return ticketOutcome{action: ticketing.DecideSweepAction(facts, in.Policy, link, ticketNow, build).Kind, urgency: p.Urgency, impact: p.Impact,
		severity: facts.PeakSeverity, customer: brief.Incident.CustomerImpact, subject: p.Title, payload: p, facts: facts}
}

func objectSig(kind, lane, observer, typ, id, sev string) map[string]any {
	return testSig(kind, lane, observer, typ, id, sev, "2026-07-12 18:00:00", true, nil)
}

// A critical suspected fault opens a ticket once its object is named. The name
// changes nothing else: not the severity, the ticket impact or the customer impact.
func TestSuspectedFaultOnANewlyNamedObject(t *testing.T) {
	for _, c := range []struct{ what, object, affected, kind, typ string }{
		{"service", "checkout", `{"services":["checkout"]}`, "lb_target_unhealthy", "service"},
		{"cloud object", "tgw-0a1b", `{"cloud_resources":["tgw-0a1b"]}`, "cloud_gateway_blackhole_drop", "cloud_resource"},
		{"access point", "ap-floor3-12", `{"access_points":["ap-floor3-12"]}`, "wireless_ap_down", "access_point"},
	} {
		for sev, want := range map[string]string{"crit": "create", "high": "", "warn": ""} {
			// Two sources: one source alone never makes a critical case (rca_case_severity.go).
			sigs := []map[string]any{objectSig(c.kind, "control_plane", "controller-1", c.typ, c.object, sev), objectSig(c.kind, "device_telemetry", "poller-1", c.typ, c.object, sev)}
			named, bare := ticketOf(t, "suspected", c.affected, nil, sigs...), ticketOf(t, "suspected", `{}`, nil, sigs...)
			if named.action != want {
				t.Errorf("%s, %s: action %q, want %q (scope %q)", c.what, sev, named.action, want, named.facts.AffectedScope)
			}
			if !strings.Contains(named.facts.AffectedScope, c.object) {
				t.Errorf("%s: the ticket scope does not name %s: %q", c.what, c.object, named.facts.AffectedScope)
			}
			if named.severity != sev || named.severity != bare.severity || named.impact != bare.impact || named.urgency != bare.urgency || named.customer != bare.customer {
				t.Errorf("%s, %s: naming the object changed the ticket: %+v\nwithout the name: %+v", c.what, sev, named, bare)
			}
			if named.urgency == 1 || named.customer == "confirmed" {
				t.Errorf("%s, %s: a suspected fault has urgency %d and customer impact %q", c.what, sev, named.urgency, named.customer)
			}
		}
	}
}

// A confirmed fault opens a ticket at urgency 1. Its impact stays "not measured"
// until user traffic was measured, and a failed check is not user traffic.
func TestConfirmedFaultWithAndWithoutMeasuredImpact(t *testing.T) {
	bgp := testSig("bgp_adjacency_change", "control_plane", "wan-r2", "device", "wan-r2", "crit", "2026-07-12 18:00:00", true, map[string]any{"attrs": `{"peer":"192.0.2.5","state":"down"}`})
	check := testSig("probe_loss", "active_probe", "prober-dal", "path", "prober-dal->10.60.10.10", "crit", "2026-07-12 18:02:00", true,
		map[string]any{"attrs": `{"probe_kind":"tcp","target":"10.60.10.10:443"}`, "probe_scope": "customer_path", "value": 100.0})
	users := testSig("lb_5xx", "passive_flow", "lb-1", "app", "crm", "high", "2026-07-12 18:03:00", true, map[string]any{"value": 12.0, "baseline": 0.4, "metric_name": "error_pct"})
	without := ticketOf(t, "confirmed", `{"devices":["wan-r2"]}`, nil, bgp, check)
	with := ticketOf(t, "confirmed", `{"devices":["wan-r2"]}`, nil, bgp, check, users)
	for what, o := range map[string]ticketOutcome{"without": without, "with": with} {
		if o.action != "create" || o.urgency != 1 || o.payload.FaultClaim != "confirmed" {
			t.Errorf("%s measured impact: %q, urgency %d, fault %q", what, o.action, o.urgency, o.payload.FaultClaim)
		}
	}
	t.Logf("without: %s | %s", without.customer, without.payload.Brief.Impact)
	t.Logf("with: %s | %s", with.customer, with.payload.Brief.Impact)
	if without.customer == "confirmed" || without.customer == with.customer {
		t.Errorf("customer impact: %q without a measurement, %q with one", without.customer, with.customer)
	}
	if without.impact != with.impact {
		t.Errorf("the ticket impact field is a policy value and must not move by itself: %d, %d", without.impact, with.impact)
	}
}

// One failed check is no independent evidence, even on a customer path.
func TestFailedCustomerPathCheckAloneOpensNothing(t *testing.T) {
	o := ticketOf(t, "suspected", `{"paths":["prober-dal->10.60.10.10"]}`, nil, testSig("probe_loss", "active_probe", "prober-dal", "path", "prober-dal->10.60.10.10", "crit",
		"2026-07-12 18:02:00", true, map[string]any{"attrs": `{"probe_kind":"tcp","target":"10.60.10.10:443"}`, "probe_scope": "customer_path", "value": 100.0}))
	if o.action != "" || o.customer == "confirmed" {
		t.Errorf("action %q, customer impact %q", o.action, o.customer)
	}
}

// Two services on one address fail together: both are named, and the ticket is one.
func TestTwoServicesOnOneAddressShareOneTicket(t *testing.T) {
	bgp := testSig("bgp_adjacency_change", "control_plane", "wan-r2", "device", "wan-r2", "crit", "2026-07-12 18:00:00", true, map[string]any{"attrs": `{"peer":"192.0.2.5","state":"down"}`})
	check := func(id, port, ts string) map[string]any {
		return testSig("probe_loss", "active_probe", "prober-dal", "path", "prober-dal->10.60.10.10", "crit", ts, true,
			map[string]any{"signal_id": id, "attrs": `{"probe_kind":"tcp","target":"10.60.10.10:` + port + `"}`, "value": 100.0})
	}
	a, b := check("c1", "443", "2026-07-12 18:02:00"), check("c2", "8443", "2026-07-12 18:02:10")
	o := ticketOf(t, "confirmed", `{"devices":["wan-r2"]}`, nil, bgp, a, b)
	if o.action != "create" {
		t.Fatalf("action %q", o.action)
	}
	text := o.payload.Title + o.payload.Brief.Finding + strings.Join(o.payload.Brief.Seen, " ")
	for _, port := range []string{"443", "8443"} {
		if !strings.Contains(text, "TCP/"+port) {
			t.Errorf("the ticket does not name port %s:\n%s", port, text)
		}
	}
	// The same events delivered twice change nothing.
	again := ticketOf(t, "confirmed", `{"devices":["wan-r2"]}`, nil, bgp, a, b, b, a, bgp)
	if ticketing.PayloadHash(o.payload) != ticketing.PayloadHash(again.payload) {
		t.Errorf("duplicate events changed the ticket:\n%+v\n%+v", o.payload.Brief, again.payload.Brief)
	}
}

// A new version words a ticket differently. The open ticket is corrected, never
// opened twice, whichever version wrote it (upgrade and rollback are the same case).
func TestAnOpenTicketSurvivesAnotherVersion(t *testing.T) {
	sig := objectSig("wireless_ap_down", "control_plane", "wlc-1", "access_point", "ap-floor3-12", "crit")
	other := &ticketing.Link{Status: "open", TicketNumber: "INC1", LastPayloadHash: "written-by-another-version", LastSyncedAt: &ticketNow}
	o := ticketOf(t, "suspected", `{"access_points":["ap-floor3-12"]}`, other, sig)
	if o.action != "update" && o.action != "rebase" { // never "create"
		t.Errorf("action %q on a ticket another version wrote", o.action)
	}
	same := &ticketing.Link{Status: "open", TicketNumber: "INC1", LastPayloadHash: ticketing.PayloadHash(o.payload), LastSyncedAt: &ticketNow}
	for range 5 {
		if a := ticketOf(t, "suspected", `{"access_points":["ap-floor3-12"]}`, same, sig).action; a != "" {
			t.Fatalf("the next sweep did %q", a)
		}
	}
	// The other version did not name the object, so it would open nothing. The open
	// ticket stays open and is not filed again.
	if a := ticketOf(t, "suspected", `{}`, same, sig).action; a == "create" {
		t.Error("a rollback filed the ticket again")
	}
}

// The fault clears, the ticket is resolved, and the fault returns: one new ticket,
// and the text of the first one is not reused.
func TestRecurrenceAfterRecovery(t *testing.T) {
	sig := objectSig("wireless_ap_down", "control_plane", "wlc-1", "access_point", "ap-floor3-12", "crit")
	back := testSig("wireless_ap_down_clear", "control_plane", "wlc-1", "access_point", "ap-floor3-12", "info", "2026-07-12 18:05:00", true, nil)
	again := testSig("wireless_ap_down", "control_plane", "wlc-1", "access_point", "ap-floor3-12", "crit", "2026-07-12 18:08:00", true, nil)
	const ap = `{"access_points":["ap-floor3-12"]}`
	first, recovered, returned := ticketOf(t, "suspected", ap, nil, sig), ticketOf(t, "suspected", ap, nil, sig, back), ticketOf(t, "suspected", ap, nil, sig, back, again)
	t.Logf("%q / %q / %q", first.payload.Brief.Now, recovered.payload.Brief.Now, returned.payload.Brief.Now)
	if !strings.Contains(recovered.payload.Brief.Now, "ecovered") || !strings.Contains(recovered.payload.Brief.Now, "18:05") {
		t.Errorf("the recovery is not in the ticket: %q", recovered.payload.Brief.Now)
	}
	if strings.HasPrefix(returned.payload.Brief.Now, "Recovered") {
		t.Errorf("the fault returned and the ticket still says recovered: %q", returned.payload.Brief.Now)
	}
	// A second source, so that the case is critical enough to open a ticket.
	poller := testSig("wireless_ap_down", "device_telemetry", "poller-1", "access_point", "ap-floor3-12", "crit", "2026-07-12 18:08:30", true, nil)
	resolved := &ticketing.Link{Status: "resolved", TicketNumber: "INC1", LastSyncedAt: &ticketNow, LastPayloadHash: ticketing.PayloadHash(first.payload)}
	if a := ticketOf(t, "suspected", ap, resolved, sig, back, again, poller).action; a != "create" {
		t.Errorf("the fault returned after its ticket was resolved: %q", a)
	}
}
