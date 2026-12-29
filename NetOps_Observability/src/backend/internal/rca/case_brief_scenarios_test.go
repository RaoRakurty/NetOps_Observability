// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/casebrief"
	"netops/backend/internal/noclabel"
	"netops/backend/internal/ticketing"
)

// case_brief_scenarios_test.go — the writing standard, checked over INVENTED
// cases from eight network areas. Every sentence below is generated; the golden
// file holds what the writer produced, for reading and for review.

type briefScenario struct {
	area, name string
	in         ReportInput
	want, lack []string
}

const day = "2026-07-12 "

func obs(kind, lane, observer, typ, id, sev, at string, attrs map[string]any, extra ...map[string]any) map[string]any {
	b, _ := json.Marshal(attrs)
	x := map[string]any{"attrs": string(b)}
	for _, e := range extra {
		for k, v := range e {
			x[k] = v
		}
	}
	s := testSig(kind, lane, observer, typ, id, sev, day+at, true, x)
	s["signal_id"] = fmt.Sprintf("%s|%s|%s|%s", observer, kind, id, at)
	return s
}

func caseOf(tier string, sigs ...map[string]any) ReportInput {
	in := ReportInput{ID: fixtureP3335CFID, Meta: testMeta("open", tier, "undetermined", nil), Signals: sigs,
		Policy: ticketing.DefaultIncidentPolicy("t1"), Now: rcaTestNow}
	var devices []string
	for _, s := range sigs {
		devices = append(devices, strings.SplitN(asString(s["entity_id"]), ":", 2)[0])
	}
	b, _ := json.Marshal(map[string]any{"devices": devices})
	in.Meta["affected"] = string(b)
	return in
}

type mm = map[string]any

func briefScenarios() []briefScenario {
	const cp, dt, ap, cl, ps = "control_plane", "device_telemetry", "active_probe", "cloud_control_plane", "passive_flow"
	healthy := obs("active_verification_healthy", ap, "prober-lon", "app", "order-entry", "info", "19:52:00", nil)
	failover := caseOf("suspected", obs("fhrp_state_change", cp, "acc-gw-2", "device", "acc-gw-2", "warn", "19:50:00", mm{"group": "10", "state": "active", "proto": "hsrp"}), healthy)
	partial := caseOf("suspected",
		obs("link_state_change", dt, "core-1", "interface", "core-1:Et1/1", "high", "19:20:00", mm{"interface": "Et1/1", "state": "down"}),
		obs("link_state_change", dt, "core-1", "interface", "core-1:Et1/2", "high", "19:21:00", mm{"interface": "Et1/2", "state": "down"}),
		obs("link_state_change_clear", dt, "core-1", "interface", "core-1:Et1/1", "info", "19:30:00", mm{"interface": "Et1/1", "state": "up"}))
	recovered := caseOf("suspected",
		obs("bgp_adjacency_change", cp, "pe-7", "device", "pe-7", "high", "19:20:00", mm{"peer": "198.51.100.9", "state": "down"}),
		obs("bgp_adjacency_change_clear", cp, "pe-7", "device", "pe-7", "info", "19:26:00", mm{"peer": "198.51.100.9", "state": "established"}))
	merged := caseOf("suspected", obs("tunnel_down", cp, "edge-3", "tunnel", "edge-3:Tu100", "high", "19:20:00", nil))
	merged.Meta["state"], merged.Meta["merged_into"] = "merged", "3e0400aa-1111-4222-8333-000000000009"
	closed := caseOf("suspected", obs("wireless_ap_down", cp, "wlc-1", "ap", "ap-floor3-12", "high", "12:00:00", nil))
	closed.Meta["state"] = "closed"
	unread := caseOf("suspected", obs("ipsec_tunnel_status", cp, "vpn-gw-1", "tunnel", "branch-22", "crit", "19:10:00", mm{"state": "down"}))
	unread.LaterRecoveriesUnread = true

	return []briefScenario{
		{"Data center", "EVPN type 5 route withdrawn (kind the product does not know)", caseOf("undetermined", obs("evpn_type5_prefix_withdrawn", cp, "leaf-12", "vrf", "leaf-12:VRF-PAY", "high", "19:40:00", mm{"prefix": "10.40.8.0/24", "vni": "50012"})), []string{"EVPN type 5", "10.40.8.0/24", "VRF-PAY", "leaf-12"}, []string{"alarm"}},
		{"Data center", "VTEP unreachable", caseOf("suspected", obs("vtep_state_change", cp, "leaf-3", "device", "leaf-3", "high", "19:41:00", mm{"vtep": "10.255.0.9", "state": "down"})), []string{"10.255.0.9", "leaf-3"}, nil},
		{"Data center", "MAC moving between ports", caseOf("suspected", obs("mac_flap", cp, "tor-5", "device", "tor-5", "warn", "19:41:00", mm{"port_a": "Et1", "port_b": "Et9", "vlan": "210", "mac": "02:00:5e:10:00:01"}), obs("mac_flap", cp, "tor-5", "device", "tor-5", "warn", "19:43:00", mm{"port_a": "Et1", "port_b": "Et9", "vlan": "210", "mac": "02:00:5e:10:00:01"})), []string{"Et1 and Et9", "VLAN 210", "twice"}, []string{"02:00:5e"}},
		{"Data center", "Low light on a spine uplink", caseOf("suspected", obs("dom_rx_power_low", dt, "spine-2", "interface", "spine-2:Et49", "warn", "19:41:00", nil)), []string{"optical power", "Et49", "spine-2"}, nil},
		{"Cloud", "Private circuit BGP down, application checks pass", caseOf("suspected", obs("cloud_bgp_session_down", cl, "cloud:acct:us-east-1", "cloud_resource", "dxvif-prod-1", "crit", "19:44:00", mm{"peer": "169.254.10.1", "state": "down"}), healthy), []string{"dxvif-prod-1", "19:44", "passed"}, []string{"outage"}},
		{"Cloud", "Fewer routes received", caseOf("suspected", obs("cloud_route_count_drop", cl, "cloud:acct:westeurope", "cloud_resource", "er-circuit-2", "high", "19:44:00", nil)), []string{"fewer routes", "er-circuit-2 is"}, []string{"cut off"}},
		{"Cloud", "NAT ports exhausted while users see errors", caseOf("suspected", obs("cloud_nat_port_exhaustion", cl, "cloud:acct:us-central1", "cloud_resource", "nat-prod", "high", "19:40:00", nil), obs("app_error_rate_high", "application", "apm-1", "app", "checkout", "crit", "19:42:00", nil)), []string{"checkout"}, nil},
		{"WAN", "Provider BGP session down and one failed check, no recorded link", caseOf("suspected", obs("bgp_adjacency_change", cp, "wan-r2", "device", "wan-r2:192.0.2.5", "high", "19:40:00", mm{"peer": "192.0.2.5", "state": "down"}), obs("synthetic_http_fail", ap, "prober-fra", "app", "crm-portal", "high", "19:45:00", nil)), []string{"crm-portal", "19:45", "Separate event", "wan-r2"}, []string{"because"}},
		{"WAN", "Errors rising on a circuit", caseOf("suspected", obs("if_errors", dt, "wan-r4", "interface", "wan-r4:Gi0/0/1", "warn", "19:40:00", nil)), []string{"Gi0/0/1", "wan-r4"}, []string{"recovered"}},
		{"WAN", "Slower than usual, with a baseline", caseOf("suspected", obs("probe_rtt_anomaly", ap, "prober-nyc", "path", "prober-nyc->dc-east", "warn", "19:40:00", nil, mm{"value": 180.0, "baseline": 22.0, "metric_name": "rtt_ms"})), []string{"180 ms", "22 ms", "dc-east"}, []string{"failed the check"}},
		{"WAN", "Slower than usual, no baseline recorded", caseOf("suspected", obs("probe_rtt_anomaly", ap, "prober-nyc", "path", "prober-nyc->dc-east", "warn", "19:40:00", nil, mm{"value": 180.0, "metric_name": "rtt_ms"})), []string{"180 ms"}, []string{"usual 0"}},
		{"SD-WAN", "Tunnel BFD down", caseOf("suspected", obs("controller_bfd_down", cp, "vmanage-1", "path", "site-20->site-40", "high", "19:40:00", mm{"tunnel_id": "site-20 to site-40 over mpls", "state": "down"})), []string{"site-20 to site-40 over mpls"}, nil},
		{"SD-WAN", "Edge lost its controller, checks still pass", caseOf("suspected", obs("controller_control_connection_loss", cp, "vmanage-1", "device", "cedge-60", "high", "19:40:00", nil), healthy), []string{"cedge-60", "controller", "passed"}, []string{"cut off"}},
		{"LAN", "One of two ports recovered", partial, []string{"Et1/1 recovered", "Et1/2"}, []string{"did not stay recovered"}},
		{"LAN", "Gateway failover worked", failover, []string{"group 10", "passed"}, []string{"outage", "failed", "fault.", "recover"}},
		{"LAN", "Spanning tree change", caseOf("suspected", obs("stp_topology_change", cp, "acc-9", "device", "acc-9", "warn", "19:40:00", mm{"instance": "VLAN0110"})), []string{"VLAN0110", "acc-9"}, nil},
		{"Wireless", "Access point down, case closed on silence", closed, []string{"ap-floor3-12", "no recovery recorded"}, []string{"was seen to recover"}},
		{"Wireless", "Clients cannot join", caseOf("suspected", obs("client_onboarding_fail", cp, "wlc-2", "wlan", "corp", "high", "19:40:00", mm{"wlan": "corp", "mac": "aa:bb:cc:00:11:22", "user": "j.smith"})), []string{"corp"}, []string{"aa:bb:cc", "j.smith"}},
		{"Security", "Firewall changed role (kind the product does not know)", caseOf("undetermined", obs("fw_ha_failover", cp, "fw-dc-1", "device", "fw-dc-1", "high", "19:40:00", mm{"state": "active", "reason": "peer lost"})), []string{"fw-dc-1", "peer lost"}, []string{"split"}},
		{"Security", "Encrypted tunnel down, later records unreadable", unread, []string{"branch-22", "could not be read"}, nil},
		{"Security", "Certificate expired", caseOf("suspected", obs("synthetic_cert_expired", ap, "prober-lon", "app", "portal.example", "high", "19:40:00", nil)), []string{"certificate", "portal.example"}, nil},
		{"Service provider", "BGP neighbor recovered", recovered, []string{"Recovered at 19:26", "198.51.100.9"}, []string{"has not been seen to recover"}},
		{"Service provider", "MPLS label session lost (kind the product does not know)", caseOf("undetermined", obs("mpls_ldp_session_lost", cp, "p-core-4", "device", "p-core-4", "high", "19:40:00", mm{"peer": "10.0.0.8"})), []string{"MPLS LDP", "p-core-4", "10.0.0.8"}, nil},
		{"Service provider", "OSPF adjacency not reaching Full", caseOf("suspected", obs("ospf_adjacency_not_full", cp, "pe-2", "device", "pe-2", "warn", "19:40:00", mm{"peer": "10.0.0.6", "state": "2way"})), []string{"2-Way", "normal"}, nil},
		{"Service provider", "Two unrelated faults in one case", caseOf("suspected", obs("isis_adjacency_change", cp, "p-1", "device", "p-1", "high", "19:40:00", mm{"peer": "p-2", "state": "down"}), obs("link_state_change", dt, "acc-77", "interface", "acc-77:Gi1/0/3", "high", "19:41:00", mm{"state": "down"})), []string{"Separate event", "Gi1/0/3"}, []string{"because"}},
		{"Incomplete evidence", "A failed check, then a passed one", caseOf("suspected", obs("synthetic_tcp_connect_fail", ap, "prober-lon", "app", "order-entry", "high", "19:45:00", nil), healthy), []string{"19:45", "passed at 19:52"}, []string{"has not recovered", "not been seen to recover"}},
		{"Incomplete evidence", "No evidence stored", caseOf("suspected"), []string{"No fault is recorded"}, nil},
		{"Incomplete evidence", "Event with no state and no reporter", caseOf("undetermined", obs("bfd_session_flap", cp, "", "device", "agg-3", "warn", "19:40:00", nil)), []string{"changed state", "agg-3"}, []string{"dropped"}},
		{"Lifecycle", "Merged case", merged, []string{"P-3E0400"}, nil},
	}
}

// banned are words a network engineer would not write in a handover: the
// engine's own vocabulary, and filler that carries no fact.
var banned = []string{"hypothes", "verdict", "modality", "signature", "correlation", "telemetry plane", "anomal", "evidence class",
	"attached", "seam", "grounded", "undetermined", "tier", "suspected in", "it should be noted", "please note", "in order to", "currently experiencing",
	"at this time", "leverage", "utilize", "further investigation", "investigate further", "various", "ongoing", "root cause has not", "the system",
	"has been detected", "<nil>", "%!", "{", "}", "[", "]", "—", "  ", "..", " ,", "the affected object", "customer impact confirmed",
	// The owner's wording standard (2026-12-24): these say nothing an engineer can act on.
	"is under review", "an event on", "why it happened is not known", "read the current state", "remaining risk", "may be affected",
	"rule is wrong", "correct it", "watch for a repeat", "a network component", "has a reported fault", "moved away from normal", "call the service owner"}

func briefLines(b casebrief.Brief) map[string]string {
	out := map[string]string{"headline": b.Headline.Text, "finding": b.Finding.Text, "now": b.Now.Text, "impact": b.Impact.Text, "next": b.Next.Text, "ticket": b.Ticket.Text, "test": b.Test.Text}
	for n, ls := range map[string][]casebrief.Line{"evidence": b.Evidence, "boundary": b.Boundary, "missing": b.Missing, "executive": b.Executive} {
		for i, l := range ls {
			out[fmt.Sprintf("%s %d", n, i+1)] = l.Text
		}
	}
	return out
}

// lint is the wording gate: length, vocabulary, repetition, casing, binding.
func lint(t *testing.T, b casebrief.Brief) {
	t.Helper()
	first := b.Headline.Text + " " + b.Finding.Text + " " + b.Now.Text + " " + b.Impact.Text + " " + b.Next.Check
	if n := len(strings.Fields(first)); n > 75 {
		t.Errorf("first view is %d words: %s", n, first)
	}
	if n := len(strings.Fields(b.Headline.Text)); n > 16 {
		t.Errorf("headline is %d words: %s", n, b.Headline.Text)
	}
	for where, s := range briefLines(b) {
		mustLack(t, where, s, banned...)
		for _, word := range strings.Fields(s) {
			w := strings.Trim(word, ".,;:()\"")
			if p := map[string]string{"bgp": "BGP", "Bgp": "BGP", "ospf": "OSPF", "evpn": "EVPN", "vlan": "VLAN", "dns": "DNS", "http": "HTTP", "vpn": "VPN"}[w]; p != "" {
				t.Errorf("%s spells %q, want %q: %s", where, w, p, s)
			}
		}
	}
	seen := map[string]bool{}
	for _, s := range strings.SplitAfter(first, ". ") {
		if s = strings.TrimSpace(s); s != "" && seen[s] {
			t.Errorf("sentence repeated: %s", s)
		}
		seen[s] = true
	}
	ids := map[string]bool{}
	for _, f := range b.Facts {
		ids[f.ID] = true
		if len(f.EvidenceIDs) == 0 || f.FirstAt.IsZero() || len(f.Objects) == 0 {
			t.Errorf("fact without evidence, time or object: %+v", f)
		}
	}
	for _, l := range append(append([]casebrief.Line{b.Headline, b.Finding, b.Now, b.Impact, b.Ticket}, b.Evidence...), append(b.Boundary, b.Executive...)...) {
		if len(l.Facts) == 0 && l.Basis == "" {
			t.Errorf("sentence with no fact and no basis: %s", l.Text)
		}
		for _, id := range l.Facts {
			if !ids[id] {
				t.Errorf("sentence cites unknown fact %s: %s", id, l.Text)
			}
		}
	}
}

func renderBrief(b casebrief.Brief) string {
	var s strings.Builder
	p := func(k, v string) { fmt.Fprintf(&s, "%s: %s\n", k, v) }
	if b.Marker != "" {
		p("Marker", b.Marker)
	}
	p("Headline", b.Headline.Text)
	p("Finding", b.Finding.Text)
	p("Current state", b.Now.Text)
	p("Impact", b.Impact.Text)
	p("Next", b.Next.Text)
	p("Ticket", b.Ticket.Text)
	for _, l := range b.Evidence {
		p("  Seen", l.Text)
	}
	for _, l := range append(b.Boundary, b.Missing...) {
		p("  Known", l.Text)
	}
	if b.Test.Text != "" {
		p("  Test", b.Test.Text)
	}
	for _, l := range b.Executive {
		p("  Executive", l.Text)
	}
	return s.String()
}

func TestBriefScenarios(t *testing.T) {
	all := briefScenarios()
	areas := map[string]bool{}
	var golden strings.Builder
	golden.WriteString("Generated by TestBriefScenarios from invented cases. Do not edit.\n")
	for i, sc := range all {
		areas[sc.area] = true
		t.Run(sc.area+"/"+sc.name, func(t *testing.T) {
			b := BuildCaseBrief(sc.in)
			lint(t, b)
			mustHave(t, "first view", b.Text(), sc.want...)
			mustLack(t, "whole brief", renderBrief(b), sc.lack...)
			for _, s := range sc.in.Signals { // a name is never re-spelled at a sentence start
				if n := asString(s["entity_id"]); n != "" && strings.Contains(renderBrief(b), strings.ToUpper(n[:1])+n[1:]) && n[0] >= 'a' {
					t.Errorf("name %s was re-spelled", n)
				}
			}
			fmt.Fprintf(&golden, "\n## %s: %s\n%s", sc.area, sc.name, renderBrief(b))
			rep := BuildReport(sc.in)
			// Page 1 names the case's checks, so section 2 may not say there were none.
			for _, ax := range rep.Document.WhoAffected {
				if ax.Axis == "Synthetic checks" && (ax.State == "not measured") != (rep.Brief.Incident.SyntheticImpact == "not_measured") {
					t.Errorf("section 2 says %q, page 1 says the checks are %q", ax.Detail, rep.Brief.Incident.SyntheticImpact)
				}
			}
			if dir := os.Getenv("RCA_SAMPLE_DIR"); dir != "" { // the pages, for a person to read
				raw, err := json.Marshal(map[string]any{"area": sc.area, "name": sc.name, "title": rep.Title, "brief": rep.Brief, "states": rep.States})
				if err != nil {
					t.Fatal(err)
				}
				page, err := RenderReportHTML(rep)
				if err != nil {
					t.Fatal(err)
				}
				for ext, data := range map[string][]byte{"html": page, "json": raw} {
					if err := os.WriteFile(fmt.Sprintf("%s/case-%02d.%s", dir, i+1, ext), data, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
		})
	}
	if len(all) < 25 || len(areas) < 8 {
		t.Errorf("%d scenarios over %d areas", len(all), len(areas))
	}
	const path = "testdata/case_briefs.golden.txt"
	if os.Getenv("RCA_UPDATE_SNAPSHOTS") == "1" {
		if err := os.WriteFile(path, []byte(golden.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil || string(want) != golden.String() {
		t.Errorf("%s differs from the writer's output (err %v): review it and rerun with RCA_UPDATE_SNAPSHOTS=1", path, err)
	}
}

// Every kind the product names has a vocabulary row; a new kind without one
// still gets a sentence, but this list keeps the gap visible.
func TestBriefVocabularyCoversTheProductsKinds(t *testing.T) {
	var missing []string
	for _, k := range noclabel.KnownKinds() {
		if k == checkMonitoringStatus {
			continue // about the check itself: never a fault, so never a sentence of its own
		}
		if !casebrief.Known(k) && !strings.HasSuffix(k, "_clear") {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		t.Errorf("%d kinds have no vocabulary row: %s", len(missing), strings.Join(missing, " "))
	}
}

// Names are data: renaming every device changes the names in the text and
// nothing else.
func TestBriefDependsOnNoName(t *testing.T) {
	for _, sc := range briefScenarios() {
		raw, _ := json.Marshal(sc.in.Signals)
		var renamed []map[string]any
		if err := json.Unmarshal([]byte(strings.NewReplacer("wan-r2", "zz-q9", "leaf-12", "zz-q8", "core-1", "zz-q7", "prober-fra", "zz-q6").Replace(string(raw))), &renamed); err != nil {
			t.Fatal(err)
		}
		in := sc.in
		in.Signals = renamed
		got := strings.NewReplacer("zz-q9", "wan-r2", "zz-q8", "leaf-12", "zz-q7", "core-1", "zz-q6", "prober-fra").Replace(renderBrief(BuildCaseBrief(in)))
		if got != renderBrief(BuildCaseBrief(sc.in)) {
			t.Errorf("%s: the text depends on a device name", sc.name)
		}
	}
}

// The missing-evidence list never wraps a sentence in "Not available:" and never
// repeats that a second source is needed, which the lines above it already say.
func TestBriefMissingEvidenceReadsAsWritten(t *testing.T) {
	b := casebrief.Compose(casebrief.Input{FaultClaim: "suspected", Observations: []casebrief.Observation{{ID: "s1", Kind: "link_state", Observer: "r1",
		Object: casebrief.Object{Name: "r1:Gi1"}, At: time.Date(2026, 7, 12, 18, 0, 0, 0, time.UTC)}}, Missing: []string{
		"Link up/down", "BGP state", "Only one source (r1) reported this — a second, independent source is needed to confirm.",
		"No router reported the routing/link change itself in this window."}})
	var got []string
	for _, l := range b.Missing {
		got = append(got, l.Text)
	}
	want := []string{"Not available: link up/down.", "Not available: BGP state.", "No router reported the routing/link change itself in this window."}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}
}

// One input changes at a time; the brief may change only where that input is evidence.
func TestBriefChangesOnlyWithItsEvidence(t *testing.T) {
	const dt, ap = "device_telemetry", "active_probe"
	link := func(port, at string) map[string]any {
		return obs("link_state_change", dt, "core-1", "interface", "core-1:"+port, "high", at, mm{"interface": port, "state": "down"})
	}
	up := func(port, at string) map[string]any {
		return obs("link_state_change_clear", dt, "core-1", "interface", "core-1:"+port, "info", at, mm{"interface": port, "state": "up"})
	}
	base := BuildCaseBrief(caseOf("suspected", link("Et1/1", "19:20:00")))

	t.Run("a duplicate alarm adds no fault and no certainty", func(t *testing.T) {
		b := BuildCaseBrief(caseOf("suspected", link("Et1/1", "19:20:00"), link("Et1/1", "19:20:05")))
		if b.Headline.Text != base.Headline.Text || b.Key != base.Key || b.Next.Check != base.Next.Check {
			t.Fatalf("a repeat changed the case: %q / %q", b.Headline.Text, b.Key)
		}
		if b.Boundary[0].Text != base.Boundary[0].Text || len(b.Evidence) != 1 {
			t.Fatalf("a repeat was read as more proof: %+v", b.Boundary)
		}
	})
	t.Run("another port's clear is not this port's recovery", func(t *testing.T) {
		other := BuildCaseBrief(caseOf("suspected", link("Et1/1", "19:20:00"), up("Et1/2", "19:30:00")))
		if s := renderBrief(other); strings.Contains(other.Now.Text, "ecovered at") || !strings.Contains(other.Now.Text, "No recovery") {
			t.Fatalf("Et1/2 coming up was read as Et1/1 recovering:\n%s", s)
		}
		own := BuildCaseBrief(caseOf("suspected", link("Et1/1", "19:20:00"), up("Et1/1", "19:30:00")))
		if !strings.Contains(own.Now.Text, "19:30") {
			t.Fatalf("its own clear was not read: %q", own.Now.Text)
		}
	})
	t.Run("without a baseline nothing is compared with one", func(t *testing.T) {
		rtt := func(x mm) string {
			x["value"], x["metric_name"] = 180.0, "rtt_ms"
			return renderBrief(BuildCaseBrief(caseOf("suspected", obs("probe_rtt_anomaly", ap, "prober-nyc", "path", "prober-nyc->dc-east", "warn", "19:40:00", nil, x))))
		}
		if s := rtt(mm{"baseline": 22.0}); !strings.Contains(s, "22 ms") || !strings.Contains(s, "180 ms") {
			t.Fatalf("the recorded baseline is missing:\n%s", s)
		}
		if s := rtt(mm{}); strings.Contains(s, "22 ms") || !strings.Contains(s, "180 ms") {
			t.Fatalf("a baseline appeared that was not recorded:\n%s", s)
		}
	})
}
