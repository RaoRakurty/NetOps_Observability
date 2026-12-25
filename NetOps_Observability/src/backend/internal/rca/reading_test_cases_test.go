// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// reading_test_cases_test.go — the fifteen invented cases of the ten-second
// reading test (docs/design/rca-comprehension-test.md). The answer key is written
// here from the recorded events, BEFORE the report is made, and an engineer who
// did not work on the report confirms it from the same events. This test then
// checks that the report says it, so a wrong report cannot make its own answer
// correct.

// readingKey is the expected answer of one case.
type readingKey struct {
	Happened string // words the headline must contain
	Users    string // failed | loss | slow | passing | not_measured | users
	State    string // open | partial | recovered | unknown
	Fault    string // confirmed | suspected | observed (events, no fault established)
	Cause    string // possible | not_determined
	Verified bool   // a record of the failing point itself matches the failed check
}

type readingCase struct {
	topic string
	in    ReportInput
	key   readingKey
}

// hypCase is a case with one leading explanation. A confirmed one names the pair,
// and the measured path that joins its two events.
func hypCase(tier, sig, title, first string, pair []string, sigs ...map[string]any) ReportInput {
	in := caseOf(tier, sigs...)
	var satisfied []string
	for _, s := range sigs {
		if k := asString(s["kind"]); k != first && !strings.HasSuffix(k, "_clear") {
			satisfied = appendUnique(satisfied, k)
		}
	}
	h := testHyp(sig, 0.8, tier, append([]string{first}, satisfied...), nil, nil, "netops", false)
	h["title"] = title
	v := h["verdict"].(map[string]any)
	if pair != nil {
		v["independent_pair"] = pair
		v["modality_coverage"] = []string{"control_plane", "active_probe"}
		v["observer_coverage"] = pair
		var nodes [2]string
		for i, name := range pair {
			for _, s := range sigs {
				if asString(s["observer_id"]) == name && nodes[i] == "" {
					nodes[i] = asString(s["entity_type"]) + ":" + asString(s["entity_id"]) + ":" + asString(s["kind"])
				}
			}
		}
		in.Edges = []map[string]any{{"from_node": nodes[0], "to_node": nodes[1], "grounding_kind": "topo", "grounding_ref": "path:obs-1"}}
	}
	meta := testMeta("open", tier, sig, h)
	meta["affected"] = in.Meta["affected"]
	in.Meta = meta
	return in
}

// readingCases are the fifteen cases; every active check has the authority a
// customer-path check has in the product.
func readingCases() []readingCase {
	cases := rawReadingCases()
	for _, c := range cases {
		for _, s := range c.in.Signals {
			if asString(s["modality_class"]) == "active_probe" {
				s["probe_authority"], s["probe_intent"], s["probe_scope"] = "high", "customer_path", "customer_path"
			}
		}
	}
	return cases
}

// deniedCase is a failed check and the record of the device that denied exactly
// that connection: the one kind of evidence that verifies a location today.
func deniedCase(device, rule, prober, from, to, port string) ReportInput {
	target := to + ":" + port
	check := obs("probe_loss", "active_probe", prober, "path", prober+"->"+to, "crit", "19:42:00", mm{"probe_kind": "tcp", "target": target}, mm{"value": 100.0, "metric_name": "loss_pct"})
	denied := obs("firewall_deny", "device_telemetry", device, "device", device, "high", "19:41:59",
		mm{"action": "DENY", "srcaddr": from, "dstaddr": to, "dstport": port, "protocol": "tcp", "rule": rule})
	in := caseOf("suspected", check, denied)
	at := time.Date(2026, 7, 12, 19, 42, 30, 0, time.UTC)
	path := PathCandidate{ObservationID: "obs-" + device, VantageID: prober, Destination: to, Method: "traceroute_tcp", Protocol: "tcp", SourceAddress: from, ObservedAt: at,
		Hops: []MeasuredHop{{TTL: 1, Address: "10.1.0.1", Replied: true, Name: "site-router"}, {TTL: 2, Address: "10.9.0.7", Replied: true, Name: device}}}
	in.PathFinding = BuildPathFinding(in.Signals, []PathCandidate{path}, false, TopologyContext{})
	return in
}

func rawReadingCases() []readingCase {
	const cp, dt, ap, cl, app = "control_plane", "device_telemetry", "active_probe", "cloud_control_plane", "application"
	loss := func(from, to, at string) map[string]any {
		return obs("probe_loss", ap, from, "path", from+"->"+to, "crit", at, nil, mm{"value": 38.0, "metric_name": "loss_pct"})
	}
	healthy := obs("active_verification_healthy", ap, "prober-lon", "app", "order-entry", "info", "19:52:00", nil)
	unread := hypCase("confirmed", "sig.ent.cloud.ipsec-tunnel-down", "IPsec tunnel down", "ipsec_tunnel_status", []string{"vpn-gw-1", "prober-mad"},
		obs("ipsec_tunnel_status", cp, "vpn-gw-1", "tunnel", "branch-22", "crit", "19:10:00", mm{"state": "down"}), loss("prober-mad", "10.22.0.10", "19:12:00"))
	unread.LaterRecoveriesUnread = true
	unreadAP := caseOf("suspected", obs("wireless_ap_down", cp, "wlc-1", "ap", "ap-floor3-12", "high", "19:00:00", nil))
	unreadAP.LaterRecoveriesUnread = true

	return []readingCase{
		// The fault is confirmed and a possible cause is named.
		{"Service provider circuit", hypCase("confirmed", "sig.ent.middle-mile.physical-degradation", "Circuit/optics physical degradation", "if_errors", []string{"wan-r4", "prober-nyc"},
			obs("if_errors", dt, "wan-r4", "interface", "wan-r4:Gi0/0/1", "high", "19:40:00", nil), loss("prober-nyc", "10.60.10.10", "19:42:00")),
			readingKey{"wan-r4", "loss", "open", FaultConfirmed, CausePossible, false}},
		{"Cloud NAT, users see errors", hypCase("confirmed", "sig.ent.security.nat-snat-exhaustion", "NAT/SNAT exhaustion", "cloud_nat_port_exhaustion", []string{"cloud:acct:us-central1", "apm-1"},
			obs("cloud_nat_port_exhaustion", cl, "cloud:acct:us-central1", "cloud_resource", "nat-prod", "crit", "19:40:00", nil), obs("lb_5xx", app, "apm-1", "app", "checkout", "crit", "19:42:00", nil)),
			readingKey{"checkout", "users", "open", FaultConfirmed, CausePossible, false}},
		{"Two switch ports, one recovered", hypCase("confirmed", "sig.ent.access.portsecurity-errdisable", "Port-security / BPDU-guard / UDLD shutdown", "errdisable_event", []string{"core-1", "prober-lon"},
			obs("link_state_change", cp, "core-1", "interface", "core-1:Et1/1", "crit", "19:20:00", mm{"interface": "Et1/1", "state": "down"}),
			obs("link_state_change", cp, "core-1", "interface", "core-1:Et1/2", "crit", "19:20:10", mm{"interface": "Et1/2", "state": "down"}),
			loss("prober-lon", "10.8.0.20", "19:21:00"),
			obs("link_state_change_clear", cp, "core-1", "interface", "core-1:Et1/1", "info", "19:30:00", mm{"interface": "Et1/1", "state": "up"})),
			readingKey{"core-1", "loss", "partial", FaultConfirmed, CausePossible, false}},
		// The fault is confirmed and no cause is named.
		{"BGP session and a failed check", hypCase("confirmed", "sig.ent.wan-edge.bgp-peer-flap", "BGP peer flap", "bgp_adjacency_change", []string{"wan-r2", "prober-fra"},
			obs("bgp_adjacency_change", cp, "wan-r2", "device", "wan-r2:192.0.2.5", "crit", "19:40:00", mm{"peer": "192.0.2.5", "state": "down"}),
			obs("synthetic_http_fail", ap, "prober-fra", "app", "crm-portal", "crit", "19:45:00", nil)),
			readingKey{"crm-portal", "failed", "open", FaultConfirmed, CauseNotDetermined, false}},
		{"OSPF neighbor, recovered", hypCase("confirmed", "sig.ent.access.ospf-adjacency-flap", "OSPF adjacency flap", "ospf_adjacency_change", []string{"pe-7", "prober-par"},
			obs("ospf_adjacency_change", cp, "pe-7", "device", "pe-7", "high", "19:20:00", mm{"peer": "10.0.0.9", "state": "down"}), loss("prober-par", "10.9.0.4", "19:21:00"),
			obs("ospf_adjacency_change_clear", cp, "pe-7", "device", "pe-7", "info", "19:26:00", mm{"peer": "10.0.0.9", "state": "full"}),
			obs("probe_loss_clear", ap, "prober-par", "path", "prober-par->10.9.0.4", "info", "19:27:00", nil)),
			readingKey{"10.0.0.9", "loss", "recovered", FaultConfirmed, CauseNotDetermined, false}},
		{"VPN tunnel, later records unreadable", unread, readingKey{"branch-22", "loss", "unknown", FaultConfirmed, CauseNotDetermined, false}},
		// The fault is suspected and a possible cause is named.
		{"Busy WAN port", hypCase("suspected", "sig.ent.wan-edge.congestion", "WAN edge congestion", "if_util_high", nil,
			obs("probe_rtt_anomaly", ap, "prober-nyc", "path", "prober-nyc->dc-east", "high", "19:40:00", nil, mm{"value": 180.0, "baseline": 22.0, "metric_name": "rtt_ms"})),
			readingKey{"dc-east", "slow", "open", FaultSuspected, CausePossible, false}},
		{"Spine uplink with low light", hypCase("suspected", "sig.ent.spdc.mpo-dirty-multifiber", "Dirty multifiber endface", "dom_rx_power_low", nil,
			obs("dom_rx_power_low", dt, "spine-2", "interface", "spine-2:Et49", "high", "19:41:00", nil),
			obs("dom_rx_power_low_clear", dt, "spine-2", "interface", "spine-2:Et49", "info", "19:49:00", nil)),
			readingKey{"spine-2", "not_measured", "recovered", FaultSuspected, CausePossible, false}},
		{"Certificate refused", hypCase("suspected", "sig.ent.app.tls-cert-expired", "TLS certificate expired, mismatch, or SNI issue", "synthetic_cert_expired", nil,
			obs("synthetic_cert_expired", ap, "prober-lon", "app", "portal.example", "high", "19:40:00", nil)),
			readingKey{"portal.example", "failed", "open", FaultSuspected, CausePossible, false}},
		// Events were recorded, no fault is established, and no cause is named.
		{"Gateway changeover that worked", caseOf("suspected", obs("fhrp_state_change", cp, "acc-gw-2", "device", "acc-gw-2", "warn", "19:50:00", mm{"group": "10", "state": "active", "proto": "hsrp"}), healthy),
			readingKey{"acc-gw-2", "passing", "open", FaultObserved, CauseNotDetermined, false}},
		{"Two separate faults at the same time", caseOf("suspected",
			obs("isis_adjacency_change", cp, "p-1", "device", "p-1", "high", "19:40:00", mm{"peer": "p-2", "state": "down"}),
			obs("link_state_change", dt, "acc-77", "interface", "acc-77:Gi1/0/3", "high", "19:41:00", mm{"state": "down"})),
			readingKey{"p-1", "not_measured", "open", FaultObserved, CauseNotDetermined, false}},
		{"Access point, later records unreadable", unreadAP, readingKey{"ap-floor3-12", "not_measured", "unknown", FaultObserved, CauseNotDetermined, false}},
		// The failing point is verified by its own record; why it denies is not known.
		{"Firewall denied the check", deniedCase("fw-dc-02", "block-crm", "prober-dal", "10.1.1.5", "10.60.10.10", "443"),
			readingKey{"fw-dc-02", "failed", "open", FaultObserved, CauseNotDetermined, true}},
		{"Branch firewall denied the check", deniedCase("fw-br-07", "deny-any", "prober-osl", "10.7.1.5", "10.62.0.8", "8443"),
			readingKey{"fw-br-07", "failed", "open", FaultObserved, CauseNotDetermined, true}},
		{"Cloud firewall denied the check", deniedCase("cloud-fw-3", "no-db", "prober-sin", "10.3.1.5", "10.63.0.4", "5432"),
			readingKey{"cloud-fw-3", "failed", "open", FaultObserved, CauseNotDetermined, true}},
	}
}

func TestReadingTestCases(t *testing.T) {
	cases := readingCases()
	balance := map[string]int{}
	states := map[string]bool{}
	for i, c := range cases {
		rep := BuildReport(c.in)
		if len(rep.Quality.Errors) > 0 {
			t.Errorf("%s: the report is held as a draft: %+v", c.topic, rep.Quality.Errors)
		}
		n := rep.Brief.Incident
		got := readingKey{Users: n.SyntheticImpact, State: n.State, Fault: rep.Claims.Fault.State, Cause: rep.Claims.RootCause.State, Verified: n.LocationVerified}
		if n.CustomerImpact == "detected" || n.CustomerImpact == "confirmed" {
			got.Users = "users"
		}
		want := c.key
		want.Happened = ""
		if got != want {
			t.Errorf("%s: the report says %+v, the key says %+v", c.topic, got, want)
		}
		if !strings.Contains(rep.Brief.Headline.Text, c.key.Happened) {
			t.Errorf("%s: the headline %q does not name %s", c.topic, rep.Brief.Headline.Text, c.key.Happened)
		}
		balance[c.key.Fault+" "+c.key.Cause]++
		states[c.key.State] = true
		if dir := os.Getenv("RCA_READING_DIR"); dir != "" {
			exportReadingCase(t, dir, i+1, c, rep)
		}
	}
	// Balanced, so that one answer given to every question cannot score well.
	for combo, want := range map[string]int{"confirmed possible": 3, "confirmed not_determined": 3, "suspected possible": 3, "observed not_determined": 6} {
		if balance[combo] != want {
			t.Errorf("%s: %d cases, want %d", combo, balance[combo], want)
		}
	}
	if len(states) != 4 {
		t.Errorf("states covered: %v", states)
	}
}

// exportReadingCase writes the page, the key, and the events alone (what the
// validating engineer reads).
func exportReadingCase(t *testing.T, dir string, n int, c readingCase, rep Report) {
	t.Helper()
	page, err := RenderReportHTML(rep)
	if err != nil {
		t.Fatal(err)
	}
	var events []map[string]string
	for _, s := range c.in.Signals {
		events = append(events, map[string]string{"time": asString(s["ts"]), "reported_by": asString(s["observer_id"]),
			"event": asString(s["kind"]), "object": asString(s["entity_id"]), "details": asString(s["attrs"])})
	}
	raw, err := json.MarshalIndent(map[string]any{"id": n, "topic": c.topic, "key": c.key, "headline": rep.Brief.Headline.Text,
		"next": rep.Brief.Next.Check, "events": events, "joined": len(c.in.Edges) > 0, "later_unreadable": c.in.LaterRecoveriesUnread}, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	for ext, data := range map[string][]byte{"html": page, "json": raw} {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("r%02d.%s", n, ext)), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
