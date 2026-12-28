// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/ticketing"
)

func TestSettleConfirmation(t *testing.T) {
	const id = "sig.ent.middle-mile.dia-egress-corroborated"
	sig := func(kind, lane, obs, typ, ent string) map[string]any {
		return testSig(kind, lane, obs, typ, ent, "crit", "2026-07-12 18:12:00", true, nil)
	}
	bgp := sig("bgp_adjacency_change", "control_plane", "wan-r2", "device", "wan-r2:192.0.2.5")
	link := sig("link_state_change", "control_plane", "wan-r2", "interface", "wan-r2:Gi0/1")
	probe := sig("probe_loss", "active_probe", "prober-dal", "path", "prober-dal->10.60.10.10")
	snmp := sig("if_errors", "device_telemetry", "snmp-1", "interface", "wan-r2:Gi0/1")
	const nBGP, nLink, nProbe = "device:wan-r2:192.0.2.5:bgp_adjacency_change", "interface:wan-r2:Gi0/1:link_state_change", "path:prober-dal->10.60.10.10:probe_loss"
	edge := func(from, to, ref string) map[string]any {
		return map[string]any{"from_node": from, "to_node": to, "grounding_kind": "topo", "grounding_ref": ref}
	}
	relations := `"grounding_context":{"path_graph":{"relations":[{"ref":"shared:wan-r2","authoritative":true},{"ref":"shared:site-dal","authoritative":false}]}},"ranking"`
	cases := []struct {
		name     string
		pair     []string
		recorded bool // the row records which "shared:" refs were observed
		signals  []map[string]any
		edges    []map[string]any
		want     string
	}{
		{"nothing connects them", []string{"wan-r2", "prober-dal"}, true, []map[string]any{bgp, probe}, nil, "suspected"},
		{"a measured path connects them", []string{"wan-r2", "prober-dal"}, true, []map[string]any{bgp, probe}, []map[string]any{edge(nBGP, nProbe, "path:obs-1")}, "confirmed"},
		{"only a shared label connects them", []string{"wan-r2", "prober-dal"}, true, []map[string]any{bgp, probe}, []map[string]any{edge(nBGP, nProbe, "shared:site-dal")}, "suspected"},
		{"an inferred route is not an observation", []string{"wan-r2", "prober-dal"}, true, []map[string]any{bgp, probe}, []map[string]any{edge(nBGP, nProbe, "route:r1")}, "suspected"},
		{"a strong link elsewhere in the case", []string{"wan-r2", "prober-dal"}, true, []map[string]any{bgp, link, probe}, []map[string]any{edge(nBGP, nLink, "shared:wan-r2"), edge(nBGP, nProbe, "shared:site-dal")}, "suspected"},
		{"joined through another event", []string{"wan-r2", "prober-dal"}, true, []map[string]any{bgp, link, probe}, []map[string]any{edge(nBGP, nLink, "shared:wan-r2"), edge(nLink, nProbe, "path:obs-1")}, "confirmed"},
		{"the same interface", []string{"wan-r2", "snmp-1"}, true, []map[string]any{link, snmp}, nil, "confirmed"},
		{"an old row that does not say what shared: meant", []string{"wan-r2", "prober-dal"}, false, []map[string]any{bgp, probe}, []map[string]any{edge(nBGP, nProbe, "shared:wan-r2")}, "confirmed"},
		{"a source whose events were not read", []string{"wan-r2", "prober-dal"}, true, []map[string]any{bgp}, nil, "confirmed"},
	}
	for _, c := range cases {
		h := testHyp(id, 0.9, "confirmed", []string{"bgp_adjacency_change", "probe_loss"}, nil, nil, "netops", false)
		h["verdict"].(map[string]any)["independent_pair"] = c.pair
		meta := testMeta("open", "confirmed", id, h)
		if c.recorded {
			meta["hypotheses"] = strings.Replace(asString(meta["hypotheses"]), `"ranking"`, relations, 1)
		}
		got := SettleConfirmation(meta, c.signals, c.edges)
		if asString(got["verdict_tier"]) != c.want {
			t.Errorf("%s: %s, want %s", c.name, got["verdict_tier"], c.want)
			continue
		}
		if asString(meta["verdict_tier"]) != "confirmed" {
			t.Errorf("%s: the caller's row was changed", c.name)
		}
		in := ReportInput{ID: "11111111-2222-4333-8444-555555555555", Meta: meta, Signals: c.signals, Edges: c.edges, Now: time.Date(2026, 7, 12, 19, 0, 0, 0, time.UTC), Policy: ticketing.DefaultIncidentPolicy("t1")}
		rep := BuildReport(in)
		view := BuildPathView(in.ID, meta, c.signals, c.edges)
		facts := TicketFacts(meta, c.signals, view)
		if rep.Claims.Fault.State != c.want || view.Fault != c.want || facts.Verdict != c.want {
			t.Errorf("%s: report %s, view %s, ticket %s, want %s", c.name, rep.Claims.Fault.State, view.Fault, facts.Verdict, c.want)
		}
		if doc, err := RenderReportHTML(rep); err != nil {
			t.Fatal(err)
		} else if c.want == "suspected" {
			for _, w := range []string{"marked confirmed", "confirmed by two", "Fault confirmed", unrelatedPair} {
				if strings.Contains(string(doc), w) {
					t.Errorf("%s: a suspected fault's report says %q", c.name, w)
				}
			}
			if !strings.Contains(string(doc), "do not confirm one fault") {
				t.Errorf("%s: the report does not say why the fault is unconfirmed", c.name)
			}
		}
	}
}

// The engine's own reasons reach a reader as sentences, and match the engine's text.
func TestTheEngineReasonsAreSentences(t *testing.T) {
	var engine []byte
	for _, f := range []string{"scoring.py", "verdicts.py"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "..", "correlation", f))
		if err != nil {
			t.Fatal(err)
		}
		engine = append(engine, b...)
	}
	for _, c := range []struct{ prefix, reason, want string }{
		{strings.TrimSuffix(indicativeCap, ": "), indicativeCap + "cloud_flow_log", "is a count"},
		{sameObjectCap, sameObjectCap + " (needs qos_drops|if_discards)", "used this port"},
		{otherPortCap, otherPortCap + " (needs if_errors|if_crc)", "from another port, so"},
		{farPortCap, farPortCap, "Nothing recorded shows that it is the other end"},
		{otherSessionCap, otherSessionCap, "reported different BGP sessions"},
		{strings.TrimSuffix(oneOrigin, ": "), oneOrigin + "leaf3", "comes from leaf3 itself"},
		{strings.TrimSuffix(backgroundCap, ": "), backgroundCap + "device_resource_anomaly, if_metric_anomaly",
			"(device resource use change, interface metric anomaly) show how busy something was"},
		{unrelatedRequirement, unrelatedRequirement, "nothing observed connects it"},
	} {
		if !strings.Contains(string(engine), `"`+c.prefix+`"`) {
			t.Errorf("the engine no longer says %q", c.prefix)
		}
		got := FriendlyReasons([]string{c.reason})[0]
		if !strings.Contains(got, c.want) || strings.Contains(got, "_") || strings.Contains(got, "capped") {
			t.Errorf("%q reads %q", c.reason, got)
		}
	}
}
