// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"strings"
	"testing"
)

// Two rules of the owner's test list (2026-12-24, section 10), checked over
// every invented case instead of chosen ones.

// signalNames are the names only an observation can bring into a report.
func signalNames(s map[string]any) []string {
	var out []string
	for _, part := range strings.FieldsFunc(asString(s["entity_id"]), func(r rune) bool { return r == ':' || r == '>' }) {
		if part = strings.Trim(part, "- "); len(part) > 3 {
			out = append(out, part)
		}
	}
	return out
}

// A claim goes when its evidence goes: with one observation removed, no name
// that only it carried is left, and with none left there is no fault.
func TestBriefRemovedEvidenceRemovesItsClaims(t *testing.T) {
	removed := 0
	for _, sc := range briefScenarios() {
		for i, gone := range sc.in.Signals {
			var rest []map[string]any
			var kept strings.Builder
			for j, s := range sc.in.Signals {
				if j != i {
					rest = append(rest, s)
					kept.WriteString(asString(s["entity_id"]) + asString(s["attrs"]) + asString(s["observer"]) + " ")
				}
			}
			in := caseOf(asString(sc.in.Meta["tier"]), rest...)
			in.LaterRecoveriesUnread = sc.in.LaterRecoveriesUnread
			for _, k := range []string{"state", "merged_into"} {
				if v, ok := sc.in.Meta[k]; ok {
					in.Meta[k] = v
				}
			}
			text := renderBrief(BuildCaseBrief(in))
			for _, n := range signalNames(gone) {
				if !strings.Contains(kept.String(), n) && strings.Contains(text, n) {
					t.Errorf("%s: %q is still named after its only observation was removed:\n%s", sc.name, n, text)
				}
			}
			if len(rest) == 0 && asString(in.Meta["state"]) == "open" && !strings.Contains(text, "No fault is recorded") {
				t.Errorf("%s: a fault is claimed with no evidence:\n%s", sc.name, text)
			}
			removed++
		}
	}
	if removed < 30 {
		t.Fatalf("only %d removals were checked", removed)
	}
}

// An event the engine did not relate to the fault changes neither what failed,
// nor whether it recovered, nor how sure the report is. It can reach a case in
// two ways: stored but not attached, or attached with no recorded link while the
// other events are linked to each other.
func TestBriefUnrelatedEventChangesNoVerdict(t *testing.T) {
	const dt, cp = "device_telemetry", "control_plane"
	node := func(s map[string]any) string {
		return asString(s["entity_type"]) + ":" + asString(s["entity_id"]) + ":" + asString(s["kind"])
	}
	compared := 0
	for _, attached := range []bool{false, true} {
		for _, sc := range briefScenarios() {
			if len(sc.in.Signals) == 0 {
				continue
			}
			base := sc.in
			if attached { // the case's own events are linked; the stranger is not
				partner := obs("if_metric_anomaly", dt, "partner-1", "interface", "partner-1:Gi1", "info", "19:18:00", mm{"interface": "Gi1"})
				base.Signals = append(append([]map[string]any{}, sc.in.Signals...), partner)
				for _, s := range sc.in.Signals {
					base.Edges = append(base.Edges, map[string]any{"from_node": node(partner), "to_node": node(s), "grounding_ref": "topology:l1"})
				}
			}
			before := BuildCaseBrief(base)
			for name, s := range map[string]map[string]any{
				"warning":  obs("if_errors", dt, "zz-other-9", "interface", "zz-other-9:Gi7", "warn", "19:49:00", mm{"interface": "Gi7"}),
				"recovery": obs("link_state_change_clear", dt, "zz-other-9", "interface", "zz-other-9:Gi7", "info", "19:55:00", mm{"interface": "Gi7", "state": "up"}),
				"failure":  obs("bgp_adjacency_change", cp, "zz-other-9", "device", "zz-other-9", "high", "19:49:00", mm{"peer": "203.0.113.99", "state": "down"}),
			} {
				s["attached"] = attached
				in := base
				in.Signals = append(append([]map[string]any{}, base.Signals...), s)
				after := BuildCaseBrief(in)
				compared++
				if after.Headline.Text != before.Headline.Text {
					t.Errorf("%s, another device's %s (attached %v): attribution moved\n  %s\n  %s", sc.name, name, attached, before.Headline.Text, after.Headline.Text)
				}
				if after.Now.Text != before.Now.Text || after.Incident.State != before.Incident.State {
					t.Errorf("%s, another device's %s (attached %v): recovery state moved\n  %s\n  %s", sc.name, name, attached, before.Now.Text, after.Now.Text)
				}
				a, b := after.Incident, before.Incident
				if a.ConfirmingSources != b.ConfirmingSources || a.FaultConfirmed != b.FaultConfirmed || a.CauseConfirmed != b.CauseConfirmed || a.LocationVerified != b.LocationVerified {
					t.Errorf("%s, another device's %s (attached %v): confidence moved\n  %+v\n  %+v", sc.name, name, attached, b, a)
				}
			}
		}
	}
	if compared < 150 {
		t.Fatalf("only %d comparisons were made", compared)
	}
}

// Two checks that saw the same symptom are both named; one is "only" one.
func TestBriefNamesEveryReporterOfTheSymptom(t *testing.T) {
	a := obs("probe_latency_departure", "active_probe", "probe-agent-dallas", "segment", "dallas->aws-use1", "warn", "10:00:00", nil)
	b := obs("probe_latency_departure", "active_probe", "probe-agent-austin", "segment", "austin->aws-use1", "warn", "10:00:01", nil)
	limits := func(rows ...map[string]any) string {
		var out []string
		for _, l := range BuildCaseBrief(caseOf("undetermined", rows...)).Boundary {
			out = append(out, l.Text)
		}
		return strings.Join(out, " ")
	}
	if got := limits(a, b); !strings.Contains(got, "Reported by probe-agent-dallas and probe-agent-austin. No independent") {
		t.Errorf("two sources: %q", got)
	}
	if got := limits(a); !strings.Contains(got, "Reported by probe-agent-dallas only.") {
		t.Errorf("one source: %q", got)
	}
}

// A path that is slow again and again is not described as if every answer were slow. Once the
// slowness lasts, the newer record has no such count and the sentence drops it.
func TestBriefSaysHowOftenACheckWasSlow(t *testing.T) {
	at := func(clock string, value float64, attrs map[string]any) map[string]any {
		row := obs("probe_rtt_anomaly", "active_probe", "probe-dallas", "path", "dallas->app-1", "warn", clock, attrs)
		row["value"], row["baseline"] = value, 28.0
		return row
	}
	often := map[string]any{"slow_results": 5.0, "results_judged": 10.0}
	first, pattern, lasting := at("10:00:00", 34, nil), at("10:09:00", 35, often), at("10:20:00", 36, nil)
	for _, c := range []struct {
		rows []map[string]any
		want string
	}{
		{[]map[string]any{first, pattern}, "increased from 28 ms to 35 ms in 5 of its last 10 answers"},
		{[]map[string]any{first, pattern, lasting}, "increased from 28 ms to 36 ms"},
		{[]map[string]any{at("10:00:00", 34, map[string]any{"slow_results": 12.0, "results_judged": 10.0})}, "increased from 28 ms to 34 ms"},
	} {
		got := BuildCaseBrief(caseOf("suspected", c.rows...)).Headline.Text
		if !strings.Contains(got, c.want) || strings.Contains(got, "of its last") != strings.Contains(c.want, "of its last") {
			t.Errorf("%q does not say %q", got, c.want)
		}
	}
}
