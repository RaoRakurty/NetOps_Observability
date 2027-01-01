// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// ospfOptionalOnly is an explanation that matched nothing it requires. The engine keeps it in
// the ranking of a case made with CORR_SIGNIFICANCE off, at 0.05, with its owner and steps.
func ospfOptionalOnly() map[string]any {
	return map[string]any{"id": "sig.ent.access.ospf-adjacency-flap", "title": "OSPF adjacency flap", "confidence": 0.05, "coverage": 0.0, "confidence_label": "undetermined",
		"satisfied": []string{}, "missing": []string{"ospf_adjacency_change"}, "contradicted": false,
		"verdict": map[string]any{"verdict_tier": "undetermined", "owner": "netops", "first_steps": []string{"Check the OSPF interface timers and MTU on both ends of the link", "Compare OSPF area and authentication on the interface"}}}
}

// A login and a small CPU change on one router, as recorded in the lab, with the CPU open and
// with the CPU back to normal. Old cases of this shape exist, so the report must be right
// whatever the engine admits today.
func TestALoginBesideACPUReading(t *testing.T) {
	for _, recovered := range []bool{false, true} {
		sigs := []map[string]any{
			testSig("login_activity", "management_plane", "ctl-1", "device", "r-1", "info", "2026-07-12 18:00:00", true, nil),
			testSig("device_resource_anomaly", "device_telemetry", "r-1", "device", "r-1", "warn", "2026-07-12 18:00:40", true, map[string]any{"metric_name": "device_cpu_util", "value": 44.0, "baseline": 42.2}),
		}
		if recovered {
			sigs = append(sigs, testSig("device_resource_anomaly_clear", "device_telemetry", "r-1", "device", "r-1", "info", "2026-07-12 18:05:00", false, map[string]any{"metric_name": "device_cpu_util"}))
		}
		rep := buildTestReport(t, testMeta("closed", "undetermined", "undetermined", ospfOptionalOnly()), sigs)
		if !strings.HasPrefix(rep.Brief.Headline.Text, "CPU utilization increased") {
			t.Errorf("recovered %v: the headline is %q", recovered, rep.Brief.Headline.Text)
		}
		html, err := RenderReportHTML(rep)
		if err != nil {
			t.Fatal(err)
		}
		// The one place an explanation without evidence may be named is the diagnostic list.
		body, _, _ := strings.Cut(string(html), "Diagnostic list: explanations with no evidence")
		steps := fmt.Sprint(rep.Actions, rep.Brief.Next, rep.Ownership.Candidates)
		for _, bad := range []string{"OSPF", "change record", "Approved:"} {
			if strings.Contains(steps, bad) || strings.Contains(body, bad) {
				t.Errorf("recovered %v: the report mentions %q", recovered, bad)
			}
		}
		if strings.Contains(strings.ToLower(rep.Brief.Next.Text), "memory") {
			t.Errorf("only CPU was measured, and the check asks for memory: %s", rep.Brief.Next.Text)
		}
		if len(rep.Ownership.Candidates) != 0 {
			t.Errorf("an explanation with no evidence names an owner: %+v", rep.Ownership.Candidates)
		}
		if rep.Assessment.Available || rep.Promotion.Promoted {
			t.Errorf("no fault was observed, and a document is offered: %+v", rep.Assessment)
		}
	}
}

func TestALoginIsNotAChange(t *testing.T) {
	rep := buildTestReport(t, testMeta("open", "undetermined", "undetermined", ospfOptionalOnly()),
		[]map[string]any{testSig("login_activity", "management_plane", "ctl-1", "device", "r-1", "info", "2026-07-12 18:00:00", true, nil)})
	if text := rep.Brief.Next.Text; !strings.Contains(text, "read the access log") || strings.Contains(text, "change") {
		t.Errorf("next: %s", text)
	}
}

func TestAssessment(t *testing.T) {
	at := func(min int) string {
		return time.Date(2026, 7, 12, 10, min, 0, 0, time.UTC).Format("2006-01-02 15:04:05")
	}
	attrs := map[string]any{"attrs": `{"peer":"192.0.2.1","vrf":"blue"}`}
	bgp := func(id string, min int) map[string]any {
		s := testSig("bgp_peer_down", "control_plane", "r-1", "device", "r-1:192.0.2.1", "high", at(min), true, attrs)
		s["signal_id"] = id
		return s
	}
	rep := buildTestReport(t, testMeta("open", "undetermined", "undetermined", ospfOptionalOnly()), []map[string]any{bgp("a", 0), bgp("b", 1)})
	if !rep.Assessment.Available || rep.Assessment.Known || rep.Assessment.Repeated || rep.Promotion.Promoted {
		t.Fatalf("%+v", rep.Assessment)
	}
	q, ok := rep.RepeatedFaultQuery("t'1")
	if !ok || !strings.Contains(q, `tenant_id = 't\'1'`) || !strings.Contains(q, "entity_id IN ('r-1:192.0.2.1')") {
		t.Fatalf("query: %s", q)
	}
	row := func(min int, peer, vrf string) map[string]any {
		return map[string]any{"kind": "bgp_peer_down", "seen_at": at(min), "attrs": `{"peer":"` + peer + `","vrf":"` + vrf + `"}`}
	}
	up := func(min int, peer, vrf string) map[string]any {
		r := row(min, peer, vrf)
		r["kind"] = "bgp_peer_down_clear"
		return r
	}
	const p, blue = "192.0.2.1", "blue"
	if !strings.Contains(q, "'bgp_peer_down', 'bgp_peer_down_clear'") {
		t.Errorf("the recoveries are not read: %s", q)
	}
	for _, c := range []struct {
		name string
		rows []map[string]any
		want int
	}{
		{"three occurrences", []map[string]any{row(0, p, blue), up(5, p, blue), row(60, p, blue), up(65, p, blue), row(120, p, blue)}, 3},
		{"a standing fault reported every hour", []map[string]any{row(0, p, blue), row(60, p, blue), row(120, p, blue)}, 1},
		{"back within the monitoring time", []map[string]any{row(0, p, blue), up(120, p, blue), row(125, p, blue)}, 1},
		{"the recovery of another peer", []map[string]any{row(0, p, blue), up(5, "192.0.2.2", blue), row(60, p, blue)}, 1},
		{"the recovery in another VRF", []map[string]any{row(0, p, blue), up(5, p, "red"), row(60, p, blue)}, 1},
		{"a recovery said twice", []map[string]any{row(0, p, blue), up(5, p, blue), up(55, p, blue), row(60, p, blue)}, 2},
		{"recoveries only", []map[string]any{up(5, p, blue), up(65, p, blue)}, 0},
		{"three messages of one", []map[string]any{row(0, "192.0.2.1", "blue"), row(1, "192.0.2.1", "blue"), row(2, "192.0.2.1", "blue")}, 1},
		{"a standing fault reported every 20 minutes", []map[string]any{row(0, "192.0.2.1", "blue"), row(20, "192.0.2.1", "blue"), row(40, "192.0.2.1", "blue"), row(60, "192.0.2.1", "blue")}, 1},
		{"another peer", []map[string]any{row(0, "192.0.2.1", "blue"), row(60, "192.0.2.2", "blue"), row(120, "192.0.2.2", "blue")}, 1},
		{"the same peer address in another VRF", []map[string]any{row(0, "192.0.2.1", "blue"), row(60, "192.0.2.1", "red"), row(120, "192.0.2.1", "red")}, 1},
		{"nothing", nil, 0},
	} {
		if got, _ := rep.CountEpisodes(c.rows); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	if _, apart := rep.CountEpisodes([]map[string]any{row(0, p, blue), row(60, p, blue)}); !apart {
		t.Error("records an hour apart without a recovery: the reader is not told")
	}
	if _, apart := rep.CountEpisodes([]map[string]any{row(0, p, blue), up(5, p, blue), row(60, p, blue)}); apart {
		t.Error("a recorded recovery separates them")
	}
	before := fmt.Sprint(rep.Promotion, rep.Claims, rep.States, rep.Decision)
	for n := 2; n <= 3; n++ {
		repeated := n == 3
		rep.SetEpisodes(n, false)
		rep.Assessment = EvaluateAssessment(&rep)
		if rep.Assessment.Repeated != repeated || (rep.Assessment.Title == RepeatedFaultTitle) != repeated {
			t.Errorf("%d occurrences: %+v", n, rep.Assessment)
		}
	}
	html, err := RenderReportHTML(AsAssessment(rep))
	if err != nil || !strings.Contains(string(html), "It is not a Root Cause Analysis") || !strings.Contains(string(html), RepeatedFaultTitle) {
		t.Errorf("the document does not say what it is (%v)", err)
	}
	if fmt.Sprint(rep.Promotion, rep.Claims, rep.States, rep.Decision) != before {
		t.Error("the assessment changed the case")
	}
}

// In a busy period the engine counts low-severity records in one object. The first record of it
// was once the headline, as if the object were an incident about that record.
func TestTheStormCounterIsNotAnIncident(t *testing.T) {
	meta := testMeta("closed", "undetermined", "undetermined", ospfOptionalOnly())
	var blob map[string]any
	if err := json.Unmarshal([]byte(asString(meta["hypotheses"])), &blob); err != nil {
		t.Fatal(err)
	}
	blob["grounding_context"] = map[string]any{"degradation": map[string]any{"storm_mode": true, "storm_aggregate": map[string]any{"occurrences": 8, "distinct_entities": 4, "window_span_s": 152.0}}}
	raw, err := json.Marshal(blob)
	if err != nil {
		t.Fatal(err)
	}
	meta["hypotheses"] = string(raw)
	rep := buildTestReport(t, meta, []map[string]any{testSig("login_activity", "management_plane", "ctl-1", "device", "r-1", "info", "2026-07-12 18:00:00", true, nil)})
	if want := "Low-severity records counted in a busy period: no incident"; rep.Brief.Headline.Text != want || rep.Title != want {
		t.Errorf("headline %q, title %q", rep.Brief.Headline.Text, rep.Title)
	}
	if !strings.Contains(rep.Brief.Finding.Text, "eight low-severity records on four objects") {
		t.Errorf("finding: %s", rep.Brief.Finding.Text)
	}
	if len(rep.Actions) != 0 || rep.Assessment.Available || rep.Promotion.Promoted {
		t.Errorf("a count asks for work: %+v %+v", rep.Actions, rep.Assessment)
	}
}

// A report names its sources and readings the way an engineer does: no internal id, no unrounded
// number, no second resource that was not measured, and no repetition that was not seen.
func TestSourcesAndReadingsAreReadable(t *testing.T) {
	const controller = "vmanage:nmsi-0011223344556677"
	flap := map[string]any{"id": "sig.ent.wan-edge.bgp-peer-flap", "title": "BGP peer flap", "confidence": 0.55, "coverage": 1.0, "confidence_label": "suspected",
		"satisfied": []string{"bgp_adjacency_change", "device_resource_anomaly"}, "missing": []string{}, "contradicted": false,
		"verdict": map[string]any{"verdict_tier": "suspected", "owner": "netops", "reasons": []string{"single observer (" + controller + "); need ≥2"}}}
	bgp := testSig("bgp_adjacency_change", "control_plane", controller, "device", "r-1:192.0.2.34", "warn", "2026-07-12 18:00:00", true, map[string]any{"attrs": `{"peer":"192.0.2.34"}`})
	bgp["source"], bgp["observer_type"] = "controller", "controller"
	sigs := []map[string]any{bgp,
		testSig("device_resource_anomaly", "device_telemetry", "r-1", "device", "r-1", "warn", "2026-07-12 18:00:40", true, map[string]any{"metric_name": "device_cpu_percent", "value": 45.0, "baseline": 42.17857142857143}),
	}
	rep := buildTestReport(t, testMeta("open", "suspected", "sig.ent.wan-edge.bgp-peer-flap", flap), sigs)
	html, err := RenderReportHTML(rep)
	if err != nil {
		t.Fatal(err)
	}
	shown := string(html) + rep.Brief.Finding.Text + rep.Summary.Management + fmt.Sprint(rep.Hypotheses)
	for _, bad := range []string{"nmsi-", "42.17", "CPU/memory change", "flapping"} {
		if i := strings.Index(shown, bad); i >= 0 {
			t.Errorf("the report prints %q: …%s…", bad, shown[max(0, i-80):min(len(shown), i+60)])
		}
	}
	if !strings.HasPrefix(rep.Brief.Finding.Text, "Recorded by vManage at ") {
		t.Errorf("the finding does not name the controller: %s", rep.Brief.Finding.Text)
	}
	if !strings.Contains(string(html), "usual 42.2") {
		t.Error("the usual value is missing or not rounded")
	}
}
