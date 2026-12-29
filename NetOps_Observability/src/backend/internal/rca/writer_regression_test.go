// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"strings"
	"testing"
	"time"

	"netops/backend/internal/ticketing"
)

// writer_regression_test.go — one test per defect of the RCA writer review
// (2026-12-24). Each changes ONE input, or reads one fixture, and asserts what a
// NOC engineer would be told. No assertion depends on a device name: names are
// only how a test finds the object it put in.

func crmCase() ReportInput {
	probe := map[string]any{"probe_scope": "customer_path"}
	return ReportInput{
		ID: fixtureP3335CFID,
		Meta: testMeta("open", "suspected", "sig.ent.app.customer-path-degraded",
			testHyp("sig.ent.app.customer-path-degraded", 0.55, "suspected",
				[]string{"synthetic_http_failure", "probe_loss"}, []string{"flow_volume_anomaly"},
				[]string{"single modality class (active_probe); need >=2"}, "app_team", false)),
		Signals: []map[string]any{
			testSig("synthetic_http_failure", "active_probe", "prober-fra", "app", "crm-portal", "high", "2026-07-12 18:12:00", true, probe),
			testSig("probe_loss", "active_probe", "prober-fra", "path", "prober-fra->crm-portal", "high", "2026-07-12 18:13:30", true, probe),
			testSig("synthetic_http_failure", "active_probe", "prober-fra", "app", "crm-portal", "high", "2026-07-12 18:16:00", true, probe),
		},
		Policy: ticketing.DefaultIncidentPolicy("t1"), Now: rcaTestNow,
	}
}

func mustLack(t *testing.T, where, text string, banned ...string) {
	t.Helper()
	for _, b := range banned {
		if strings.Contains(strings.ToLower(text), strings.ToLower(b)) {
			t.Errorf("%s must not say %q: %s", where, b, text)
		}
	}
}

func mustHave(t *testing.T, where, text string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(strings.ToLower(text), strings.ToLower(w)) {
			t.Errorf("%s must say %q: %s", where, w, text)
		}
	}
}

// An unrelated earlier event must not move the time of the failure the summary
// is about.
func TestWriterEarlierUnrelatedEventKeepsTheFailureTime(t *testing.T) {
	in := crmCase()
	in.Signals = append(in.Signals, testSig("device_resource_anomaly", "device_telemetry", "edge-9", "device", "edge-9", "warn", "2026-07-12 15:02:00", true, nil))
	sum := BuildReport(in).Summary.Management
	mustLack(t, "summary", sum, "at 2026-07-12 15:02:00 utc, one automated check")
	mustHave(t, "summary", sum, "18:16")
}

// Time passing with no new evidence is not a continuing failure.
func TestWriterClockAloneNeverSaysOngoing(t *testing.T) {
	in := crmCase()
	in.Now = in.Now.Add(72 * time.Hour)
	rep := BuildReport(in)
	mustLack(t, "summary", rep.Summary.Management, "ongoing", "73h")
	mustLack(t, "when", rep.Document.When.Status+" "+rep.Document.When.Duration, "still active", "so far")
}

// A clear on one object followed by an event on another is not a relapse; the
// same object failing again is.
func TestWriterRelapseNeedsTheSameObject(t *testing.T) {
	rep := buildFixtureP3E0400(t)
	text := rep.Summary.Management
	for _, p := range rep.Phases {
		text += " " + p.Summary
	}
	for _, a := range rep.Actions {
		text += " " + a.Action
	}
	mustLack(t, "report", text, "did not stay recovered")

	port := func(id, kind, ts string, attached bool) map[string]any {
		s := testSig(kind, "device_telemetry", "sw-1", "interface", "sw-1:Et1", "high", ts, attached, nil)
		s["signal_id"] = id
		return s
	}
	ra := ReconcileRecovery(
		[]map[string]any{port("a", "link_state_change", "2026-07-12 18:00:00", true), port("b", "link_state_change", "2026-07-12 18:10:00", true)},
		[]map[string]any{port("c", "link_state_change_clear", "2026-07-12 18:05:00", false)})
	if !ra.ResidualAfterComponent {
		t.Error("the same port failing again after its own clear is a relapse")
	}
}

// A fully matched, not independently confirmed case is a normal engine state
// ("likely"): the report's own wording must not fail the report's own gate.
func TestWriterLikelyCasePassesTheQualityGate(t *testing.T) {
	in := crmCase()
	in.Meta = testMeta("open", "suspected", "sig.ent.wan-edge.bgp-peer-flap",
		testHyp("sig.ent.wan-edge.bgp-peer-flap", 0.7, "likely", []string{"bgp_adjacency_change"}, nil, nil, "isp", false))
	in.Signals = []map[string]any{testSig("bgp_adjacency_change", "control_plane", "edge-1", "device", "edge-1", "high",
		"2026-07-12 19:50:00", true, map[string]any{"attrs": `{"peer":"192.0.2.1","state":"down"}`})}
	if rep := BuildReport(in); !rep.Quality.Passed {
		t.Errorf("a likely case fails its own gate: %+v", rep.Quality.Errors)
	}
}

// With no failed check there is no failed time, stage or vantage.
func TestWriterDegradedChecksHaveNoFailedTimes(t *testing.T) {
	p := buildFixturePD96E4C(t).Signals.Probe
	if p == nil || p.Failed != 0 || p.Degraded != 1 {
		t.Fatalf("fixture changed: %+v", p)
	}
	if p.FirstFailed != "" || p.LastFailed != "" {
		t.Errorf("0 failed checks but failed times %q / %q", p.FirstFailed, p.LastFailed)
	}
}

// The ticket line is the policy's result. No other sentence may instruct
// opening or holding a ticket against it.
func TestWriterNoSentenceContradictsTheTicketPolicy(t *testing.T) {
	val := buildFixturePD96E4C(t)
	mustLack(t, "held validation case", val.Summary.Management+" "+val.Decision.Decision+" "+val.Decision.Reason, "open incident", "restoration workflow should begin")

	in := crmCase()
	in.Policy.SuspectedRequiresCritical, in.Policy.AllowProbeOnly = false, true
	rep := BuildReport(in)
	if rep.Decision.TicketRecommended != "open" {
		t.Fatalf("test setup: policy = %q (%s)", rep.Decision.TicketRecommended, rep.Decision.TicketRecommendReason)
	}
	mustLack(t, "policy opens", rep.Summary.Management+" "+rep.Decision.Reason, "before opening", "hold")
}

// An event no table knows is still named with its source, object, time and
// recorded state.
func TestWriterUnfamiliarEventKeepsItsFacts(t *testing.T) {
	in := crmCase()
	in.Meta = testMeta("open", "undetermined", "undetermined", nil)
	in.Signals = []map[string]any{testSig("evpn_type5_prefix_withdrawn", "control_plane", "leaf-12", "vrf", "leaf-12:VRF-PAY", "high",
		"2026-07-12 19:40:00", true, map[string]any{"attrs": `{"prefix":"10.40.8.0/24","vni":"50012"}`})}
	rep := BuildReport(in)
	mustHave(t, "summary", rep.Summary.Management, "EVPN", "leaf-12", "VRF-PAY", "10.40.8.0/24", "19:40")
	mustLack(t, "title", rep.Title, "device alarm")
}

// Impact in a sentence needs a measured impact, never a signature's prose.
func TestWriterNoImpactFromSignatureProse(t *testing.T) {
	rep := buildFixturePD96E4C(t)
	mustLack(t, "report", rep.RootCause.Statement+" "+rep.AtAGlance.What+" "+rep.Document.Cause.Statement+" "+rep.Summary.Management,
		"every application", "lost its private path")
}
