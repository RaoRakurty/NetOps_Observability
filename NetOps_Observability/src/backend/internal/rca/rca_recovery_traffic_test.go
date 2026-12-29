// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_recovery_traffic_test.go — RCA v3 R2d: real-traffic volume coming back is
// an indicator, never service verification (the P1.5 rule the impact section
// already enforces). Before this, a link fault plus a flow-volume drop that both
// cleared read "service restored", and a self-probe recovering did the same.

import (
	"encoding/json"
	"strings"
	"testing"
)

func flowDown(entity, at string) map[string]any {
	return testSig("flow_volume_anomaly", "passive_flow", "exp-1", "interface", entity, "high", "2026-07-12 "+at, true,
		map[string]any{"signal_id": "fd-" + entity + at, "value": float64(10), "baseline": float64(900),
			"phase": "onset", "metric_name": "flow_bytes"})
}

func flowClear(entity, at string) map[string]any {
	return testSig("flow_volume_anomaly_clear", "passive_flow", "exp-1", "interface", entity, "info", "2026-07-12 "+at, false,
		map[string]any{"signal_id": "fc-" + entity + at, "clear_ts": "2026-07-12 " + at, "metric_name": "flow_bytes"})
}

// flowResetDown is a traffic fault that is not an episode: before R2d any recovery
// on the same entity answered it, so a link clear read as traffic returning.
func flowResetDown(entity, at string) map[string]any {
	return testSig("flow_reset_anomaly", "passive_flow", "exp-1", "interface", entity, "high", "2026-07-12 "+at, true,
		map[string]any{"signal_id": "fr-" + entity + at})
}

func probeSig(kind, scope, authority, at string, attached bool) map[string]any {
	sev := "high"
	if strings.HasSuffix(kind, "_clear") {
		sev = "info"
	}
	extra := map[string]any{"signal_id": "p-" + kind + at, "probe_scope": scope}
	if authority != "" {
		extra["probe_authority"] = authority
	}
	if strings.HasSuffix(kind, "_clear") {
		extra["clear_ts"] = "2026-07-12 " + at
	}
	return testSig(kind, "active_probe", "prober", "path", "p->x", sev, "2026-07-12 "+at, attached, extra)
}

func closedReport(t *testing.T, sigs []map[string]any) Report {
	t.Helper()
	return buildTestReport(t, testMeta("closed", "suspected", "undetermined", nil), sigs)
}

func TestEvidenceScopeClassifier(t *testing.T) {
	cases := []struct {
		name string
		sig  map[string]any
		want string
	}{
		{"customer-path probe", probeSig("probe_loss", "customer_path", "", "18:00:00", true), "service"},
		{"probe with unknown scope stays service", probeSig("probe_loss", "", "", "18:00:00", true), "service"},
		{"synthetic test", testSig("synthetic_http_fail", "active_probe", "s", "app", "a", "high", "2026-07-12 18:00:00", true, nil), "service"},
		{"load balancer 5xx", testSig("lb_5xx", "device_telemetry", "lb", "app", "a", "high", "2026-07-12 18:00:00", true, nil), "service"},
		{"self probe", probeSig("probe_loss", "internal_self_probe", "", "18:00:00", true), "component"},
		{"lab probe", probeSig("probe_loss", "synthetic_lab_probe", "", "18:00:00", true), "component"},
		{"debug-only authority", probeSig("probe_loss", "customer_path", "debug_only", "18:00:00", true), "component"},
		{"flow volume", flowDown(recA, "18:00:00"), "traffic"},
		{"link", recDown("link_state_change", recA, "18:00:00"), "component"},
	}
	for _, c := range cases {
		if got := rcaEvidenceScope(c.sig); got != c.want {
			t.Errorf("%s: scope = %q, want %q", c.name, got, c.want)
		}
	}
}

// The headline defect: a link and its traffic drop both recover — the faults are
// back, the traffic is back, and still nothing tested the service end to end.
func TestTrafficReturningIsAnIndicatorNotServiceVerification(t *testing.T) {
	const link = "link_state_change"
	rep := closedReport(t, []map[string]any{
		recDown(link, recA, "18:12:00"), flowDown(recA, "18:12:30"),
		recClear(link, recA, "18:15:00"), flowClear(recA, "18:17:00"),
	})
	if rep.States.Recovery != "explicitly_confirmed" || !rep.Times.RecoveredCaptured {
		t.Fatalf("link and traffic both came back: the incident recovered (%s)", rep.States.Recovery)
	}
	if rep.Times.ServiceVerified {
		t.Fatal("service_verified from traffic volume alone (P1.5: volume is an indicator)")
	}
	// The incident recovered at its LAST recovery — the traffic's, not the link's.
	if !strings.Contains(rep.States.RecoveryBasis, "the last recovery was recorded 2026-07-12 18:17:00 UTC") {
		t.Errorf("recovery time must be the traffic's return: %q", rep.States.RecoveryBasis)
	}
	if rt := rep.States.RecoveryTraffic; rt.State != "explicitly_confirmed" || rt.At != "2026-07-12 18:17:00 UTC" ||
		!strings.Contains(rt.Basis, "indicator, not an end-to-end check") {
		t.Errorf("recovery_traffic = %+v", rt)
	}
	if rs := rep.States.RecoveryService; rs.State != "not_applicable" {
		t.Errorf("recovery_service = %+v: traffic is not service evidence", rs)
	}
	want := "Traffic on " + recA + " returned to its pre-incident level at 2026-07-12 18:17:00 UTC; traffic volume is an indicator, not an end-to-end check. " + serviceNotVerifiedNote
	if !strings.Contains(rep.States.RecoveryBasis, want) {
		t.Errorf("recovery basis = %q\nwant it to contain %q", rep.States.RecoveryBasis, want)
	}
	if !strings.Contains(rep.Decision.Reason, "Every affected component has recovered. "+want) {
		t.Errorf("decision reason = %q", rep.Decision.Reason)
	}
	if strings.Contains(serviceNotVerifiedNote, "traffic") {
		t.Errorf("the note must no longer list traffic flows as end-to-end evidence: %q", serviceNotVerifiedNote)
	}
	for _, ty := range phaseTypes(rep) {
		if ty == "service_recovery" {
			t.Errorf("phases %v: service_recovery from traffic volume", phaseTypes(rep))
		}
	}
	if got := nocValue(rep, "Traffic"); got != "back to its pre-incident level at 2026-07-12 18:17:00 UTC (indicator)" {
		t.Errorf("NOC Traffic = %q", got)
	}
	if got := nocValue(rep, "Service recovery"); got != "not verified (no end-to-end check)" {
		t.Errorf("NOC Service recovery = %q", got)
	}
	if got := milestoneLabel(rep, msServiceRestoration); got != "Recovery observed (service not verified)" {
		t.Errorf("milestone label = %q", got)
	}
	html, err := RenderReportHTML(rep)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(html), `<span class="k">Traffic (indicator)</span>`) || !strings.Contains(string(html), "This is an indicator, not an end-to-end check.") {
		t.Error("the HTML report must show the traffic scope and what it does not prove")
	}
}

// Traffic that has not come back holds the incident open even when the component
// recovered — and the report says traffic, never "end-to-end checks" (§3.8).
func TestTrafficStillAwayIsResidualDegradation(t *testing.T) {
	const link = "link_state_change"
	rep := closedReport(t, []map[string]any{
		recDown(link, recA, "18:12:00"), flowDown(recA, "18:12:30"),
		recClear(link, recA, "18:15:00"), flowDown(recA, "18:20:00"),
	})
	if rep.Times.RecoveredCaptured || rep.States.Recovery != "failed_validation" {
		t.Fatalf("traffic still away: recovery = %s, captured = %v", rep.States.Recovery, rep.Times.RecoveredCaptured)
	}
	if !strings.Contains(rep.States.RecoveryBasis, "traffic stayed away from its pre-incident level through 2026-07-12 18:20:00 UTC") {
		t.Errorf("recovery basis = %q", rep.States.RecoveryBasis)
	}
	var residual string
	for _, p := range rep.Phases {
		if p.Type == "residual_degradation" {
			residual = p.Summary
		}
	}
	if !strings.Contains(residual, "traffic had not returned to its earlier level") {
		t.Errorf("residual phase = %q", residual)
	}
	if !strings.Contains(rep.Summary.Management, "Failures continued after ") {
		t.Errorf("management summary = %q", rep.Summary.Management)
	}
	found := false
	for _, a := range rep.Actions {
		found = found || strings.HasPrefix(a.Action, "Find out why traffic did not return to its pre-incident level")
	}
	if !found {
		t.Errorf("no traffic residual action in %+v", rep.Actions)
	}
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"service checks continued failing", "end-to-end evidence continued failing", "end-to-end service checks"} {
		if strings.Contains(string(b), bad) {
			t.Errorf("report speaks of checks that did not take part: %q", bad)
		}
	}
}

func TestServiceVerificationNeedsACustomerPathCheck(t *testing.T) {
	const link = "link_state_change"
	cases := []struct {
		name     string
		sigs     []map[string]any
		verified bool
		captured bool
	}{
		{"customer-path probe recovers", []map[string]any{
			recDown(link, recA, "18:12:00"), probeSig("probe_loss", "customer_path", "", "18:12:10", true),
			recClear(link, recA, "18:15:00"), probeSig("probe_loss_clear", "customer_path", "", "18:16:00", false),
		}, true, true},
		{"customer-path probe and traffic both recover", []map[string]any{
			probeSig("probe_loss", "customer_path", "", "18:12:10", true), flowDown(recA, "18:12:30"),
			probeSig("probe_loss_clear", "customer_path", "", "18:16:00", false), flowClear(recA, "18:17:00"),
		}, true, true},
		{"self probe recovers", []map[string]any{
			recDown(link, recA, "18:12:00"), probeSig("probe_loss", "internal_self_probe", "", "18:12:10", true),
			recClear(link, recA, "18:15:00"), probeSig("probe_loss_clear", "internal_self_probe", "", "18:16:00", false),
		}, false, true},
		{"debug-only probe recovers", []map[string]any{
			recDown(link, recA, "18:12:00"), probeSig("probe_loss", "customer_path", "debug_only", "18:12:10", true),
			recClear(link, recA, "18:15:00"), probeSig("probe_loss_clear", "customer_path", "debug_only", "18:16:00", false),
		}, false, true},
		{"probe recovers while traffic is still away", []map[string]any{
			probeSig("probe_loss", "customer_path", "", "18:12:10", true), flowDown(recA, "18:12:30"),
			probeSig("probe_loss_clear", "customer_path", "", "18:16:00", false), flowDown(recA, "18:20:00"),
		}, false, false},
		{"a link clear on the same interface does not bring traffic back", []map[string]any{
			recDown(link, recA, "18:12:00"), flowResetDown(recA, "18:12:30"), recClear(link, recA, "18:15:00"),
		}, false, false},
		{"traffic back never stands in for a component that did not clear", []map[string]any{
			recDown(link, recA, "18:12:00"), flowDown(recA, "18:12:30"), flowClear(recA, "18:17:00"),
		}, false, false},
		{"traffic back after a component re-failed does not cover the component", []map[string]any{
			recDown(link, recA, "18:12:00"), probeSig("probe_loss", "customer_path", "", "18:12:10", true),
			flowDown(recA, "18:12:30"), probeSig("probe_loss_clear", "customer_path", "", "18:13:00", false),
			recDown(link, recA, "18:14:00"), flowClear(recA, "18:17:00"),
		}, false, false},
		{"traffic dipping again and coming back recovers at its own return", []map[string]any{
			recDown(link, recA, "18:12:00"), flowDown(recA, "18:12:30"), recClear(link, recA, "18:15:00"),
			flowDown(recA, "18:16:00"), flowClear(recA, "18:17:00"),
		}, false, true},
		// Owner 2026-12-26: a check may pass over another path, so it never ends a fault that
		// reports its own end. Until then this case read "recovered".
		{"a passing check does not bring back a link that has not cleared", []map[string]any{
			recDown(link, recA, "18:12:00"), probeSig("probe_loss", "customer_path", "", "18:12:10", true),
			probeSig("probe_loss_clear", "customer_path", "", "18:16:00", false),
		}, false, false},
		{"a passing check after the link cleared ends the case", []map[string]any{
			recDown(link, recA, "18:12:00"), probeSig("probe_loss", "customer_path", "", "18:12:10", true),
			recClear(link, recA, "18:15:00"), probeSig("probe_loss_clear", "customer_path", "", "18:16:00", false),
		}, true, true},
		{"a passing check still covers a fault that has no recovery of its own", []map[string]any{
			recDown("evpn_mac_move", recA, "18:12:00"), probeSig("probe_loss", "customer_path", "", "18:12:10", true),
			probeSig("probe_loss_clear", "customer_path", "", "18:16:00", false),
		}, true, true},
	}
	for _, c := range cases {
		rep := closedReport(t, c.sigs)
		if rep.Times.ServiceVerified != c.verified || rep.Times.RecoveredCaptured != c.captured {
			t.Errorf("%s: service_verified=%v recovered=%v (recovery %s: %s), want %v/%v", c.name,
				rep.Times.ServiceVerified, rep.Times.RecoveredCaptured, rep.States.Recovery, rep.States.RecoveryBasis, c.verified, c.captured)
		}
	}
}

// No flow in the incident: the traffic scope is absent, and nothing else moves.
func TestNoTrafficEvidenceLeavesTheReportAsBefore(t *testing.T) {
	rep := recoveredLinkReport(t, rcaTestNow)
	if rt := rep.States.RecoveryTraffic; rt.State != "not_applicable" {
		t.Errorf("recovery_traffic = %+v with no flow evidence", rt)
	}
	if got := nocValue(rep, "Traffic"); got != "" {
		t.Errorf("NOC Traffic row %q with no flow evidence", got)
	}
	if html, err := RenderReportHTML(rep); err != nil || strings.Contains(string(html), "Traffic (indicator)") {
		t.Errorf("HTML traffic row with no flow evidence (err %v)", err)
	}
	if !strings.HasSuffix(rep.States.RecoveryBasis, " "+serviceNotVerifiedNote) || strings.Contains(rep.States.RecoveryBasis, "Traffic on") {
		t.Errorf("recovery basis = %q", rep.States.RecoveryBasis)
	}
}
