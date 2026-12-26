// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"strings"
	"testing"
)

// RCA v3 R5: each active-check result says what it measured. The same table is
// pinned on the client (rcaDocument.probe.test.ts) so the two never disagree.
func TestRcaProbeOutcomeTable(t *testing.T) {
	cases := []struct {
		kind, metric string
		value        float64
		want         rcaProbeClass
	}{
		{"probe_loss", "loss_pct", 100, rcaProbeFailed},
		{"probe_loss", "loss_pct", 30, rcaProbeDegraded},
		{"probe_loss", "", 0, rcaProbeDegraded}, // no measured value: never claimed as total loss
		{"synthetic_icmp_loss", "", 100, rcaProbeFailed},
		{"synthetic_http_5xx", "", 0, rcaProbeFailed},
		{"synthetic_http_4xx", "", 0, rcaProbeFailed},
		{"synthetic_http_fail", "", 0, rcaProbeFailed},
		{"synthetic_timeout", "", 0, rcaProbeFailed},
		{"synthetic_tcp_connect_fail", "", 0, rcaProbeFailed},
		{"synthetic_dns_failure", "", 0, rcaProbeFailed},
		{"synthetic_cert_expired", "", 0, rcaProbeFailed},
		{"icmp_unreachable", "", 0, rcaProbeFailed},
		{"tcp_connect_refused", "", 0, rcaProbeFailed},
		{"probe_rtt_anomaly", "rtt_ms", 180, rcaProbeDegraded},
		{"synthetic_http_latency_high", "", 0, rcaProbeDegraded},
		{"probe_latency_departure", "", 0, rcaProbeDegraded},
		{"dem_experience", "", 0, rcaProbeDegraded},
		{"probe_anomaly", "dem_probe_latency_ms", 300, rcaProbeDegraded},
		{"synthetic_cert_expiring", "", 0, rcaProbeInfo},
		{"cert_expiry_warning", "", 0, rcaProbeInfo},
		{"probe_ok", "", 0, rcaProbeInfo},
		{"something_new", "", 0, rcaProbeInfo}, // unknown never counts as a failure
	}
	for _, c := range cases {
		if got := rcaProbeOutcome(c.kind, c.metric, c.value); got != c.want {
			t.Errorf("rcaProbeOutcome(%q, %q, %v) = %d, want %d", c.kind, c.metric, c.value, got, c.want)
		}
	}
}

func r5LatencyOnlyReport(t *testing.T) Report {
	t.Helper()
	meta := testMeta("open", "suspected", "sig.ent.app.latency",
		testHyp("sig.ent.app.latency", 0.6, "suspected", []string{"probe_rtt_anomaly"}, nil, nil, "app_team", false))
	return buildTestReport(t, meta, []map[string]any{
		testSig("probe_rtt_anomaly", "active_probe", "prober-fra", "path", "prober-fra->crm-portal", "high", "2026-07-12 18:12:00", true,
			map[string]any{"probe_scope": "customer_path", "metric_name": "rtt_ms", "value": 180.0, "baseline": 40.0}),
	})
}

// A latency anomaly is a degradation: the report never says a check failed,
// never computes a rate, never claims "path loss", and asks for a baseline
// comparison instead of a failed transaction.
func TestRcaReportLatencyOnlyChecksAreDegradedNotFailed(t *testing.T) {
	rep := r5LatencyOnlyReport(t)
	if rep.States.ImpactSynthetic != "degraded" || rep.States.Impact != "detected" {
		t.Fatalf("synthetic axis = %q / impact %q, want degraded / detected", rep.States.ImpactSynthetic, rep.States.Impact)
	}
	p := rep.Signals.Probe
	if p == nil || p.Failed != 0 || p.Degraded != 1 {
		t.Fatalf("probe summary = %+v, want 0 failed, 1 degraded", p)
	}
	if strings.Contains(rep.States.SeverityIncidentBasis, "loss") || strings.Contains(rep.States.SeverityIncidentBasis, "failure") {
		t.Fatalf("severity basis claims a failure: %q", rep.States.SeverityIncidentBasis)
	}
	if !strings.Contains(rep.States.SeverityIncidentBasis, "synthetic check degradation") {
		t.Fatalf("severity basis = %q", rep.States.SeverityIncidentBasis)
	}
	syn := provMeasure(t, rep.ImpactProvenance, "synthetic_checks_failed")
	if syn.Value == nil || *syn.Value != 0 || syn.Unit == "%" || syn.Denominator != "" {
		t.Fatalf("failed-results measure = %+v, want a count of 0, never a rate", syn)
	}
	lat := provMeasure(t, rep.ImpactProvenance, "synthetic_latency_vs_baseline")
	if lat.Status != impactMeasured || lat.Value == nil || *lat.Value != 180 || !strings.Contains(lat.Basis, "baseline of 40 ms") {
		t.Fatalf("latency measure = %+v", lat)
	}
	for _, m := range rep.ImpactProvenance.Measures {
		if m.Measure == "synthetic_failure_rate" {
			t.Fatal("the synthetic failure rate is gone: the rows are anomalies, so no denominator exists")
		}
	}
	var compare, inspect bool
	for _, a := range rep.Actions {
		compare = compare || strings.HasPrefix(a.Action, "Compare the degraded check results")
		inspect = inspect || strings.HasPrefix(a.Action, "Open the last failed check result")
	}
	if !compare || inspect {
		t.Fatalf("actions: compare-degraded=%v inspect-failed=%v, want true/false: %+v", compare, inspect, rep.Actions)
	}
	if !strings.Contains(rep.Semantics.Impact.Statement, "none failed outright") {
		t.Fatalf("semantics impact = %q", rep.Semantics.Impact.Statement)
	}
	for _, ax := range buildAffectedAxes(&rep) {
		if ax.Axis == "Synthetic checks" && (ax.State != "measured" || !strings.Contains(ax.Detail, "none failed outright")) {
			t.Fatalf("NOC synthetic axis = %+v", ax)
		}
	}
	var facts string
	for _, kv := range rep.Summary.Noc {
		facts += kv.K + "=" + kv.V + ";"
	}
	if !strings.Contains(facts, "Check results=1 degraded result") || strings.Contains(facts, "failing") {
		t.Fatalf("key facts = %s", facts)
	}
}

// Total loss and HTTP errors stay failures, and the measures report them.
func TestRcaReportFailedChecksStayFailedWithMeasures(t *testing.T) {
	meta := testMeta("open", "suspected", "sig.ent.app.down",
		testHyp("sig.ent.app.down", 0.6, "suspected", []string{"probe_loss", "synthetic_http_5xx"}, nil, nil, "app_team", false))
	rep := buildTestReport(t, meta, []map[string]any{
		testSig("probe_loss", "active_probe", "prober-fra", "path", "prober-fra->crm-portal", "crit", "2026-07-12 18:12:00", true,
			map[string]any{"probe_scope": "customer_path", "metric_name": "loss_pct", "value": 100.0}),
		testSig("synthetic_http_5xx", "active_probe", "prober-fra", "app", "crm-portal", "crit", "2026-07-12 18:12:30", true,
			map[string]any{"probe_scope": "customer_path"}),
	})
	if rep.States.ImpactSynthetic != "confirmed" {
		t.Fatalf("synthetic axis = %q", rep.States.ImpactSynthetic)
	}
	if p := rep.Signals.Probe; p == nil || p.Failed != 2 || p.Degraded != 0 || p.HTTPErrors != 1 {
		t.Fatalf("probe summary = %+v", p)
	}
	if m := provMeasure(t, rep.ImpactProvenance, "synthetic_checks_failed"); m.Value == nil || *m.Value != 2 {
		t.Fatalf("failed results = %+v", m)
	}
	if m := provMeasure(t, rep.ImpactProvenance, "synthetic_http_errors"); m.Status != impactMeasured || m.Value == nil || *m.Value != 1 {
		t.Fatalf("http errors = %+v", m)
	}
	if m := provMeasure(t, rep.ImpactProvenance, "synthetic_loss_peak"); m.Status != impactMeasured || m.Value == nil || *m.Value != 100 {
		t.Fatalf("peak loss = %+v", m)
	}
	if m := provMeasure(t, rep.ImpactProvenance, "synthetic_latency_vs_baseline"); m.Status != impactNotMeasured {
		t.Fatalf("latency not reported by the checks must be not measured: %+v", m)
	}
	var inspect bool
	for _, a := range rep.Actions {
		inspect = inspect || strings.HasPrefix(a.Action, "Open the last failed check result")
	}
	if !inspect {
		t.Fatalf("a failed check keeps its transaction step: %+v", rep.Actions)
	}
}

// A certificate nearing expiry says nothing about the check failing.
func TestRcaReportCertExpiringIsNeitherFailedNorDegraded(t *testing.T) {
	meta := testMeta("open", "suspected", "sig.ent.app.cert",
		testHyp("sig.ent.app.cert", 0.5, "suspected", []string{"synthetic_cert_expiring"}, nil, nil, "app_team", false))
	rep := buildTestReport(t, meta, []map[string]any{
		testSig("synthetic_cert_expiring", "active_probe", "prober-fra", "app", "crm-portal", "warn", "2026-07-12 18:12:00", true,
			map[string]any{"probe_scope": "customer_path"}),
	})
	if p := rep.Signals.Probe; p == nil || p.Failed != 0 || p.Degraded != 0 {
		t.Fatalf("probe summary = %+v", p)
	}
	if rep.States.ImpactSynthetic == "confirmed" || rep.States.ImpactSynthetic == "degraded" {
		t.Fatalf("synthetic axis = %q for an expiring certificate", rep.States.ImpactSynthetic)
	}
}
