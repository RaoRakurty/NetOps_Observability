// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"slices"
	"strings"
	"testing"

	"netops/backend/internal/ticketing"
)

// rca_case_severity_test.go — severity, customer impact and cause confidence are
// independent (owner decision 2026-12-23), and a ticket carries the report's
// severity.

func sevSignal(id, kind, lane, sev, observer string) map[string]any {
	return map[string]any{
		"signal_id": id, "kind": kind, "modality_class": lane, "severity": sev,
		"observer_id": observer, "entity_id": "wan-r2", "attached": true, "ts": "2026-12-20 10:00:05.000",
	}
}

func TestTicketSeverityIsTheReportsSeverity(t *testing.T) {
	cases := map[string]struct {
		sigs       []map[string]any
		sev, codes string
	}{
		"one source, crit": {[]map[string]any{sevSignal("a", "bgp_state_anomaly", "control_plane", "crit", "r1")}, "warn", "capped_pending_validation"},
		"one device, two evidence classes": {[]map[string]any{
			sevSignal("a", "if_metric_anomaly", "device_telemetry", "crit", "r1"),
			sevSignal("b", "bgp_state_anomaly", "control_plane", "crit", "r1")}, "high", "single_observer"},
		"two sources, two classes": {[]map[string]any{
			sevSignal("a", "if_metric_anomaly", "device_telemetry", "crit", "r1"),
			sevSignal("b", "bgp_state_anomaly", "control_plane", "crit", "r2")}, "crit", "corroborated_evidence"},
		"a security rule is no second witness": {[]map[string]any{
			sevSignal("a", "bgp_state_anomaly", "control_plane", "crit", "r1"),
			sevSignal("b", "security_finding", "security", "crit", "scanner")}, "warn", "capped_pending_validation"},
		"server errors to real users, one source":        {[]map[string]any{sevSignal("a", "lb_5xx", "device_telemetry", "crit", "lb-1")}, "crit", "real_traffic_errors_measured"},
		"application errors, one source":                 {[]map[string]any{sevSignal("a", "app_error_rate_high", "device_telemetry", "crit", "app-1")}, "crit", "real_traffic_errors_measured"},
		"an outage signal never raises its own severity": {[]map[string]any{sevSignal("a", "lb_5xx", "device_telemetry", "warn", "lb-1")}, "warn", "real_traffic_errors_measured"},
		"client errors are not an outage":                {[]map[string]any{sevSignal("a", "lb_4xx_high", "device_telemetry", "crit", "lb-1")}, "warn", "capped_pending_validation"},
		"slow is not an outage":                          {[]map[string]any{sevSignal("a", "app_latency_high", "device_telemetry", "crit", "app-1")}, "warn", "capped_pending_validation"},
		"a traffic drop is only an indicator":            {[]map[string]any{sevSignal("a", "flow_volume_anomaly", "passive_flow", "crit", "exp-1")}, "warn", "capped_pending_validation"},
	}
	for name, c := range cases {
		for _, tier := range []string{"undetermined", "suspected", "confirmed"} {
			t.Run(name+"/"+tier, func(t *testing.T) {
				in := ticketFactsCase(tier, `{"devices":["wan-r2"]}`, c.sigs...)
				st := BuildReport(in).States
				facts := TicketFacts(in.Meta, in.Signals, BuildPathView(in.ID, in.Meta, in.Signals, in.Edges))
				if facts.PeakSeverity != st.SeverityIncident {
					t.Errorf("ticket severity %q, report severity %q", facts.PeakSeverity, st.SeverityIncident)
				}
				if tier == "confirmed" {
					return // a confirmed fault is never capped
				}
				if st.SeverityIncident != c.sev || !slices.Contains(st.SeverityReasonCodes, c.codes) {
					t.Errorf("severity %q %v, want %q with %q", st.SeverityIncident, st.SeverityReasonCodes, c.sev, c.codes)
				}
				if kept := strings.Contains(st.SeverityIncidentBasis, "not capped"); kept != (c.codes == "real_traffic_errors_measured") {
					t.Errorf("basis = %q", st.SeverityIncidentBasis)
				}
			})
		}
	}
}

// What is known about the cause never lowers the severity of a measured outage.
func TestOutageSeverityIgnoresTheCause(t *testing.T) {
	sig := sevSignal("a", "lb_5xx", "device_telemetry", "crit", "lb-1")
	ev := newSeverityEvidence()
	ev.anomaly(sig, "lb_5xx", "device_telemetry")
	for _, analysis := range []string{"observed", "suspected", "probable", "inconclusive", "confirmed"} {
		if got, _ := ev.incident(analysis, true); got != "crit" {
			t.Errorf("analysis %q lowered a measured outage to %q", analysis, got)
		}
	}
	in := ticketFactsCase("suspected", `{"devices":["wan-r2"]}`, sig)
	if d := BuildReport(in).Decision; d.TicketRecommended != "open" {
		t.Errorf("one source measuring a customer outage: recommended %q (%s), want open", d.TicketRecommended, d.TicketRecommendReason)
	}
}

// A tenant that allows tickets for validation scenarios still gets them: the
// report prints "not applicable", the policy judges the simulated severity.
func TestValidationScenarioKeepsItsSimulatedSeverityForThePolicy(t *testing.T) {
	a, b := sevSignal("a", "if_metric_anomaly", "device_telemetry", "crit", "r1"), sevSignal("b", "bgp_state_anomaly", "control_plane", "crit", "r2")
	in := ticketFactsCase("suspected", `{"devices":["wan-r2"]}`, a, b)
	in.Policy.AllowValidationScenarios = true
	facts := TicketFacts(in.Meta, in.Signals, BuildPathView(in.ID, in.Meta, in.Signals, in.Edges))
	facts.Validation = true
	if d := ticketing.EvalDecision(facts, in.Policy, nil, in.Now); !d.Create {
		t.Errorf("held: %s", d.Reason)
	}
}

func TestNoAnomalyHasNoTicketSeverity(t *testing.T) {
	if got := caseSeverityOf(map[string]any{}, nil, "suspected"); got != "" {
		t.Errorf("severity = %q, want none", got)
	}
}
