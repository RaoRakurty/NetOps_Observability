// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"strings"
	"testing"
	"time"

	"netops/backend/internal/ticketing"
)

// ticket_facts_test.go — the report's ticket recommendation is the sweeper's own
// decision, on the sweeper's own facts (governance policy 3, P3-1).

func ticketFactsCase(tier, affected string, sigs ...map[string]any) ReportInput {
	return ReportInput{
		ID: "3e040011-2222-4333-8444-555555555555",
		Meta: map[string]any{
			"correlation_id": "3e040011-2222-4333-8444-555555555555", "tenant_id": "acme", "state": "open",
			"verdict_tier": tier, "top_hypothesis": "bgp-flap", "affected": affected,
			"window_start": "2026-12-20 10:00:00.000", "window_end": "2026-12-20 10:30:00.000",
		},
		Signals: sigs, Policy: ticketing.DefaultIncidentPolicy("acme"),
		Now: time.Date(2026, 12, 20, 10, 31, 0, 0, time.UTC),
	}
}

func ticketFactsSignal(id, sev, observer string) map[string]any {
	return map[string]any{
		"signal_id": id, "kind": "bgp_state_anomaly", "modality_class": "control_plane", "severity": sev,
		"observer_id": observer, "entity_id": "wan-r2", "attached": true, "ts": "2026-12-20 10:00:05.000",
	}
}

func TestReportTicketRecommendationIsTheSweepersDecision(t *testing.T) {
	const dev = `{"devices":["wan-r2"]}`
	for name, in := range map[string]ReportInput{
		"suspected, one observer":        ticketFactsCase("suspected", dev, ticketFactsSignal("a", "crit", "wan-r2")),
		"suspected, two observers, crit": ticketFactsCase("suspected", dev, ticketFactsSignal("a", "crit", "wan-r2"), ticketFactsSignal("b", "crit", "core-1")),
		"suspected, no entity":           ticketFactsCase("suspected", "{}", ticketFactsSignal("a", "crit", "wan-r2")),
		"confirmed":                      ticketFactsCase("confirmed", dev, ticketFactsSignal("a", "high", "wan-r2")),
	} {
		t.Run(name, func(t *testing.T) {
			view := BuildPathView(in.ID, in.Meta, in.Signals, in.Edges)
			want := ticketing.EvalDecision(TicketFacts(in.Meta, in.Signals, view), in.Policy, nil, in.Now)
			d := BuildReport(in).Decision
			if (d.TicketRecommended == "open") != want.Create || d.TicketRecommendReason != want.Reason {
				t.Errorf("report recommends %q (%s), the sweeper decides create=%v (%s)",
					d.TicketRecommended, d.TicketRecommendReason, want.Create, want.Reason)
			}
		})
	}
}

// The threshold names what the policy checks — an affected entity — and never
// claims that customer-facing evidence exists or is required.
func TestTicketThresholdNamesAnAffectedEntity(t *testing.T) {
	d := BuildReport(ticketFactsCase("suspected", "{}", ticketFactsSignal("a", "crit", "wan-r2"))).Decision
	if !strings.Contains(d.OpenThreshold, "affected entity named") || strings.Contains(d.OpenThreshold, "customer") {
		t.Errorf("threshold = %q", d.OpenThreshold)
	}
}
