// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// ticketing_priority_policy_test.go — owner governance policy 3 (2026-12-20):
// technical severity is not business priority. No automatic P1 while customer
// impact is unknown; urgent technical alerts are never suppressed; a customer's
// explicit mapping is honoured; the basis is recorded on the ticket.

import (
	"strings"
	"testing"

	"netops/backend/internal/ticketing"
)

func TestNoAutomaticP1WhileImpactIsUnknown(t *testing.T) {
	def := ticketing.DefaultIncidentPolicy("t_a") // 2/2
	mapped := ticketing.DefaultIncidentPolicy("t_a")
	mapped.ImpactConfirmedCritical, mapped.UrgencyConfirmedCritical = 1, 1 // the customer's own P1 rule
	partial := ticketing.DefaultIncidentPolicy("t_a")
	partial.UrgencyConfirmedCritical = 2 // the customer lowers urgency only
	cases := []struct {
		name            string
		pol             ticketing.IncidentPolicy
		verdict, sev    string
		impact, urgency int
		basis           []string
		notBasis        []string
	}{
		{"positive: confirmed critical, no mapping → urgent but never P1", def, "confirmed", "crit", 2, 1,
			[]string{"Urgency high: the fault is confirmed and critical.", "Customer impact was not measured", "never raises a ticket to P1 on its own"}, nil},
		{"negative: suspected critical stays at the defaults", def, "suspected", "crit", 2, 2,
			[]string{"Suspected fault"}, []string{"Urgency high"}},
		{"exception: the customer's explicit mapping is honoured", mapped, "confirmed", "crit", 1, 1,
			[]string{"Urgency from this policy's confirmed and critical mapping.", "Impact from this policy's confirmed and critical mapping."},
			[]string{"not measured"}},
		{"contradictory: customer lowers urgency, impact still unmeasured", partial, "confirmed", "crit", 2, 2,
			[]string{"Urgency from this policy's confirmed and critical mapping.", "Customer impact was not measured"}, nil},
		{"missing evidence: no severity on a confirmed fault", def, "confirmed", "", 2, 1,
			[]string{"Urgency high: the fault is confirmed.", "Customer impact was not measured"}, []string{"critical"}},
	}
	for _, c := range cases {
		p := buildTicketPayload(rcaPathView{Verdict: c.verdict, Title: "x"}, ticketing.CorrFacts{PeakSeverity: c.sev}, c.pol, "")
		if p.Impact != c.impact || p.Urgency != c.urgency {
			t.Errorf("%s: impact/urgency = %d/%d, want %d/%d", c.name, p.Impact, p.Urgency, c.impact, c.urgency)
		}
		for _, w := range c.basis {
			if !strings.Contains(p.PriorityBasis, w) {
				t.Errorf("%s: basis %q lacks %q", c.name, p.PriorityBasis, w)
			}
		}
		for _, w := range c.notBasis {
			if strings.Contains(p.PriorityBasis, w) {
				t.Errorf("%s: basis %q must not say %q", c.name, p.PriorityBasis, w)
			}
		}
		if p.Impact == 1 && c.pol.ImpactConfirmedCritical == 0 && c.pol.ImpactConfirmed == 0 && c.pol.DefaultImpact != 1 {
			t.Errorf("%s: impact 1 with no measured impact and no customer mapping", c.name)
		}
	}
}

// The default policy never lets a confirmed fault reach impact 1 for any
// severity: an automatic P1 is impossible without the customer's own rule.
func TestNoSeverityProducesAnAutomaticP1(t *testing.T) {
	pol := ticketing.DefaultIncidentPolicy("t_a")
	for _, verdict := range []string{"confirmed", "suspected", "undetermined", ""} {
		for _, sev := range []string{"crit", "high", "warn", "info", "", "unknown"} {
			p := buildTicketPayload(rcaPathView{Verdict: verdict, Title: "x"}, ticketing.CorrFacts{PeakSeverity: sev}, pol, "")
			if p.Impact == 1 {
				t.Errorf("%s/%s: impact 1 under the default policy", verdict, sev)
			}
			if p.PriorityBasis == "" {
				t.Errorf("%s/%s: no priority basis recorded", verdict, sev)
			}
		}
	}
}
