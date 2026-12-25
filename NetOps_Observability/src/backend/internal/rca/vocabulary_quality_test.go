// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"strings"
	"testing"

	"netops/backend/internal/noclabel"
)

// vaguePhrases say nothing an operator can use: they stand where the device, the
// session or the interface belongs (owner review 2026-12-25, section 5).
var vaguePhrases = []string{"reported this", "the issue was detected", "the condition was observed", "the evidence is aligned",
	"the underlying issue", "the affected object", "the evidence points to this path", "investigate the network",
	"validate the infrastructure", "check all relevant devices"}

// TestEveryEventKindMakesAReportThatIsNotHeld builds the report of one event of
// every kind the product knows. A report held as a draft is one that no
// operator receives, and five kinds were held: their results used a word of another
// technology ("route-target", "traffic", "interface").
func TestEveryEventKindMakesAReportThatIsNotHeld(t *testing.T) {
	kinds := noclabel.KnownKinds()
	for _, k := range kinds {
		if strings.HasSuffix(k, "_clear") || k == "active_verification_healthy" { // recoveries are no case
			continue
		}
		in := caseOf("suspected", obs(k, "control_plane", "edge-r1", "device", "edge-r1", "high", "19:40:00", mm{"peer": "192.0.2.5", "interface": "Gi0/1"}))
		rep := BuildReport(in)
		for _, e := range rep.Quality.Errors {
			t.Errorf("%s: held as a draft: %s: %s\n  check: %s\n  results: %+v", k, e.Code, e.Detail, rep.Brief.Next.Check, rep.Brief.Next.Outcomes)
		}
		b := rep.Brief
		first := strings.ToLower(strings.Join([]string{b.Headline.Text, b.Finding.Text, b.Now.Text, b.Impact.Text, b.Next.Text, b.Ticket.Text}, " "))
		for _, p := range vaguePhrases {
			if strings.Contains(first, p) {
				t.Errorf("%s: the first view says %q: %s", k, p, first)
			}
		}
		if n := len(strings.Fields(b.Finding.Text + " " + b.Impact.Text)); n > 65 {
			t.Errorf("%s: finding and impact take %d words", k, n)
		}
		if b.Next.Check == "" || len(b.Next.Outcomes) < 2 {
			t.Errorf("%s: the first check does not say what each result means: %+v", k, b.Next)
		}
	}
	if len(kinds) < 120 {
		t.Fatalf("only %d kinds read", len(kinds))
	}
}

// A measured value is printed when it was stored, and nothing is printed for it when it was not.
func TestTheHeadlineShowsTheMeasuredUtilization(t *testing.T) {
	for want, extra := range map[string]map[string]any{
		"Utilization is high (96 %) on Gi0/1 of wan-edge-1": {"value": 96.0},
		"Utilization is high on Gi0/1 of wan-edge-1":        {},
	} {
		rep := BuildReport(caseOf("suspected", obs("if_util_high", "device_telemetry", "snmp-wan-edge-1", "interface", "wan-edge-1:Gi0/1", "warn", "19:40:00",
			map[string]any{"interface": "Gi0/1"}, extra)))
		if rep.Brief.Headline.Text != want {
			t.Errorf("headline = %q, want %q", rep.Brief.Headline.Text, want)
		}
	}
}
