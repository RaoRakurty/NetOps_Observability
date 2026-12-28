// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"netops/backend/internal/casebrief"
	"netops/backend/internal/ticketing"
	"strings"
	"testing"
	"time"
)

func TestBuildCorrTicketFacts_DerivesFromViewAndSignals(t *testing.T) {
	meta := map[string]any{
		"top_hypothesis": "local-link-fault",
		"affected":       `{"devices":["edge1"],"interfaces":["edge1 Gi0/1"],"paths":["edge1->wan-r2"]}`,
		"window_start":   "2026-06-27 10:00:00",
		"window_end":     "2026-06-27 10:02:30",
	}
	sigRows := []map[string]any{
		{"attached": true, "kind": "if_oper_down", "modality_class": "device_telemetry", "severity": "crit"},
		{"attached": true, "kind": "probe_loss", "modality_class": "active_probe", "severity": "high", "probe_authority": "authoritative"},
		{"attached": false, "kind": "noise", "modality_class": "device_telemetry", "severity": "warn"},             // not attached → ignored
		{"attached": true, "kind": "if_oper_down_clear", "modality_class": "device_telemetry", "severity": "crit"}, // clear → ignored
	}
	view := rcaPathView{
		CorrObjectID: "obj-1",
		Verdict:      "confirmed",
		Confidence:   0.92,
		Internal:     false,
		Title:        "Confirmed local link fault on edge1 Gi0/1",
		Path:         rcaPath{Source: "edge1", Destination: "wan-r2"},
	}

	f := buildCorrTicketFacts(meta, sigRows, view)

	if f.Verdict != "confirmed" || f.Confidence != 0.92 || f.Internal {
		t.Fatalf("verdict/confidence/internal not passed through: %+v", f)
	}
	if f.PeakSeverity != "crit" {
		t.Fatalf("peak severity = %q want crit", f.PeakSeverity)
	}
	if f.ProbeOnly {
		t.Fatalf("ProbeOnly should be false (mixed modalities)")
	}
	if !f.HasAffectedEntity {
		t.Fatalf("expected an affected entity")
	}
	if f.AffectedScope != "edge1 → wan-r2" {
		t.Fatalf("affected scope = %q", f.AffectedScope)
	}
	if f.Signature != "local-link-fault" {
		t.Fatalf("signature = %q", f.Signature)
	}
	if got := f.PersistenceSeconds(); got != 150 {
		t.Fatalf("persistence = %ds want 150", got)
	}
}

func TestBuildCorrTicketFacts_ProbeOnlyLowAuthority(t *testing.T) {
	sigRows := []map[string]any{
		{"attached": true, "kind": "probe_loss", "modality_class": "active_probe", "severity": "high", "probe_authority": "low"},
	}
	f := buildCorrTicketFacts(map[string]any{}, sigRows, rcaPathView{Verdict: "suspected"})
	if !f.ProbeOnly || !f.LowAuthorityProbe {
		t.Fatalf("expected probe-only low-authority, got %+v", f)
	}
}

// P1.11 on the ticketing path: a single uncorroborated stream (one modality,
// one observer) never carries CRIT into the policy for an unconfirmed verdict —
// so a lone crit-labelled flow anomaly cannot satisfy suspected-requires-critical.
func TestBuildCorrTicketFacts_SingleStreamCritCapped(t *testing.T) {
	single := []map[string]any{
		{"attached": true, "kind": "flow_volume_anomaly", "modality_class": "passive_flow",
			"severity": "crit", "observer_id": "exporter-1"},
	}
	f := buildCorrTicketFacts(map[string]any{}, single, rcaPathView{Verdict: "suspected"})
	if f.PeakSeverity == "crit" {
		t.Fatalf("single uncorroborated stream kept crit: %+v", f)
	}
	dec := ticketing.EvalDecision(f, ticketing.DefaultIncidentPolicy("t_a"), nil, time.Date(2026, 7, 12, 20, 0, 0, 0, time.UTC))
	if dec.Create {
		t.Fatalf("single-stream suspected anomaly must not open a ticket: %+v", dec)
	}

	// corroborated (second modality, second observer) keeps its crit
	multi := append(single, map[string]any{
		"attached": true, "kind": "probe_loss", "modality_class": "active_probe",
		"severity": "crit", "observer_id": "prober-1", "probe_authority": "authoritative"})
	f2 := buildCorrTicketFacts(map[string]any{}, multi, rcaPathView{Verdict: "suspected"})
	if f2.PeakSeverity != "crit" {
		t.Fatalf("corroborated evidence lost its severity: %+v", f2)
	}
	// a confirmed verdict is exempt from the cap even single-stream
	f3 := buildCorrTicketFacts(map[string]any{}, single, rcaPathView{Verdict: "confirmed"})
	if f3.PeakSeverity != "crit" {
		t.Fatalf("confirmed verdict must keep evidence severity: %+v", f3)
	}
}

func TestBuildTicketPayload_ReusesRcaView(t *testing.T) {
	view := rcaPathView{
		CorrObjectID:           "obj-9",
		Verdict:                "confirmed",
		Confidence:             0.88,
		Title:                  "Confirmed local link fault on edge1 Gi0/1",
		Summary:                "Interface down corroborated by probe loss.",
		RecommendedAction:      "Dispatch to site; check edge1 Gi0/1 optics.",
		MissingEvidenceSummary: []string{"neighbor-side confirmation"},
		EvidenceSummary: map[string]any{
			"verdict_reason":  "two independent planes agree",
			"confirming_pair": []string{"if_oper_down", "probe_loss"},
		},
	}
	facts := ticketing.CorrFacts{Signature: "local-link-fault", AffectedScope: "edge1 Gi0/1"}
	pol := ticketing.DefaultIncidentPolicy("t_a")
	pol.AssignmentGroup = "NOC-L2"
	pol.DefaultImpact, pol.DefaultUrgency = 1, 1

	p := buildTicketPayload(view, facts, pol, "https://correlix.example/")

	if p.CorrObjectID != "obj-9" || p.Verdict != "confirmed" {
		t.Fatalf("payload basics wrong: %+v", p)
	}
	if p.Title != view.Title {
		t.Fatalf("title should reuse RCA narration, got %q", p.Title)
	}
	if p.RCAURL != "https://correlix.example/#/investigate/rca?id=obj-9" {
		t.Fatalf("deep link = %q", p.RCAURL)
	}
	if p.AssignmentGroup != "NOC-L2" || p.Impact != 1 || p.Urgency != 1 {
		t.Fatalf("policy fields not applied: %+v", p)
	}
	if len(p.MissingEvidence) != 1 {
		t.Fatalf("missing evidence not carried")
	}
	if len(p.EvidenceUsed) == 0 || !strings.Contains(p.EvidenceUsed[0], "two independent planes") {
		t.Fatalf("evidence-used not surfaced: %v", p.EvidenceUsed)
	}
}

// A ticket is read outside Correlix, so its link must open the case itself (the
// pages read "#/investigate/rca?id=", RcaSimilarIncidents.tsx) or be left out.
func TestTicketLinkOpensTheCase(t *testing.T) {
	for base, want := range map[string]string{
		"https://correlix.example":         "https://correlix.example/#/investigate/rca?id=a%26b",
		" https://correlix.example/x/ ":    "https://correlix.example/x/#/investigate/rca?id=a%26b",
		"":                                 "",
		"/app":                             "",
		"correlix.example":                 "",
		"javascript:alert(1)":              "",
		"https://user:pw@correlix.example": "",
	} {
		if got := rcaDeepLink(base, "a&b"); got != want {
			t.Errorf("base %q: link %q, want %q", base, got, want)
		}
	}
	t.Setenv("RCA_BASE_URL", "")
	t.Setenv("REPORT_PUBLIC_BASE_URL", "https://reports.example")
	if got := rcaBaseURL(); got != "https://reports.example" {
		t.Errorf("the public address of the reports must be used: %q", got)
	}
	t.Setenv("RCA_BASE_URL", "https://own.example")
	if got := rcaBaseURL(); got != "https://own.example" {
		t.Errorf("its own setting wins: %q", got)
	}
}

func TestBuildTicketPayload_DefensiveTitleWhenBlank(t *testing.T) {
	p := buildTicketPayload(rcaPathView{Verdict: "suspected"}, ticketing.CorrFacts{AffectedScope: "leaf1"}, ticketing.DefaultIncidentPolicy("t_a"), "")
	if !strings.HasPrefix(p.Title, "Suspected") || !strings.Contains(p.Title, "leaf1") {
		t.Fatalf("defensive title = %q", p.Title)
	}
}

// TestTicketSeverityMapping pins the verdict/severity → ServiceNow impact/urgency
// escalation (operator report 2026-07-11: a CONFIRMED critical fault filed at the
// same P3 Moderate as everything else because only the policy defaults were sent).
// Policy defaults are the baseline; escalation only ever raises URGENCY (policy 3).
func TestTicketSeverityMapping(t *testing.T) {
	pol := ticketing.DefaultIncidentPolicy("t_a") // impact 2 / urgency 2
	cases := []struct {
		name, verdict, sev      string
		wantImpact, wantUrgency int
	}{
		// Governance policy 3 (2026-12-20): urgency is technical and still rises;
		// impact is business and never rises without measured impact or the
		// customer's own mapping — so no automatic P1.
		{"confirmed critical → P2 (urgency high, impact not measured)", "confirmed", "crit", 2, 1},
		{"confirmed non-critical → P2", "confirmed", "high", 2, 1},
		{"suspected keeps policy defaults", "suspected", "crit", 2, 2},
		{"undetermined keeps policy defaults", "undetermined", "warn", 2, 2},
	}
	for _, c := range cases {
		facts := ticketing.CorrFacts{PeakSeverity: c.sev}
		p := buildTicketPayload(rcaPathView{Verdict: c.verdict, Title: "x"}, facts, pol, "")
		if p.Impact != c.wantImpact || p.Urgency != c.wantUrgency {
			t.Fatalf("%s: impact/urgency = %d/%d, want %d/%d", c.name, p.Impact, p.Urgency, c.wantImpact, c.wantUrgency)
		}
	}

	// Escalation never DEMOTES an operator's stricter configuration.
	strict := ticketing.DefaultIncidentPolicy("t_a")
	strict.DefaultImpact, strict.DefaultUrgency = 1, 1
	p := buildTicketPayload(rcaPathView{Verdict: "suspected", Title: "x"}, ticketing.CorrFacts{PeakSeverity: "warn"}, strict, "")
	if p.Impact != 1 || p.Urgency != 1 {
		t.Fatalf("suspected under a 1/1 policy = %d/%d, must keep 1/1", p.Impact, p.Urgency)
	}
}

// TestTicketSeverityMapping_CustomerOverrides pins the per-policy priority
// mapping (owner request 2026-07-11): explicit per-verdict impact/urgency wins
// outright — including DEMOTING below the automatic escalation — and 0 keeps
// the automatic behavior per slot.
func TestTicketSeverityMapping_CustomerOverrides(t *testing.T) {
	pol := ticketing.DefaultIncidentPolicy("t_a")                    // defaults 2/2
	pol.ImpactConfirmedCritical, pol.UrgencyConfirmedCritical = 2, 2 // customer demotes P1→P3
	pol.ImpactConfirmed = 3                                          // partial: urgency stays automatic (1)

	i, u, _ := ticketImpactUrgency(pol, "confirmed", "crit")
	if i != 2 || u != 2 {
		t.Fatalf("customer-demoted confirmed+crit = %d/%d, want 2/2", i, u)
	}
	i, u, _ = ticketImpactUrgency(pol, "confirmed", "high")
	if i != 3 || u != 1 {
		t.Fatalf("confirmed with partial override = %d/%d, want 3/1 (explicit impact, automatic urgency)", i, u)
	}
	i, u, _ = ticketImpactUrgency(pol, "suspected", "crit")
	if i != 2 || u != 2 {
		t.Fatalf("suspected always uses policy defaults = %d/%d, want 2/2", i, u)
	}
}

// The ticket names what failed. The case's own list starts with any of its events, so a ticket
// about one edge named another device that only had an event in the same minutes.
func TestTicketScopeIsTheIncident(t *testing.T) {
	for _, c := range []struct {
		scope string
		p     *casebrief.Primary
		want  string
	}{
		{"r-9", nil, "r-9"},
		{"r-9", &casebrief.Primary{Devices: []string{"edge-1"}, Objects: []string{"edge-1"}}, "edge-1"},
		{"edge-1:Gi1", &casebrief.Primary{Devices: []string{"edge-1"}, Objects: []string{"Gi1"}}, "edge-1:Gi1"},
		{"edge-1:Gi2", &casebrief.Primary{Devices: []string{"edge-1"}, Objects: []string{"edge-1"}}, "edge-1"},
		{"edge-2:Gi2", &casebrief.Primary{Devices: []string{"edge-1", "edge-2"}, Objects: []string{"edge-1", "edge-2"}}, "edge-1, edge-2"},
		{"edge-10", &casebrief.Primary{Devices: []string{"edge-1"}, Objects: []string{"edge-1"}}, "edge-1"},
		{"e-1", &casebrief.Primary{Devices: []string{"e-1", "e-2", "e-3", "e-4", "e-5", "e-6"}}, "e-1, e-2, e-3, e-4 and 2 more"},
		{"site-a → app-1", &casebrief.Primary{Devices: []string{"site-a"}, Objects: []string{"app-1"}}, "site-a → app-1"},
	} {
		if got := ticketScope(c.scope, &casebrief.Brief{Primary: c.p}); got != c.want {
			t.Errorf("ticketScope(%q, %+v) = %q, want %q", c.scope, c.p, got, c.want)
		}
	}
	if got := ticketScope("r-9", nil); got != "r-9" {
		t.Errorf("without a brief: %q", got)
	}
}
