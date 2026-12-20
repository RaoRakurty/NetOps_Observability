// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_recovery_service_test.go — RCA v3 R2: a component clear says the component is
// back, not that the service works. Before this, a link that came back with no probe,
// flow or application check in the incident read "Service recovery confirmed" and
// "Service restoration" everywhere.

import (
	"strings"
	"testing"
	"time"

	"netops/backend/internal/ticketing"
)

func recoveredLinkReport(t *testing.T, now time.Time) Report {
	t.Helper()
	const link = "link_state_change"
	return BuildReport(ReportInput{
		ID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", Meta: testMeta("closed", "suspected", "undetermined", nil),
		Signals: []map[string]any{recDown(link, recA, "18:12:00"), recClear(link, recA, "18:15:00")},
		Policy:  ticketing.DefaultIncidentPolicy("t1"), Now: now,
	})
}

func phaseTypes(rep Report) []string {
	var out []string
	for _, p := range rep.Phases {
		out = append(out, p.Type)
	}
	return out
}

func milestoneLabel(rep Report, key string) string {
	for _, m := range rep.Semantics.Milestones {
		if m.Key == key {
			return m.Label
		}
	}
	return ""
}

func nocValue(rep Report, k string) string {
	for _, kv := range rep.Summary.Noc {
		if kv.K == k {
			return kv.V
		}
	}
	return ""
}

func TestComponentRecoveryDoesNotClaimServiceRestored(t *testing.T) {
	rep := recoveredLinkReport(t, rcaTestNow)

	// The fault itself recovered: that stays true (R1).
	if rep.States.Incident != "recovered" || rep.States.Recovery != "explicitly_confirmed" || !rep.Times.RecoveredCaptured {
		t.Fatalf("the link's own recovery must still recover the incident: %s/%s", rep.States.Incident, rep.States.Recovery)
	}
	// ...but nothing says the service is back.
	if rep.Times.ServiceVerified {
		t.Fatal("service_verified with no end-to-end check in the incident")
	}
	if !strings.Contains(rep.States.RecoveryBasis, serviceNotVerifiedNote) {
		t.Errorf("recovery basis must say the service was not verified: %q", rep.States.RecoveryBasis)
	}
	if strings.Contains(rep.Decision.Reason, "The condition has recovered") ||
		!strings.Contains(rep.Decision.Reason, "Every failed component has recovered") {
		t.Errorf("decision reason claims more than the evidence: %q", rep.Decision.Reason)
	}
	for _, ty := range phaseTypes(rep) {
		if ty == "service_recovery" {
			t.Errorf("phases %v: a service_recovery phase with no service evidence", phaseTypes(rep))
		}
	}
	if got := milestoneLabel(rep, msServiceRestoration); got != "Recovery observed (service not verified)" {
		t.Errorf("milestone label = %q", got)
	}
	if got := nocValue(rep, "Service recovery"); got != "not verified (no end-to-end check)" {
		t.Errorf("NOC service recovery = %q", got)
	}
}

func TestServiceCheckRecoveryIsServiceRestored(t *testing.T) {
	meta := testMeta("closed", "suspected", "undetermined", nil)
	rep := buildTestReport(t, meta, []map[string]any{
		testSig("probe_loss", "active_probe", "prober", "path", "p->x", "high", "2026-07-12 18:12:00", true, nil),
		testSig("probe_loss_clear", "active_probe", "prober", "path", "p->x", "info", "2026-07-12 18:20:00", true, nil),
	})
	if !rep.Times.ServiceVerified || rep.States.Recovery != "explicitly_confirmed" {
		t.Fatalf("an end-to-end check that recovered verifies the service: %+v / %s", rep.Times, rep.States.Recovery)
	}
	if strings.Contains(rep.States.RecoveryBasis, serviceNotVerifiedNote) {
		t.Errorf("basis says not verified on a verified service: %q", rep.States.RecoveryBasis)
	}
	if !strings.Contains(rep.Decision.Reason, "The condition has recovered") {
		t.Errorf("decision reason = %q", rep.Decision.Reason)
	}
	found := false
	for _, ty := range phaseTypes(rep) {
		found = found || ty == "service_recovery"
	}
	if !found {
		t.Errorf("phases %v: want service_recovery", phaseTypes(rep))
	}
	if got := milestoneLabel(rep, msServiceRestoration); got != rcaMilestoneLabels[msServiceRestoration] {
		t.Errorf("milestone label = %q", got)
	}
}

// The engine closes a quiet case after 15 minutes; the monitoring window runs 30
// minutes from the recovery. A recovered case inside its window is not a draft.
func TestRecoveredCaseInsideItsMonitoringWindowIsNotADraft(t *testing.T) {
	rep := recoveredLinkReport(t, time.Date(2026, 7, 12, 18, 31, 0, 0, time.UTC))
	if rep.States.Incident != "recovered" || rep.States.Monitoring != "active" {
		t.Fatalf("setup: want recovered + monitoring active, got %s / %s", rep.States.Incident, rep.States.Monitoring)
	}
	for _, e := range rep.Quality.Errors {
		if e.Code == "closed_while_monitoring_active" {
			t.Fatalf("a recovered case inside its monitoring window was marked draft: %+v", e)
		}
	}
	// A CLOSED incident still cannot be monitoring.
	st := rep.States
	st.Incident = "closed"
	rep.States = st
	closed := false
	for _, e := range validateRcaReport(&rep, time.Date(2026, 7, 12, 18, 31, 0, 0, time.UTC)).Errors {
		closed = closed || e.Code == "closed_while_monitoring_active"
	}
	if !closed {
		t.Fatal("a closed incident inside its monitoring window must still fail the gate")
	}
}
