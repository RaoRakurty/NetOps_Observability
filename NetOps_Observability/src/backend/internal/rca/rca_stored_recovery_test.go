// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"netops/backend/timeintel"
)

// TRACKER 555: past the later-evidence edge, the report states the recovery
// reconciled while that evidence was kept — dated, attributed, with its
// provenance class — and never changes its own assessment for it.

const storedCaseID = "aaaaaaaa-0000-0000-0000-000000000555"

var storedReconciledAt = time.Date(2026, 7, 13, 2, 0, 0, 0, time.UTC)

func storedCaseSignals() []map[string]any {
	return []map[string]any{recDown("link_state_change", recA, "18:00:00"), recDown("link_state_change", recA, "18:10:00")}
}

func storedCaseMeta() map[string]any {
	m := laterMeta()
	m["version"] = float64(3)
	return m
}

func storedRow(state string) *timeintel.StoredRecovery {
	r := &timeintel.StoredRecovery{
		TenantID: "acme", CorrelationID: storedCaseID, ReconVersion: timeintel.ReconVersion, CaseVersion: 3,
		Outcome: timeintel.OutcomeReconciled, ReconciledAt: storedReconciledAt,
		FirstObserved: time.Date(2026, 7, 12, 18, 0, 0, 0, time.UTC),
		IncidentState: "recovered", RecoveryState: state, RecoveryBasis: "stored basis",
	}
	switch state {
	case "explicitly_confirmed":
		r.RecoveredAt = time.Date(2026, 7, 12, 18, 20, 0, 0, time.UTC)
		r.ComponentState = "explicitly_confirmed"
		r.ComponentRecoveredAt = r.RecoveredAt
	case "component_only":
		r.ComponentState = "explicitly_confirmed"
		r.ComponentRecoveredAt = time.Date(2026, 7, 12, 18, 15, 0, 0, time.UTC)
		r.IncidentState = "no_longer_observed"
	default:
		r.IncidentState = "no_longer_observed"
	}
	return r
}

func storedReport(expired bool, row *timeintel.StoredRecovery, later []map[string]any, sigs []map[string]any) Report {
	return BuildReport(ReportInput{ID: storedCaseID, Meta: storedCaseMeta(), Signals: deepCopySignals(sigs),
		LaterRecoveries: later, LaterRecoveriesExpired: expired, StoredRecovery: row,
		Now: laterExpiryEdge().AddDate(0, 0, 10)})
}

// Positive: a confirmed recovery stored while the evidence was kept is stated,
// dated and attributed; the report's own assessment does not move.
func TestStoredRecoveryIsStatedDatedAndAttributed(t *testing.T) {
	base := storedReport(true, nil, nil, storedCaseSignals())
	rep := storedReport(true, storedRow("explicitly_confirmed"), nil, storedCaseSignals())
	st := rep.States.RecoveryStored
	if st == nil {
		t.Fatalf("stored recovery not stated; basis %q", rep.States.RecoveryBasis)
	}
	basis := rep.States.RecoveryBasis
	for _, want := range []string{"no longer kept", "While they were kept, Correlix reconciled this case on 2026-07-13 02:00:00 UTC",
		"confirmed the recovery at 2026-07-12 18:20:00 UTC", "measured from telemetry", "service restoration was not verified"} {
		if !strings.Contains(basis, want) {
			t.Errorf("basis lacks %q:\n%s", want, basis)
		}
	}
	if strings.Contains(basis, "is not known") {
		t.Errorf("a stored answer replaces 'not known': %q", basis)
	}
	if st.RecoveredClass != string(timeintel.ProvTelemetryVerified) || st.ServiceVerified || st.RecoveredAt != "2026-07-12 18:20:00 UTC" {
		t.Errorf("statement fields: %+v", st)
	}
	// Never observations: assessment, evidence and times are the report's own.
	if rep.States.Recovery != base.States.Recovery || rep.States.Incident != base.States.Incident ||
		rep.Times.RecoveredAt != base.Times.RecoveredAt || rep.Times.RecoveredCaptured ||
		rep.States.RecoveryService.State != base.States.RecoveryService.State || len(rep.Timeline) != len(base.Timeline) {
		t.Fatalf("the stored answer changed the assessment:\n base %s/%s %q\n with %s/%s %q",
			base.States.Incident, base.States.Recovery, base.Times.RecoveredAt,
			rep.States.Incident, rep.States.Recovery, rep.Times.RecoveredAt)
	}
	if rep.Claims.Recovery.State != base.Claims.Recovery.State || rep.Claims.Recovery.Basis != base.Claims.Recovery.Basis ||
		rep.Claims.Service.State != base.Claims.Service.State || rep.Claims.Service.Basis != base.Claims.Service.Basis {
		t.Fatalf("claims moved: %+v vs %+v", rep.Claims.Recovery, base.Claims.Recovery)
	}
}

// A verified service restoration is named as one; a component recovery as a
// component; anything short of recovery says recovery was not confirmed.
func TestStoredRecoveryWordsEachStoredState(t *testing.T) {
	verified := storedRow("explicitly_confirmed")
	verified.ServiceVerified = true
	cases := []struct {
		row       *timeintel.StoredRecovery
		want, not string
	}{
		{verified, "an end-to-end check verified the service", "not verified"},
		{storedRow("component_only"), "a component recovered at 2026-07-12 18:15:00 UTC", "verified the service"},
		{storedRow("partial"), "recovery was not confirmed", "confirmed the recovery"},
		{storedRow("failed_validation"), "a later check still failed", "confirmed the recovery"},
		{storedRow("inferred"), "no recovery evidence was found after the case window", "confirmed the recovery"},
		{storedRow("not_observed"), "no recovery evidence was found after the case window", "confirmed the recovery"},
	}
	for _, c := range cases {
		rep := storedReport(true, c.row, nil, storedCaseSignals())
		st := rep.States.RecoveryStored
		if st == nil || !strings.Contains(st.Statement, c.want) || strings.Contains(st.Statement, c.not) {
			t.Errorf("%s: %+v", c.row.RecoveryState, st)
			continue
		}
		if c.row.ServiceVerified && st.RecoveredClass != string(timeintel.ProvTelemetryVerified) {
			t.Errorf("service restoration class %q", st.RecoveredClass)
		}
		if c.row.RecoveryState == "component_only" && (st.ComponentClass != string(timeintel.ProvTelemetryVerified) || st.RecoveredAt != "") {
			t.Errorf("component statement: %+v", st)
		}
		if c.row.RecoveryState != "explicitly_confirmed" && c.row.RecoveryState != "component_only" &&
			(st.RecoveredAt != "" || st.ComponentRecoveredAt != "" || st.ServiceVerified) {
			t.Errorf("%s states a recovery time: %+v", c.row.RecoveryState, st)
		}
	}
}

// Negative / missing: no stored row leaves "no longer kept … not known".
func TestStoredRecoveryMissingKeepsTheExpiredNote(t *testing.T) {
	rep := storedReport(true, nil, nil, storedCaseSignals())
	if rep.States.RecoveryStored != nil || !strings.Contains(rep.States.RecoveryBasis, laterRecoveriesExpiredNote) {
		t.Fatalf("missing stored row: %+v %q", rep.States.RecoveryStored, rep.States.RecoveryBasis)
	}
	raw, err := json.Marshal(rep.States)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "recovery_stored") {
		t.Fatalf("an absent statement must not be serialized (golden byte-identity): %s", raw)
	}
}

// Contradictory: inside the horizon the live read decides — a stored
// "recovered" never overrides evidence that is still kept, whether that
// evidence shows no recovery or its own recovery.
func TestStoredRecoveryNeverOverridesKeptEvidence(t *testing.T) {
	row := storedRow("explicitly_confirmed")
	live := storedReport(false, row, nil, storedCaseSignals())
	if live.States.RecoveryStored != nil || strings.Contains(live.States.RecoveryBasis, "reconciled this case") {
		t.Fatalf("inside the horizon the stored row was used: %q", live.States.RecoveryBasis)
	}
	if live.States.Recovery == "explicitly_confirmed" {
		t.Fatal("a stored recovery lifted a case whose kept evidence shows none")
	}
	// The slice itself confirms recovery: the stored row adds nothing.
	sigs := append(storedCaseSignals(), recClear("link_state_change", recA, "18:12:00"))
	own := storedReport(true, row, nil, sigs)
	if own.States.Recovery != "explicitly_confirmed" || own.States.RecoveryStored != nil {
		t.Fatalf("own evidence confirms: recovery=%s stored=%+v", own.States.Recovery, own.States.RecoveryStored)
	}
}

// Fail closed: a row of another tenant, case or version, an unreconciled or
// unreadable row, or one inconsistent with the slice is never stated.
func TestStoredRecoveryFailsClosed(t *testing.T) {
	mut := map[string]func(*timeintel.StoredRecovery){
		"other tenant":                func(r *timeintel.StoredRecovery) { r.TenantID = "globex" },
		"other case":                  func(r *timeintel.StoredRecovery) { r.CorrelationID = "bbbbbbbb-0000-0000-0000-000000000555" },
		"other version":               func(r *timeintel.StoredRecovery) { r.CaseVersion = 2 },
		"pending":                     func(r *timeintel.StoredRecovery) { r.Outcome = timeintel.OutcomePending },
		"merged":                      func(r *timeintel.StoredRecovery) { r.Outcome = timeintel.OutcomeMerged },
		"no reconcile time":           func(r *timeintel.StoredRecovery) { r.ReconciledAt = time.Time{} },
		"later read failed":           func(r *timeintel.StoredRecovery) { r.LaterUnread = true },
		"unknown state":               func(r *timeintel.StoredRecovery) { r.RecoveryState = "recovered" },
		"recovered before last fault": func(r *timeintel.StoredRecovery) { r.RecoveredAt = time.Date(2026, 7, 12, 18, 5, 0, 0, time.UTC) },
		"recovered with no time":      func(r *timeintel.StoredRecovery) { r.RecoveredAt = time.Time{} },
	}
	for name, m := range mut {
		row := storedRow("explicitly_confirmed")
		m(row)
		rep := storedReport(true, row, nil, storedCaseSignals())
		if rep.States.RecoveryStored != nil || !strings.Contains(rep.States.RecoveryBasis, laterRecoveriesExpiredNote) {
			t.Errorf("%s: stated %+v", name, rep.States.RecoveryStored)
		}
	}
	comp := storedRow("component_only")
	comp.ComponentState = "partial"
	if rep := storedReport(true, comp, nil, storedCaseSignals()); rep.States.RecoveryStored != nil {
		t.Errorf("an unconfirmed component recovery was stated: %+v", rep.States.RecoveryStored)
	}
}
