// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_case_recovery.go — a case's recovery, computed ONE way. BuildReport and
// the time view (CaseRecoveryOf) run this same code, so the report's
// recovered_at and the time view's recovery cannot disagree (governance
// policy 5: telemetry MTTR only from a qualifying onset and a qualifying
// recovery).

import (
	"fmt"
	"strings"
	"time"

	"netops/backend/internal/casebrief"
)

// recoverySplit is the part of the slice classification that recovery reads:
// the attached anomalies, the recovery evidence, and the first and last
// anomalous observation.
type recoverySplit struct {
	anomalous, clears []map[string]any
	stateUps          []rcaStateUp
	firstObs, lastObs time.Time
}

// add classifies one signal. It returns true when the signal is recovery
// evidence (a state-up or a clear), which is never an anomaly.
func (rs *recoverySplit) add(sig map[string]any) bool {
	kind := fmt.Sprintf("%v", sig["kind"])
	attached, _ := sig["attached"].(bool)
	ts, tsOK := parseChTS(fmt.Sprintf("%v", sig["ts"]))
	// Semantic recovery evidence (§17): status lanes signal recovery as
	// state=up/established events, not *_clear kinds. Buffer them — only
	// an up observed AFTER the first anomaly is recovery (a healthy
	// assertion from before the fault proves nothing about it).
	if rcaIsRecoveryStateSignal(sig) {
		if tsOK {
			rs.stateUps = append(rs.stateUps, rcaStateUp{sig: sig, ts: ts})
		}
		return true
	}
	if strings.HasSuffix(kind, "_clear") {
		// observed recovery evidence; the RecoveryReconciler reads clear_ts/ts
		rs.clears = append(rs.clears, sig)
		return true
	}
	if !attached {
		return false
	}
	rs.anomalous = append(rs.anomalous, sig)
	// A standing security finding (posture / exposure) is re-sent with a
	// fresh timestamp on every scan: it has no onset, so it never dates the
	// incident (first observed, duration) unless it carries its own
	// first-seen time (owner review 2026-11-11, gap 5).
	if tsOK && !(rcaIsStandingFindingKind(kind) && rcaFindingFirstSeen(sig) == "") {
		if rs.firstObs.IsZero() || ts.Before(rs.firstObs) {
			rs.firstObs = ts
		}
		if ts.After(rs.lastObs) {
			rs.lastObs = ts
		}
	}
	return false
}

// caseRecovery is the reconciled recovery of one case.
type caseRecovery struct {
	dated, clears, recoveries    []map[string]any
	later                        []map[string]any // as read after the window
	ra                           RecoveryAssessment
	recovered                    time.Time
	recoveryState, recoveryBasis string
	incident                     string
	isMerged                     bool
}

func contextRow(sig map[string]any) bool { return casebrief.ContextKind(asString(sig["kind"])) }

// rcaPrimaryAnomalies leaves out the context of a fault: an alarm, a CPU reading, a login or
// a restart beside a failed session neither ends with it nor keeps it open. A case that
// holds nothing but context keeps all of it.
func rcaPrimaryAnomalies(dated []map[string]any) []map[string]any {
	var faults []map[string]any
	for _, sig := range dated {
		if !contextRow(sig) {
			faults = append(faults, sig)
		}
	}
	if len(faults) == 0 {
		return dated
	}
	return faults
}

// reconcileCaseRecovery assesses the case's recovery from its split, the
// recoveries read after its window, and its engine state.
func reconcileCaseRecovery(rs recoverySplit, later []map[string]any, read LaterRead, state string) caseRecovery {
	laterUnread := read.Unread || read.Expired
	unreadNote := read.note()
	clears := append([]map[string]any(nil), rs.clears...)
	// ---- states -------------------------------------------------------------------
	// Recovery is an ASSESSMENT, not a synonym for "the window closed": an
	// object that quiesced because its signals aged out has merely stopped
	// being observed (§17 — "no additional data" is not "successful recovery").
	// Merge buffered semantic up-events: only those after the first anomaly
	// are recovery evidence for THIS fault.
	for _, su := range rs.stateUps {
		if !rs.firstObs.IsZero() && su.ts.After(rs.firstObs) {
			clears = append(clears, su.sig)
		}
	}
	// RecoveryReconciler (P1.1): component recovery vs service recovery are
	// reconciled per scope; incident-level recovery exists only when the last
	// recovery evidence is at/after the last qualifying anomaly in every
	// participating scope. A tunnel-up while probes keep failing is component
	// recovery + residual degradation, never incident recovery.
	// An undated standing finding has no lifecycle — it never opens, holds or
	// closes a recovery scope (owner review 2026-11-11, gap 5).
	// Tracker 443: only a recovery about one of those dated anomalies' own
	// entities is this incident's — the slice carries every clear in the
	// object's time bounds tenant-wide, so another port's link-up is in it.
	dated := rcaPrimaryAnomalies(rcaDatedAnomalies(rs.anomalous))
	clears = append(clears, later...)
	recoveries := RecoveryEvidenceForIncident(dated, clears)
	ra := ReconcileRecovery(dated, recoveries)
	recovered := ra.At // zero unless the incident-level gate passed
	recoveryState, recoveryBasis := "not_observed", "No recovery was recorded."
	orderUnknown := ra.Component.State == "not_observed" && !ra.componentAt.IsZero() ||
		ra.Service.State == "not_observed" && !ra.serviceAt.IsZero() ||
		ra.Traffic.State == "not_observed" && !ra.trafficAt.IsZero()
	if orderUnknown {
		recoveryBasis = ra.Component.Basis
		if ra.Traffic.State == "not_observed" && !ra.trafficAt.IsZero() {
			recoveryBasis = ra.Traffic.Basis
		}
		if !ra.serviceAt.IsZero() {
			recoveryBasis = ra.Service.Basis
		}
	}
	switch {
	case ra.Confirmed:
		recoveryState = "explicitly_confirmed"
		recoveryBasis = fmt.Sprintf("%s; the last recovery was recorded %s, after the last fault in every affected part.",
			CountNoun(len(recoveries), "recovery observation"), FmtUTC(ra.At))
		if !ra.ServiceVerified() {
			recoveryBasis += " " + ra.serviceNotVerified()
		}
	case ra.Service.State == "failed_validation":
		recoveryState = "failed_validation"
		recoveryBasis = ra.Service.Basis
	case ra.Service.State == "partial":
		recoveryState = "partial"
		recoveryBasis = ra.Service.Basis
	case ra.Traffic.State == "failed_validation":
		recoveryState = "failed_validation"
		recoveryBasis = ra.Traffic.Basis
	case ra.Traffic.State == "partial":
		recoveryState = "partial"
		recoveryBasis = ra.Traffic.Basis
	case len(ra.openComponents) > 0:
		// "partial" on every surface: the service is back, the component that failed is not.
		recoveryState = "partial"
		recoveryBasis = fmt.Sprintf("The service checks passed again at %s, but no recovery was recorded for %s. Traffic may be using another path.",
			FmtUTC(ra.serviceAt), rcaFaultLabels(ra.openComponents))
	case ra.Component.State == "explicitly_confirmed":
		recoveryState = "component_only"
		recoveryBasis = ra.Component.Basis + " End-to-end service recovery is not confirmed."
	case ra.Component.State == "failed_validation":
		recoveryState = "failed_validation"
		recoveryBasis = ra.Component.Basis
	case ra.Component.State == "partial":
		recoveryState = "partial"
		recoveryBasis = ra.Component.Basis
	}
	if laterUnread && !ra.Confirmed {
		recoveryBasis += " " + unreadNote
	}
	incident := "active"
	mergedLifecycle, isMerged := MergeIncidentState(state)
	switch {
	case isMerged:
		// A merged/superseded source is a TOMBSTONE, never "closed": lifecycle,
		// monitoring, ticketing and restoration transfer to the surviving
		// incident. Recovery is NOT overridden to "not applicable" — the
		// reconciled service-recovery state at merge time is a fact the survivor
		// inherits and the report must state (P1 merged-incident lifecycle).
		incident = mergedLifecycle
	case state == "closed" && ra.Confirmed:
		incident = "recovered"
	case state == "closed":
		incident = "no_longer_observed"
		// Ending only by time is an INFERENCE, stated as one — never "recovered".
		// Partial (component-only / failed-validation) recovery keeps its more
		// specific basis; pure silence is stated as inference.
		if recoveryState == "not_observed" {
			recoveryState = "inferred"
			if orderUnknown {
				recoveryBasis = "Inferred: the fault reports stopped and the case closed. " + recoveryBasis
				break
			}
			recoveryBasis = "The fault reports stopped and no recovery was recorded, so the recovery is assumed, not confirmed."
			if laterUnread {
				recoveryBasis = "Inferred: the fault reports stopped and the case closed. " + unreadNote
			}
		}
	case ra.Confirmed:
		incident = "recovering"
		// Recovery evidence exists but anomalies continued after it, or a scope's
		// validation failed → the incident is STILL FAILING; it stays active.
	}
	return caseRecovery{
		dated: dated, clears: clears, recoveries: recoveries, later: later, ra: ra,
		recovered: recovered, recoveryState: recoveryState, recoveryBasis: recoveryBasis,
		incident: incident, isMerged: isMerged,
	}
}

// first and last bound the faults of the case, leaving out a login or a reading that came
// with them: neither starts an outage nor makes it longer.
func (rec caseRecovery) first(def time.Time) time.Time {
	t := time.Time{}
	for _, sig := range rec.dated {
		if at, ok := parseChTS(fmt.Sprintf("%v", sig["ts"])); ok && (t.IsZero() || at.Before(t)) {
			t = at
		}
	}
	if t.IsZero() {
		return def
	}
	return t
}

func (rec caseRecovery) last(def time.Time) time.Time {
	t := time.Time{}
	for _, sig := range rec.dated {
		if at, ok := parseChTS(fmt.Sprintf("%v", sig["ts"])); ok && at.After(t) {
			t = at
		}
	}
	if t.IsZero() {
		return def
	}
	return t
}

// caseTimes derives the report's time fields from the case's recovery.
func caseTimes(meta map[string]any, rs recoverySplit, rec caseRecovery, now time.Time) rcaReportTimes {
	rs.firstObs, rs.lastObs = rec.first(rs.firstObs), rec.last(rs.lastObs)
	times := rcaReportTimes{
		WindowStart:   fmt.Sprintf("%v", meta["window_start"]),
		WindowEnd:     fmt.Sprintf("%v", meta["window_end"]),
		DurationBasis: "unknown",
	}
	if !rs.firstObs.IsZero() {
		times.FirstObserved = FmtUTC(rs.firstObs)
	}
	if !rs.lastObs.IsZero() {
		times.LastAnomalous = FmtUTC(rs.lastObs)
	}
	if !rec.recovered.IsZero() && (rec.incident == "recovered" || rec.incident == "recovering" || rec.incident == "closed") {
		times.RecoveredAt = FmtUTC(rec.recovered)
		times.RecoveredCaptured = true
		times.ServiceVerified = rec.ra.ServiceVerified()
	}
	// Component recovery time is reported SEPARATELY (P1.1) — it bounds the
	// component outage, never the incident.
	times.ComponentRecoveredAt = rec.ra.Component.At
	switch {
	case times.RecoveredCaptured && !rs.firstObs.IsZero():
		times.DurationMS = rec.recovered.Sub(rs.firstObs).Milliseconds()
		times.DurationBasis = "to_recovery"
	case !rs.firstObs.IsZero() && !rs.lastObs.IsZero():
		times.DurationMS = rs.lastObs.Sub(rs.firstObs).Milliseconds()
		times.DurationBasis = "to_last_observation"
	}
	if rec.incident == "active" && !rs.firstObs.IsZero() {
		times.openFor = now.Sub(rs.firstObs)
	}
	if !rs.firstObs.IsZero() && rs.firstObs.Equal(rs.lastObs) && !times.RecoveredCaptured && rec.incident != "recovering" {
		// §9: ONE failed observation bounds nothing — never fabricate a zero
		// duration, and never count the time since it as time failing.
		times.DurationBasis = "single_observation"
		times.DurationMS = 0
	}
	return times
}

// CaseRecovery is a case's reconciled recovery, exactly as its RCA report
// states it (BuildReport runs the same code).
type CaseRecovery struct {
	// FirstObserved is the first qualifying anomaly: the telemetry onset.
	// Zero when no dated anomaly took part.
	FirstObserved time.Time
	// LastAnomalous is the last qualifying anomaly.
	LastAnomalous time.Time
	// RecoveredAt is set only when the incident-level recovery gate passed
	// (recovery evidence at/after the last qualifying anomaly in every
	// participating scope). It is never a window end or a quiet period.
	RecoveredAt time.Time
	// ServiceVerified: the recovery includes an end-to-end check that was
	// itself seen to recover.
	ServiceVerified bool
	// ComponentRecoveredAt is the last component-status recovery, reported
	// separately; it never stands for the incident's recovery.
	ComponentRecoveredAt time.Time
	// ComponentState and ServiceState are the per-scope assessments
	// (explicitly_confirmed | partial | failed_validation | not_observed |
	// not_applicable).
	ComponentState, ServiceState string
	// Incident is the report's lifecycle (active | recovering | recovered |
	// no_longer_observed | merged | superseded …).
	Incident string
	// Recovery and RecoveryBasis are the report's recovery assessment and the
	// sentence that justifies it.
	Recovery, RecoveryBasis string
	// DurationMS and DurationBasis are the report's duration.
	DurationMS    int64
	DurationBasis string
}

// CaseRecoveryOf reconciles a case's recovery from the same inputs the RCA
// report takes: the object's meta row, its slice (after
// MergeTimelineEvidence), the recoveries read after its window, and whether
// that read failed.
func CaseRecoveryOf(meta map[string]any, signals, later []map[string]any, laterUnread bool, now time.Time) CaseRecovery {
	return CaseRecoveryOfRead(meta, signals, later, LaterRead{Unread: laterUnread}, now)
}

// CaseRecoveryOfRead is CaseRecoveryOf with the full outcome of the later
// read (ReadLaterRecoveries): failed, or declined because that evidence has
// expired. Either way the absence of a later recovery is not evidence.
func CaseRecoveryOfRead(meta map[string]any, signals, later []map[string]any, read LaterRead, now time.Time) CaseRecovery {
	var rs recoverySplit
	for _, sig := range signals {
		rs.add(sig)
	}
	state := strings.ToLower(fmt.Sprintf("%v", meta["state"]))
	rec := reconcileCaseRecovery(rs, later, read, state)
	times := caseTimes(meta, rs, rec, now)
	out := CaseRecovery{
		FirstObserved:   rs.firstObs,
		LastAnomalous:   rs.lastObs,
		ServiceVerified: times.ServiceVerified,
		ComponentState:  rec.ra.Component.State,
		ServiceState:    rec.ra.Service.State,
		Incident:        rec.incident,
		Recovery:        rec.recoveryState,
		RecoveryBasis:   rec.recoveryBasis,
		DurationMS:      times.DurationMS,
		DurationBasis:   times.DurationBasis,
	}
	if times.RecoveredCaptured {
		out.RecoveredAt = rec.recovered
	}
	if t, err := ParseFmtUTC(times.ComponentRecoveredAt); err == nil {
		out.ComponentRecoveredAt = t
	}
	return out
}
