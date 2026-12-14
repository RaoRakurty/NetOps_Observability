// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_recovery.go — the generic RecoveryReconciler and IncidentPhaseBuilder
// (truthfulness redesign 2026-07-15, audit D1).
//
// Recovery is modelled per SCOPE, never as one boolean:
//
//   component scope — a resource's own status (tunnel up, interface up, BGP
//                     established, device healthy). Proves THAT resource
//                     recovered, nothing above it.
//   service scope   — end-to-end evidence (customer-path probes/synthetics,
//                     real-traffic and app/LB health). Proves the service
//                     experience recovered.
//
// A lower-level recovery must never recover a higher scope: an IPsec tunnel
// coming up at 17:44 while end-to-end checks fail until 17:51 is component
// recovery + residual degradation, NOT incident recovery. The incident-level
// recovered_at exists only when the LAST qualifying anomaly precedes the last
// recovery evidence for every participating scope.
//
// All functions here are pure derivations over the already-tenant-scoped
// signal slice — no I/O, no re-decision of the engine's facts.

import (
	"fmt"
	"strings"
	"time"
)

// ---- scope classification ------------------------------------------------------

// rcaEvidenceScope classifies one signal into the recovery scope it can speak
// for. Generic: driven by modality/kind families, never by signature or case.
func rcaEvidenceScope(sig map[string]any) string {
	kind := fmt.Sprintf("%v", sig["kind"])
	lane := fmt.Sprintf("%v", sig["modality_class"])
	if lane == "active_probe" || strings.HasPrefix(kind, "synthetic_") || strings.HasPrefix(kind, "probe_") {
		return "service"
	}
	switch kind {
	case "lb_5xx", "lb_target_unhealthy", "app_error_rate_high", "app_latency_high", "lb_4xx_high":
		return "service"
	}
	if lane == "passive_flow" {
		return "service" // real-traffic behaviour is a service-level observation
	}
	return "component"
}

// ---- recovery assessment --------------------------------------------------------

// RecoveryScopeState is one scope's recovery assessment.
type RecoveryScopeState struct {
	// State: not_applicable | not_observed | inferred | partial |
	// explicitly_confirmed | failed_validation | not_observable
	State string `json:"state"`
	At    string `json:"at,omitempty"`
	Basis string `json:"basis"`
}

// RecoveryAssessment is the reconciled multi-scope recovery picture.
type RecoveryAssessment struct {
	Component RecoveryScopeState `json:"component"`
	Service   RecoveryScopeState `json:"service"`

	// Confirmed: the whole incident's recovery gate passed — recovery evidence
	// exists at/after the last qualifying anomaly in EVERY participating scope.
	Confirmed bool      `json:"confirmed"`
	At        time.Time `json:"-"` // incident-level recovery time (zero unless Confirmed)

	// ResidualAfterComponent: anomalous evidence continued after the last
	// component recovery — the incident entered residual degradation.
	ResidualAfterComponent bool `json:"residual_after_component"`

	componentAt          time.Time
	serviceAt            time.Time
	lastAnomaly          time.Time
	lastComponentAnomaly time.Time
	lastServiceAnomaly   time.Time
	componentPresent     bool
	servicePresent       bool
	recoveryCount        int
}

// ---- which recovery answers which fault ------------------------------------------

// rcaStateFamily maps the kinds that report one state of one thing to a common
// name: the same link seen by a trap, a syslog line and a polled counter is one
// state. A fault in a family is answered only by a recovery in that family. A port
// that is down counts no errors, so its error counter "clearing" is not the port
// coming back.
func rcaStateFamily(kind string) string {
	switch base := strings.TrimSuffix(kind, "_clear"); base {
	case "link_state_change", "if_state_anomaly", "interface_status":
		return "link"
	case "bgp_adjacency_change", "bgp_state_anomaly", "bgp_session_not_established":
		return "bgp"
	case "ospf_adjacency_change", "ospf_adjacency_not_full":
		return "ospf"
	case "isis_adjacency_change":
		return "isis"
	case "routing_adjacency_change", "vtep_state_change",
		"wireless_ap_down", "wireless_radio_down",
		"controller_bfd_down", "controller_control_connection_loss":
		return base
	default:
		return ""
	}
}

// rcaIsChangeKind: a change is an event, not a condition. Nothing "recovers" from
// it, so it never needs (and never blocks) a recovery of its own.
func rcaIsChangeKind(kind string) bool {
	return rcaCloudChangeKinds[kind] || kind == "device_config_change" || kind == "controller_policy_change"
}

// rcaFault is one fault of the incident: one entity, one state (or one kind).
type rcaFault struct {
	entity  string // rcaRecoveryEntityKey; "" when the evidence names nothing
	kind    string
	family  string
	episode bool // a metric episode, which reports its own clear
	label   string
	scope   string
	first   time.Time
	last    time.Time
	// recoveredAt is the latest recovery that answers this fault and was seen
	// after it began; zero = none.
	recoveredAt time.Time
}

func (f rcaFault) answeredBy(rec map[string]any) bool {
	key, ok := rcaRecoveryEntityKey(rec)
	if !ok || key != f.entity {
		return false
	}
	kind := asString(rec["kind"])
	if f.family != "" {
		return rcaStateFamily(kind) == f.family
	}
	if f.episode {
		return strings.TrimSuffix(kind, "_clear") == f.kind
	}
	// The fault's kind has no recovery of its own to wait for, so a recovery on the
	// same entity speaks for it (tracker 443).
	return true
}

// recovered: the last thing known about this fault is that it ended. With equal
// times the order is not known, so nothing is claimed.
func (f rcaFault) recovered() bool { return f.recoveredAt.After(f.last) }

func rcaRecoveryTime(sig map[string]any) (time.Time, bool) {
	if ct, ok := parseChTS(fmt.Sprintf("%v", sig["clear_ts"])); ok {
		return ct, true
	}
	return parseChTS(fmt.Sprintf("%v", sig["ts"]))
}

// rcaFaults groups the incident's dated anomalies into faults, in order of onset.
func rcaFaults(anomalous []map[string]any) []*rcaFault {
	byKey := map[string]*rcaFault{}
	var out []*rcaFault
	for _, sig := range anomalous {
		kind := asString(sig["kind"])
		if rcaIsChangeKind(kind) {
			continue
		}
		entity, _ := rcaRecoveryEntityKey(sig)
		family := rcaStateFamily(kind)
		key := entity + "\x00" + family
		if family == "" {
			key += "\x00" + kind
		}
		f := byKey[key]
		if f == nil {
			f = &rcaFault{entity: entity, kind: kind, family: family, scope: rcaEvidenceScope(sig),
				label: strings.TrimSpace(asString(sig["entity_id"]))}
			byKey[key] = f
			out = append(out, f)
		}
		f.episode = f.episode || asString(sig["phase"]) == "onset"
		if t, ok := parseChTS(fmt.Sprintf("%v", sig["ts"])); ok {
			if f.first.IsZero() || t.Before(f.first) {
				f.first = t
			}
			if t.After(f.last) {
				f.last = t
			}
		}
	}
	return out
}

// rcaMatchRecoveries binds each recovery to the faults it answers and returns the
// recoveries that answered at least one. A clear from before the fault began is an
// earlier episode's and is dropped.
func rcaMatchRecoveries(faults []*rcaFault, recoveries []map[string]any) []map[string]any {
	var used []map[string]any
	for _, rec := range recoveries {
		t, dated := rcaRecoveryTime(rec)
		hit := false
		for _, f := range faults {
			if !f.answeredBy(rec) || (dated && !f.first.IsZero() && t.Before(f.first)) {
				continue
			}
			hit = true
			if dated && t.After(f.recoveredAt) {
				f.recoveredAt = t
			}
		}
		if hit {
			used = append(used, rec)
		}
	}
	return used
}

// rcaScopeRecovery is the state of one scope from the faults in it.
func rcaScopeRecovery(faults []*rcaFault, scope string) (st RecoveryScopeState, at time.Time) {
	noun, none := scope, "No component recovery evidence was captured."
	if scope == "service" {
		none = "No service-level recovery evidence was captured."
	}
	var all, back, refailed, tied, open []*rcaFault
	var lastFail time.Time
	for _, f := range faults {
		if f.scope != scope {
			continue
		}
		all = append(all, f)
		if f.last.After(lastFail) {
			lastFail = f.last
		}
		if f.recoveredAt.After(at) {
			at = f.recoveredAt
		}
		switch {
		case f.recovered():
			back = append(back, f)
		case f.recoveredAt.IsZero():
			open = append(open, f)
		case f.recoveredAt.Equal(f.last):
			tied = append(tied, f)
		default:
			refailed = append(refailed, f)
		}
	}
	switch {
	case len(all) == 0:
		return RecoveryScopeState{State: "not_observed", Basis: none}, at
	case len(back) == len(all):
		return RecoveryScopeState{State: "explicitly_confirmed", At: FmtUTC(at)}, at
	case len(refailed) > 0:
		return RecoveryScopeState{State: "failed_validation", At: FmtUTC(at),
			Basis: fmt.Sprintf("A %s recovery was observed at %s, but %s anomalies continued through %s.",
				noun, FmtUTC(at), noun, FmtUTC(lastFail))}, at
	case len(back) > 0:
		return RecoveryScopeState{State: "partial",
			Basis: fmt.Sprintf("%d of %s recovered. No recovery was seen for %s.",
				len(back), CountNoun(len(all), noun+" fault"), rcaFaultLabels(append(open, tied...)))}, at
	case len(tied) > 0:
		return RecoveryScopeState{State: "not_observed",
			Basis: fmt.Sprintf("A fault and a recovery on %s carry the same time, so their order is not known.",
				rcaFaultLabels(tied))}, at
	default:
		return RecoveryScopeState{State: "not_observed", Basis: none}, at
	}
}

// rcaFaultLabels names up to three faulted entities, then counts the rest.
func rcaFaultLabels(faults []*rcaFault) string {
	const limit = 3
	seen := map[string]bool{}
	var names []string
	for _, f := range faults {
		name := f.label
		if name == "" {
			name = "an unnamed entity"
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	if len(names) > limit {
		return strings.Join(names[:limit], ", ") + fmt.Sprintf(" and %d more", len(names)-limit)
	}
	return strings.Join(names, ", ")
}

// ReconcileRecovery derives the multi-scope recovery assessment.
//   - anomalous: attached anomalous signals (the incident's qualifying symptoms)
//   - recoveries: observed recovery evidence (clears + post-onset up-states).
//
// Each fault needs its OWN recovery: one port coming back says nothing about the
// other port, and an error counter clearing says nothing about a link that is down.
func ReconcileRecovery(anomalous, recoveries []map[string]any) RecoveryAssessment {
	var ra RecoveryAssessment
	for _, sig := range anomalous {
		t, ok := parseChTS(fmt.Sprintf("%v", sig["ts"]))
		if !ok {
			continue
		}
		if t.After(ra.lastAnomaly) {
			ra.lastAnomaly = t
		}
		if rcaEvidenceScope(sig) == "service" {
			ra.servicePresent = true
			if t.After(ra.lastServiceAnomaly) {
				ra.lastServiceAnomaly = t
			}
		} else {
			ra.componentPresent = true
			if t.After(ra.lastComponentAnomaly) {
				ra.lastComponentAnomaly = t
			}
		}
	}
	faults := rcaFaults(anomalous)
	ra.recoveryCount = len(rcaMatchRecoveries(faults, recoveries))

	ra.Component, ra.componentAt = rcaScopeRecovery(faults, "component")
	switch {
	case !ra.componentPresent:
		ra.Component = RecoveryScopeState{State: "not_applicable",
			Basis: "No component-scope evidence participated in this incident."}
	case ra.Component.State == "explicitly_confirmed":
		ra.Component.Basis = fmt.Sprintf("Component status recovery observed at %s.", FmtUTC(ra.componentAt))
	}

	ra.Service, ra.serviceAt = rcaScopeRecovery(faults, "service")
	switch {
	case !ra.servicePresent:
		ra.Service = RecoveryScopeState{State: "not_applicable",
			Basis: "No service-scope (end-to-end) evidence participated in this incident."}
	case ra.Service.State == "explicitly_confirmed":
		ra.Service.Basis = fmt.Sprintf("Service-level recovery evidence observed at %s, after the last failing check.", FmtUTC(ra.serviceAt))
	case ra.serviceAt.IsZero() && !ra.componentAt.IsZero() && ra.lastServiceAnomaly.After(ra.componentAt):
		ra.Service = RecoveryScopeState{State: "failed_validation",
			Basis: fmt.Sprintf("Component status recovered at %s, but end-to-end checks continued failing through %s. Service recovery is not confirmed.",
				FmtUTC(ra.componentAt), FmtUTC(ra.lastServiceAnomaly))}
	}

	// residual degradation: any qualifying anomaly after the component recovery.
	ra.ResidualAfterComponent = !ra.componentAt.IsZero() && ra.lastAnomaly.After(ra.componentAt)

	// incident-level gate: the LAST recovery evidence must not precede the last
	// qualifying anomaly, and the highest participating scope must be confirmed.
	last := ra.componentAt
	if ra.serviceAt.After(last) {
		last = ra.serviceAt
	}
	serviceOK := !ra.servicePresent || ra.Service.State == "explicitly_confirmed"
	componentOK := !ra.componentPresent || ra.Component.State == "explicitly_confirmed" ||
		(ra.servicePresent && ra.Service.State == "explicitly_confirmed" && !ra.lastComponentAnomaly.After(last))
	if !last.IsZero() && !ra.lastAnomaly.After(last) && serviceOK && componentOK {
		ra.Confirmed = true
		ra.At = last
	}
	return ra
}

// ---- incident phases (P1.2) ----------------------------------------------------

type IncidentPhase struct {
	Type    string `json:"type"` // detection | degradation | component_recovery | residual_degradation | service_recovery | monitoring
	StartAt string `json:"start_at,omitempty"`
	EndAt   string `json:"end_at,omitempty"`
	Summary string `json:"summary"`
}

// BuildIncidentPhases derives the generic phase ladder from the reconciled
// recovery assessment. Phases are facts about the evidence timeline — the
// narrative renders them so conflicting timestamps are EXPLAINED, never hidden.
func BuildIncidentPhases(firstObs time.Time, ra RecoveryAssessment, monitoringUntil string) []IncidentPhase {
	if firstObs.IsZero() {
		return nil
	}
	var phases []IncidentPhase
	phases = append(phases, IncidentPhase{
		Type: "detection", StartAt: FmtUTC(firstObs),
		Summary: "First anomalous evidence observed.",
	})
	degEnd := ra.lastAnomaly
	if !ra.componentAt.IsZero() && ra.componentAt.Before(degEnd) {
		degEnd = ra.componentAt
	}
	if degEnd.After(firstObs) {
		phases = append(phases, IncidentPhase{
			Type: "degradation", StartAt: FmtUTC(firstObs), EndAt: FmtUTC(degEnd),
			Summary: "Anomalous evidence persisted across the participating evidence classes.",
		})
	}
	if !ra.componentAt.IsZero() {
		summary := "Component status recovery observed."
		if ra.Component.State == "partial" {
			summary = "Some of the failed components recovered. " + ra.Component.Basis
		}
		phases = append(phases, IncidentPhase{
			Type: "component_recovery", StartAt: FmtUTC(ra.componentAt), Summary: summary,
		})
	}
	if ra.ResidualAfterComponent {
		summary := fmt.Sprintf("Component status recovered at %s, but end-to-end evidence continued failing through %s — the incident entered residual degradation rather than full recovery.",
			FmtUTC(ra.componentAt), FmtUTC(ra.lastAnomaly))
		if !ra.servicePresent {
			// RCA v2 §3.8: with no service-scope (end-to-end) evidence in the
			// incident, the residual is about the component — never "end-to-end".
			summary = fmt.Sprintf("A recovery was observed on the component at %s, but anomalies on the same component continued through %s — it did not stay recovered.",
				FmtUTC(ra.componentAt), FmtUTC(ra.lastAnomaly))
		}
		phases = append(phases, IncidentPhase{
			Type: "residual_degradation", StartAt: FmtUTC(ra.componentAt), EndAt: FmtUTC(ra.lastAnomaly),
			Summary: summary,
		})
	}
	if ra.Confirmed {
		phases = append(phases, IncidentPhase{
			Type: "service_recovery", StartAt: FmtUTC(ra.At),
			Summary: "Recovery evidence observed after the last qualifying anomaly in every participating scope.",
		})
		if monitoringUntil != "" {
			phases = append(phases, IncidentPhase{
				Type: "monitoring", StartAt: FmtUTC(ra.At), EndAt: monitoringUntil,
				Summary: "Post-recovery stability window.",
			})
		}
	}
	return phases
}

// ---- recovery scope (tracker 443) ----------------------------------------------

// rcaRecoveryEntityKey is the identity a recovery must share with the incident.
// A clear binds to the fault's own entity (tracker 380: same entity, tokens,
// native_id; vManage `<kind>_clear` likewise), so type + id is the whole key,
// for every vendor and lane. An empty or missing id names nothing.
func rcaRecoveryEntityKey(sig map[string]any) (string, bool) {
	id := asString(sig["entity_id"])
	if id == "" {
		return "", false
	}
	return asString(sig["entity_type"]) + "\x00" + id, true
}

// RecoveryEvidenceForIncident keeps only the recoveries that answer one of the
// incident's own faults: the same entity, the same state, not from before it began.
// The archive slice carries every loose clear inside the object's time bounds
// tenant-wide (engine stage [8] `_archive_slice`: clears are not nodes, so the slice
// is replay-exact without an entity test), and a different port's link-up must never
// read as this incident's recovery. Fail-closed: anything the incident's own evidence
// does not name reads "not observed", never "recovered".
func RecoveryEvidenceForIncident(anomalous, recoveries []map[string]any) []map[string]any {
	return rcaMatchRecoveries(rcaFaults(anomalous), recoveries)
}
