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
//                     app/LB health). Proves the service experience recovered.
//   traffic scope   — real-traffic volume (passive flow). Its return to the
//                     pre-incident level is an INDICATOR (P1.5): it must recover
//                     for the incident to recover, but it never verifies the
//                     service — volume is not success, and the interface may
//                     carry other services (RCA v3 R2d).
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
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"sort"
	"strings"
	"time"

	"netops/backend/internal/chschema"
)

// ---- scope classification ------------------------------------------------------

// rcaEvidenceScope classifies one signal into the recovery scope it can speak
// for. Generic: driven by modality/kind families, never by signature or case.
//
// A debug, self or lab probe (isDebugProbe) does not test the customer's path,
// so it speaks for its own target only: component scope. Real-traffic volume is
// the traffic scope — an indicator, never an end-to-end check (RCA v3 R2d).
func rcaEvidenceScope(sig map[string]any) string {
	kind := fmt.Sprintf("%v", sig["kind"])
	lane := fmt.Sprintf("%v", sig["modality_class"])
	if lane == "active_probe" || strings.HasPrefix(kind, "synthetic_") || strings.HasPrefix(kind, "probe_") {
		if isDebugProbe(sig) {
			return "component"
		}
		return "service"
	}
	switch kind {
	case "lb_5xx", "lb_target_unhealthy", "app_error_rate_high", "app_latency_high", "lb_4xx_high":
		return "service"
	}
	if lane == "passive_flow" {
		return "traffic"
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
	// Traffic: real-traffic volume back at its pre-incident level — an
	// indicator that takes part in the incident gate but never verifies the
	// service (RCA v3 R2d).
	Traffic RecoveryScopeState `json:"traffic"`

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
	lastTrafficAnomaly   time.Time
	trafficAt            time.Time
	componentPresent     bool
	servicePresent       bool
	trafficPresent       bool
	trafficLabels        string
	recoveryCount        int
	recoveredLabels      string // the components that came back, by name
	// openComponents did not report a recovery although the service checks pass again.
	openComponents []*rcaFault
}

// ServiceVerified: the incident recovered AND an end-to-end check (customer-path
// probe, synthetic test or application check) took part and was itself seen to
// recover. Traffic volume returning is an indicator and never verifies it (R2d). A component clear says the component is back; it does not say the
// service works, so with no service-scope evidence in the incident the service is
// NOT verified — it is never "restored" by default (RCA v3 R2).
//
// Confirmed with service evidence present already requires the service scope
// itself to have recovered (the incident gate's serviceOK), so the incident
// recovering is the service check's recovery.
func (ra RecoveryAssessment) ServiceVerified() bool {
	return ra.Confirmed && ra.servicePresent
}

// serviceNotVerifiedNote is the sentence every surface uses when the faults
// recovered but no end-to-end check covered the incident.
const serviceNotVerifiedNote = "No end-to-end evidence (probe, synthetic test or application check) covered this incident, so service restoration was not verified."

// serviceNotVerified is serviceNotVerifiedNote, preceded — when real traffic took
// part and came back — by what the traffic showed and what it does not prove.
func (ra RecoveryAssessment) serviceNotVerified() string {
	if ra.Traffic.State != "explicitly_confirmed" {
		return serviceNotVerifiedNote
	}
	return fmt.Sprintf("Traffic on %s returned to its pre-incident level at %s; traffic volume is an indicator, not an end-to-end check. %s",
		orDefault(ra.trafficLabels, "the affected interfaces"), FmtUTC(ra.trafficAt), serviceNotVerifiedNote)
}

// serviceNotVerifiedText is "" when the service was verified, else the sentence.
func serviceNotVerifiedText(ra RecoveryAssessment) string {
	if ra.ServiceVerified() {
		return ""
	}
	return ra.serviceNotVerified()
}

// residualScope names what kept failing after the component recovered: the
// service checks, the traffic, or the component itself (§3.8 — never speak of
// end-to-end checks that did not take part).
func (ra RecoveryAssessment) residualScope() string {
	switch {
	case ra.servicePresent:
		return "service"
	case ra.trafficPresent && ra.lastTrafficAnomaly.After(ra.componentAt):
		return "traffic"
	}
	return "component"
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

// flapOf are the losses a flap may be counted from (derived_events.FLAP_OF).
var flapOf = map[string][]string{"bgp_peer_flap": {"bgp_adjacency_change"}, "tunnel_flap": {"controller_bfd_down", "controller_tunnel_state"}}

// rcaFaultKind is the kind whose recovery ends this anomaly. A flap is counted from the losses
// of one session, so it is over when that session comes back: it has no recovery of its own.
func rcaFaultKind(sig map[string]any) string {
	kind := asString(sig["kind"])
	if from := attrStr(sig["attrs"], "derived_from"); slices.Contains(flapOf[kind], from) {
		return from
	}
	return kind
}

// rcaIsChangeKind: a change is an event, not a condition. Nothing "recovers" from
// it, so it never needs (and never blocks) a recovery of its own.
func rcaIsChangeKind(kind string) bool {
	return rcaCloudChangeKinds[kind] || kind == "device_config_change" || kind == "controller_policy_change" ||
		kind == "login_activity" // someone signed in: nothing that can recover
}

// rcaFault is one fault of the incident: one entity, one state (or one kind).
type rcaFault struct {
	entity       string // rcaRecoveryEntityKey; "" when the evidence names nothing
	kind         string
	base         string // rcaFaultKind: the kind whose recovery ends it
	family       string
	episode      bool // a metric episode, which reports its own clear
	series       string
	session      string // rcaSession: which of several sessions of one device
	label        string
	checkService string // rcaCheckService: how and what it checks, without where or for whom
	check        string // rcaCheckKey; "" for everything that is not a monitoring check
	probe        checkRun
	service      string // "TCP port 443", for the reader
	scope        string
	first        time.Time
	last         time.Time
	// recoveredAt is the FIRST recovery that answers this fault and was seen after
	// its last anomaly. When there is none, the latest one seen while it still
	// failed. Zero = none at all.
	recoveredAt time.Time
	// recovery is the observation recoveredAt was taken from.
	recovery map[string]any
}

func (f rcaFault) answeredBy(rec map[string]any) bool {
	kind := asString(rec["kind"])
	if kind == checkMonitoringStatus {
		return false // the check reports again, or stopped: neither says that it passed
	}
	if kind == checkRecovered && f.probe.symptom {
		// The failed web check and the loss on its path are one run of one check: the
		// recovery of that check answers both.
		return f.probe.same(checkRunOf(rec))
	}
	key, ok := rcaRecoveryEntityKey(rec)
	if !ok || key != f.entity {
		return false
	}
	if f.check != "" && !f.probe.compatible(checkRunOf(rec)) {
		return false // the same address from another place, or in another network
	}
	// A monitoring check is one service: TCP/8443 passing says nothing about TCP/443.
	// A recovery that does not name its service answers no check that does.
	if f.checkService != rcaCheckService(rec) {
		return false
	}
	// Only traffic says traffic came back: a link clear on the same interface is
	// the link's recovery, not the volume's return (RCA v3 R2d).
	if f.scope == "traffic" && rcaEvidenceScope(rec) != "traffic" {
		return false
	}
	if f.family != "" {
		return rcaStateFamily(kind) == f.family && rcaSession(rec) == f.session
	}
	if f.episode {
		return strings.TrimSuffix(kind, "_clear") == f.base && rcaEpisodeSeries(rec) == f.series
	}
	if f.check != "" {
		return true // the same check, matched above
	}
	// A recovery speaks for a fault of its own kind only: the CPU of a router coming back to
	// normal is not the end of the router's restart.
	return strings.TrimSuffix(kind, "_clear") == strings.TrimSuffix(f.base, "_clear")
}

// rcaSession tells apart the sessions of one SD-WAN edge, which all carry the edge as their
// entity: those to its controllers, and the one in each of its tunnels. The session to one controller coming back says nothing about the
// others. A report that names no controller is about the edge as a whole.
func rcaSession(sig map[string]any) string {
	switch rcaStateFamily(rcaFaultKind(sig)) {
	case "controller_control_connection_loss":
	case "controller_bfd_down": // an edge has one such session in each of its tunnels
		return strings.ToLower(attrStr(sig["attrs"], "tunnel_id"))
	default:
		return ""
	}
	role, _, _ := strings.Cut(strings.ToLower(attrStr(sig["attrs"], "peer_type")), "(")
	peer := attrStr(sig["attrs"], "peer")
	if peer == "" || peer == "::" || peer == "0.0.0.0" { // no address: the role is what is left to tell it by
		return role
	}
	return peer
}

// recovered: the last thing known about this fault is that it ended. With equal
// times the order is not known, so nothing is claimed.
func (f rcaFault) recovered() bool { return f.recoveredAt.After(f.last) }

// reportsRecovery: this kind of fault says itself when it ends, so nothing else may say
// it. A check that passes shows that traffic arrives, perhaps over another path.
func (f rcaFault) reportsRecovery() bool { return f.family != "" || f.episode }

func (f rcaFault) betterRecovery(t time.Time) bool {
	if f.recoveredAt.IsZero() {
		return true
	}
	if f.recovered() {
		return t.After(f.last) && t.Before(f.recoveredAt)
	}
	return t.After(f.recoveredAt)
}

// rcaEpisodeSeries names the one counter a metric episode is about: errors in and
// errors out of a port open and clear on their own, and so does each CPU core.
func rcaEpisodeSeries(sig map[string]any) string {
	var attrs struct {
		Index any `json:"series_index"`
	}
	if raw := asString(sig["attrs"]); raw != "" {
		if json.Unmarshal([]byte(raw), &attrs) != nil {
			attrs.Index = nil // unreadable attrs name no series; the metric still does
		}
	}
	return asString(sig["metric_name"]) + "\x00" + asString(attrs.Index)
}

// rcaCheckKey names the one check a monitoring result is about: how it checks and
// what it checks, as the collector declared it. "" when the result does not say.
func rcaCheckService(sig map[string]any) string {
	if asString(sig["modality_class"]) != "active_probe" {
		return ""
	}
	kind, target := attrStr(sig["attrs"], "probe_kind"), attrStr(sig["attrs"], "target")
	if kind == "" && target == "" {
		return ""
	}
	return strings.ToLower(kind + "\x00" + target)
}

// rcaCheckKey is the whole identity of the check: its service, and the place, network,
// schedule and resolver it runs with. Two of them never share a failure.
func rcaCheckKey(sig map[string]any) string {
	service := rcaCheckService(sig)
	if service == "" {
		return ""
	}
	return service + "\x00" + checkRunOf(sig).ctxKey()
}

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
		base := rcaFaultKind(sig)
		entity, _ := rcaRecoveryEntityKey(sig)
		family := rcaStateFamily(base)
		check := rcaCheckKey(sig)
		session := rcaSession(sig)
		key := entity + "\x00" + family + "\x00" + check + "\x00" + session
		episode, series := asString(sig["phase"]) == "onset", ""
		if family == "" {
			key += "\x00" + base
			if episode {
				series = rcaEpisodeSeries(sig)
				key += "\x00" + series
			}
		}
		f := byKey[key]
		if f == nil {
			f = &rcaFault{entity: entity, kind: kind, base: base, family: family, episode: episode, series: series, session: session, scope: rcaEvidenceScope(sig),
				label: strings.TrimSpace(asString(sig["entity_id"])), check: check, checkService: rcaCheckService(sig), probe: checkRunOf(sig)}
			if check != "" {
				f.service = flowName(probeProtocol(attrStr(sig["attrs"], "probe_kind")), targetPort(attrStr(sig["attrs"], "target")))
			}
			byKey[key] = f
			out = append(out, f)
		} else if flapOf[f.kind] != nil {
			f.kind = kind // the loss itself says more than the count of losses
		}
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
		answered := answeredFaults(faults, rec)
		for i, f := range faults {
			if !answered[i] || (dated && !f.first.IsZero() && t.Before(f.first)) {
				continue
			}
			if since, ok := parseChTS(attrStr(rec["attrs"], "healthy_since")); ok && !f.last.Before(since) && f.last.Before(t) {
				continue // a failure that arrived late lies inside the run this recovery rests on
			}
			hit = true
			if dated && f.betterRecovery(t) {
				f.recoveredAt, f.recovery = t, rec
			}
		}
		if hit {
			used = append(used, rec)
		}
	}
	rcaSettleEdges(faults)
	return used
}

// rcaSettleEdges ends a report that an SD-WAN edge lost its control connections, when that
// report names no controller and every session the case names on that edge came back.
func rcaSettleEdges(faults []*rcaFault) {
	for _, whole := range faults {
		if whole.family != "controller_control_connection_loss" || whole.session != "" || whole.recovered() {
			continue
		}
		var last *rcaFault
		all := true
		for _, f := range faults {
			if f.family != whole.family || f.entity != whole.entity || f.session == "" {
				continue
			}
			all = all && f.recovered()
			if last == nil || f.recoveredAt.After(last.recoveredAt) {
				last = f
			}
		}
		if all && last != nil && last.recoveredAt.After(whole.last) {
			whole.recoveredAt, whole.recovery = last.recoveredAt, last.recovery
		}
	}
}

// answeredFaults tells which faults one recovery may answer. Among monitoring checks of one
// address it answers only its own (checkRun.speaksFor). A failed web request and the loss on
// its path are two findings of one run, so each kind is judged by itself.
func answeredFaults(faults []*rcaFault, rec map[string]any) []bool {
	out := make([]bool, len(faults))
	run := checkRunOf(rec)
	at, checks := map[bool][]int{}, map[bool][]checkRun{}
	for i, f := range faults {
		out[i] = f.answeredBy(rec)
		if out[i] && f.check != "" {
			at[f.probe.symptom] = append(at[f.probe.symptom], i)
			checks[f.probe.symptom] = append(checks[f.probe.symptom], f.probe)
		}
	}
	for symptom, idx := range at {
		for n, yes := range run.speaksFor(checks[symptom]) {
			out[idx[n]] = yes
		}
	}
	return out
}

// rcaScopeRecovery is the state of one scope from the faults in it.
func rcaScopeRecovery(faults []*rcaFault, scope string) (st RecoveryScopeState, at time.Time) {
	noun, none := scope, "No component recovery was recorded."
	switch scope {
	case "service":
		none = "No service recovery was recorded."
	case "traffic":
		none = "Traffic volume was not seen to return to its pre-incident level."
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
		} else if f.service != "" {
			name += " (" + f.service + ")"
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
		switch rcaEvidenceScope(sig) {
		case "service":
			ra.servicePresent = true
			if t.After(ra.lastServiceAnomaly) {
				ra.lastServiceAnomaly = t
			}
		case "traffic":
			ra.trafficPresent = true
			if t.After(ra.lastTrafficAnomaly) {
				ra.lastTrafficAnomaly = t
			}
		default:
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
		var back []*rcaFault
		for _, f := range faults {
			if f.scope == "component" {
				back = append(back, f)
			}
		}
		ra.recoveredLabels = rcaFaultLabels(back)
	}

	ra.Service, ra.serviceAt = rcaScopeRecovery(faults, "service")
	switch {
	case !ra.servicePresent:
		ra.Service = RecoveryScopeState{State: "not_applicable",
			Basis: "No service-scope (end-to-end) evidence participated in this incident."}
	case ra.Service.State == "explicitly_confirmed":
		ra.Service.Basis = fmt.Sprintf("A service recovery was recorded at %s, after the last failing check.", FmtUTC(ra.serviceAt))
	case ra.serviceAt.IsZero() && !ra.componentAt.IsZero() && ra.lastServiceAnomaly.After(ra.componentAt):
		ra.Service = RecoveryScopeState{State: "failed_validation",
			Basis: fmt.Sprintf("Component status recovered at %s, but end-to-end checks continued failing through %s. Service recovery is not confirmed.",
				FmtUTC(ra.componentAt), FmtUTC(ra.lastServiceAnomaly))}
	}

	ra.Traffic, ra.trafficAt = rcaScopeRecovery(faults, "traffic")
	switch {
	case !ra.trafficPresent:
		ra.Traffic = RecoveryScopeState{State: "not_applicable",
			Basis: "No real-traffic evidence participated in this incident."}
	case ra.Traffic.State == "explicitly_confirmed":
		ra.Traffic.Basis = fmt.Sprintf("Traffic volume returned to its pre-incident level at %s. This is an indicator, not an end-to-end check.", FmtUTC(ra.trafficAt))
	case ra.trafficAt.IsZero() && !ra.componentAt.IsZero() && ra.lastTrafficAnomaly.After(ra.componentAt):
		ra.Traffic = RecoveryScopeState{State: "failed_validation",
			Basis: fmt.Sprintf("Component status recovered at %s, but traffic stayed away from its pre-incident level through %s. Recovery is not confirmed.",
				FmtUTC(ra.componentAt), FmtUTC(ra.lastTrafficAnomaly))}
	}
	var trafficFaults []*rcaFault
	for _, f := range faults {
		if f.scope == "traffic" {
			trafficFaults = append(trafficFaults, f)
		}
	}
	ra.trafficLabels = rcaFaultLabels(trafficFaults)

	// residual degradation: any qualifying anomaly after the component recovery.
	// For a component that means the SAME fault seen again after its own
	// recovery: another port failing later is another fault, not a relapse.
	ra.ResidualAfterComponent = ra.Component.State == "failed_validation" ||
		!ra.componentAt.IsZero() && (ra.lastServiceAnomaly.After(ra.componentAt) || ra.lastTrafficAnomaly.After(ra.componentAt))

	// incident-level gate: the LAST recovery evidence must not precede the last
	// qualifying anomaly, and the highest participating scope must be confirmed.
	last := ra.componentAt
	if ra.serviceAt.After(last) {
		last = ra.serviceAt
	}
	if ra.trafficAt.After(last) {
		last = ra.trafficAt
	}
	serviceOK := !ra.servicePresent || ra.Service.State == "explicitly_confirmed"
	// Traffic must come back for the incident to recover, but it never stands
	// in for a component's own recovery the way an end-to-end check does.
	trafficOK := !ra.trafficPresent || ra.Traffic.State == "explicitly_confirmed"
	// A service check that passes answers a component fault that has no recovery of its own
	// to wait for. It never answers one that has: the traffic may use another path, and the
	// link or session that failed can still be down (owner 2026-12-26).
	serviceBack := ra.servicePresent && ra.Service.State == "explicitly_confirmed"
	for _, f := range faults {
		if serviceBack && f.scope == "component" && f.reportsRecovery() && !f.recovered() {
			ra.openComponents = append(ra.openComponents, f)
		}
	}
	componentOK := !ra.componentPresent || ra.Component.State == "explicitly_confirmed" ||
		(serviceBack && len(ra.openComponents) == 0 && !ra.lastComponentAnomaly.After(ra.serviceAt))
	if !last.IsZero() && !ra.lastAnomaly.After(last) && serviceOK && trafficOK && componentOK {
		ra.Confirmed = true
		ra.At = last
	}
	return ra
}

// ---- incident phases (P1.2) ----------------------------------------------------

type IncidentPhase struct {
	Type    string `json:"type"` // detection | degradation | component_recovery | residual_degradation | recovery | service_recovery | monitoring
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
		Summary: "The first report arrived.",
	})
	degEnd := ra.lastAnomaly
	if !ra.componentAt.IsZero() && ra.componentAt.Before(degEnd) {
		degEnd = ra.componentAt
	}
	if degEnd.After(firstObs) {
		phases = append(phases, IncidentPhase{
			Type: "degradation", StartAt: FmtUTC(firstObs), EndAt: FmtUTC(degEnd),
			Summary: "Still being reported.",
		})
	}
	if !ra.componentAt.IsZero() {
		summary := "The affected component recovered."
		if ra.recoveredLabels != "" {
			summary = "Recovered: " + ra.recoveredLabels + "."
		}
		if ra.Component.State == "partial" {
			summary = "Some of the affected components recovered. " + ra.Component.Basis
		}
		phases = append(phases, IncidentPhase{
			Type: "component_recovery", StartAt: FmtUTC(ra.componentAt), Summary: summary,
		})
	}
	if ra.ResidualAfterComponent {
		summary := fmt.Sprintf("The component recovered at %s, but end-to-end checks kept failing until %s. The incident did not fully recover.",
			FmtUTC(ra.componentAt), FmtUTC(ra.lastAnomaly))
		switch ra.residualScope() {
		case "traffic":
			summary = fmt.Sprintf("The component recovered at %s, but traffic had not returned to its earlier level by %s. The incident did not fully recover.",
				FmtUTC(ra.componentAt), FmtUTC(ra.lastAnomaly))
		case "component":
			// RCA v2 §3.8: with no service-scope (end-to-end) evidence in the
			// incident, the residual is about the component — never "end-to-end".
			summary = fmt.Sprintf("The component recovered at %s, but reported the fault again until %s. It did not stay recovered.",
				FmtUTC(ra.componentAt), FmtUTC(ra.lastAnomaly))
		}
		phases = append(phases, IncidentPhase{
			Type: "residual_degradation", StartAt: FmtUTC(ra.componentAt), EndAt: FmtUTC(ra.lastAnomaly),
			Summary: summary,
		})
	}
	if ra.Confirmed {
		recovery := IncidentPhase{
			Type: "service_recovery", StartAt: FmtUTC(ra.At),
			Summary: "Every affected part recovered after its last fault report.",
		}
		if !ra.ServiceVerified() {
			recovery.Type = "recovery"
			recovery.Summary = "Every affected component recovered after its last report. " + ra.serviceNotVerified()
		}
		phases = append(phases, recovery)
		if monitoringUntil != "" {
			phases = append(phases, IncidentPhase{
				Type: "monitoring", StartAt: FmtUTC(ra.At), EndAt: monitoringUntil,
				Summary: "Monitoring period after the recovery.",
			})
		}
	}
	return phases
}

// ---- recovery scope (tracker 443) ----------------------------------------------

// resolvedDevice is the field withDeviceIDs adds to a row about a device.
const resolvedDevice = "resolved_device_id"

// withDeviceIDs returns the rows with the inventory id beside the name each one uses, so that
// a device's trap and its own log line are about one device. The recorded name is kept. A
// name the inventory does not hold, or holds twice, gets nothing.
func withDeviceIDs(rows []map[string]any, ids map[string]string) []map[string]any {
	return withReporters(rows, ids, reporterNames(ids, rows))
}

// joinDevices resolves the devices of a case: what each row is about, and who reported it.
func (in ReportInput) joinDevices() ReportInput {
	names := reporterNames(in.DeviceIDs, in.Signals, in.LaterRecoveries)
	in.Signals, in.LaterRecoveries = withReporters(in.Signals, in.DeviceIDs, names), withReporters(in.LaterRecoveries, in.DeviceIDs, names)
	return in
}

// reporterNames is the one name of each device that reported under several. A router that logs
// under its hostname and is polled under its inventory id is one source of evidence; under two
// names it was counted as two independent ones. The hostname is preferred to the id and to an
// address.
func reporterNames(ids map[string]string, lists ...[]map[string]any) map[string]string {
	if len(ids) == 0 {
		return nil
	}
	used := map[string][]string{}
	for _, rows := range lists {
		for _, row := range rows {
			name := strings.TrimSpace(asString(row["observer_id"]))
			if id := ids[strings.ToLower(name)]; id != "" && !slices.Contains(used[id], name) {
				used[id] = append(used[id], name)
			}
		}
	}
	out := map[string]string{}
	for id, names := range used {
		if len(names) < 2 {
			continue
		}
		rank := func(n string) int {
			switch {
			case net.ParseIP(n) != nil:
				return 2
			case strings.EqualFold(n, id):
				return 1
			}
			return 0
		}
		out[id] = slices.MinFunc(names, func(a, b string) int { return cmp.Or(rank(a)-rank(b), strings.Compare(a, b)) })
	}
	return out
}

func withReporters(rows []map[string]any, ids, reporters map[string]string) []map[string]any {
	if len(ids) == 0 {
		return rows
	}
	out := make([]map[string]any, len(rows))
	for i, row := range rows {
		out[i] = row
		if name := reporters[ids[strings.ToLower(strings.TrimSpace(asString(row["observer_id"])))]]; name != "" && name != row["observer_id"] {
			out[i] = maps.Clone(row)
			out[i]["observer_id"] = name
		}
		if asString(row["entity_type"]) != "device" {
			continue
		}
		if id := ids[strings.ToLower(strings.TrimSpace(asString(row["entity_id"])))]; id != "" {
			out[i] = maps.Clone(out[i])
			out[i][resolvedDevice] = id
		}
	}
	return out
}

// rcaRecoveryEntityKey is the identity a recovery must share with the incident.
// A clear binds to the fault's own entity (tracker 380: same entity, tokens,
// native_id; vManage `<kind>_clear` likewise), so type + id is the whole key,
// for every vendor and lane. An empty or missing id names nothing.
func rcaRecoveryEntityKey(sig map[string]any) (string, bool) {
	id := asString(sig["entity_id"])
	if id == "" {
		return "", false
	}
	if dev := asString(sig[resolvedDevice]); dev != "" {
		id = dev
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

// ---- recoveries after the case window ------------------------------------------

// The case window ends at the last FAULT observation, and the archived slice is cut
// there. The usual recovery comes after it, so a report that read only the slice
// could not see the port come back.
const (
	// RecoverySearchHorizon bounds how long after the window a recovery is looked for.
	RecoverySearchHorizon = 24 * time.Hour
	laterRecoveryEntities = 200
	laterRecoveryRows     = 1000
)

// LaterRecoveryQuery returns the ClickHouse read for recoveries of this case's own
// faulted entities after its window. Nothing later than the build clock is read, so a
// document rebuilt at an earlier revision's time sees what that revision saw.
// ok=false when there is nothing to look for. The caller runs it under the CALLER's
// tenant scope (row policies); the owner's tenant is also in the statement.
func LaterRecoveryQuery(meta map[string]any, signals []map[string]any, now time.Time) (sql string, ok bool) {
	end, okEnd := parseChTS(asString(meta["window_end"]))
	if !okEnd || !now.After(end) {
		return "", false
	}
	var anomalous []map[string]any
	for _, sig := range signals {
		if attached, _ := sig["attached"].(bool); attached && !strings.HasSuffix(asString(sig["kind"]), "_clear") {
			anomalous = append(anomalous, sig)
		}
	}
	seen := map[string]bool{}
	var ids []string
	for _, f := range rcaFaults(rcaDatedAnomalies(anomalous)) {
		// The recovery of a web check is stored on the path of the check.
		for _, id := range []string{f.label, f.probe.path()} {
			if id != "" && !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	if len(ids) == 0 {
		return "", false
	}
	sort.Strings(ids)
	if len(ids) > laterRecoveryEntities {
		ids = ids[:laterRecoveryEntities]
	}
	for i, id := range ids {
		ids[i] = chQuote(id)
	}
	until := end.Add(RecoverySearchHorizon)
	if now.Before(until) {
		until = now
	}
	at := func(t time.Time) string {
		return "toDateTime64(" + chQuote(t.UTC().Format("2006-01-02 15:04:05.000")) + ", 3, 'UTC')"
	}
	return `
SELECT kind, modality_class, entity_type, entity_id, severity, metric_name, attrs,
       formatDateTime(s.ts, '%Y-%m-%d %H:%i:%S', 'UTC') AS seen_at
  FROM netops.corr_signals AS s
 WHERE tenant_id = ` + chQuote(asString(meta["tenant_id"])) + `
   AND s.ts > ` + at(end) + ` AND s.ts <= ` + at(until) + `
   AND ingest_ts <= ` + at(now) + `
   AND entity_id IN (` + strings.Join(ids, ", ") + `)
   AND (endsWith(kind, '_clear') OR (endsWith(kind, '_status') AND severity = 'info'))
 ORDER BY s.ts ASC, signal_id ASC
 LIMIT ` + fmt.Sprint(laterRecoveryRows) + `
 FORMAT JSON`, true
}

// LaterEvidenceMargin keeps the later read clear of the retention edge, where
// parts are being dropped and an empty answer would be wrong. The recovery
// reconcile phase uses the same margin (timeintel.DefaultReconcilePolicy).
const LaterEvidenceMargin = 24 * time.Hour

// LaterRecoveriesExpired reports that the evidence after the case window may
// already be gone at the read clock: the later read searches
// netops.corr_signals, kept chschema.CorrSignalsTTLDays. Past the edge an
// empty answer is "expired", never "nothing recovered" (TRACKER 555).
func LaterRecoveriesExpired(meta map[string]any, readAt time.Time) bool {
	end, ok := parseChTS(asString(meta["window_end"]))
	if !ok {
		return false
	}
	ttl := time.Duration(chschema.CorrSignalsTTLDays) * 24 * time.Hour
	return !readAt.Before(end.Add(ttl - LaterEvidenceMargin))
}

// LaterRead is how the read of recoveries after the window went.
type LaterRead struct {
	Unread  bool // the read failed
	Expired bool // the read was declined: that evidence is past its retention
}

func (r LaterRead) note() string {
	if r.Expired {
		return laterRecoveriesExpiredNote
	}
	return laterRecoveriesUnreadNote
}

// ErrLaterEvidenceExpired: a caller that must not act without the later
// read (a resolution gate, a priority fact) gets this instead of an empty
// answer.
var ErrLaterEvidenceExpired = errors.New("recoveries after the case window are past their retention")

// ReadLaterRecoveries is the one way to read the recoveries after a case's
// window. now is the document clock (what the read may see); readAt the clock
// the evidence is read at, which decides expiry. read runs the statement in
// the caller's scope. An expired read is declined without querying, so a
// surface can never present expired evidence as "no recovery". A failed read
// returns its error with Unread set.
func ReadLaterRecoveries(meta map[string]any, signals []map[string]any, now, readAt time.Time,
	read func(sql string) ([]map[string]any, error)) ([]map[string]any, LaterRead, error) {
	q, ok := LaterRecoveryQuery(meta, signals, now)
	if !ok {
		return nil, LaterRead{}, nil
	}
	if LaterRecoveriesExpired(meta, readAt) {
		return nil, LaterRead{Expired: true}, ErrLaterEvidenceExpired
	}
	rows, err := read(q)
	if err != nil {
		return nil, LaterRead{Unread: true}, err
	}
	return LaterRecoveries(rows), LaterRead{}, nil
}

// LaterRecoveries turns the rows of LaterRecoveryQuery into recovery observations.
// The rows are input like any other: only a recovery kind with a readable time stays.
func LaterRecoveries(rows []map[string]any) []map[string]any {
	var out []map[string]any
	for _, row := range rows {
		if _, ok := parseChTS(asString(row["seen_at"])); !ok {
			continue
		}
		if kind := asString(row["kind"]); !strings.HasSuffix(kind, "_clear") && kind != checkMonitoringStatus && !rcaIsRecoveryStateSignal(row) {
			continue
		}
		sig := map[string]any{"ts": row["seen_at"]}
		for _, k := range []string{"kind", "modality_class", "entity_type", "entity_id", "severity", "metric_name", "attrs"} {
			sig[k] = row[k]
		}
		out = append(out, sig)
	}
	return out
}
