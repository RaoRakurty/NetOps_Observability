// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"netops/backend/internal/casebrief"
	"netops/backend/internal/metricval"
	"netops/backend/internal/noclabel"
	"netops/backend/internal/ticketing"
)

// case_brief.go — the ONE adapter from a stored case to the shared writer
// (internal/casebrief). The report, and in Phase 2 the ticket worker, the
// notifications and Iris, call BuildCaseBrief, so they print the same text.
//
// It decides nothing. Check results come from rcaProbeOutcome, recovery per
// object from rcaFaults/rcaMatchRecoveries, impact from CaseImpactOf, claims
// from ClaimsFromMeta and the ticket line from the policy's own result.

// titleSpeaksOfLead reports whether the title built from the ranking is about the failure the
// brief leads with. A title about the interfaces of a router whose restart leads the case,
// or about one edge of an SD-WAN failure on four, is about something else.
func titleSpeaksOfLead(b casebrief.Brief, hb rcaHypBlob, obs rcaObservedCondition) bool {
	if b.Headline.Form == casebrief.FormCounter || b.Headline.Form == casebrief.FormCause {
		return false
	}
	if len(b.Facts) == 0 || b.Primary == nil {
		return true
	}
	lead := b.Facts[0].Kind
	if casebrief.ContextKind(lead) && lead != restartKind {
		return true // no failure leads: the ranking names what the case holds
	}
	if b.Primary.Basis == "broad" {
		return false
	}
	if obs.Kind == lead || rcaStateFamily(lead) != "" && rcaStateFamily(lead) == rcaStateFamily(obs.Kind) || b.Facts[0].Class != casebrief.ClassFault {
		return true
	}
	for _, h := range hb.Ranking.Hypotheses[:min(1, len(hb.Ranking.Hypotheses))] {
		for _, clause := range h.Satisfied {
			if slices.Contains(strings.Split(clause, "|"), lead) {
				return true
			}
		}
	}
	return false
}

// BuildCaseBrief writes the brief of one case.
func BuildCaseBrief(in ReportInput) casebrief.Brief {
	return buildCaseBrief(in, nil)
}

// caseClosure is what the engine wrote about the end of a case (main._closed_by).
type caseClosure struct {
	Reason string  `json:"reason"`
	QuietS float64 `json:"quiet_s"`
}

// closureOf dates the end of a closed case by its last version, which is the one that closed it.
// A case closed by an engine that did not record a reason keeps none: it is not guessed.
func closureOf(meta map[string]any, state string, by *caseClosure) casebrief.Closure {
	var out casebrief.Closure
	if state != "closed" {
		return out
	}
	if t, ok := parseChTS(asString(meta["created_at"])); ok {
		out.At = t
	}
	if by != nil && by.QuietS >= 0 && by.QuietS < 1e6 {
		out.Reason, out.Quiet = by.Reason, time.Duration(by.QuietS*float64(time.Second))
	}
	return out
}

// briefShared is what BuildReport has already worked out from the same input: the
// split of the evidence, its recovery and the ticket decision. It passes them on,
// so a large case computes them once.
type briefShared struct {
	split    recoverySplit
	recovery caseRecovery
	internal bool
	decision ticketing.Evaluation
}

func buildCaseBrief(in ReportInput, shared *briefShared) casebrief.Brief {
	in.Meta = SettleConfirmation(in.Meta, in.Signals, in.Edges)
	if shared == nil { // a report has done it
		in = in.joinDevices()
	}
	hbAll := decodeHypotheses(in.Meta)
	hb, _ := splitContextStories(hbAll)
	claims := ClaimsFromMeta(in.Meta)
	state := strings.ToLower(asString(in.Meta["state"]))
	if shared == nil {
		shared = shareForBrief(in, state)
	}
	split, rec := shared.split, shared.recovery

	bi := casebrief.Input{
		Open:           state != "closed" && !rec.isMerged,
		Closure:        closureOf(in.Meta, state, hbAll.Closure),
		RecoveryUnread: in.LaterRecoveriesUnread || in.LaterRecoveriesExpired,
		FaultClaim:     claims.Fault.State,
		CauseClaim:     claims.RootCause.State,
		Cause:          claims.RootCause.Subject,
		CauseLine:      claims.CauseLine(),
		ImpactRealUser: CaseImpactOf(in.Meta, in.Signals, in.Now).RealUser,
		Owner:          "NOC",
	}
	bi.Counter = stormCounter(in.Meta)
	if claims.Fault.State == FaultConfirmed {
		bi.ConfirmedBy = claims.Fault.Evidence
	}
	if rec.isMerged {
		survivor := orDefault(in.SurvivingIncidentID, asString(in.Meta["merged_into"]))
		bi.MergedInto = "the surviving case"
		if survivor != "" {
			bi.MergedInto = noclabel.ProblemDisplayID(survivor)
		}
	}
	for _, m := range decodeEvidenceMissing(in.Meta) {
		if w := rcaHumanEvidenceMissing(m, hb); w != "" {
			bi.Missing = appendUnique(bi.Missing, w)
		}
	}

	bi.Shared = sharedCause(hb)
	bi.Services = briefServices(in.Meta)
	bi.Path = briefPath(in.PathFinding)
	bi.Suspect = briefSuspect(in.Meta)
	if p := confirmedPlace(hb, in.Edges, split.anomalous); claims.Fault.State == FaultConfirmed && p.object != "" {
		if p.seam && p.named {
			bi.Located = p.name()
		} else if bi.Suspect == "" {
			bi.Suspect, bi.SuspectHandoff = p.name(), p.seam
		}
	}
	recoveredAt := briefRecoveries(rec)
	bi.Reroute = briefReroute(in.PathFinding, rec.ra)
	validation := len(split.anomalous) > 0
	for _, sig := range split.anomalous {
		validation = validation && IsValidationSignal(sig)
		if o, ok := briefObservation(sig, recoveredAt); ok {
			o.Object.DeviceID = in.DeviceIDs[strings.ToLower(o.Object.Device)]
			bi.Observations = append(bi.Observations, o)
		}
	}
	bi.Validation = validation
	object := func(s map[string]any) string { return asString(s["entity_type"]) + ":" + asString(s["entity_id"]) }
	faulty := map[string]bool{}
	for _, sig := range split.anomalous {
		faulty[object(sig)] = true
	}
	for _, sig := range in.Signals { // passed checks are evidence too, never faults
		if asString(sig["kind"]) != "active_verification_healthy" {
			continue
		}
		// The engine links faults, not passes. A pass belongs to the case when it checked
		// an object the case reports a fault on: without this, the brief said that no
		// check covers a device the platform had just checked.
		if attached, _ := sig["attached"].(bool); !attached && !faulty[object(sig)] {
			continue
		}
		if o, ok := briefObservation(sig, nil); ok && !hasObservation(bi.Observations, o) {
			bi.Observations = append(bi.Observations, o)
		}
	}
	strong := topoCtxAuthoritativeRefs(in.Meta) // "shared:" names a device or only a label; the engine recorded which
	for _, e := range in.Edges {
		pair := [2]string{asString(e["from_node"]), asString(e["to_node"])}
		if ref := asString(e["grounding_ref"]); strings.HasPrefix(ref, "shared:") && !strong[ref] {
			bi.WeaklyLinked = append(bi.WeaklyLinked, pair)
			continue
		}
		bi.Linked = append(bi.Linked, pair)
	}

	bi.Internal = shared.internal
	bi.TicketPolicy, bi.TicketReason = "hold", shared.decision.IfOpenReason
	if shared.decision.IfOpen {
		bi.TicketPolicy = "open"
	}
	bi.TicketState = briefTicketState(in.Ticket)
	return casebrief.Compose(bi)
}

// sharedCause is what the losses of the case have in common, when that leads the ranking.
func sharedCause(hb rcaHypBlob) *casebrief.SharedCause {
	if len(hb.Ranking.Hypotheses) == 0 || len(hb.GroundingContext.SharedCause) == 0 {
		return nil
	}
	h := hb.Ranking.Hypotheses[0]
	if !noclabel.IsSharedCause(h.ID) || len(h.Verdict.FirstSteps) == 0 {
		return nil
	}
	s := &casebrief.SharedCause{Title: h.Title, Losses: h.OperatorPhrase, Certainty: h.ConfidenceLabel, Steps: h.Verdict.FirstSteps}
	for _, c := range hb.GroundingContext.SharedCause {
		s.Nodes = append(s.Nodes, c.Members...)
	}
	s.Named = len(hb.GroundingContext.SharedCause) > 1 || len(hb.GroundingContext.SharedCause[0].Instead) == 0
	return s
}

// stormCounter reads the engine's mark on an object that only counts low-severity records.
func stormCounter(meta map[string]any) *casebrief.Counter {
	var blob struct {
		GroundingContext struct {
			Degradation struct {
				Aggregate *struct {
					Occurrences int `json:"occurrences"`
					Distinct    int `json:"distinct_entities"`
				} `json:"storm_aggregate"`
			} `json:"degradation"`
		} `json:"grounding_context"`
	}
	if json.Unmarshal([]byte(asString(meta["hypotheses"])), &blob) != nil || blob.GroundingContext.Degradation.Aggregate == nil {
		return nil // no mark, or no readable record of one: the case is worded from its evidence
	}
	a := blob.GroundingContext.Degradation.Aggregate
	return &casebrief.Counter{Records: a.Occurrences, Objects: a.Distinct}
}

// shareForBrief works out briefShared for a caller that has no report.
func shareForBrief(in ReportInput, state string) *briefShared {
	split := recoverySplit{}
	for _, sig := range in.Signals {
		split.add(sig)
	}
	validation := len(split.anomalous) > 0
	for _, sig := range split.anomalous {
		validation = validation && IsValidationSignal(sig)
	}
	view := pathViewFacts(in.ID, in.Meta, in.Signals, in.Edges)
	facts := TicketFacts(in.Meta, in.Signals, view)
	facts.Validation = facts.Validation || validation
	return &briefShared{split: split, internal: view.Internal,
		recovery: reconcileCaseRecovery(split, in.LaterRecoveries, LaterRead{Unread: in.LaterRecoveriesUnread, Expired: in.LaterRecoveriesExpired}, state),
		decision: ticketing.Evaluate(facts, in.Policy, nil, in.Now)}
}

// briefServices are the applications the engine placed in the case's scope.
func briefServices(meta map[string]any) []string {
	var affected struct {
		Apps []string `json:"apps"`
	}
	if json.Unmarshal([]byte(asString(meta["affected"])), &affected) != nil {
		return nil // no readable scope names no service
	}
	return affected.Apps
}

func hasObservation(obs []casebrief.Observation, o casebrief.Observation) bool {
	for _, x := range obs {
		if x.ID == o.ID && o.ID != "" {
			return true
		}
	}
	return false
}

func briefTicketState(t map[string]any) string {
	switch asString(t["state"]) {
	case "open", "updated", "pending":
		return "opened"
	case "resolved":
		return "resolved"
	case "failed":
		return "failed"
	}
	return "none"
}

// faultEnd is what is known about the end of one fault.
type faultEnd struct {
	at     time.Time // zero: no recovery
	lapsed time.Time // a recovery followed by a new failure
	awaits bool      // this kind of fault reports its own recovery, and has not
	check  *casebrief.CheckState
}

// briefReroute is the trace that shows the traffic on another way around a component that
// has not recovered. Only a later trace that arrived can show it; silence of a hop cannot.
func briefReroute(f PathFinding, ra RecoveryAssessment) *casebrief.Reroute {
	if len(ra.openComponents) == 0 || f.Path == nil || f.Path.Other == nil || !f.Path.SameService {
		return nil
	}
	o := f.Path.Other
	// The target is the end of both ways, so it is on neither, and needs no name.
	target := func(h MeasuredHop) bool { return h.Replied && h.Address != "" && h.Address == f.Path.Destination }
	on := func(hops []MeasuredHop, device string) bool {
		return slices.ContainsFunc(hops, func(h MeasuredHop) bool { return h.Replied && !target(h) && strings.EqualFold(h.Name, device) })
	}
	if slices.ContainsFunc(o.Hops, func(h MeasuredHop) bool { return !target(h) && (!h.Replied || h.Name == "") }) {
		return nil // a hop without a name can be the device that failed
	}
	for _, c := range ra.openComponents {
		device, _, _ := strings.Cut(c.label, ":")
		if o.Reached && o.ObservedAt.After(c.last) && on(f.Path.Hops, device) && !on(o.Hops, device) {
			r := &casebrief.Reroute{At: o.ObservedAt, Away: noclabel.Entity(device)}
			var others []string
			for _, h := range o.Hops {
				if !target(h) && !on(f.Path.Hops, h.Name) {
					others = append(others, h.Name)
				}
			}
			if len(others) == 1 {
				r.Via = noclabel.Entity(others[0])
			}
			return r
		}
	}
	return nil
}

// briefRecoveries is when each fault's own object was seen to recover, keyed as
// the recovery reconciler keys it.
func briefRecoveries(rec caseRecovery) map[string]faultEnd {
	faults := rcaFaults(rec.dated)
	rcaMatchRecoveries(faults, rec.recoveries)
	out := map[string]faultEnd{}
	for _, f := range faults {
		end := faultEnd{awaits: f.reportsRecovery() && !f.recovered(), check: briefCheck(f, rec.later)}
		if f.recovered() {
			end.at = f.recoveredAt
		} else if !f.recoveredAt.IsZero() && f.recoveredAt.Before(f.last) {
			end.lapsed = f.recoveredAt
		}
		out[f.entity+"\x00"+f.family+"\x00"+f.check+"\x00"+f.session+"\x00"+f.briefKind()] = end
	}
	return out
}

// briefKind is the kind of a fault that has no state family of its own.
func (f *rcaFault) briefKind() string {
	if f.family != "" {
		return ""
	}
	return f.base + "\x00" + f.series
}

func briefRecoveryKey(sig map[string]any) string {
	kind := rcaFaultKind(sig)
	entity, _ := rcaRecoveryEntityKey(sig)
	f := rcaFault{entity: entity, base: kind, family: rcaStateFamily(kind)}
	if f.family == "" && asString(sig["phase"]) == "onset" {
		f.series = rcaEpisodeSeries(sig)
	}
	return f.entity + "\x00" + f.family + "\x00" + rcaCheckKey(sig) + "\x00" + rcaSession(sig) + "\x00" + f.briefKind()
}

// briefDetails are the attributes a sentence may use. Client addresses, user
// identities other than the administrator of a change, and raw text never pass.
var briefDetails = map[string]string{"peer": "peer", "neighbor": "peer", "state": "state", "reason": "reason", "interface": "interface",
	"group": "group", "vlan": "vlan", "vni": "vni", "vrf": "vrf", "prefix": "prefix", "vtep": "vtep", "instance": "instance", "resource": "resource",
	"tunnel_id": "tunnel", "tunnel": "tunnel", "port_a": "port_a", "port_b": "port_b", "wlan": "wlan", "ssid": "wlan", "region": "region",
	"mnemonic": "mnemonic", "label": "label", "zone": "zone", "rule": "rule", "user": "user", "peer_type": "peer_type",
	"all_checks_failed": "together"}

func briefObservation(sig map[string]any, ends map[string]faultEnd) (casebrief.Observation, bool) {
	at, ok := parseChTS(fmt.Sprintf("%v", sig["ts"]))
	if !ok {
		return casebrief.Observation{}, false // an undated finding cannot be placed in a sentence about time
	}
	kind := asString(sig["kind"])
	end := ends[briefRecoveryKey(sig)]
	o := casebrief.Observation{ID: asString(sig["signal_id"]), Kind: kind, Observer: strings.TrimSpace(asString(sig["observer_id"])),
		ObserverType: asString(sig["source"]), Severity: asString(sig["severity"]), At: at, Clock: asString(sig["clock_quality"]), Plane: asString(sig["modality_class"]),
		Class: briefClass(sig, kind), Details: map[string]string{}, RecoveredAt: end.at, LapsedAt: end.lapsed, AwaitsRecovery: end.awaits, Check: end.check}
	var attrs map[string]any
	if json.Unmarshal([]byte(asString(sig["attrs"])), &attrs) == nil {
		for _, from := range slices.Sorted(maps.Keys(briefDetails)) { // one order: two names can fill one detail
			to := briefDetails[from]
			if v, present := attrs[from]; present && o.Details[to] == "" {
				if s := briefText(v); s != "" {
					o.Details[to] = s
				}
			}
		}
	}
	briefReading(attrs, o.Details)
	if kind != "device_config_change" {
		delete(o.Details, "user")
	}
	if strings.HasPrefix(kind, "probe_") {
		if key := rcaCheckKey(sig); key != "" {
			o.CheckID, o.Context = key, checkRunOf(sig).context
		}
		o.Service = briefService(attrStr(sig["attrs"], "probe_kind"), attrStr(sig["attrs"], "target"))
	}
	if rcaStateFamily(rcaFaultKind(sig)) == "controller_bfd_down" {
		o.CheckID = rcaSession(sig) // one device has many: each ends by itself
	}
	if o.Details["peer"] == "" && asString(sig["entity_type"]) == "device" {
		if _, peer := sessionParts(strings.TrimSpace(asString(sig["entity_id"]))); peer != "" {
			o.Details["peer"] = peer
		}
	}
	if casebrief.IsFlap(kind) { // counted by the engine: how many losses, and since when
		if n, ok := attrs["losses"].(float64); ok {
			o.Details["losses"] = strconv.Itoa(int(n))
		}
		o.Details["first_loss"] = asString(attrs["first_loss"])
	}
	o.Label = casebrief.Proper(kind)
	o.Object = briefObject(sig, o.Observer, o.Details["peer"])
	if strings.HasPrefix(kind, "device_resource_") || kind == "device_cpu_context" {
		briefResource(asString(sig["metric_name"]), o.Details)
		if limit, ok := attrs["threshold"].(float64); ok && limit > 0 {
			o.Details["limit"] = strconv.FormatFloat(limit, 'f', -1, 64)
		}
	}
	if t, ok := parseChTS(asString(attrs["dwell_onset"])); ok && t.Before(at) {
		o.Since = t
	}
	o.Node = fmt.Sprintf("%v:%v:%v", sig["entity_type"], sig["entity_id"], kind)
	// ClickHouse stores a missing number as 0, so a zero with no metric name is
	// "not recorded", and a zero baseline is never quoted as a usual value.
	v, b := asFloat(sig["value"]), asFloat(sig["baseline"])
	if v != 0 {
		o.Value = &v
		if b != 0 {
			o.Baseline = &b
		}
	}
	return o, true
}

// briefResource names the resource from the counter that was read: one CPU reading is
// never "CPU or memory".
func briefResource(metric string, details map[string]string) {
	if details["resource"] == "" {
		switch {
		case strings.Contains(metric, "cpu"):
			details["resource"] = "cpu"
		case strings.Contains(metric, "mem"):
			details["resource"] = "memory"
		}
	}
	if strings.HasSuffix(metric, "_percent") || strings.HasSuffix(metric, "_pct") {
		details["unit"] = "%"
	}
}

// maxResultsJudged is the longest history the engine judges (intermittent.MAX_RESULTS).
const maxResultsJudged = 240

// briefReading words the optics value a device stated, with its limit: "-14.2 dBm, alarm
// threshold -11.9 dBm". A device that states no number gives none.
func briefReading(attrs map[string]any, details map[string]string) {
	for _, u := range [][3]string{{"rx_power_dbm", "threshold_dbm", "dBm"}, {"temperature_c", "threshold_c", "°C"}, {"bias_ma", "threshold_ma", "mA"}} {
		word := func(key, lead string) string {
			v, ok := attrs[key].(float64)
			if !ok {
				return ""
			}
			return lead + strconv.FormatFloat(v, 'f', -1, 64) + " " + u[2]
		}
		value, limit := word(u[0], ""), word(u[1], "alarm threshold ")
		if text := strings.Trim(value+", "+limit, ", "); text != "" {
			details["reading"] = text
		}
	}
	// "5 of its last 10": how often a check was slow, when no run of it lasted.
	slow, _ := attrs["slow_results"].(float64)
	if of, _ := attrs["results_judged"].(float64); slow >= 1 && slow <= of && of <= maxResultsJudged {
		details["often"] = fmt.Sprintf("%.0f of its last %.0f", slow, of)
	}
	if lane, ok := attrs["lane"].(string); ok && len(lane) <= 2 {
		if _, err := strconv.Atoi(lane); err == nil {
			details["lane"] = lane
		}
	}
}

// briefService is the service a check tested, "TCP/443". A check that does not
// record its port names no service.
func briefService(probeKind, target string) string {
	proto := probeProtocol(probeKind)
	if proto == "icmp" {
		return "ICMP"
	}
	if port := targetPort(target); proto != "" && port != "" && port != "0" {
		return strings.ToUpper(proto) + "/" + port
	}
	return ""
}

// briefText is one short line of an attribute; anything longer is not a detail.
func briefText(v any) string {
	var s string
	switch x := v.(type) {
	case string:
		s = strings.TrimSpace(x)
	case float64:
		s = trimFloat(metricval.Sanitize(x))
	case bool:
		s = fmt.Sprint(x)
	}
	if len(s) > 64 || strings.ContainsAny(s, "\n\r<>") {
		return ""
	}
	return s
}

func briefClass(sig map[string]any, kind string) casebrief.Class {
	lane := asString(sig["modality_class"])
	switch {
	case kind == "active_verification_healthy":
		return casebrief.ClassPassed
	case lane == "active_probe" || strings.HasPrefix(kind, "synthetic_") || strings.HasPrefix(kind, "probe_"):
		if kind == "synthetic_cert_expired" {
			return casebrief.ClassFailed // the check read a certificate a client refuses
		}
		if strings.Contains(kind, "_cert_") {
			return casebrief.ClassFault // it still works today
		}
		if rcaProbeOutcome(kind, asString(sig["metric_name"]), asFloat(sig["value"])) == rcaProbeFailed {
			return casebrief.ClassFailed
		}
		return casebrief.ClassDegraded
	case rcaIsChangeKind(kind) || kind == "login_activity":
		return casebrief.ClassChange
	case kind == "app_error_rate_high" || kind == "lb_5xx":
		return casebrief.ClassUser
	case lane == "passive_flow":
		return casebrief.ClassTraffic
	}
	return casebrief.ClassFault
}

// sessionParts splits "<device>:<peer address>", the id of a routing session. An id that is
// itself an address is a device named by its address, and is not split.
func sessionParts(id string) (device, peer string) {
	if net.ParseIP(id) != nil {
		return id, ""
	}
	dev, rest, ok := strings.Cut(id, ":")
	if !ok || dev == "" || net.ParseIP(rest) == nil {
		return id, ""
	}
	return dev, rest
}

// briefObject names the object from its type, never by guessing at colons: a
// MAC or IPv6 address keeps its text.
func briefObject(sig map[string]any, observer, neighbor string) casebrief.Object {
	typ, id := asString(sig["entity_type"]), strings.TrimSpace(asString(sig["entity_id"]))
	if strings.HasPrefix(id, "/") || strings.HasPrefix(id, "arn:") { // a provider's resource path: its last part is the name
		id = id[strings.LastIndexAny(id, "/:")+1:]
	}
	o := casebrief.Object{Type: typ, Name: id}
	switch typ {
	case "device":
		// A session is stored as "<device>:<neighbor>"; the neighbor is a detail
		// of its own, so the object is the device.
		if dev, ok := strings.CutSuffix(id, ":"+neighbor); ok && neighbor != "" && dev != "" {
			o.Name = dev
		}
		o.Device = o.Name
	case "path", "app", "service", "prefix":
	default:
		// "<device>:<object>" where the device is the one that reported it, or
		// an interface, whose id is always built that way.
		if dev, rest, ok := strings.Cut(id, ":"); ok && rest != "" && (dev == observer || typ == "interface") {
			o.Device, o.Name = dev, rest
		}
	}
	if o.Name == "" {
		o.Name = "an unnamed object"
	}
	return o
}

// briefFirst puts the brief's next check at the head of the plan, so the action
// list, the first view and the ticket name the same first step. A brief without
// a concrete check leaves the plan as it was.
func briefFirst(next casebrief.Next, plan []rcaAction) []rcaAction {
	if next.Check == "" || len(plan) == 0 {
		return plan
	}
	expected := make([]string, 0, len(next.Outcomes))
	for _, o := range next.Outcomes {
		expected = append(expected, o.If+": "+o.Then+".")
	}
	out := append([]rcaAction{{
		Action: next.Check, Owner: next.Owner, Purpose: "discrimination",
		OperationalPriority: plan[0].OperationalPriority, ExpectedResult: strings.Join(expected, " "),
	}}, plan...)
	if strings.Contains(next.Check, "second location") { // the brief already asks for it
		out = slices.DeleteFunc(out, func(a rcaAction) bool {
			return strings.HasPrefix(a.Action, "Run the same check from a second location")
		})
	}
	for i := range out {
		out[i].Priority = i + 1
	}
	return out
}

// briefSuspect names the device the engine's path attribution points at. With equal-cost paths the
// exact device is not known, so none is named.
func briefSuspect(meta map[string]any) string {
	pa := DecodePathAttribution(meta)
	if pa == nil || pa.Attributed.Device.Ambiguous {
		return ""
	}
	return orDefault(pa.Attributed.Device.Label, pa.Attributed.Device.Address)
}
