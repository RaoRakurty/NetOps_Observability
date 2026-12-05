// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"regexp"
	"strings"
)

// canonical_alarm_kinds.go — how Catalyst Center, Meraki, NDFC, Prime and Versa
// alarms get a canonical kind (vManage has its own rule-keyed tables,
// vmanage_kinds.go).
//
// KEYED, NEVER GUESSED (significance PR 1, owner 2026-12-05; design point
// "typed registry, no text heuristics"). A connector gives an alarm a specific
// kind only from its own keyed table: the vendor's STABLE type identifier
// (Meraki alertTypeId, NDFC / Prime eventType, Versa type), matched exactly. An
// identifier the table does not list is `controller_alarm`, the generic
// unclassified alarm — whatever words its text contains.
//
// Until 2026-12-05 (source-equivalence E2b) each connector guessed from
// substrings of its free text ("bgp" → a BGP adjacency fault, "port" / "link" /
// "wan" → a link fault, "down" + "device" → an unreachable device, "config" → a
// policy change), and vManage's own text fallback did the same. On the lab that
// guess turned 517 TLOC address changes into control-connection loss and every
// IPsec rekey into a tunnel fault (coverage audit D1). These connectors have no
// recorded payload, so their guesses were never checked against one.
//
// FIDELITY: doc_claimed. Each keyed row below is an identifier the connector's
// documented fixture carries (nms/fixtures/<vendor>/); a row is added when a
// recorded payload, or the vendor's published identifier list, shows it.
// Modality is unchanged (management_plane).

// alarmKind is one keyed row: the canonical kind and the ControllerState kind it
// also feeds ("" = none).
type alarmKind struct {
	Kind      string
	StateKind string
}

// keyedAlarmKind looks a vendor's type identifier up in a connector's keyed
// table: exact match, case-insensitive, surrounding space trimmed. ok=false: the
// caller emits controller_alarm.
func keyedAlarmKind(table map[string]alarmKind, typeID string) (alarmKind, bool) {
	k, ok := table[strings.ToLower(strings.TrimSpace(typeID))]
	return k, ok
}

// recoveryWords mark an alarm that reports a return to a good state. Whole
// words only: "uplink" is not "up". Reading a recovery from text is allowed
// where reading a fault is not: it only ever moves an already KEYED fault kind
// to its `_clear` (recoverableKinds), so a wrong reading can hide one report of
// a fault the table named, never invent one.
var recoveryWords = regexp.MustCompile(`\b(up|restored|recovered|cleared|resolved|established|back online|came online|online again|reconnected)\b`)

// recoverableKinds are the kinds whose recovery is a `<kind>_clear`.
var recoverableKinds = map[string]bool{
	"link_state_change": true, "bgp_adjacency_change": true, "ospf_adjacency_change": true,
	"isis_adjacency_change": true, "routing_adjacency_change": true, "controller_device_unreachable": true,
	"controller_tunnel_state": true,
}

// alarmTextIsRecovery reports whether an alarm's text says the state came back.
func alarmTextIsRecovery(text string) bool {
	t := strings.ToLower(text)
	if strings.Contains(t, "down") || strings.Contains(t, "lost") || strings.Contains(t, "fail") {
		return false // "went down after coming up" is a fault
	}
	return recoveryWords.MatchString(t)
}

// applyRecovery turns a fault event into the engine's clear convention when its
// text reports a recovery: `<kind>_clear` at info, supporting, with its own
// dedupe identity — the same shape vManage recoveries take.
func applyRecovery(e *ControllerEvent, text string) {
	if strings.HasSuffix(e.NormalizedEventType, "_clear") || !recoverableKinds[e.NormalizedEventType] || !alarmTextIsRecovery(text) {
		return
	}
	e.NormalizedEventType += "_clear"
	e.Severity = "info"
	e.EvidenceRole = RoleSupporting
	if e.CorrelationHints == nil {
		e.CorrelationHints = map[string]string{}
	}
	e.CorrelationHints["transition"] = "recovery"
	if e.EventID != "" {
		e.EventID += ":clear"
	}
}
