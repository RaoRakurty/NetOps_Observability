// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"fmt"
	"maps"
	"time"
)

// sdwan_state_events.go — SD-WAN state TRANSITIONS become correlation events.
//
// Until 2026-10-18 only wireless transitions did (WirelessStateChangeEvents):
// a BFD session or control connection seen flipping by polling only updated the
// state table, so the correlation engine never heard of it. Each transition
// becomes one event on the controller_events lane, typed with the names the
// consumer already binds (src/correlation/controller_events.py).

var sdwanStateEventType = map[string]string{
	"bfd":            "controller_bfd_down",
	stateKindWANLink: kindWANLinkState,
	"control_conn":   "controller_control_connection_loss",
	"omp":            "controller_control_connection_loss",
	"reachability":   "controller_device_unreachable",
	// "bgp" emits NO transition event: every BGP change already arrives as its
	// own vendor event (bgp-peer-state-change / BGP_Router_*), now typed
	// bgp_adjacency_change with the peer (vmanage_kinds.go). A second, derived
	// event per poll would be the same change twice.
	"device_health":   "controller_alarm",
	"hardware_health": "controller_alarm",
}

// stateKindWANLink is a link between two sites that the controller names at both ends: the TunnelID is
// `end/network|end/network@link`, DeviceID and PeerID are the two ends.
const (
	stateKindWANLink = "wan_link"
	kindWANLinkState = "controller_tunnel_state"
)

// In ControllerState.Data of such a link: the same answer shows another link of that end that is up.
const (
	dataNearWorks = "near_works"
	dataFarWorks  = "far_works"
)

// hintEndWorks tells the engine that the end of a lost link is alive. The controller speaks for both
// ends, so an event from it does not show that by itself, as a message of the device does.
const hintEndWorks = "end_works"

// sdwanBad is the state a transition INTO is a fault.
func sdwanBad(to string) bool {
	switch to {
	case "down", "unreachable", "red", "error":
		return true
	}
	return false
}

// SDWANStateChangeEvents turns SD-WAN state transitions into events.
// Non-SD-WAN kinds are ignored (wireless has its own synthesizer).
//
// A transition into a fault emits the fault kind. A RECOVERY (back to a good
// state) emits the same kind with a "_clear" suffix, the engine's existing
// clear convention (engine.py build_nodes skips *_clear; layers.py strips it).
// Until 2026-10-25 a recovery was emitted under the FAULT kind at info
// severity: it joined the fault's node, stretched its activity window and kept
// the object "seen", so a tunnel that came back looked like one still failing.
//
// Vendor and product come from the connector spec; PATH kinds carry the
// canonical TunnelID both ends share, so the two halves of one session meet.
func SDWANStateChangeEvents(spec ConnectorSpec, tenant, integrationID string, changes []StateChange) []ControllerEvent {
	var out []ControllerEvent
	for _, ch := range changes {
		typ, ok := sdwanStateEventType[ch.Record.StateKind]
		if !ok || ch.From == ch.To {
			continue
		}
		severity, role, transition := "info", RoleSupporting, "recovery"
		switch {
		case (ch.Record.StateKind == "bfd" || ch.Record.StateKind == stateKindWANLink) && (ch.To == bfdStateAdminDown || ch.From == bfdStateAdminDown && ch.To == "down"):
			// RFC 5880 AdminDown: an operator took the session down, or released
			// it (AdminDown → Down is the first step back up, §6.8.16). Activity
			// at info, never controller_bfd_down (significance PR 1).
			typ, transition = kindBFDAdminDown, "admin"
		case ch.Record.StateKind == stateKindWANLink && ch.Record.TunnelID == "":
			// Its names cannot be told: evidence, but no lost link that could be counted.
			typ = "controller_alarm"
			if sdwanBad(ch.To) {
				severity, transition = "high", "fault"
			}
		case sdwanBad(ch.To):
			severity, role, transition = "high", RoleDiscriminating, "fault" // canonical (model.go); "major" read as WARN and never opened
		case ch.To == "yellow" || ch.To == "warning":
			severity, role, transition = "warn", RoleDiscriminating, "degraded"
		}
		if transition == "recovery" {
			typ += "_clear"
		}
		hints := map[string]string{
			"state_kind": ch.Record.StateKind, "entity": ch.Record.EntityKey,
			"from": ch.From, "to": ch.To, "transition": transition,
		}
		if transition == "admin" {
			hints["significance"] = "activity"
		}
		if ch.Record.TunnelID != "" {
			hints["tunnel_scheme"] = "tloc_pair"
			if ch.Record.StateKind == stateKindWANLink {
				hints["tunnel_scheme"] = stateKindWANLink
			}
		}
		if ch.Record.StateKind == "control_conn" {
			// The transport the edge used: its own colour, which is the far one in a
			// row the controller reported (ch.Session, below).
			transport := ch.Record.LocalColor
			if ch.Session != nil {
				transport = ch.Record.RemoteColor
			}
			if transport != "" {
				hints["transport"] = transport
			}
		}
		ev := ControllerEvent{
			TenantID: tenant, IntegrationID: integrationID, SourceSystem: spec.SourceSystem,
			Vendor: spec.Maker, Product: spec.Product,
			// Deterministic id: one event per (entity, transition, time) even if
			// the cycle re-runs.
			EventID:             fmt.Sprintf("%s|%s|%s->%s|%d", ch.Record.EntityKey, ch.Record.StateKind, ch.From, ch.To, ch.Record.LastSeen.UnixMilli()),
			EventTime:           ch.Record.LastSeen,
			IngestTime:          time.Now().UTC(),
			EventType:           ch.Record.StateKind + "_transition",
			NormalizedEventType: typ,
			Severity:            severity,
			Category:            "sdwan_state",
			DeviceID:            ch.Record.DeviceID,
			SiteID:              ch.Record.SiteID,
			TunnelID:            ch.Record.TunnelID,
			PeerID:              ch.Record.PeerID,
			Message:             fmt.Sprintf("%s %s → %s (flap count %d)", ch.Record.StateKind, ch.From, ch.To, ch.Record.FlapCount),
			EvidenceRole:        role,
			CorrelationHints:    hints,
		}
		if f := ch.Session; f != nil && isControlSessionKind(ch.Record.StateKind) {
			// Tracker 397: the controller's own row reported this session and
			// named the edge as its peer — emit it edge-centred ("edge lost
			// controller"). The site on the record is the controller's, not the
			// edge's, so it is dropped; the native keys are kept so the engine
			// spells the controller by the same system-ip on every lane.
			ev.DeviceID, ev.PeerID, ev.SiteID = f.EdgeID, f.ControllerID, ""
			hints["reported_by"] = f.ControllerNative
			hints["session_direction"] = "edge_lost_controller"
			if f.ControllerNative != "" && f.ControllerNative != f.ControllerID {
				hints["controller_peer_id"] = f.ControllerNative
			}
			if f.EdgeNative != "" && f.EdgeNative != f.EdgeID {
				hints["controller_device_id"] = f.EdgeNative
			}
		}
		if ch.Record.StateKind == stateKindWANLink && ch.Record.PeerID != "" {
			// One state for the two ends. Each end lost the link, as the device there would say.
			hints = maps.Clone(hints)
			far := ev
			far.DeviceID, far.PeerID, far.EventID = ev.PeerID, ev.DeviceID, ev.EventID+"|far"
			if ch.FarWorks {
				hints[hintEndWorks] = "true"
			}
			far.CorrelationHints = hints
			far.DedupeKey = DedupeKey(far)
			out = append(out, far)
			if ch.NearWorks {
				ev.CorrelationHints[hintEndWorks] = "true"
			}
		}
		ev.DedupeKey = DedupeKey(ev)
		out = append(out, ev)
	}
	return out
}
