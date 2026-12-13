// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package igpmon

// verdict.go — is this adjacency healthy, forming, or down? The SAME rule the
// correlation engine applies (src/correlation/proactive.py, significance PR 5b /
// 5b.1, owner spec 2026-12-08), mirrored here so the page and the engine never
// disagree about one neighbour:
//
//   - OSPF: Full(8) is up. 2-Way(4) is healthy UNLESS the collector says Full is
//     required for this neighbour (device_ospf_nbr_adjacency_required = 1:
//     a p2p / p2mp link, this router or the neighbour is DR/BDR, or no DR is
//     elected). Between two DROthers on a broadcast segment the state stops at
//     2-Way forever and that is correct (RFC 2328 §10.4). "Not required" (2) and
//     an absent role (an older collector, a vendor with no OSPF-MIB) both keep
//     2-Way healthy (owner O1). Every other state ignores the role.
//   - IS-IS: Up(3) is up; Init, Down and Failed are not.
//   - A bad state is only a fault once it has held for the engine's dwell
//     (300 s) and, for OSPF, once the device has been up for the restart grace
//     (600 s): before that the engine is still waiting, and so is this page
//     ("forming"). An unknown dwell or uptime does not hold the verdict back —
//     the engine holds only on a restart it actually saw.
//   - A neighbour that vanished from the device's live table while the device
//     still reports is DOWN ("gone"): a router drops a dead neighbour from
//     ospfNbrTable / the IS-IS adjacency list, and an absent row is not a
//     healthy one.

// Health is one adjacency's verdict.
type Health string

const (
	// HealthUp — Full (OSPF) / Up (IS-IS).
	HealthUp Health = "up"
	// HealthTwoWay — OSPF 2-Way where Full is not required: the DROther steady
	// state. Healthy, never red.
	HealthTwoWay Health = "two_way"
	// HealthForming — below Full/Up, but for less than the dwell or on a device
	// still inside its restart grace: the engine has not called it a fault yet.
	HealthForming Health = "forming"
	// HealthDown — below Full/Up where it must be, past the dwell and the grace.
	HealthDown Health = "down"
	// HealthGone — the neighbour dropped out of the device's live table while
	// the device itself still reports.
	HealthGone Health = "gone"
)

// The engine's timers (proactive.DEFAULT_DWELL_S / DEFAULT_RESTART_GRACE_S).
// They are the shipped defaults; an operator who tunes the engine's env tunes
// the engine, and the page's "forming" window stays the documented default.
const (
	engineDwellSeconds        = 300
	engineRestartGraceSeconds = 600
)

// OSPF-MIB / ISIS-MIB numerics the verdict reads.
const (
	ospfStateTwoWay = 4
	ospfStateFull   = 8
	isisStateUp     = 3

	// device_ospf_nbr_adjacency_required values (collectors/ospf_adjacency.go).
	roleRequired    = 1
	roleNotRequired = 2
)

// healthy reports whether a verdict counts as "up" in a tally.
func (h Health) healthy() bool { return h == HealthUp || h == HealthTwoWay }

// bad reports whether a verdict counts as "down" in a tally.
func (h Health) bad() bool { return h == HealthDown || h == HealthGone }

// stateOK is the engine's `bad()` inverted for one sample: the state alone,
// before the dwell and the grace are considered.
func stateOK(proto Proto, value int, role int) (ok bool, twoWay bool) {
	if proto == ProtoOSPF {
		if value == ospfStateFull {
			return true, false
		}
		if value == ospfStateTwoWay && role != roleRequired {
			return true, true
		}
		return false, false
	}
	return value == isisStateUp, false
}

// classify decides one live adjacency's verdict.
//
// belowFor is how long the state has been below Full/Up (seconds, < 0 =
// unknown); uptime is how long the device has been up (seconds, < 0 =
// unknown). The restart grace applies to OSPF only, exactly as in the engine
// (`restart_grace_s` is set on the OSPF polled check alone).
func classify(proto Proto, value int, role int, belowFor, uptime int64) Health {
	if ok, twoWay := stateOK(proto, value, role); ok {
		if twoWay {
			return HealthTwoWay
		}
		return HealthUp
	}
	if belowFor >= 0 && belowFor < engineDwellSeconds {
		return HealthForming
	}
	if proto == ProtoOSPF && uptime >= 0 && uptime < engineRestartGraceSeconds {
		return HealthForming
	}
	return HealthDown
}

// fullRequired renders the collector's role as the API's tri-state: true
// (required), false (not required), nil (undecided — the collector emits
// nothing it cannot decide).
func fullRequired(role int) *bool {
	switch role {
	case roleRequired:
		t := true
		return &t
	case roleNotRequired:
		f := false
		return &f
	default:
		return nil
	}
}
