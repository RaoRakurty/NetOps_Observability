// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// ospf_adjacency.go — whether each OSPF neighbour is one this router must be
// FULL with (significance PR 5b.1, owner decisions O1/O2 2026-12-08).
//
// RFC 2328 §10.4: an adjacency is formed only when the network is
// point-to-point, point-to-multipoint or a virtual link, when this router is
// the DR or the BDR, or when the neighbour is the DR or the BDR. Between two
// DROthers on a broadcast / NBMA segment the neighbour state stops at 2-Way
// FOREVER, and that is correct. The correlation engine's OSPF A4 check used to
// read every 2-Way as healthy (it cannot tell the two cases apart from the
// neighbour state alone); with this series it reads 2-Way as a fault exactly
// where Full is required.
//
// The series: `device_ospf_nbr_adjacency_required{device,vendor,neighbor}`
// 1 = required, 2 = not required. NOTHING is emitted for a neighbour whose role
// cannot be decided (a join that fails or is ambiguous, an interface that is
// down / loopback / waiting, a column the agent does not answer): the engine
// reads an absent role as "unknown", which keeps 2-Way healthy (owner O1).
//
// Read-only and standard: OSPF-MIB (RFC 4750) ospfIfTable columns ospfIfType
// (.4), ospfIfState (.12, already walked by the generic profile and captured
// here), ospfIfDesignatedRouter (.13) and ospfIfBackupDesignatedRouter (.14),
// plus RFC 1213 ipAdEntNetMask to find a numbered neighbour's interface. The
// extra columns are walked ONLY on a device whose ospfNbrTable listed a
// neighbour, so a router without OSPF pays nothing. Virtual links live in
// ospfVirtIfTable / ospfVirtNbrTable, which are not polled.
//
// The bus event's neighbour index is the RAW ospfNbrTable row index
// (`<ospfNbrIpAddr>.<ospfNbrAddressLessIndex>`), byte-identical to the one the
// device_ospf_nbr_state event of the same poll carries, so the engine keys the
// role and the state watch on the same (device, neighbour) entity. The
// VictoriaMetrics line uses the same `neighbor` label the state line uses
// (ospfNeighborAddr: the bare address).

var (
	ospfIfTypeOID     = []int{1, 3, 6, 1, 2, 1, 14, 7, 1, 4}  // ospfIfType
	ospfIfStateOID    = []int{1, 3, 6, 1, 2, 1, 14, 7, 1, 12} // ospfIfState
	ospfIfDROID       = []int{1, 3, 6, 1, 2, 1, 14, 7, 1, 13} // ospfIfDesignatedRouter
	ospfIfBDROID      = []int{1, 3, 6, 1, 2, 1, 14, 7, 1, 14} // ospfIfBackupDesignatedRouter
	ipAdEntNetMaskOID = []int{1, 3, 6, 1, 2, 1, 4, 20, 1, 3}  // ipAdEntNetMask
)

const (
	// The values of device_ospf_nbr_adjacency_required. 0 is "undecided" and is
	// never emitted.
	ospfAdjUnknown     = 0
	ospfAdjRequired    = 1
	ospfAdjNotRequired = 2

	// OSPF-MIB ospfIfType.
	ospfIfTypeBroadcast = 1
	ospfIfTypeNBMA      = 2
	ospfIfTypeP2P       = 3
	ospfIfTypeP2MP      = 5

	// OSPF-MIB ospfIfState.
	ospfIfStateDown    = 1
	ospfIfStateLoop    = 2
	ospfIfStateWaiting = 3
	ospfIfStateP2P     = 4
	ospfIfStateDR      = 5
	ospfIfStateBDR     = 6
	ospfIfStateDROther = 7

	// Bounds (§9): a device lists its neighbours and interfaces off the wire.
	// The classifier is O(neighbours × interfaces); both are capped.
	maxOSPFNeighborsPerDevice  = 2048
	maxOSPFInterfacesPerDevice = 2048
)

// ospfAddr is one OSPF-MIB row index: an IPv4 address plus the address-less
// interface index (0 on a numbered interface / neighbour).
type ospfAddr struct {
	ip       [4]byte
	addrless int
}

// parseOSPFIndex parses `a.b.c.d.n`, the index shape of both ospfIfTable
// (ospfIfIpAddress.ospfAddressLessIf) and ospfNbrTable
// (ospfNbrIpAddr.ospfNbrAddressLessIndex). ok=false for anything else: a
// malformed index is never guessed at.
func parseOSPFIndex(idx string) (ospfAddr, bool) {
	parts := strings.Split(idx, ".")
	if len(parts) != 5 {
		return ospfAddr{}, false
	}
	var a ospfAddr
	for i := 0; i < 4; i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 || n > 255 {
			return ospfAddr{}, false
		}
		a.ip[i] = byte(n)
	}
	n, err := strconv.Atoi(parts[4])
	if err != nil || n < 0 || n > 0x7fffffff {
		return ospfAddr{}, false
	}
	a.addrless = n
	return a, true
}

// parseDottedIPv4 parses a bare `a.b.c.d` (the ipAddrTable row index).
func parseDottedIPv4(s string) ([4]byte, bool) {
	var ip [4]byte
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return ip, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return [4]byte{}, false
		}
		ip[i] = byte(n)
	}
	return ip, true
}

// ipv4Of reads an IpAddress varbind (tag 0x40, exactly four octets).
func ipv4Of(v berVal) ([4]byte, bool) {
	var ip [4]byte
	if v.tag != 0x40 || len(v.raw) != 4 {
		return ip, false
	}
	copy(ip[:], v.raw)
	return ip, true
}

func isZeroIPv4(ip [4]byte) bool { return ip == [4]byte{} }

// ospfIfRow is one ospfIfTable row as the classifier needs it. Every column is
// optional: an agent that does not answer one leaves its has* flag false.
type ospfIfRow struct {
	addr              ospfAddr
	ifType, state     int
	hasType, hasState bool
	dr, bdr           [4]byte
	hasDR, hasBDR     bool
	mask              [4]byte
	hasMask           bool
}

// classifyOnIface decides whether a neighbour at address n on interface I needs
// a FULL adjacency (RFC 2328 §10.4). Owner O2: a DROther whose segment has no
// DR elected (ospfIfDesignatedRouter 0.0.0.0) reads as REQUIRED, so a 2-Way
// there is a fault.
func classifyOnIface(n [4]byte, I ospfIfRow) int {
	if I.hasState && (I.state == ospfIfStateDown || I.state == ospfIfStateLoop || I.state == ospfIfStateWaiting) {
		return ospfAdjUnknown // no neighbour forms here; a stale row says nothing
	}
	if I.hasType && (I.ifType == ospfIfTypeP2P || I.ifType == ospfIfTypeP2MP) {
		return ospfAdjRequired
	}
	if I.hasState && (I.state == ospfIfStateP2P || I.state == ospfIfStateDR || I.state == ospfIfStateBDR) {
		return ospfAdjRequired
	}
	if I.hasDR && !isZeroIPv4(I.dr) && I.dr == n {
		return ospfAdjRequired
	}
	if I.hasBDR && !isZeroIPv4(I.bdr) && I.bdr == n {
		return ospfAdjRequired
	}
	if !I.hasDR || !I.hasBDR {
		return ospfAdjUnknown // n may be the DR or BDR; without both columns we cannot say
	}
	if isZeroIPv4(I.dr) {
		if I.hasState && I.state == ospfIfStateDROther {
			return ospfAdjRequired // O2: no DR elected
		}
		return ospfAdjUnknown
	}
	// A DR is elected and n is neither the DR nor the BDR.
	if I.hasState && I.state == ospfIfStateDROther {
		return ospfAdjNotRequired
	}
	// No state column: decidable only when this router is visibly neither DR
	// nor BDR on a multi-access segment (a numbered interface whose own address
	// is neither).
	if !I.hasState && !isZeroIPv4(I.addr.ip) && I.addr.ip != I.dr && I.addr.ip != I.bdr &&
		(!I.hasType || I.ifType == ospfIfTypeBroadcast || I.ifType == ospfIfTypeNBMA) {
		return ospfAdjNotRequired
	}
	return ospfAdjUnknown
}

func maskContains(ifIP, mask, n [4]byte) bool {
	for i := 0; i < 4; i++ {
		if ifIP[i]&mask[i] != n[i]&mask[i] {
			return false
		}
	}
	return true
}

// classifyOSPFNeighbor joins one neighbour onto its interface and classifies
// it. masksOK says the ipAdEntNetMask walk answered; without it the join falls
// back to "every live OSPF interface agrees".
//
// Join order (the plan's, verified here):
//  1. n is the non-zero DR or BDR of ANY local OSPF interface → required;
//  2. an address-less neighbour (index n.addrless ≠ 0) → the one ospfIfTable
//     row with address 0.0.0.0 and the same ospfAddressLessIf;
//  3. a numbered neighbour → the single interface whose subnet
//     (ospfIfIpAddress + ipAdEntNetMask) contains it; none or several → unknown;
//  4. no mask table → every OSPF interface that is not down / loopback must
//     give the same decided class, else unknown.
func classifyOSPFNeighbor(n ospfAddr, ifs []ospfIfRow, masksOK bool) int {
	for _, I := range ifs {
		if (I.hasDR && !isZeroIPv4(I.dr) && I.dr == n.ip) || (I.hasBDR && !isZeroIPv4(I.bdr) && I.bdr == n.ip) {
			return ospfAdjRequired
		}
	}
	if n.addrless != 0 {
		var match []ospfIfRow
		for _, I := range ifs {
			if isZeroIPv4(I.addr.ip) && I.addr.addrless == n.addrless {
				match = append(match, I)
			}
		}
		if len(match) != 1 {
			return ospfAdjUnknown
		}
		return classifyOnIface(n.ip, match[0])
	}
	if isZeroIPv4(n.ip) {
		return ospfAdjUnknown
	}
	if masksOK {
		var match []ospfIfRow
		for _, I := range ifs {
			if !I.hasMask || isZeroIPv4(I.addr.ip) || I.addr.ip == n.ip {
				continue
			}
			if maskContains(I.addr.ip, I.mask, n.ip) {
				match = append(match, I)
			}
		}
		if len(match) != 1 {
			return ospfAdjUnknown
		}
		return classifyOnIface(n.ip, match[0])
	}
	class := ospfAdjUnknown
	seen := false
	for _, I := range ifs {
		if I.hasState && (I.state == ospfIfStateDown || I.state == ospfIfStateLoop) {
			continue
		}
		c := classifyOnIface(n.ip, I)
		if c == ospfAdjUnknown || (seen && c != class) {
			return ospfAdjUnknown
		}
		class, seen = c, true
	}
	return class
}

// ospfAdjacencyReading collects, during the profile loop, the two OSPF-MIB
// columns the generic profile already walks (ospfNbrState → the neighbour
// indexes, ospfIfState → the interface states), so the classification costs
// no second walk of either.
type ospfAdjacencyReading struct {
	nbrs        []string // raw ospfNbrTable indexes, as polled
	ifState     map[string]berVal
	ifStateRead bool
}

// noteNeighbors records the neighbour indexes of one ospfNbrTable walk. A
// second walk (an operator overlay that polls the column under another
// profile) adds only indexes not seen yet, so no neighbour is classified twice.
func (r *ospfAdjacencyReading) noteNeighbors(rows map[string]berVal) {
	seen := make(map[string]bool, len(r.nbrs))
	for _, idx := range r.nbrs {
		seen[idx] = true
	}
	for idx := range rows {
		if len(r.nbrs) >= maxOSPFNeighborsPerDevice {
			break
		}
		if !seen[idx] {
			seen[idx] = true
			r.nbrs = append(r.nbrs, idx)
		}
	}
}

func (r *ospfAdjacencyReading) noteIfState(rows map[string]berVal) {
	r.ifState, r.ifStateRead = rows, true
}

// roles finishes the reading: walk the remaining columns (ONLY when a
// neighbour was listed — no OSPF, no extra walk) and classify each neighbour.
// The result maps the RAW neighbour index to 1 (required) or 2 (not
// required); an undecided neighbour is absent (owner O1: unknown is never
// emitted). A failed column walk leaves that column missing, never guessed.
func (r *ospfAdjacencyReading) roles(walk func(col []int) (map[string]berVal, error)) map[string]int {
	if len(r.nbrs) == 0 {
		return nil
	}
	cols := func(oid []int) map[string]berVal {
		rows, err := walk(oid)
		if err != nil {
			return nil
		}
		return rows
	}
	state := r.ifState
	if !r.ifStateRead {
		state = cols(ospfIfStateOID)
	}
	types, drs, bdrs := cols(ospfIfTypeOID), cols(ospfIfDROID), cols(ospfIfBDROID)
	masks := map[[4]byte][4]byte{}
	for idx, v := range cols(ipAdEntNetMaskOID) {
		ip, ok1 := parseDottedIPv4(idx)
		m, ok2 := ipv4Of(v)
		if ok1 && ok2 {
			masks[ip] = m
		}
	}
	// Every ospfIfTable index any column named, in a stable order.
	idxs := map[string]bool{}
	for _, m := range []map[string]berVal{state, types, drs, bdrs} {
		for idx := range m {
			idxs[idx] = true
		}
	}
	sorted := make([]string, 0, len(idxs))
	for idx := range idxs {
		sorted = append(sorted, idx)
	}
	sort.Strings(sorted)
	ifs := make([]ospfIfRow, 0, len(sorted))
	for _, idx := range sorted {
		if len(ifs) >= maxOSPFInterfacesPerDevice {
			break
		}
		a, ok := parseOSPFIndex(idx)
		if !ok {
			continue
		}
		row := ospfIfRow{addr: a}
		if v, ok := types[idx]; ok && isIntTag(v) {
			row.ifType, row.hasType = int(decodeInt(v.raw)), true
		}
		if v, ok := state[idx]; ok && isIntTag(v) {
			row.state, row.hasState = int(decodeInt(v.raw)), true
		}
		if v, ok := drs[idx]; ok {
			row.dr, row.hasDR = ipv4Of(v)
		}
		if v, ok := bdrs[idx]; ok {
			row.bdr, row.hasBDR = ipv4Of(v)
		}
		if m, ok := masks[a.ip]; ok && !isZeroIPv4(a.ip) {
			row.mask, row.hasMask = m, true
		}
		ifs = append(ifs, row)
	}
	out := map[string]int{}
	for _, idx := range r.nbrs {
		n, ok := parseOSPFIndex(idx)
		if !ok {
			continue // malformed index → unknown
		}
		if c := classifyOSPFNeighbor(n, ifs, len(masks) > 0); c != ospfAdjUnknown {
			out[idx] = c
		}
	}
	return out
}

// ospfAdjacencyMetric is the series name, on the bus allowlist (family igp).
const ospfAdjacencyMetric = "device_ospf_nbr_adjacency_required"

// ospfAdjacencySamples renders the roles as VictoriaMetrics lines (labelled
// `neighbor` exactly like device_ospf_nbr_state's line) and bus events (whose
// neighbour index is the RAW ospfNbrTable index, exactly like the state's
// event). Sorted, so a poll's output is deterministic.
func ospfAdjacencySamples(device, vendor string, roles map[string]int, now int64) ([]string, []MetricEvent) {
	if len(roles) == 0 {
		return nil, nil
	}
	idxs := make([]string, 0, len(roles))
	for idx := range roles {
		idxs = append(idxs, idx)
	}
	sort.Strings(idxs)
	lines := make([]string, 0, len(idxs))
	events := make([]MetricEvent, 0, len(idxs))
	for _, idx := range idxs {
		v := int64(roles[idx])
		lines = append(lines, fmt.Sprintf("%s{device=%q,vendor=%q,neighbor=%q} %d %d",
			ospfAdjacencyMetric, device, vendor, ospfNeighborAddr(idx), v, now))
		if ev, ok := buildMetricEvent(ospfAdjacencyMetric, device, vendor, idx, "", "", v, now); ok {
			events = append(events, ev)
		}
	}
	return lines, events
}

// spliceMetricEvents inserts add into events at position at (the first
// device_ospf_nbr_state event), or appends when at is out of range. A new
// slice: the caller's backing array is never aliased.
func spliceMetricEvents(events []MetricEvent, at int, add []MetricEvent) []MetricEvent {
	if len(add) == 0 {
		return events
	}
	if at < 0 || at > len(events) {
		at = len(events)
	}
	out := make([]MetricEvent, 0, len(events)+len(add))
	out = append(out, events[:at]...)
	out = append(out, add...)
	return append(out, events[at:]...)
}

// isIntTag: an INTEGER varbind (an enumeration). Anything else — an exception
// tag, an octet string — is not a column value.
func isIntTag(v berVal) bool { return v.tag == 0x02 && len(v.raw) > 0 && len(v.raw) <= 8 }
