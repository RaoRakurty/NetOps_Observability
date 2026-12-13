// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

import (
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// Significance PR 5b.1 (owner O1/O2, 2026-12-08): whether an OSPF neighbour
// needs a FULL adjacency (RFC 2328 §10.4), decided in the collector from
// OSPF-MIB ospfIfTable + ipAdEntNetMask, and sysUpTime on the bus.
//
// The agent rows below are REALISTIC, not recorded: no device was walked for
// this change (builders never log in to devices). A recorded cEdge walk of the
// four columns is owed after deploy and will join these tables as a fixture.

func ip4(a, b, c, d byte) [4]byte { return [4]byte{a, b, c, d} }

func ifRow(ip [4]byte, addrless, typ, state int, dr, bdr [4]byte) ospfIfRow {
	return ospfIfRow{addr: ospfAddr{ip: ip, addrless: addrless},
		ifType: typ, hasType: typ != 0, state: state, hasState: state != 0,
		dr: dr, hasDR: true, bdr: bdr, hasBDR: true}
}

// ── 1. classifyOnIface: every row of the rule table ──────────────────────────

func TestClassifyOnIface_EveryRule(t *testing.T) {
	self, other := ip4(10, 1, 1, 1), ip4(10, 1, 1, 4)
	dr, bdr, zero := ip4(10, 1, 1, 2), ip4(10, 1, 1, 3), ip4(0, 0, 0, 0)
	cases := []struct {
		name string
		n    [4]byte
		row  ospfIfRow
		want int
	}{
		{"p2p type", other, ifRow(self, 0, ospfIfTypeP2P, ospfIfStateP2P, zero, zero), ospfAdjRequired},
		{"p2mp type", other, ifRow(self, 0, ospfIfTypeP2MP, ospfIfStateP2P, zero, zero), ospfAdjRequired},
		{"p2p state, type column missing", other, ifRow(self, 0, 0, ospfIfStateP2P, zero, zero), ospfAdjRequired},
		{"we are DR", other, ifRow(self, 0, ospfIfTypeBroadcast, ospfIfStateDR, self, bdr), ospfAdjRequired},
		{"we are BDR", other, ifRow(self, 0, ospfIfTypeBroadcast, ospfIfStateBDR, dr, self), ospfAdjRequired},
		{"neighbour is DR", dr, ifRow(self, 0, ospfIfTypeBroadcast, ospfIfStateDROther, dr, bdr), ospfAdjRequired},
		{"neighbour is BDR", bdr, ifRow(self, 0, ospfIfTypeNBMA, ospfIfStateDROther, dr, bdr), ospfAdjRequired},
		{"DROther pair (broadcast)", other, ifRow(self, 0, ospfIfTypeBroadcast, ospfIfStateDROther, dr, bdr), ospfAdjNotRequired},
		{"DROther pair (nbma)", other, ifRow(self, 0, ospfIfTypeNBMA, ospfIfStateDROther, dr, bdr), ospfAdjNotRequired},
		{"DROther pair, no BDR elected", other, ifRow(self, 0, ospfIfTypeBroadcast, ospfIfStateDROther, dr, zero), ospfAdjNotRequired},
		// O2: DROther with no DR elected → required → 2-Way is a fault.
		{"O2 DROther, DR 0.0.0.0", other, ifRow(self, 0, ospfIfTypeBroadcast, ospfIfStateDROther, zero, zero), ospfAdjRequired},
		{"interface down", other, ifRow(self, 0, ospfIfTypeP2P, ospfIfStateDown, zero, zero), ospfAdjUnknown},
		{"interface loopback", other, ifRow(self, 0, ospfIfTypeBroadcast, ospfIfStateLoop, zero, zero), ospfAdjUnknown},
		{"interface waiting", other, ifRow(self, 0, ospfIfTypeBroadcast, ospfIfStateWaiting, zero, zero), ospfAdjUnknown},
		{"no state, DR elected, we are neither", other, ifRow(self, 0, ospfIfTypeBroadcast, 0, dr, bdr), ospfAdjNotRequired},
		{"no state, DR elected, we are the DR", other, ifRow(self, 0, ospfIfTypeBroadcast, 0, self, bdr), ospfAdjUnknown},
		{"no state, no DR", other, ifRow(self, 0, ospfIfTypeBroadcast, 0, zero, zero), ospfAdjUnknown},
		{"no state, unnumbered", other, ifRow(zero, 7, ospfIfTypeBroadcast, 0, dr, bdr), ospfAdjUnknown},
	}
	for _, c := range cases {
		if got := classifyOnIface(c.n, c.row); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}

func TestClassifyOnIface_MissingDRColumnIsUnknown(t *testing.T) {
	row := ifRow(ip4(10, 1, 1, 1), 0, ospfIfTypeBroadcast, ospfIfStateDROther, ip4(10, 1, 1, 2), ip4(10, 1, 1, 3))
	row.hasDR = false
	if got := classifyOnIface(ip4(10, 1, 1, 4), row); got != ospfAdjUnknown {
		t.Errorf("no DR column: the neighbour may be the DR — got %d, want unknown", got)
	}
	row.hasDR, row.hasBDR = true, false
	if got := classifyOnIface(ip4(10, 1, 1, 4), row); got != ospfAdjUnknown {
		t.Errorf("no BDR column: the neighbour may be the BDR — got %d, want unknown", got)
	}
	// The DR column alone still proves "the neighbour IS the DR".
	if got := classifyOnIface(ip4(10, 1, 1, 2), row); got != ospfAdjRequired {
		t.Errorf("the neighbour is the DR: got %d, want required", got)
	}
}

// ── 2. the neighbour → interface join ────────────────────────────────────────

func withMask(r ospfIfRow, m [4]byte) ospfIfRow { r.mask, r.hasMask = m, true; return r }

func TestClassifyOSPFNeighbor_Joins(t *testing.T) {
	zero := ip4(0, 0, 0, 0)
	m24, m30, m31, m32 := ip4(255, 255, 255, 0), ip4(255, 255, 255, 252), ip4(255, 255, 255, 254), ip4(255, 255, 255, 255)
	lan := withMask(ifRow(ip4(10, 1, 1, 1), 0, ospfIfTypeBroadcast, ospfIfStateDROther, ip4(10, 1, 1, 2), ip4(10, 1, 1, 3)), m24)
	p2p30 := withMask(ifRow(ip4(10, 2, 2, 1), 0, ospfIfTypeP2P, ospfIfStateP2P, zero, zero), m30)
	p2p31 := withMask(ifRow(ip4(10, 4, 4, 0), 0, ospfIfTypeP2P, ospfIfStateP2P, zero, zero), m31)
	unnum := ifRow(zero, 7, ospfIfTypeP2P, ospfIfStateP2P, zero, zero)
	loop := withMask(ifRow(ip4(192, 0, 2, 1), 0, ospfIfTypeBroadcast, ospfIfStateLoop, zero, zero), m32)
	ifs := []ospfIfRow{lan, p2p30, p2p31, unnum, loop}

	cases := []struct {
		name string
		n    ospfAddr
		ifs  []ospfIfRow
		want int
	}{
		{"/24 DROther pair", ospfAddr{ip: ip4(10, 1, 1, 4)}, ifs, ospfAdjNotRequired},
		{"/24 neighbour is DR", ospfAddr{ip: ip4(10, 1, 1, 2)}, ifs, ospfAdjRequired},
		{"/30 p2p", ospfAddr{ip: ip4(10, 2, 2, 2)}, ifs, ospfAdjRequired},
		{"/31 p2p", ospfAddr{ip: ip4(10, 4, 4, 1)}, ifs, ospfAdjRequired},
		{"unnumbered join on ospfAddressLessIf", ospfAddr{ip: ip4(192, 0, 2, 9), addrless: 7}, ifs, ospfAdjRequired},
		{"unnumbered, no such ifIndex", ospfAddr{ip: ip4(192, 0, 2, 9), addrless: 8}, ifs, ospfAdjUnknown},
		{"no subnet contains it", ospfAddr{ip: ip4(10, 9, 9, 9)}, ifs, ospfAdjUnknown},
		{"0.0.0.0 neighbour", ospfAddr{ip: zero}, ifs, ospfAdjUnknown},
		// Two OSPF interfaces whose subnets overlap: ambiguous → unknown.
		{"overlapping subnets", ospfAddr{ip: ip4(10, 1, 1, 9)},
			[]ospfIfRow{lan, withMask(ifRow(ip4(10, 1, 0, 1), 0, ospfIfTypeP2P, ospfIfStateP2P, zero, zero), ip4(255, 255, 0, 0))},
			ospfAdjUnknown},
		// N is the DR of ANOTHER local interface: required whatever the join says.
		{"DR anywhere wins", ospfAddr{ip: ip4(10, 1, 1, 2)},
			[]ospfIfRow{withMask(ifRow(ip4(10, 1, 0, 1), 0, ospfIfTypeBroadcast, ospfIfStateDROther, ip4(10, 1, 0, 9), zero), ip4(255, 255, 0, 0)), lan},
			ospfAdjRequired},
	}
	for _, c := range cases {
		if got := classifyOSPFNeighbor(c.n, c.ifs, true); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}

func TestClassifyOSPFNeighbor_MaskWalkFallback(t *testing.T) {
	zero := ip4(0, 0, 0, 0)
	p2pA := ifRow(ip4(10, 2, 2, 1), 0, ospfIfTypeP2P, ospfIfStateP2P, zero, zero)
	p2pB := ifRow(ip4(10, 3, 3, 1), 0, ospfIfTypeP2P, ospfIfStateP2P, zero, zero)
	lan := ifRow(ip4(10, 1, 1, 1), 0, ospfIfTypeBroadcast, ospfIfStateDROther, ip4(10, 1, 1, 2), ip4(10, 1, 1, 3))
	loop := ifRow(ip4(192, 0, 2, 1), 0, ospfIfTypeBroadcast, ospfIfStateLoop, zero, zero)
	down := ifRow(ip4(10, 5, 5, 1), 0, ospfIfTypeBroadcast, ospfIfStateDown, zero, zero)
	n := ospfAddr{ip: ip4(10, 2, 2, 2)}
	if got := classifyOSPFNeighbor(n, []ospfIfRow{p2pA, p2pB, loop, down}, false); got != ospfAdjRequired {
		t.Errorf("every live interface is p2p: got %d, want required", got)
	}
	if got := classifyOSPFNeighbor(n, []ospfIfRow{p2pA, lan, loop}, false); got != ospfAdjUnknown {
		t.Errorf("live interfaces disagree: got %d, want unknown", got)
	}
	if got := classifyOSPFNeighbor(ospfAddr{ip: ip4(10, 1, 1, 2)}, []ospfIfRow{p2pA, lan}, false); got != ospfAdjRequired {
		t.Errorf("the DR rule needs no mask: got %d, want required", got)
	}
	waiting := ifRow(ip4(10, 6, 6, 1), 0, ospfIfTypeBroadcast, ospfIfStateWaiting, zero, zero)
	if got := classifyOSPFNeighbor(n, []ospfIfRow{p2pA, waiting}, false); got != ospfAdjUnknown {
		t.Errorf("an undecidable live interface poisons the fallback: got %d, want unknown", got)
	}
}

// ── 3. the reading: walks, columns, hostile input ────────────────────────────

type colWalker struct {
	cols  map[string]map[string]berVal
	fail  map[string]bool
	calls []string
}

func (w *colWalker) walk(col []int) (map[string]berVal, error) {
	k := oidStr(col)
	w.calls = append(w.calls, k)
	if w.fail[k] {
		return nil, errors.New("timeout")
	}
	return w.cols[k], nil
}

func lanWalker() *colWalker {
	return &colWalker{cols: map[string]map[string]berVal{
		oidStr(ospfIfTypeOID): {"10.1.1.1.0": intVal(1), "10.2.2.1.0": intVal(3)},
		oidStr(ospfIfDROID):   {"10.1.1.1.0": ipVal(10, 1, 1, 2), "10.2.2.1.0": ipVal(0, 0, 0, 0)},
		oidStr(ospfIfBDROID):  {"10.1.1.1.0": ipVal(10, 1, 1, 3), "10.2.2.1.0": ipVal(0, 0, 0, 0)},
		oidStr(ipAdEntNetMaskOID): {"10.1.1.1": ipVal(255, 255, 255, 0), "10.2.2.1": ipVal(255, 255, 255, 252),
			"127.0.0.1": ipVal(255, 0, 0, 0)},
	}, fail: map[string]bool{}}
}

func lanReading() ospfAdjacencyReading {
	var r ospfAdjacencyReading
	r.noteNeighbors(map[string]berVal{"10.1.1.2.0": intVal(8), "10.1.1.4.0": intVal(4), "10.2.2.2.0": intVal(8)})
	r.noteIfState(map[string]berVal{"10.1.1.1.0": intVal(7), "10.2.2.1.0": intVal(4)})
	return r
}

func TestOSPFAdjacencyReading_NoNeighboursNoWalks(t *testing.T) {
	var r ospfAdjacencyReading
	r.noteNeighbors(map[string]berVal{})
	r.noteIfState(map[string]berVal{"10.1.1.1.0": intVal(7)})
	w := lanWalker()
	if got := r.roles(w.walk); got != nil {
		t.Errorf("no neighbour → no roles, got %v", got)
	}
	if len(w.calls) != 0 {
		t.Errorf("a router without OSPF neighbours must pay no extra walk, walked %v", w.calls)
	}
}

func TestOSPFAdjacencyReading_ClassifiesAndReusesTheStateWalk(t *testing.T) {
	r := lanReading()
	w := lanWalker()
	got := r.roles(w.walk)
	want := map[string]int{"10.1.1.2.0": ospfAdjRequired, "10.1.1.4.0": ospfAdjNotRequired, "10.2.2.2.0": ospfAdjRequired}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("roles = %v, want %v", got, want)
	}
	for _, c := range w.calls {
		if c == oidStr(ospfIfStateOID) {
			t.Errorf("ospfIfState was captured from the profile loop; walked again")
		}
	}
	sort.Strings(w.calls)
	wantCalls := []string{oidStr(ospfIfTypeOID), oidStr(ospfIfDROID), oidStr(ospfIfBDROID), oidStr(ipAdEntNetMaskOID)}
	sort.Strings(wantCalls)
	if !reflect.DeepEqual(w.calls, wantCalls) {
		t.Errorf("walks = %v, want exactly %v", w.calls, wantCalls)
	}
}

func TestOSPFAdjacencyReading_WalksStateWhenTheProfileDidNot(t *testing.T) {
	var r ospfAdjacencyReading
	r.noteNeighbors(map[string]berVal{"10.1.1.4.0": intVal(4)})
	w := lanWalker()
	w.cols[oidStr(ospfIfStateOID)] = map[string]berVal{"10.1.1.1.0": intVal(7)}
	if got := r.roles(w.walk); got["10.1.1.4.0"] != ospfAdjNotRequired {
		t.Errorf("an overlay without ospfIfState still classifies: %v", got)
	}
}

func TestOSPFAdjacencyReading_MissingDRColumnLeavesTheDROtherPairUndecided(t *testing.T) {
	r := lanReading()
	w := lanWalker()
	w.fail[oidStr(ospfIfDROID)] = true
	got := r.roles(w.walk)
	if _, ok := got["10.1.1.4.0"]; ok {
		t.Errorf("no DR column: a DROther pair is undecided and must not be emitted, got %v", got)
	}
	if got["10.2.2.2.0"] != ospfAdjRequired {
		t.Errorf("the p2p neighbour needs no DR column: %v", got)
	}
}

func TestOSPFAdjacencyReading_MaskWalkFailureFallsBack(t *testing.T) {
	r := lanReading()
	w := lanWalker()
	w.fail[oidStr(ipAdEntNetMaskOID)] = true
	got := r.roles(w.walk)
	// The DR is decided by rule 1; the other two see a LAN and a p2p interface
	// that disagree → undecided.
	want := map[string]int{"10.1.1.2.0": ospfAdjRequired}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("mask fallback: roles = %v, want %v", got, want)
	}
}

func TestOSPFAdjacencyReading_HostileInput(t *testing.T) {
	var r ospfAdjacencyReading
	r.noteNeighbors(map[string]berVal{
		"10.1.1.4.0":           intVal(4), // the only well-formed neighbour
		"10.1.1.4":             intVal(4), // four parts
		"10.1.1.999.0":         intVal(4), // octet out of range
		"10.1.1.4.-1":          intVal(4),
		"a.b.c.d.0":            intVal(4),
		"10.1.1.4.0.0":         intVal(4),
		"10.1.1.4.99999999999": intVal(4),
	})
	r.noteIfState(map[string]berVal{
		"10.1.1.1.0": intVal(7),
		"junk":       intVal(7),
		"10.2.2.1.0": strVal("dr"), // not an INTEGER: the state is unknown
	})
	w := lanWalker()
	w.cols[oidStr(ospfIfDROID)]["10.1.1.1.0"] = strVal("10.1.1.2") // not an IpAddress
	got := r.roles(w.walk)
	if len(got) != 0 {
		t.Errorf("a DR column that is not an IpAddress decides nothing; malformed indexes decide nothing: %v", got)
	}
	w2 := lanWalker()
	got2 := r.roles(w2.walk)
	if !reflect.DeepEqual(got2, map[string]int{"10.1.1.4.0": ospfAdjNotRequired}) {
		t.Errorf("only the well-formed neighbour is classified: %v", got2)
	}
}

func TestOSPFAdjacencyReading_ASecondWalkAddsNoDuplicate(t *testing.T) {
	var r ospfAdjacencyReading
	r.noteNeighbors(map[string]berVal{"10.1.1.4.0": intVal(4), "10.2.2.2.0": intVal(8)})
	r.noteNeighbors(map[string]berVal{"10.1.1.4.0": intVal(4), "10.1.1.2.0": intVal(8)})
	sort.Strings(r.nbrs)
	if !reflect.DeepEqual(r.nbrs, []string{"10.1.1.2.0", "10.1.1.4.0", "10.2.2.2.0"}) {
		t.Errorf("neighbours = %v, want each once", r.nbrs)
	}
}

func TestOSPFAdjacencyReading_NeighbourBound(t *testing.T) {
	var r ospfAdjacencyReading
	rows := map[string]berVal{}
	for i := 0; i < maxOSPFNeighborsPerDevice+50; i++ {
		rows[oidStr([]int{10, (i >> 16) & 255, (i >> 8) & 255, i & 255, 0})] = intVal(4)
	}
	r.noteNeighbors(rows)
	if len(r.nbrs) != maxOSPFNeighborsPerDevice {
		t.Errorf("neighbours held = %d, want the bound %d", len(r.nbrs), maxOSPFNeighborsPerDevice)
	}
}

// ── 4. rendering: VM label like the state line, bus index like the state event ─

func TestOSPFAdjacencySamples_IdentityEqualsTheStateSeries(t *testing.T) {
	lines, evs := ospfAdjacencySamples("r1", "cisco", map[string]int{"10.1.1.4.0": 2, "192.0.2.9.7": 1}, 1_700_000_000_000)
	wantLines := []string{
		`device_ospf_nbr_adjacency_required{device="r1",vendor="cisco",neighbor="10.1.1.4"} 2 1700000000000`,
		`device_ospf_nbr_adjacency_required{device="r1",vendor="cisco",neighbor="192.0.2.9"} 1 1700000000000`,
	}
	if !reflect.DeepEqual(lines, wantLines) {
		t.Errorf("lines = %q, want %q", lines, wantLines)
	}
	st, ok := buildMetricEvent("device_ospf_nbr_state", "r1", "cisco", "10.1.1.4.0", "", "", 4, 1_700_000_000_000)
	if !ok || len(evs) != 2 {
		t.Fatalf("events = %+v", evs)
	}
	e := evs[0]
	if e.Neighbor != st.Neighbor || e.Index != st.Index || e.Device != st.Device || e.SignalFamily != "igp" ||
		e.Unit != "state" || e.Value != 2 || e.Peer != "" || e.IfName != "" {
		t.Errorf("role event identity must equal the state event's: role=%+v state=%+v", e, st)
	}
}

func TestSpliceMetricEvents(t *testing.T) {
	ev := func(m string) MetricEvent { return MetricEvent{Metric: m} }
	base := []MetricEvent{ev("a"), ev("state1"), ev("state2")}
	got := spliceMetricEvents(base, 1, []MetricEvent{ev("role")})
	names := func(es []MetricEvent) string {
		var s []string
		for _, e := range es {
			s = append(s, e.Metric)
		}
		return strings.Join(s, ",")
	}
	if names(got) != "a,role,state1,state2" {
		t.Errorf("splice = %s", names(got))
	}
	if names(base) != "a,state1,state2" {
		t.Errorf("the caller's slice was modified: %s", names(base))
	}
	if names(spliceMetricEvents(base, -1, []MetricEvent{ev("role")})) != "a,state1,state2,role" {
		t.Errorf("no state event: the role appends")
	}
	if names(spliceMetricEvents(base, 1, nil)) != "a,state1,state2" {
		t.Errorf("nothing to add: unchanged")
	}
}

// ── 5. sysUpTime on the bus ──────────────────────────────────────────────────

func TestBuildMetricEvent_SysUpTimeIsADeviceScalar(t *testing.T) {
	ev, ok := buildMetricEvent("device_sysuptime", "r1", "cisco", "", "", "", 4294967295, 1_700_000_000_000)
	if !ok {
		t.Fatal("device_sysuptime must reach the bus (engine context, significance PR 5b.1)")
	}
	if ev.SignalFamily != "device_resource" || ev.Unit != "timeticks" || ev.Index != "" ||
		ev.Neighbor != "" || ev.Peer != "" || ev.Value != 4294967295 {
		t.Errorf("sysuptime event: %+v", ev)
	}
}

// ── 6. the real poller against a local agent, per vendor lane ────────────────

var (
	ospfNbrStateCol = []int{1, 3, 6, 1, 2, 1, 14, 10, 1, 6}
	sysUpTimeInst   = []int{1, 3, 6, 1, 2, 1, 1, 3, 0}
)

func ospfIdx(col []int, ip [4]byte, addrless int) []int {
	return append(append([]int(nil), col...), int(ip[0]), int(ip[1]), int(ip[2]), int(ip[3]), addrless)
}

type ospfAgentIf struct {
	ip         [4]byte
	addrless   int
	typ, state int64
	dr, bdr    [4]byte
	mask       [4]byte
	numbered   bool
}

func (a *fakeAgent) ospfRouter(ifs []ospfAgentIf, nbrs map[[4]byte]int64, unnumberedNbrs map[[4]byte]int) {
	for _, f := range ifs {
		a.set(ospfIdx(ospfIfTypeOID, f.ip, f.addrless), intVal(f.typ))
		a.set(ospfIdx(ospfIfStateOID, f.ip, f.addrless), intVal(f.state))
		a.set(ospfIdx(ospfIfDROID, f.ip, f.addrless), ipVal(f.dr[0], f.dr[1], f.dr[2], f.dr[3]))
		a.set(ospfIdx(ospfIfBDROID, f.ip, f.addrless), ipVal(f.bdr[0], f.bdr[1], f.bdr[2], f.bdr[3]))
		if f.numbered {
			a.set(append(append([]int(nil), ipAdEntNetMaskOID...), int(f.ip[0]), int(f.ip[1]), int(f.ip[2]), int(f.ip[3])),
				ipVal(f.mask[0], f.mask[1], f.mask[2], f.mask[3]))
		}
	}
	for n, st := range nbrs {
		a.set(ospfIdx(ospfNbrStateCol, n, 0), intVal(st))
	}
	for n, ifx := range unnumberedNbrs {
		a.set(ospfIdx(ospfNbrStateCol, n, ifx), intVal(8))
	}
}

type ospfLane struct {
	name     string
	sysObjID []int
	source   string
	ospfMIB  bool
}

// Vendor coverage, stated honestly. Every OSPF-MIB lane is doc_claimed: no
// capture exists in this repo and none was taken.
var ospfAdjacencyLanes = []ospfLane{
	{"cisco", []int{1, 3, 6, 1, 4, 1, 9, 1, 2593}, "OSPF-MIB ospfIfTable + ospfNbrTable (IOS / IOS-XE / NX-OS)", true},
	{"juniper", []int{1, 3, 6, 1, 4, 1, 2636, 1, 1, 1, 2, 21}, "OSPF-MIB (Junos implements the standard tables)", true},
	{"arista", []int{1, 3, 6, 1, 4, 1, 30065, 1, 3011, 7048, 427, 3648}, "OSPF-MIB (EOS)", true},
	// SR OS exposes OSPF through TIMETRA-OSPF-NG-MIB, which no profile reads, and
	// SONiC's snmp-subagent implements no OSPF-MIB: no neighbour series today,
	// so no role either (the existing gap, tracker row in this PR).
	{"nokia", []int{1, 3, 6, 1, 4, 1, 6527, 1, 3, 17}, "none (TIMETRA-OSPF-NG-MIB not polled)", false},
	{"sonic", []int{1, 3, 6, 1, 4, 1, 8072, 3, 2, 10}, "none (no OSPF-MIB in snmp-subagent)", false},
}

func TestOSPFAdjacency_GenericPollerPerVendorLane(t *testing.T) {
	zero := ip4(0, 0, 0, 0)
	for _, lane := range ospfAdjacencyLanes {
		t.Run(lane.name, func(t *testing.T) {
			a := newFakeAgent()
			a.set(sysObjectIDOID, oidValue(lane.sysObjID))
			a.set(sysUpTimeInst, berVal{tag: 0x43, raw: []byte{0x00, 0xbb, 0x80}}) // 48000 cs = 480 s
			if lane.ospfMIB {
				a.ospfRouter([]ospfAgentIf{
					{ip4(10, 1, 1, 1), 0, 1, 7, ip4(10, 1, 1, 2), ip4(10, 1, 1, 3), ip4(255, 255, 255, 0), true},
					{ip4(10, 2, 2, 1), 0, 3, 4, zero, zero, ip4(255, 255, 255, 252), true},
					{zero, 7, 3, 4, zero, zero, zero, false},
					{ip4(10, 3, 3, 1), 0, 1, 7, zero, zero, ip4(255, 255, 255, 0), true}, // O2: no DR
				}, map[[4]byte]int64{
					ip4(10, 1, 1, 2): 8, // the DR
					ip4(10, 1, 1, 4): 4, // a DROther peer at 2-Way
					ip4(10, 2, 2, 2): 8, // p2p
					ip4(10, 3, 3, 5): 4, // 2-Way on a segment with no DR
					ip4(10, 9, 9, 9): 4, // on no OSPF interface: undecided
				}, map[[4]byte]int{ip4(192, 0, 2, 9): 7})
			}
			out := pollWithAgent(t, a, Target{ID: "r-" + lane.name})
			vendor := vendorLabel(enterpriseOf(lane.sysObjID))

			up := eventsOf(out, "device_sysuptime")
			if len(up) != 1 || up[0].Value != 48000 || up[0].Unit != "timeticks" || up[0].SignalFamily != "device_resource" {
				t.Fatalf("sysUpTime must reach the bus on every lane: %+v", up)
			}

			roles := eventsOf(out, ospfAdjacencyMetric)
			if !lane.ospfMIB {
				if len(roles) != 0 || len(linesWithPrefix(out, ospfAdjacencyMetric+"{")) != 0 {
					t.Fatalf("%s has no OSPF-MIB (%s): nothing may be emitted, got %+v", lane.name, lane.source, roles)
				}
				return
			}
			byIdx := map[string]float64{}
			for _, e := range roles {
				byIdx[e.Neighbor] = e.Value
			}
			want := map[string]float64{
				"10.1.1.2.0": 1, "10.1.1.4.0": 2, "10.2.2.2.0": 1, "10.3.3.5.0": 1, "192.0.2.9.7": 1,
			}
			if !reflect.DeepEqual(byIdx, want) {
				t.Errorf("roles on the bus = %v, want %v", byIdx, want)
			}
			// Identity: every role event's neighbour is the raw index of a state event.
			states := map[string]MetricEvent{}
			for _, e := range eventsOf(out, "device_ospf_nbr_state") {
				states[e.Neighbor] = e
			}
			for _, e := range roles {
				s, ok := states[e.Neighbor]
				if !ok || s.Device != e.Device || s.Index != e.Index || s.Vendor != e.Vendor {
					t.Errorf("role %+v has no state event with the same identity (states %v)", e, states)
				}
			}
			// VictoriaMetrics: labelled like the state line (bare address).
			got := linesWithPrefix(out, ospfAdjacencyMetric+"{")
			if len(got) != 5 || !strings.HasPrefix(got[0], `device_ospf_nbr_adjacency_required{device="r-`+lane.name+
				`",vendor="`+vendor+`",neighbor="10.1.1.2"} 1 `) {
				t.Errorf("VM lines = %q", got)
			}
			// Bus order: every role precedes every state of the poll.
			lastRole, firstState := -1, len(out.events)
			for i, e := range out.events {
				switch e.Metric {
				case ospfAdjacencyMetric:
					lastRole = i
				case "device_ospf_nbr_state":
					if i < firstState {
						firstState = i
					}
				}
			}
			if lastRole > firstState {
				t.Errorf("roles must reach the bus before the state of the same poll (role at %d, state at %d)", lastRole, firstState)
			}
		})
	}
}

// The two new families are on the allowlist with the meta the engine and the
// gNMI shaper pin (tests/test_gnmi_correlation_lane.py, series_admission).
func TestRCAMetricFamily_PR5b1Families(t *testing.T) {
	for name, want := range map[string][2]string{
		"device_sysuptime":                   {"device_resource", "timeticks"},
		"device_ospf_nbr_adjacency_required": {"igp", "state"},
	} {
		fam, unit, ok := RCAMetricFamily(name)
		if !ok || fam != want[0] || unit != want[1] {
			t.Errorf("%s: (%q, %q, %v), want %v", name, fam, unit, ok, want)
		}
	}
}
