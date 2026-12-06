// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

import (
	"context"
	"net"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Significance PR 5c-go (owner D8, 2026-12-06): BGP peer ADMIN status on the
// SNMP lane, so a later engine stage can tell an operator-stopped peer from a
// broken one. These tests drive the REAL generic poller (pollDevice) against a
// local SNMP agent per vendor lane, and assert what reaches VictoriaMetrics AND
// the correlation bus: the admin series carries the very peer identity the
// state series does, and arrives before it in the same poll.
//
// The agent's rows are REALISTIC, not recorded: no device was walked for this
// change (builders never log in to devices). Each vendor lane states its
// source and its fidelity below; a lane with no source asserts that nothing is
// emitted rather than inventing a value.

// ── a minimal v2c agent: GET + GETNEXT over a sorted MIB ─────────────────────

type fakeAgent struct {
	vals map[string]berVal
	oids [][]int // sorted
}

func newFakeAgent() *fakeAgent { return &fakeAgent{vals: map[string]berVal{}} }

func (a *fakeAgent) set(oid []int, v berVal) {
	k := oidStr(oid)
	if _, dup := a.vals[k]; !dup {
		a.oids = append(a.oids, append([]int(nil), oid...))
	}
	a.vals[k] = v
	sort.Slice(a.oids, func(i, j int) bool { return oidLess(a.oids[i], a.oids[j]) }) // oidLess: sdwan_overlay_test.go
}

func oidValue(oid []int) berVal {
	_, content, _, err := readTLV(berOID(oid))
	if err != nil {
		panic(err)
	}
	return berVal{tag: 0x06, raw: content}
}

// answer parses one v2c request and builds its GetResponse, or nil for a
// packet that is not a request this agent understands.
func (a *fakeAgent) answer(pkt []byte) []byte {
	_, msg, _, err := readTLV(pkt)
	if err != nil {
		return nil
	}
	_, _, rest, err := readTLV(msg) // version
	if err != nil {
		return nil
	}
	if _, _, rest, err = readTLV(rest); err != nil { // community
		return nil
	}
	pduTag, pdu, _, err := readTLV(rest)
	if err != nil {
		return nil
	}
	_, rid, p, err := readTLV(pdu)
	if err != nil {
		return nil
	}
	reqID := int(decodeInt(rid))
	if _, _, p, err = readTLV(p); err != nil { // error-status
		return nil
	}
	if _, _, p, err = readTLV(p); err != nil { // error-index
		return nil
	}
	_, vbs, _, err := readTLV(p)
	if err != nil {
		return nil
	}
	_, vb, _, err := readTLV(vbs)
	if err != nil {
		return nil
	}
	_, oidb, _, err := readTLV(vb)
	if err != nil {
		return nil
	}
	oid := decodeOID(oidb)
	switch pduTag {
	case 0xA0: // GET
		if v, ok := a.vals[oidStr(oid)]; ok {
			return snmpResponse(oid, v.tag, v.raw, reqID)
		}
		return snmpResponse(oid, tagNoSuchObject, nil, reqID)
	case 0xA1: // GETNEXT
		for _, o := range a.oids {
			if oidLess(oid, o) {
				v := a.vals[oidStr(o)]
				return snmpResponse(o, v.tag, v.raw, reqID)
			}
		}
		return snmpResponse(oid, tagEndOfMibView, nil, reqID)
	}
	return nil
}

func (a *fakeAgent) serve(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 8192)
		for {
			n, peer, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if resp := a.answer(buf[:n]); resp != nil {
				if _, err := conn.WriteTo(resp, peer); err != nil {
					return
				}
			}
		}
	}()
	return conn.LocalAddr().String()
}

// ── BGP4-MIB bgpPeerTable rows (index = bgpPeerRemoteAddr) ───────────────────

var (
	bgp4AdminCol = []int{1, 3, 6, 1, 2, 1, 15, 3, 1, 3} // bgpPeerAdminStatus
	bgp4StateCol = []int{1, 3, 6, 1, 2, 1, 15, 3, 1, 2} // bgpPeerState
)

type bgp4Row struct {
	peer         [4]int
	state, admin int64
}

func (a *fakeAgent) bgp4Peers(rows ...bgp4Row) {
	for _, r := range rows {
		idx := r.peer[:]
		a.set(append(append([]int(nil), bgp4StateCol...), idx...), intVal(r.state))
		a.set(append(append([]int(nil), bgp4AdminCol...), idx...), intVal(r.admin))
	}
}

func pollWithAgent(t *testing.T, a *fakeAgent, tg Target) deviceOutcome {
	t.Helper()
	tg.Address = a.serve(t)
	c := &metricsCollector{profiles: builtinProfiles()}
	out := c.pollDevice(context.Background(), tg)
	if !out.reach {
		t.Fatalf("poller did not reach the fake agent: %s", out.lastErr)
	}
	return out
}

func eventsOf(out deviceOutcome, metric string) []MetricEvent {
	var evs []MetricEvent
	for _, e := range out.events {
		if e.Metric == metric {
			evs = append(evs, e)
		}
	}
	return evs
}

func linesWithPrefix(out deviceOutcome, prefix string) []string {
	var ls []string
	for _, l := range out.lines {
		if strings.HasPrefix(l, prefix) {
			ls = append(ls, l)
		}
	}
	sort.Strings(ls)
	return ls
}

// vendorLane is one vendor's SNMP lane for BGP4-MIB bgpPeerAdminStatus.
type vendorLane struct {
	name      string
	sysObjID  []int
	fidelity  string // doc_claimed: a vendor reference says so; untested on a device here
	source    string
	bgp4Agent bool // the agent implements BGP4-MIB bgpPeerTable
}

// The five vendors of the significance programme. Every BGP4-MIB lane is
// doc_claimed: no capture exists in this repo and none was taken.
var bgpAdminLanes = []vendorLane{
	{"cisco", []int{1, 3, 6, 1, 4, 1, 9, 1, 2593}, "doc_claimed",
		"BGP4-MIB bgpPeerAdminStatus (IOS/IOS-XE/NX-OS); VRF and IPv6 peers via CISCO-BGP4-MIB cbgpPeer3/cbgpPeer2 AdminStatus (bgp_vrf_peers.go)", true},
	{"juniper", []int{1, 3, 6, 1, 4, 1, 2636, 1, 1, 1, 2, 21}, "doc_claimed",
		"BGP4-MIB bgpPeerAdminStatus (Junos implements the standard bgpPeerTable; jnxBgpM2PeerStatus not needed)", true},
	{"nokia", []int{1, 3, 6, 1, 4, 1, 6527, 1, 3, 17}, "doc_claimed",
		"SR OS: BGP4-MIB bgpPeerAdminStatus, base instance; SR Linux has no SNMP BGP and is served by gNMI admin-state", true},
	{"arista", []int{1, 3, 6, 1, 4, 1, 30065, 1, 3011, 7048, 427, 3648}, "doc_claimed",
		"BGP4-MIB bgpPeerAdminStatus (EOS); gNMI devices use OpenConfig neighbor state/enabled", true},
	// SONiC's snmp-subagent implements no BGP4-MIB and only cbgpPeer2State of
	// CISCO-BGP4-MIB: there is NO admin-status source over SNMP. The agent
	// below answers no bgpPeerTable, and nothing may be emitted.
	{"sonic", []int{1, 3, 6, 1, 4, 1, 8072, 3, 2, 10}, "none",
		"none over SNMP (snmp-subagent: cbgpPeer2State only)", false},
}

func TestBGPAdminStatus_GenericPollerPerVendorLane(t *testing.T) {
	for _, lane := range bgpAdminLanes {
		t.Run(lane.name, func(t *testing.T) {
			a := newFakeAgent()
			a.set(sysObjectIDOID, oidValue(lane.sysObjID))
			if lane.bgp4Agent {
				a.bgp4Peers(
					bgp4Row{[4]int{192, 0, 2, 1}, 6, 2}, // established, start
					bgp4Row{[4]int{192, 0, 2, 2}, 1, 1}, // idle, stop: the operator's
					bgp4Row{[4]int{192, 0, 2, 3}, 3, 2}, // active, start: broken
				)
			}
			out := pollWithAgent(t, a, Target{ID: "r-" + lane.name})
			vendor := vendorLabel(enterpriseOf(lane.sysObjID))
			admin := eventsOf(out, "device_bgp_peer_admin_status")
			state := eventsOf(out, "device_bgp_peer_state")

			if !lane.bgp4Agent {
				if len(admin) != 0 || len(linesWithPrefix(out, "device_bgp_peer_admin_status{")) != 0 {
					t.Fatalf("%s has no admin-status source (%s): nothing may be emitted, got %+v",
						lane.name, lane.source, admin)
				}
				return
			}

			// VictoriaMetrics: one admin line per peer, labelled exactly like the state.
			wantLines := []string{}
			for _, p := range []struct {
				peer string
				v    int
			}{{"192.0.2.1", 2}, {"192.0.2.2", 1}, {"192.0.2.3", 2}} {
				wantLines = append(wantLines, `device_bgp_peer_admin_status{device="r-`+lane.name+
					`",vendor="`+vendor+`",peer="`+p.peer+`"} `+strconv.Itoa(p.v)+" ")
			}
			got := linesWithPrefix(out, "device_bgp_peer_admin_status{")
			if len(got) != len(wantLines) {
				t.Fatalf("admin lines = %q, want %d", got, len(wantLines))
			}
			for i, w := range wantLines {
				if !strings.HasPrefix(got[i], w) {
					t.Errorf("line %q, want prefix %q", got[i], w)
				}
			}

			// The bus: same family, unit and peer identity as the state series.
			if len(admin) != 3 || len(state) != 3 {
				t.Fatalf("bus events: admin=%d state=%d, want 3 each", len(admin), len(state))
			}
			byPeer := func(evs []MetricEvent) map[string]MetricEvent {
				m := map[string]MetricEvent{}
				for _, e := range evs {
					m[e.Peer] = e
				}
				return m
			}
			ap, sp := byPeer(admin), byPeer(state)
			for peer, s := range sp {
				e, ok := ap[peer]
				if !ok {
					t.Fatalf("peer %s has a state event but no admin event", peer)
				}
				if e.Device != s.Device || e.Index != s.Index || e.Vendor != s.Vendor ||
					e.SignalFamily != "bgp" || e.Unit != "state" || e.CollectionPath != "snmp_poll" {
					t.Errorf("admin event identity differs from the state's: admin=%+v state=%+v", e, s)
				}
			}
			if ap["192.0.2.2"].Value != 1 || ap["192.0.2.1"].Value != 2 || ap["192.0.2.3"].Value != 2 {
				t.Errorf("admin values must be the BGP4-MIB stop(1)/start(2) as polled: %+v", ap)
			}

			// Walk order: every admin event precedes every state event of the poll.
			lastAdmin, firstState := -1, len(out.events)
			for i, e := range out.events {
				switch e.Metric {
				case "device_bgp_peer_admin_status":
					lastAdmin = i
				case "device_bgp_peer_state":
					if i < firstState {
						firstState = i
					}
				}
			}
			if lastAdmin > firstState {
				t.Errorf("admin status must reach the bus before the state of the same poll (admin at %d, state at %d)",
					lastAdmin, firstState)
			}
		})
	}
}

// gNMI owns BGP admin status on a gNMI-capable device, exactly as it owns the
// state: the SNMP poller withholds both there (the gnmic lane emits them).
func TestBGPAdminStatus_WithheldOnAGNMIDevice(t *testing.T) {
	a := newFakeAgent()
	a.set(sysObjectIDOID, oidValue([]int{1, 3, 6, 1, 4, 1, 30065, 1, 3011}))
	a.bgp4Peers(bgp4Row{[4]int{192, 0, 2, 1}, 6, 2})
	out := pollWithAgent(t, a, Target{ID: "leaf1", GNMICapable: true})
	for _, m := range []string{"device_bgp_peer_admin_status", "device_bgp_peer_state"} {
		if n := len(eventsOf(out, m)); n != 0 {
			t.Errorf("%s: %d SNMP events on a gNMI device; gNMI owns it", m, n)
		}
		if l := linesWithPrefix(out, m+"{"); len(l) != 0 {
			t.Errorf("%s: SNMP lines on a gNMI device: %q", m, l)
		}
	}
}

// The profile row: the BGP4-MIB column the vendored index names, its
// enum, the same index label and owner as the state, and polled first.
func TestBGPAdminStatus_ProfileRow(t *testing.T) {
	var admin, state *SNMPMetric
	adminAt, stateAt := -1, -1
	for _, p := range builtinProfiles() {
		for i := range p.Metrics {
			m := p.Metrics[i]
			switch m.Name {
			case "device_bgp_peer_admin_status":
				if p.Name != "generic" {
					t.Errorf("admin status defined in profile %s: it belongs to the generic (BGP4-MIB) profile only", p.Name)
					continue
				}
				admin, adminAt = &m, i
			case "device_bgp_peer_state":
				if p.Name == "generic" {
					state, stateAt = &m, i
				}
			}
		}
	}
	if admin == nil || state == nil {
		t.Fatal("generic profile lacks the admin or the state row")
	}
	if !reflect.DeepEqual(admin.OID, bgp4AdminCol) || !admin.Table {
		t.Errorf("admin row = %+v, want table walk of %v", admin, bgp4AdminCol)
	}
	if admin.IndexLabel != state.IndexLabel || admin.Owner != state.Owner {
		t.Errorf("admin row label/owner (%q/%q) must equal the state's (%q/%q)",
			admin.IndexLabel, admin.Owner, state.IndexLabel, state.Owner)
	}
	if adminAt > stateAt {
		t.Errorf("admin status (row %d) must be polled before the state (row %d)", adminAt, stateAt)
	}
	node, ok := oidIdx.Nodes[oidStr(bgp4AdminCol)]
	if !ok || node.Name != "bgpPeerAdminStatus" || node.Kind != "column" {
		t.Fatalf("index says %+v (ok=%v), want column bgpPeerAdminStatus", node, ok)
	}
	if node.Enum["1"] != "stop" || node.Enum["2"] != "start" {
		t.Errorf("bgpPeerAdminStatus enum = %v, want 1 stop / 2 start (the convention gNMI maps onto)", node.Enum)
	}
}
