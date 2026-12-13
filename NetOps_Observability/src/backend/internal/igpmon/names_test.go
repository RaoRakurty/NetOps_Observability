// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package igpmon

import (
	"errors"
	"testing"
)

// names_test.go — router names instead of bare addresses / system-ids, the two
// ends of a link paired into one, and no name ever taken from another tenant.

func twoRouterIndex() NameIndex {
	return NameIndex{
		Devices: map[string]DeviceRef{
			"r1": {ID: "r1", Name: "core-1"}, "core-1": {ID: "r1", Name: "core-1"},
			"r2": {ID: "r2", Name: "core-2"}, "core-2": {ID: "r2", Name: "core-2"},
		},
		Addrs: map[string]Iface{
			"10.0.12.1": {Device: "r1", IfName: "Gi1"},
			"10.0.12.2": {Device: "r2", IfName: "Gi2"},
			"10.0.21.1": {Device: "r1", IfName: "Gi3"},
			"10.0.21.2": {Device: "r2", IfName: "Gi4"},
		},
	}
}

func TestOSPFNeighbourAddressNamesTheRouterAndPairsTheLink(t *testing.T) {
	adjs := []Adjacency{
		{Device: "r1", Peer: "10.0.12.2"},
		{Device: "core-2", Peer: "10.0.12.1"}, // the gNMI-style name label
		{Device: "r1", Peer: "192.0.2.7"},     // an address nobody in the inventory owns
	}
	resolveNames(ProtoOSPF, adjs, twoRouterIndex())
	a, b, c := adjs[0], adjs[1], adjs[2]
	if a.PeerDevice != "r2" || a.PeerName != "core-2" || a.PeerIfName != "Gi2" {
		t.Errorf("r1 row = %+v, want peer r2/core-2/Gi2", a)
	}
	if b.PeerDevice != "r1" || b.PeerName != "core-1" || b.PeerIfName != "Gi1" {
		t.Errorf("r2 row = %+v, want peer r1/core-1/Gi1", b)
	}
	if a.LinkID == "" || a.LinkID != b.LinkID {
		t.Errorf("the two ends were not paired: %q vs %q", a.LinkID, b.LinkID)
	}
	if a.IfName != "Gi1" || b.IfName != "Gi2" {
		t.Errorf("the pair did not name each local port: %q / %q", a.IfName, b.IfName)
	}
	if c.PeerDevice != "" || c.PeerName != "" || c.LinkID != "" {
		t.Errorf("an unowned address was named: %+v", c)
	}
}

func TestParallelOSPFLinksWithoutPortEvidenceStayUnpaired(t *testing.T) {
	adjs := []Adjacency{
		{Device: "r1", Peer: "10.0.12.2"}, {Device: "r1", Peer: "10.0.21.2"},
		{Device: "r2", Peer: "10.0.12.1"}, {Device: "r2", Peer: "10.0.21.1"},
	}
	resolveNames(ProtoOSPF, adjs, twoRouterIndex())
	for _, a := range adjs {
		if a.PeerName == "" {
			t.Errorf("row %+v lost its router name", a)
		}
		if a.LinkID != "" {
			t.Errorf("parallel links with no port evidence were paired by guess: %+v", a)
		}
	}
	// LLDP settles it: each local port lands on one far port.
	idx := twoRouterIndex()
	idx.Links = map[Iface]Iface{
		{"r1", "Gi1"}: {"r2", "Gi2"}, {"r2", "Gi2"}: {"r1", "Gi1"},
		{"r1", "Gi3"}: {"r2", "Gi4"}, {"r2", "Gi4"}: {"r1", "Gi3"},
	}
	adjs = []Adjacency{
		{Device: "r1", Peer: "10.0.12.2"}, {Device: "r1", Peer: "10.0.21.2"},
		{Device: "r2", Peer: "10.0.12.1"}, {Device: "r2", Peer: "10.0.21.1"},
	}
	resolveNames(ProtoOSPF, adjs, idx)
	if adjs[0].LinkID == "" || adjs[0].LinkID != adjs[2].LinkID || adjs[1].LinkID != adjs[3].LinkID || adjs[0].LinkID == adjs[1].LinkID {
		t.Errorf("LLDP-evidenced parallel links not paired correctly: %q %q %q %q",
			adjs[0].LinkID, adjs[1].LinkID, adjs[2].LinkID, adjs[3].LinkID)
	}
}

func TestISISSystemIDIsNamedThroughTheLinkOnItsPort(t *testing.T) {
	idx := NameIndex{
		Devices: map[string]DeviceRef{
			"spine1": {ID: "spine1", Name: "spine1"}, "leaf1": {ID: "leaf1", Name: "leaf1"}, "leaf2": {ID: "leaf2", Name: "leaf2"},
		},
		Links: map[Iface]Iface{
			{"spine1", "ethernet-1/1"}: {"leaf1", "ethernet-1/49"}, {"leaf1", "ethernet-1/49"}: {"spine1", "ethernet-1/1"},
		},
	}
	adjs := []Adjacency{
		{Device: "spine1", Peer: "0100.0000.0011", IfName: "ethernet-1/1.0", Level: "L2"}, // subinterface of the LLDP port
		{Device: "leaf1", Peer: "0100.0000.0001", IfName: "ethernet-1/49.0", Level: "L2"}, // its far end
		{Device: "leaf2", Peer: "0100.0000.0011", IfName: "ethernet-1/50.0", Level: "L2"}, // no LLDP here, sysid learned above
		{Device: "spine1", Peer: "0100.0000.0099", IfName: "ethernet-1/7.0", Level: "L2"}, // nothing settles it
	}
	resolveNames(ProtoISIS, adjs, idx)
	if adjs[0].PeerName != "leaf1" || adjs[0].PeerIfName != "ethernet-1/49" {
		t.Errorf("spine1 row = %+v, want leaf1 on ethernet-1/49", adjs[0])
	}
	if adjs[1].PeerName != "spine1" {
		t.Errorf("leaf1 row = %+v, want spine1", adjs[1])
	}
	if adjs[0].LinkID == "" || adjs[0].LinkID != adjs[1].LinkID {
		t.Errorf("the IS-IS link's two ends were not paired: %q / %q", adjs[0].LinkID, adjs[1].LinkID)
	}
	if adjs[2].PeerName != "leaf1" {
		t.Errorf("a system-id learned on one link must name that router elsewhere: %+v", adjs[2])
	}
	if adjs[3].PeerDevice != "" {
		t.Errorf("an unsettled system-id was named: %+v", adjs[3])
	}
}

func TestISISSystemIDTwoLinksDisagreeOnNamesNobody(t *testing.T) {
	idx := NameIndex{
		Devices: map[string]DeviceRef{"a": {ID: "a", Name: "a"}, "b": {ID: "b", Name: "b"}, "c": {ID: "c", Name: "c"}, "d": {ID: "d", Name: "d"}},
		Links: map[Iface]Iface{
			{"a", "e1"}: {"b", "e1"},
			{"c", "e1"}: {"d", "e1"},
		},
	}
	adjs := []Adjacency{
		{Device: "a", Peer: "0000.0000.0007", IfName: "e1"},
		{Device: "c", Peer: "0000.0000.0007", IfName: "e1"}, // same sysid, a different router: conflict
		{Device: "b", Peer: "0000.0000.0007", IfName: "e9"}, // must not be named from the poisoned sysid
	}
	resolveNames(ProtoISIS, adjs, idx)
	if adjs[2].PeerDevice != "" {
		t.Errorf("a system-id two links disagree on named a router: %+v", adjs[2])
	}
}

func TestNamesNeverComeFromAnotherTenant(t *testing.T) {
	h := newHarness(t)
	h.seedDevice("r1", "core-1", "acme")
	h.seedDevice("gx", "globex-edge", "globex") // another tenant's router
	h.names = &NameIndex{
		// An integrator that over-reached: the module must still refuse it.
		Devices: map[string]DeviceRef{"r1": {ID: "r1", Name: "core-1"}, "gx": {ID: "gx", Name: "globex-edge"}},
		Addrs:   map[string]Iface{"10.0.0.2": {Device: "gx", IfName: "xe-0/0/0"}},
	}
	h.samples[seriesQuery(ProtoOSPF.AdjMetric(), []string{"r1", "core-1"})] = []Sample{
		{Labels: map[string]string{"device": "r1", "neighbor": "10.0.0.2"}, Value: 8},
	}
	_, body := h.get("/api/protocols/ospf/adjacencies?device=r1")
	row := adjByPeer(t, body)["r1 10.0.0.2"]
	if row == nil {
		t.Fatalf("row missing: %v", body)
	}
	for _, k := range []string{"peer_device", "peer_name", "peer_ifname"} {
		if _, ok := row[k]; ok {
			t.Errorf("%s = %v: another tenant's router was named", k, row[k])
		}
	}
	if row["peer"] != "10.0.0.2" {
		t.Errorf("the raw neighbour id must stay visible, got %v", row["peer"])
	}
}

func TestNamesReadFailureKeepsRawIDsAndSaysSo(t *testing.T) {
	h := newHarness(t)
	h.namesErr = errors.New("bridge down")
	h.samples[seriesQuery(ProtoOSPF.AdjMetric(), nil)] = []Sample{{Labels: map[string]string{"device": "r1", "neighbor": "10.0.0.2"}, Value: 8}}
	w, body := h.get("/api/protocols/ospf/adjacencies")
	if w.Code != 200 {
		t.Fatalf("a names failure refused the adjacency read: %d", w.Code)
	}
	if !hasNote(body, "router names could not be read") {
		t.Errorf("a failed names read is silent: %v", notesOf(body))
	}
}

func TestOSPFTimerRowsAreNamedByInterface(t *testing.T) {
	rows := []TimerRow{
		{Device: "r1", Scope: "10.0.12.1.0"}, // numbered: by address
		{Device: "r1", Scope: "0.0.0.0.7"},   // unnumbered: by ifIndex
		{Device: "r1", Scope: "10.0.12.2.0"}, // an address of ANOTHER device: not this row's port
		{Device: "r1", Scope: "garbage"},
		{Device: "r1", Scope: "10.0.21.1.0", IfName: "kept"},
	}
	idx := twoRouterIndex()
	idx.IfIndex = map[string]map[string]string{"r1": {"7": "Gi7"}}
	nameOSPFTimerRows(rows, idx)
	want := []string{"Gi1", "Gi7", "", "", "kept"}
	for i, w := range want {
		if rows[i].IfName != w {
			t.Errorf("row %d (%s) ifname = %q, want %q", i, rows[i].Scope, rows[i].IfName, w)
		}
	}
}

func TestPortBase(t *testing.T) {
	for in, want := range map[string]string{
		"ethernet-1/1.0": "ethernet-1/1", "Gi0/0/1.100": "Gi0/0/1", "ge-0/0/0": "ge-0/0/0",
		"Ethernet1": "Ethernet1", "xe-0/0/0.": "xe-0/0/0.", "a.b": "a.b",
	} {
		if got := portBase(in); got != want {
			t.Errorf("portBase(%q) = %q, want %q", in, got, want)
		}
	}
}
