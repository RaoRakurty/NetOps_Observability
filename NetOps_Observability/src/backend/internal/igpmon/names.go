// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package igpmon

import (
	"net/http"
	"sort"
	"strings"
)

// names.go — which of the caller's OWN routers is on the other end of an
// adjacency, and which two rows are the two ends of one link.
//
// An OSPF neighbour is identified by an interface address and an IS-IS
// neighbour by a system-id; neither is a name a NOC operator reads. Both are
// resolved here from evidence the platform already holds, standard first:
//
//   - OSPF: the neighbour address is an interface address of one of the
//     caller's devices (IP-MIB ipAddrTable, the interface bridge every lane
//     shares). That names the router AND its port.
//   - IS-IS: the adjacency's own interface is joined to the LLDP/CDP link on
//     that port, whose far end is the neighbour router. A system-id learned on
//     one link names that router everywhere else it appears; a system-id two
//     links disagree on names nobody.
//
// Nothing is guessed: no subnet arithmetic, no system-id ↔ loopback
// convention. An identity the evidence does not settle stays the raw id, which
// is shown either way. This is name resolution for a table row — it draws no
// topology and no graph (owner, 2026-12-09).
//
// ISOLATION (§3a): the index is built by the integrator from the principal's
// visible devices only, and scopedNames re-checks every device in it against
// the same LookupDevice + CanSee boundary the handlers use, so an address or
// system-id that belongs to another tenant's router can never come back as a
// name.

// DeviceRef is one of the caller's devices: inventory id and display name.
type DeviceRef struct {
	ID   string
	Name string
}

// Iface is one interface of one of the caller's devices (Device = inventory id).
type Iface struct {
	Device string
	IfName string
}

// NameIndex is the caller's own inventory as the neighbour resolver reads it.
type NameIndex struct {
	// Devices maps every key a series may carry for a device — its id AND its
	// name (the SNMP lane labels with the id, the gNMI lane with the target
	// name) — to the device.
	Devices map[string]DeviceRef
	// Addrs maps an interface IPv4 address to the interface that owns it. An
	// address two devices claim must be left out by the builder: it names nobody.
	Addrs map[string]Iface
	// Links maps a local interface to the far end of its LLDP/CDP link, for
	// links whose BOTH ends are the caller's devices. Each link appears in both
	// directions.
	Links map[Iface]Iface
	// IfIndex maps device id → ifIndex → ifName (IF-MIB), for the OSPF
	// unnumbered-interface timer rows (ospfIfTable index 0.0.0.0.<ifIndex>).
	IfIndex map[string]map[string]string
}

func (n NameIndex) device(key string) (DeviceRef, bool) {
	if n.Devices == nil {
		return DeviceRef{}, false
	}
	d, ok := n.Devices[strings.TrimSpace(key)]
	return d, ok
}

// canonID is the inventory id for a series' device label, or the label itself
// when the inventory does not know it.
func (n NameIndex) canonID(label string) string {
	if d, ok := n.device(label); ok {
		return d.ID
	}
	return label
}

// link returns the far end of a local interface. SR Linux names the IS-IS
// interface after the SUBINTERFACE ("ethernet-1/1.0") while LLDP runs on the
// port ("ethernet-1/1"), so a subinterface suffix is tried without it.
func (n NameIndex) link(device, ifName string) (Iface, bool) {
	if n.Links == nil || ifName == "" {
		return Iface{}, false
	}
	if far, ok := n.Links[Iface{device, ifName}]; ok {
		return far, true
	}
	if base := portBase(ifName); base != ifName {
		if far, ok := n.Links[Iface{device, base}]; ok {
			return far, true
		}
	}
	return Iface{}, false
}

// portBase strips a numeric subinterface suffix: "ethernet-1/1.0" → "ethernet-1/1",
// "Gi0/0/1.100" → "Gi0/0/1". A name without one is returned unchanged.
func portBase(ifName string) string {
	i := strings.LastIndexByte(ifName, '.')
	if i <= 0 || i == len(ifName)-1 {
		return ifName
	}
	for _, r := range ifName[i+1:] {
		if r < '0' || r > '9' {
			return ifName
		}
	}
	return ifName[:i]
}

// samePort compares two interface names, a subinterface matching its port.
func samePort(a, b string) bool {
	return a == b || portBase(a) == portBase(b)
}

// scopedNames asks the integrator for the caller's index and keeps only what
// the caller may see. A missing Names collaborator or a failed read yields the
// empty index — rows keep their raw ids — and a note when the read failed.
func (a *API) scopedNames(r *http.Request, p Principal) (NameIndex, string) {
	if a.deps.Names == nil {
		return NameIndex{}, ""
	}
	idx, err := a.deps.Names(r, p)
	if err != nil {
		a.deps.LogWarn("neighbour name index unread", map[string]any{"error": err.Error(), "tenant": p.Tenant})
		return NameIndex{}, "router names could not be read; neighbours are shown by their raw address / system-id"
	}
	visible := map[string]bool{}
	can := func(id string) bool {
		if v, ok := visible[id]; ok {
			return v
		}
		d, ok := a.deps.LookupDevice(id)
		v := ok && a.deps.CanSee(d, p)
		visible[id] = v
		return v
	}
	out := NameIndex{
		Devices: map[string]DeviceRef{},
		Addrs:   map[string]Iface{},
		Links:   map[Iface]Iface{},
		IfIndex: map[string]map[string]string{},
	}
	for k, d := range idx.Devices {
		if d.ID != "" && can(d.ID) {
			out.Devices[k] = d
		}
	}
	for ip, f := range idx.Addrs {
		if f.Device != "" && can(f.Device) {
			out.Addrs[ip] = f
		}
	}
	for l, f := range idx.Links {
		if l.Device != "" && f.Device != "" && can(l.Device) && can(f.Device) {
			out.Links[l] = f
		}
	}
	for dev, m := range idx.IfIndex {
		if can(dev) {
			out.IfIndex[dev] = m
		}
	}
	return out, ""
}

// resolveNames fills PeerDevice / PeerName / PeerIfName (and, where the
// evidence settles it, the local IfName) on each adjacency, then pairs the two
// ends of each link under one LinkID.
func resolveNames(proto Proto, adjs []Adjacency, idx NameIndex) {
	if len(idx.Devices) == 0 {
		return
	}
	local := make([]string, len(adjs)) // canonical local device id per row
	for i := range adjs {
		local[i] = idx.canonID(adjs[i].Device)
	}

	if proto == ProtoOSPF {
		for i := range adjs {
			a := &adjs[i]
			owner, ok := idx.Addrs[a.Peer]
			if !ok || owner.Device == local[i] {
				continue
			}
			a.PeerDevice, a.PeerIfName = owner.Device, owner.IfName
			if a.IfName == "" {
				a.IfName = localPortTowards(idx, local[i], owner)
			}
		}
	} else {
		learned := map[string]string{}
		poisoned := map[string]bool{}
		for i := range adjs {
			a := &adjs[i]
			far, ok := idx.link(local[i], a.IfName)
			if !ok || far.Device == local[i] {
				continue
			}
			a.PeerDevice, a.PeerIfName = far.Device, far.IfName
			if a.Peer == "" {
				continue
			}
			if prev, seen := learned[a.Peer]; seen && prev != far.Device {
				poisoned[a.Peer] = true
			}
			learned[a.Peer] = far.Device
		}
		for i := range adjs {
			a := &adjs[i]
			if a.PeerDevice != "" || a.Peer == "" || poisoned[a.Peer] {
				continue
			}
			if dev, ok := learned[a.Peer]; ok && dev != local[i] {
				a.PeerDevice = dev
			}
		}
	}
	for i := range adjs {
		if adjs[i].PeerDevice == "" {
			continue
		}
		if d, ok := idx.device(adjs[i].PeerDevice); ok {
			adjs[i].PeerName = d.Name
		}
	}
	pairLinks(adjs, local)
}

// localPortTowards is the one local interface whose LLDP/CDP link lands on the
// far interface, or "" when none or several do.
func localPortTowards(idx NameIndex, device string, far Iface) string {
	found := ""
	for l, f := range idx.Links {
		if l.Device != device || f.Device != far.Device || !samePort(f.IfName, far.IfName) {
			continue
		}
		if found != "" && found != l.IfName {
			return ""
		}
		found = l.IfName
	}
	return found
}

// compatible: an unknown port is compatible with anything, two known ports
// must be the same port.
func compatible(a, b string) bool {
	return a == "" || b == "" || samePort(a, b)
}

// pairLinks gives the two rows of one link the same LinkID. Row a (on A, far
// end B) and row b (on B, far end A) pair when their ports agree wherever both
// are known AND each is the other's only such candidate — two parallel links
// with no port evidence stay two unpaired rows rather than a guessed pair.
func pairLinks(adjs []Adjacency, local []string) {
	cands := make([][]int, len(adjs))
	for i := range adjs {
		a := adjs[i]
		if a.PeerDevice == "" {
			continue
		}
		for j := range adjs {
			if i == j {
				continue
			}
			b := adjs[j]
			if local[j] != a.PeerDevice || b.PeerDevice != local[i] {
				continue
			}
			// IS-IS: an L1 adjacency never pairs with the far end's L2 one.
			if a.Level != "" && b.Level != "" && a.Level != b.Level {
				continue
			}
			if !compatible(a.IfName, b.PeerIfName) || !compatible(a.PeerIfName, b.IfName) {
				continue
			}
			cands[i] = append(cands[i], j)
		}
	}
	for i := range adjs {
		if len(cands[i]) != 1 {
			continue
		}
		j := cands[i][0]
		if len(cands[j]) != 1 || cands[j][0] != i || i > j {
			continue
		}
		a, b := &adjs[i], &adjs[j]
		if a.IfName == "" {
			a.IfName = b.PeerIfName
		}
		if b.IfName == "" {
			b.IfName = a.PeerIfName
		}
		if a.PeerIfName == "" {
			a.PeerIfName = b.IfName
		}
		if b.PeerIfName == "" {
			b.PeerIfName = a.IfName
		}
		ends := []string{local[i] + "|" + a.IfName + "|" + a.Level, local[j] + "|" + b.IfName + "|" + b.Level}
		sort.Strings(ends)
		id := ends[0] + "~" + ends[1]
		a.LinkID, b.LinkID = id, id
	}
}
