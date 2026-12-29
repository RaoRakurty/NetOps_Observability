// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package casebrief

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 7, 12, 18, 0, 0, 0, time.UTC)

type ob struct {
	kind, dev, id, obj, typ, peer, role, sev, state string
	at, back                                        float64 // seconds after t0; back 0 = no recovery
	since                                           float64 // seconds before t0; 0 = not recorded
	class                                           Class
	by                                              string
}

func write(links [][2]string, obs ...ob) Brief {
	return writeCase(Input{FaultClaim: "suspected", Linked: links}, obs)
}

func writeOpen(obs ...ob) Brief {
	return writeCase(Input{Open: true, FaultClaim: "suspected"}, obs)
}

func writeCase(in Input, obs []ob) Brief {
	for i, x := range obs {
		o := Observation{ID: fmt.Sprintf("s%d", i), Kind: x.kind, Observer: orWord(x.by, x.dev), Class: x.class, Severity: orWord(x.sev, "warn"),
			At: t0.Add(time.Duration(x.at * float64(time.Second))), Details: map[string]string{},
			Object: Object{Type: orWord(x.typ, "device"), Name: orWord(x.obj, x.dev), Device: x.dev, DeviceID: x.id}}
		if o.Class == "" {
			o.Class = ClassFault
		}
		for k, v := range map[string]string{"peer": x.peer, "peer_type": x.role, "state": x.state} {
			if v != "" {
				o.Details[k] = v
			}
		}
		if x.back > 0 {
			o.RecoveredAt = t0.Add(time.Duration(x.back * float64(time.Second)))
		}
		if x.since > 0 {
			o.Since = t0.Add(-time.Duration(x.since * float64(time.Second)))
		}
		o.Node = o.Object.Type + ":" + o.Object.Name + ":" + x.kind
		in.Observations = append(in.Observations, o)
	}
	return Compose(in)
}

// lost is one lost controller session of an edge.
func lost(dev, id, peer, role string, at, back float64) ob {
	return ob{kind: "controller_control_connection_loss", dev: dev, id: id, peer: peer, role: role, at: at, back: back}
}

// The failure that spans several devices leads, not the counter or the standing condition
// beside it, in every technology that has such failures.
func TestTheBroadFailureLeads(t *testing.T) {
	const c1, c2 = "10.0.0.1", "10.0.0.2"
	edges := []ob{lost("edge-1", "e1", c1, "vsmart(3)", 5, 0), lost("edge-2", "e2", c1, "vsmart(3)", 6, 0), lost("edge-3", "e3", c1, "vsmart(3)", 7, 0)}
	bgp := func(dev string, at float64) ob {
		return ob{kind: "bgp_peer_down", dev: dev, id: dev, peer: "10.9.9.9", at: at}
	}
	for _, c := range []struct {
		area string
		obs  []ob
		lead string
	}{
		{"SD-WAN beside packet discards", append([]ob{{kind: "if_discards", dev: "edge-1", id: "e1", obj: "Gi1", typ: "interface", sev: "crit", at: 0}}, edges...), "controller_control_connection_loss"},
		{"SD-WAN beside a BGP peer that never came up", append([]ob{{kind: "bgp_session_not_established", dev: "core-1", id: "c1", peer: "192.0.2.9", sev: "crit", at: 0, since: 5000}}, edges...), "controller_control_connection_loss"},
		{"routing: one route reflector lost by three routers", []ob{{kind: "if_errors", dev: "r-9", id: "r-9", obj: "Gi1", typ: "interface", sev: "crit", at: 0}, bgp("r-1", 1), bgp("r-2", 2), bgp("r-3", 3)}, "bgp_peer_down"},
		{"EVPN-VXLAN: one VTEP lost by two leaves", []ob{{kind: "if_discards", dev: "leaf-1", id: "l1", obj: "Eth1", typ: "interface", sev: "crit", at: 0},
			{kind: "vtep_state_change", dev: "leaf-1", id: "l1", peer: "10.1.1.9", state: "down", at: 1}, {kind: "vtep_state_change", dev: "leaf-2", id: "l2", peer: "10.1.1.9", state: "down", at: 2}}, "vtep_state_change"},
	} {
		b := write(nil, c.obs...)
		if b.Facts[0].Kind != c.lead {
			t.Errorf("%s: led by %s, want %s", c.area, b.Facts[0].Kind, c.lead)
		}
	}
}

// A single strong fault keeps the lead: a group of other failures at the same time is not
// told as its consequence, and does not replace it.
func TestOneStrongFaultKeepsTheLead(t *testing.T) {
	for _, c := range []struct {
		area string
		obs  []ob
		lead string
	}{
		{"LAN link that failed before the sessions over it", []ob{{kind: "link_state_change", dev: "r-1", id: "r-1", obj: "Gi1", typ: "interface", sev: "high", state: "down", at: 0},
			{kind: "bgp_peer_down", dev: "r-1", id: "r-1", peer: "10.0.0.1", at: 1}, {kind: "bgp_peer_down", dev: "r-1", id: "r-1", peer: "10.0.0.2", at: 1}, {kind: "bgp_peer_down", dev: "r-1", id: "r-1", peer: "10.0.0.3", at: 1}}, "link_state_change"},
		{"a failed service check", []ob{{kind: "synthetic_tcp_connect_fail", dev: "", obj: "probe->192.0.2.80", typ: "path", class: ClassFailed, by: "probe", at: 9},
			lost("edge-1", "e1", "10.0.0.1", "vsmart", 1, 0), lost("edge-2", "e2", "10.0.0.1", "vsmart", 1, 0)}, "synthetic_tcp_connect_fail"},
	} {
		if b := write(nil, c.obs...); b.Facts[0].Kind != c.lead {
			t.Errorf("%s: led by %s, want %s", c.area, b.Facts[0].Kind, c.lead)
		}
	}
}

// Every line of the first view speaks of the primary failure.
func TestAllLinesSpeakOfThePrimaryFailure(t *testing.T) {
	b := write(nil, ob{kind: "bgp_session_not_established", dev: "core-1", id: "c1", peer: "192.0.2.9", sev: "crit", at: 60, since: 5000},
		lost("edge-1", "e1", "10.0.0.1", "vmanage(5)", 0, 0), lost("edge-1", "e1", "10.0.0.2", "vsmart(3)", 1, 0), lost("edge-1", "e1", "::", "vbond(4)", 1, 0))
	for name, text := range map[string]string{"headline": b.Headline.Text, "location": b.Location.Text, "next": b.Next.Text, "executive": b.Executive[0].Text, "subject": b.Subject} {
		if !strings.Contains(text, "edge-1") || strings.Contains(text, "core-1") {
			t.Errorf("%s speaks of another failure: %s", name, text)
		}
	}
	if !strings.Contains(b.Finding.Text, "Separate finding: BGP session to 192.0.2.9 on core-1") || !strings.Contains(b.Finding.Text, "before this failure") {
		t.Errorf("the standing condition is not told as a separate, older finding: %s", b.Finding.Text)
	}
	if p := b.Primary; !slices.Equal(p.Devices, []string{"edge-1"}) || p.State != "open" || len(p.EvidenceIDs) != 3 {
		t.Errorf("primary = %+v", p)
	}
	if strings.Contains(strings.ToLower(b.Finding.Text), "caused by") {
		t.Errorf("a cause was made up: %s", b.Finding.Text)
	}
}

func TestEdgesAreCountedByInventoryRecord(t *testing.T) {
	two := []ob{lost("Edge-1", "e1", "10.0.0.1", "vsmart", 0, 0), lost("edge-1-ab12", "e1", "10.0.0.1", "vsmart(3)", 0.1, 0), lost("edge-2", "e2", "10.0.0.1", "vsmart", 1, 0)}
	if b := write(nil, two...); len(b.Primary.Devices) != 2 || !strings.Contains(b.Finding.Text, "Two edges by inventory record") {
		t.Errorf("two records, three names: %+v / %s", b.Primary.Devices, b.Finding.Text)
	}
	// One name the inventory does not hold: no number may be stated.
	two[2].id = ""
	two = append(two, lost("edge-2", "", "10.0.0.2", "vsmart", 1, 0), lost("edge-2", "", "10.0.0.3", "vsmart", 1, 0))
	b := write(nil, two...)
	if b.Primary.DevicesResolved || !strings.HasPrefix(b.Headline.Text, "Several SD-WAN edges") || !strings.Contains(b.Finding.Text, "number of edges is not stated") {
		t.Errorf("a count was stated for unresolved names: %s / %s", b.Headline.Text, b.Finding.Text)
	}
}

func TestARecoveryIsPerSession(t *testing.T) {
	// The trap and the log line of one session are one session. The other session stays down.
	obs := []ob{lost("Edge-1", "e1", "10.0.0.1", "vsmart", 0, 0), lost("edge-1-ab12", "e1", "10.0.0.1", "vsmart(3)", 0.1, 9),
		lost("edge-1-ab12", "e1", "10.0.0.2", "vmanage(5)", 0.2, 0), lost("edge-2", "e2", "10.0.0.1", "vsmart", 0.3, 9), {kind: "controller_control_connection_loss", dev: "edge-1-ab12", id: "e1", at: 0.4}}
	if b := write(nil, obs...); b.Primary.State != "partial" || b.Incident.State != "partial" || !strings.Contains(b.Now.Text, "Some sessions of") || strings.Contains(b.Now.Text, "edge-2 ") {
		t.Errorf("one session is still down: %s / %s", b.Primary.State, b.Now.Text)
	}
	obs[2].back = 12
	b := write(nil, obs...)
	if b.Primary.State != "recovered" || !strings.Contains(b.Now.Text, "18:00:12 UTC") || !strings.HasPrefix(b.Subject, "Recovered: ") {
		t.Errorf("every session is back: %s / %s / %s", b.Primary.State, b.Now.Text, b.Subject)
	}
}

func TestContextNeverChangesTheState(t *testing.T) {
	fault := ob{kind: "bgp_peer_down", dev: "r-1", id: "r-1", peer: "192.0.2.1", at: 0}
	pair := [][2]string{{"device:r-1:bgp_peer_down", "device:r-1:device_resource_anomaly"}}
	for _, back := range []float64{0, 30} {
		cpu := ob{kind: "device_resource_anomaly", dev: "r-1", id: "r-1", at: 5, back: back}
		login := ob{kind: "login_activity", dev: "r-1", id: "r-1", at: 9, class: ClassChange}
		if b := write(pair, fault, cpu, login); b.Incident.State != "open" || strings.Contains(strings.ToLower(b.Now.Text), "partly") {
			t.Errorf("a CPU reading changed the state of the session: %s / %s", b.Incident.State, b.Now.Text)
		}
	}
}

func TestTwoStartMessagesAreOneRestart(t *testing.T) {
	down := ob{kind: "link_state_change", dev: "r-1", id: "r-1", obj: "Tu1", typ: "interface", state: "down", sev: "high", at: 0.1, back: 2}
	b := write(nil, ob{kind: "device_restart", dev: "r-1", id: "r-1", sev: "high", at: 0}, ob{kind: "device_restart", dev: "r-1", id: "r-1", sev: "high", at: 0.25}, down)
	if !strings.Contains(b.Finding.Text, "one restart") || strings.Contains(b.Finding.Text, "twice") || !strings.Contains(b.Finding.Text, "recovered at 18:00:02 UTC") {
		t.Errorf("finding: %s", b.Finding.Text)
	}
	if b.Incident.State != "event" {
		t.Errorf("a restart is %q, want an event: its tunnels recover, it does not", b.Incident.State)
	}
	b = write(nil, ob{kind: "device_restart", dev: "r-1", id: "r-1", at: 0}, ob{kind: "device_restart", dev: "r-1", id: "r-1", at: 900})
	if strings.Contains(b.Finding.Text, "one restart") {
		t.Errorf("start messages 15 minutes apart are not one restart: %s", b.Finding.Text)
	}
}

func TestTheSameInputGivesTheSamePrimary(t *testing.T) {
	obs := []ob{lost("edge-1", "e1", "10.0.0.1", "vsmart", 0, 0), lost("edge-2", "e2", "10.0.0.1", "vsmart", 1, 0), {kind: "if_discards", dev: "edge-2", id: "e2", obj: "Gi1", typ: "interface", at: 2}}
	first := write(nil, obs...)
	for range 20 {
		if b := write(nil, obs...); b.Key != first.Key || b.Finding.Text != first.Finding.Text || b.Headline.Text != first.Headline.Text {
			t.Fatalf("two results from one input:\n%s\n%s", b.Finding.Text, first.Finding.Text)
		}
	}
}

// A lab case led with "the controller recorded activity" because the tunnel loss beside it had
// recovered, and an activity record never does.
func TestARecoveredFailureLeadsWhatWasOnlyRecordedBesideIt(t *testing.T) {
	bfd := ob{kind: "controller_bfd_down", dev: "edge-1", id: "e1", at: 0, back: 3}
	for _, kind := range []string{"controller_activity", "device_alarm", "device_resource_anomaly"} {
		beside := ob{kind: kind, dev: "edge-1", id: "e1", at: 5, sev: "high"}
		for name, links := range map[string][][2]string{"unlinked": nil, "linked to a third event": {{"device:edge-1:" + kind, "device:edge-1:login_activity"}}} {
			b := write(links, bfd, beside, ob{kind: "login_activity", dev: "edge-1", id: "e1", at: 6, class: ClassChange})
			if b.Facts[0].Kind != "controller_bfd_down" || b.Incident.State != "recovered" {
				t.Errorf("%s, %s: led by %s, state %s", kind, name, b.Facts[0].Kind, b.Incident.State)
			}
		}
	}
}

// A condition from before the case, on another device, never stands in for the failure the case
// is about, however few sessions that failure has. On the same device it may be the origin and
// keeps its place.
func TestAnOlderConditionElsewhereDoesNotLead(t *testing.T) {
	old := func(dev, id string) ob {
		return ob{kind: "bgp_session_not_established", dev: dev, id: id, peer: "10.0.0.9", sev: "high", at: 300, since: 6000}
	}
	for name, c := range map[string]struct {
		obs  []ob
		lead string
	}{
		"one session":              {[]ob{lost("edge-1", "e1", "c1", "vsmart(3)", 0, 0), old("pe-1", "p1")}, "edge-1"},
		"one session, recovered":   {[]ob{lost("edge-1", "e1", "c1", "vsmart(3)", 0, 26), old("pe-1", "p1")}, "edge-1"},
		"one BFD session":          {[]ob{{kind: "controller_bfd_down", dev: "edge-1", id: "e1", obj: "edge-1/a to x/a", typ: "tunnel"}, old("pe-1", "p1")}, "edge-1"},
		"the same device":          {[]ob{lost("edge-1", "e1", "c1", "vsmart(3)", 0, 0), old("edge-1", "e1")}, "BGP"},
		"a counter is no failure":  {[]ob{{kind: "if_errors", dev: "sw-1", id: "s1", obj: "Gi1", typ: "interface"}, old("pe-1", "p1")}, "BGP"},
		"nothing else in the case": {[]ob{old("pe-1", "p1")}, "BGP"},
	} {
		if b := write(nil, c.obs...); !strings.Contains(b.Headline.Text, c.lead) {
			t.Errorf("%s: %q", name, b.Headline.Text)
		} else if c.lead == "edge-1" && !strings.Contains(b.Finding.Text, "began at") {
			t.Errorf("%s: the older condition is not told as one: %q", name, b.Finding.Text)
		}
	}
}
