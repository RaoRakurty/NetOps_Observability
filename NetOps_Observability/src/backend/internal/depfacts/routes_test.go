// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package depfacts

import (
	"reflect"
	"testing"
	"time"

	"netops/backend/collectors"
	"netops/backend/internal/ctloverlay"
)

func port(name, color, admin, oper string, last bool) collectors.OverlayTransport {
	return collectors.OverlayTransport{Interface: name, Color: color, AdminState: admin, OperState: oper, LastResort: last, ReadAt: at}
}

// overSNMP is an edge as its own tables show it, read at `when`.
func overSNMP(when time.Time) collectors.OverlayDeviceFacts {
	return collectors.OverlayDeviceFacts{
		MIB: "viptela", SessionsAt: when, ControlAt: when, OMPAt: when,
		Transports: []collectors.OverlayTransport{port("p1", "net-one", "up", "down", false), port("p2", "net-two", "up", "up", false)},
		Control: []collectors.OverlayControl{
			{SystemIP: "10.0.0.1", Role: "vsmart", Color: "net-one"},
			{SystemIP: "10.0.0.1", Role: "vsmart", Color: "net-two", Up: true},
			{SystemIP: "10.0.0.1", Role: "vsmart", Color: "net-two"}, // the second of two over one transport
		},
		OMPPeers: []collectors.OverlayOMPPeer{{SystemIP: "10.0.0.1", Type: "vsmart", State: 3}, {SystemIP: "10.0.0.2", Type: "vsmart", State: 4},
			{SystemIP: "10.0.0.9", Type: "vedge", State: 4}},
	}
}

// A customer has SNMP or a manager, so each route alone must tell the engine the same.
func TestOneNetworkToldOverEachRouteIsTheSame(t *testing.T) {
	tenants := map[string]string{"e1": "a"}
	owners := map[string]map[string]string{"a": {"10.0.0.1": "ctl"}}
	snmp := Edges(map[string]collectors.OverlayDeviceFacts{"e1": overSNMP(at)}, tenants, owners, Listed{}, at)
	manager := Edges(map[string]collectors.OverlayDeviceFacts{"e1": {Source: collectors.OverlaySourceController}}, tenants, owners, Listed{
		Transports: map[string]map[string][]collectors.OverlayTransport{"a": {"e1": {port("p1", "net-one", "up", "down", false), port("p2", "net-two", "up", "up", false)}}},
		Connections: map[string][]ctloverlay.Connection{"a": {{Edge: "e1", Controller: "ctl", Transport: "net-one"},
			{Edge: "e1", Controller: "ctl", Transport: "net-two", Up: true, ReadAt: at}}},
	}, at)
	want := []Fact{
		{TenantID: "a", Fact: FactTransport, Device: "e1", Port: "p1", Transport: "net-one", State: StateDown},
		{TenantID: "a", Fact: FactTransport, Device: "e1", Port: "p2", Transport: "net-two", State: StateUp, At: at.UTC().Format(time.RFC3339)},
		{TenantID: "a", Fact: FactSession, Device: "e1", Controller: "ctl", Transport: "net-one", State: StateDown},
		{TenantID: "a", Fact: FactSession, Device: "e1", Controller: "ctl", Transport: "net-two", State: StateUp, At: at.UTC().Format(time.RFC3339)},
	}
	routing := []Fact{ // the manager does not list these: open for its route
		{TenantID: "a", Fact: FactRouting, Device: "e1", Controller: "10.0.0.2", State: StateDown},
		{TenantID: "a", Fact: FactRouting, Device: "e1", Controller: "ctl", State: StateUp, At: at.UTC().Format(time.RFC3339)},
	}
	if got, _ := Build(Input{Now: at, Edges: manager}); !reflect.DeepEqual(got, want) {
		t.Errorf("manager: %+v", got)
	}
	if got, _ := Build(Input{Now: at, Edges: snmp}); !reflect.DeepEqual(got, append(want, routing...)) {
		t.Errorf("SNMP: %+v", got)
	}
}

func TestADeviceIsReadOverOneRouteOnly(t *testing.T) {
	listed := Listed{
		Transports: map[string]map[string][]collectors.OverlayTransport{"a": {"e1": {port("other", "net-nine", "up", "up", false)}, "e2": {port("p7", "net-one", "up", "up", false)}}},
		Connections: map[string][]ctloverlay.Connection{"a": {{Edge: "e1", Controller: "ctl", Transport: "net-nine"},
			{Edge: "e2", Controller: "ctl", Transport: "net-one", Up: true}}},
	}
	facts := map[string]collectors.OverlayDeviceFacts{"e1": overSNMP(at), "stranger": overSNMP(at)}
	got := Edges(facts, map[string]string{"e1": "a", "e2": "a"}, nil, listed, at)
	if _, there := got[""]; there || len(got) != 1 || len(got["a"]) != 2 {
		t.Fatalf("a device outside the inventory was told: %+v", got)
	}
	for _, x := range got["a"]["e1"].Transports {
		if x.Interface == "other" {
			t.Errorf("e1 is read over SNMP and was given the manager's port: %+v", got["a"]["e1"])
		}
	}
	for _, x := range got["a"]["e1"].Control {
		if x.Transport == "net-nine" {
			t.Errorf("e1 is read over SNMP and was given the manager's connection: %+v", got["a"]["e1"])
		}
	}
	if e2 := got["a"]["e2"]; len(e2.Transports) != 1 || len(e2.Control) != 1 || !e2.Control[0].Up {
		t.Errorf("e2 has only the manager: %+v", e2)
	}
}

// An edge that is cut off cannot say that its connections work, and its ports keep their
// transports.
func TestAnOldReadingKeepsThePortsAndNothingElse(t *testing.T) {
	facts := map[string]collectors.OverlayDeviceFacts{"e1": overSNMP(at.Add(-Current - time.Second))}
	got, _ := Build(Input{Now: at, Edges: Edges(facts, map[string]string{"e1": "a"}, nil, Listed{}, at)})
	want := []Fact{{TenantID: "a", Fact: FactTransport, Device: "e1", Port: "p1", Transport: "net-one"},
		{TenantID: "a", Fact: FactTransport, Device: "e1", Port: "p2", Transport: "net-two"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestAPortSaysDownOnlyWhenItIsAFailure(t *testing.T) {
	rows, _ := Build(Input{Now: at, Edges: map[string]map[string]Edge{"a": {"e1": {Transports: []collectors.OverlayTransport{
		port("p5", "net-five", "", "", false), port("p1", "net-one", "up", "up", false), port("p2", "net-two", "up", "down", false),
		port("p3", "net-three", "up", "down", true), port("p4", "net-four", "down", "down", false), port("", "net-six", "up", "up", false)}}}},
		Sites: map[string]map[string]string{"b": {"e1": "north", "e2": ""}},
	})
	tr := func(name, transport, state string) Fact {
		return Fact{TenantID: "a", Fact: FactTransport, Device: "e1", Port: name, Transport: transport, State: state}
	}
	up := tr("p1", "net-one", StateUp) // clears the port, and only from the time of the reading on
	up.At = at.UTC().Format(time.RFC3339)
	want := []Fact{
		up,
		tr("p2", "net-two", StateDown), tr("p3", "net-three", StateAtRest), tr("p4", "net-four", StateAtRest), tr("p5", "net-five", ""),
		{TenantID: "b", Fact: FactPlace, Device: "e1", Site: "north"},
	}
	if !reflect.DeepEqual(rows, want) {
		t.Fatalf("got %+v", rows)
	}
}

// A connection that one side refused is down, and says when both were heard. One of two
// connections over a transport that stands leaves nothing refused.
func TestARefusedConnectionSaysWhen(t *testing.T) {
	f := overSNMP(at)
	f.Control[0].RefusedAt = at.Add(-time.Minute)
	f.Control = append(f.Control, collectors.OverlayControl{SystemIP: "10.0.0.1", Role: "vsmart", Color: "net-one", RefusedAt: at.Add(-time.Hour)})
	f.Control[2].RefusedAt = at.Add(-time.Minute)
	got, _ := Build(Input{Now: at, Edges: Edges(map[string]collectors.OverlayDeviceFacts{"e1": f}, map[string]string{"e1": "a"}, nil, Listed{}, at)})
	var sessions []Fact
	for _, x := range got {
		if x.Fact == FactSession {
			sessions = append(sessions, x)
		}
	}
	want := []Fact{
		{TenantID: "a", Fact: FactSession, Device: "e1", Controller: "10.0.0.1", Transport: "net-one", State: StateRefused, At: at.Add(-time.Minute).UTC().Format(time.RFC3339)},
		{TenantID: "a", Fact: FactSession, Device: "e1", Controller: "10.0.0.1", Transport: "net-two", State: StateUp, At: at.UTC().Format(time.RFC3339)},
	}
	if !reflect.DeepEqual(sessions, want) {
		t.Errorf("got %+v", sessions)
	}
}
