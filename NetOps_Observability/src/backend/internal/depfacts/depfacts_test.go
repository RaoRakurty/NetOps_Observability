// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package depfacts

import (
	"fmt"
	"reflect"
	"testing"
	"time"

	"netops/backend/collectors"
	"netops/backend/internal/ctloverlay"
	"netops/backend/internal/tunnelview"
	"netops/backend/nms"
)

var at = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func end(sessions, up, rest int) tunnelview.End {
	return tunnelview.End{Reported: true, Sessions: sessions, Up: up, AtRest: rest}
}

func build(t *testing.T, in Input) (map[string]Fact, Stats) {
	t.Helper()
	rows, st := Build(in)
	out := map[string]Fact{}
	for _, r := range rows {
		if r.Fact == FactTunnel {
			out[r.TenantID+" "+r.Tunnel] = r
		}
	}
	return out, st
}

func TestStateOfATunnelFromItsTwoEnds(t *testing.T) {
	none := tunnelview.End{}
	for name, c := range map[string]struct {
		a, b tunnelview.End
		want string
	}{
		"both up":                  {end(1, 1, 0), end(1, 1, 0), StateUp},
		"one end reports":          {end(1, 0, 0), none, StateDown},
		"both down":                {end(1, 0, 0), end(1, 0, 0), StateDown},
		"the ends disagree":        {end(1, 1, 0), end(1, 0, 0), ""},
		"shut at one end":          {end(1, 0, 1), end(1, 0, 0), StateAtRest},
		"idle at both ends":        {end(1, 0, 1), end(1, 0, 1), StateAtRest},
		"shut here and up there":   {end(1, 0, 1), end(1, 1, 0), ""},
		"one of two sessions up":   {end(2, 1, 0), end(2, 1, 0), StateUp},
		"one shut, the other lost": {end(2, 0, 1), end(2, 0, 1), StateDown},
		"nobody reports":           {none, none, ""},
	} {
		if got := stateOf(tunnelview.Tunnel{A: c.a, B: c.b}); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

func TestALostTunnelIsRememberedAfterItsListing(t *testing.T) {
	rec := func(id, state string, ago time.Duration) nms.StateRecord {
		return nms.StateRecord{TunnelID: id, CurrentState: state, LastSeen: at.Add(-ago)}
	}
	got, st := build(t, Input{
		Tunnels: map[string][]tunnelview.Tunnel{"a": {{TunnelID: "listed", A: end(1, 1, 0), B: end(1, 1, 0)}}},
		LastKnown: map[string][]nms.StateRecord{"a": {
			rec("listed", "down", time.Hour),                               // the listing decides
			rec("gone", "down", time.Hour), rec("gone", "up", 5*time.Hour), // the newest record decides
			rec("removed", "up", time.Hour), // it worked: nothing is known
			rec("shut", "admin-down", time.Hour), rec("", "down", 0),
		}},
	})
	want := map[string]Fact{
		"a listed": {TenantID: "a", Fact: FactTunnel, Tunnel: "listed", State: StateUp},
		"a gone":   {TenantID: "a", Fact: FactTunnel, Tunnel: "gone", State: StateDown, LastSeen: "2026-01-02T02:04:05Z"},
		"a shut":   {TenantID: "a", Fact: FactTunnel, Tunnel: "shut", State: StateAtRest, LastSeen: "2026-01-02T02:04:05Z"},
	}
	if !reflect.DeepEqual(got, want) || st.Remembered != 2 || st.Tunnels != 3 {
		t.Fatalf("got %+v %+v", got, st)
	}
}

// §3a: two tenants use the same system addresses and transports. Each keeps its own state.
func TestTenantsWithTheSameTunnelIDStayApart(t *testing.T) {
	const id = "10.0.0.1/net-one|10.0.0.2/net-one"
	rows, _ := Build(Input{
		Tunnels: map[string][]tunnelview.Tunnel{
			"a": {{TunnelID: id, A: end(1, 0, 0)}}, "b": {{TunnelID: id, A: end(1, 1, 0)}}},
		SystemIPs: map[string]map[string]string{"a": {"10.0.0.1": "edge-a"}, "b": {"10.0.0.1": "edge-b"}},
		LastKnown: map[string][]nms.StateRecord{"c": {{TunnelID: id, CurrentState: "down", LastSeen: at}}},
	})
	want := []Fact{
		{TenantID: "a", Fact: FactTunnel, Tunnel: id, State: StateDown}, {TenantID: "a", Fact: FactName, Device: "edge-a", Also: "10.0.0.1"},
		{TenantID: "b", Fact: FactTunnel, Tunnel: id, State: StateUp}, {TenantID: "b", Fact: FactName, Device: "edge-b", Also: "10.0.0.1"},
		{TenantID: "c", Fact: FactTunnel, Tunnel: id, State: StateDown, LastSeen: "2026-01-02T03:04:05Z"},
	}
	if !reflect.DeepEqual(rows, want) {
		t.Fatalf("got %+v", rows)
	}
}

func TestACutKeepsTheTunnelsThatAreNotUp(t *testing.T) {
	ts := make([]tunnelview.Tunnel, 0, MaxTunnels+5)
	for i := range MaxTunnels + 4 {
		ts = append(ts, tunnelview.Tunnel{TunnelID: fmt.Sprintf("a%05d", i), A: end(1, 1, 0)})
	}
	ts = append(ts, tunnelview.Tunnel{TunnelID: "z", A: end(1, 0, 0)}, tunnelview.Tunnel{A: end(1, 0, 0)})
	rows, st := Build(Input{Tunnels: map[string][]tunnelview.Tunnel{"": ts}})
	if len(rows) != MaxTunnels || st.Cut != 5 || rows[0].Tunnel != "z" || rows[0].TenantID != "global" {
		t.Fatalf("%d rows, %+v, first %+v", len(rows), st, rows[0])
	}
}

func TestAnEdgesOwnListOfTransports(t *testing.T) {
	row := func(port, color, admin, oper string, last bool) collectors.OverlayTransport {
		return collectors.OverlayTransport{Interface: port, Color: color, AdminState: admin, OperState: oper, LastResort: last}
	}
	rows, _ := Build(Input{
		Transports: map[string]map[string][]collectors.OverlayTransport{"a": {"e1": {
			row("p5", "net-five", "", "", false), row("p1", "net-one", "up", "up", false), row("p2", "net-two", "up", "down", false),
			row("p3", "net-three", "up", "down", true), row("p4", "net-four", "down", "down", false), row("", "net-six", "up", "up", false)}}},
		Sites: map[string]map[string]string{"b": {"e1": "north", "e2": ""}},
	})
	tr := func(port, transport, state string) Fact {
		return Fact{TenantID: "a", Fact: FactTransport, Device: "e1", Port: port, Transport: transport, State: state}
	}
	want := []Fact{
		tr("p1", "net-one", ""), // up at the edge: says nothing about the transport behind it
		tr("p2", "net-two", StateDown), tr("p3", "net-three", StateAtRest), tr("p4", "net-four", StateAtRest), tr("p5", "net-five", ""),
		{TenantID: "b", Fact: FactPlace, Device: "e1", Site: "north"},
	}
	if !reflect.DeepEqual(rows, want) {
		t.Fatalf("got %+v", rows)
	}
}

func TestAConnectionToAControllerIsToldAsItStands(t *testing.T) {
	rows, _ := Build(Input{Sessions: map[string][]ctloverlay.Connection{
		"a": {{Edge: "e1", Controller: "ctl", Transport: "net-one", Up: true}, {Edge: "e1", Controller: "ctl", Transport: "net-two"}},
		"b": {{Edge: "e1", Controller: "ctl", Transport: "net-one"}},
	}})
	want := []Fact{
		{TenantID: "a", Fact: FactSession, Device: "e1", Controller: "ctl", Transport: "net-one", State: StateUp},
		{TenantID: "a", Fact: FactSession, Device: "e1", Controller: "ctl", Transport: "net-two", State: StateDown},
		{TenantID: "b", Fact: FactSession, Device: "e1", Controller: "ctl", Transport: "net-one", State: StateDown},
	}
	if !reflect.DeepEqual(rows, want) {
		t.Fatalf("got %+v", rows)
	}
}
