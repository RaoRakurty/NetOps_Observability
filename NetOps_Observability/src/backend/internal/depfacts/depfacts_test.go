// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package depfacts

import (
	"fmt"
	"reflect"
	"testing"
	"time"

	"netops/backend/internal/tunnelview"
)

var at = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func end(sessions, up, rest int) tunnelview.End {
	return tunnelview.End{Reported: true, Sessions: sessions, Up: up, AtRest: rest, ReadAt: at}
}

func build(t *testing.T, in Input) (map[string]Fact, Stats) {
	t.Helper()
	in.Now = at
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
	old := func(e tunnelview.End) tunnelview.End { e.ReadAt = at.Add(-Current - time.Second); return e }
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
		// An edge out of reach keeps its last reading, in which everything worked.
		"up at an end not read since":   {old(end(1, 1, 0)), end(1, 0, 0), StateDown},
		"neither end was read lately":   {old(end(1, 1, 0)), old(end(1, 0, 0)), ""},
		"down at an end not read since": {old(end(1, 0, 0)), end(1, 1, 0), StateUp},
	} {
		if got, _, _ := stateOf(tunnelview.Tunnel{A: c.a, B: c.b}, at.Add(-Current)); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

// The engine must know when a tunnel worked: a reading from before a loss is no evidence that
// the tunnel survived it.
func TestATunnelThatWorksSaysWhenItWasRead(t *testing.T) {
	read := func(e tunnelview.End, ago time.Duration) tunnelview.End { e.ReadAt = at.Add(-ago); return e }
	got, _ := build(t, Input{Tunnels: map[string][]tunnelview.Tunnel{"a": {
		{TunnelID: "both", A: read(end(1, 1, 0), 80*time.Second), B: read(end(1, 1, 0), 20*time.Second)},
		{TunnelID: "one", A: read(end(1, 1, 0), 80*time.Second)},
		{TunnelID: "lost", A: read(end(1, 0, 0), 80*time.Second)}}}})
	for id, want := range map[string]string{"both": "2026-01-02T03:03:45Z", "one": "2026-01-02T03:02:45Z", "lost": ""} {
		if got["a "+id].At != want {
			t.Errorf("%s: at %q, want %q", id, got["a "+id].At, want)
		}
	}
}

func TestALostTunnelIsRememberedAfterItsListing(t *testing.T) {
	was := func(id, state, seen string) Fact {
		return Fact{TenantID: "a", Fact: FactTunnel, Tunnel: id, State: state, LastSeen: seen}
	}
	listed := func(id string, a, b tunnelview.End) tunnelview.Tunnel {
		return tunnelview.Tunnel{TunnelID: id, A: a, B: b}
	}
	silent := end(1, 1, 0)
	silent.ReadAt = at.Add(-time.Hour)
	in := Input{
		Tunnels: map[string][]tunnelview.Tunnel{"a": {listed("back", end(1, 1, 0), end(1, 1, 0)), listed("changing", end(1, 1, 0), end(1, 0, 0)),
			listed("out of reach", silent, silent)}},
		PreviousAt: at.Add(-time.Minute),
		Previous: []Fact{
			was("back", StateDown, ""), was("changing", StateDown, ""), // a list decides, even when it is not clear
			was("gone", StateDown, ""), was("gone before", StateDown, "2026-01-01T04:00:00Z"),
			was("long gone", StateDown, "2026-01-01T03:00:00Z"), was("bad time", StateDown, "yesterday"),
			was("removed", StateUp, ""), // it worked: nothing is known
			was("shut", StateAtRest, ""), was("out of reach", StateDown, ""), {TenantID: "a", Fact: FactName, Device: "e", Also: "x"},
		},
	}
	got, st := build(t, in)
	const now = "2026-01-02T03:03:05Z"
	want := map[string]Fact{
		"a back":         {TenantID: "a", Fact: FactTunnel, Tunnel: "back", State: StateUp, At: "2026-01-02T03:04:05Z"},
		"a gone":         was("gone", StateDown, now),
		"a gone before":  was("gone before", StateDown, "2026-01-01T04:00:00Z"),
		"a shut":         was("shut", StateAtRest, now),
		"a out of reach": was("out of reach", StateDown, now),
	}
	if !reflect.DeepEqual(got, want) || st.Remembered != 4 || st.Unclear != 1 {
		t.Fatalf("got %+v %+v", got, st)
	}
	// The next export starts from this one: the time does not move with it.
	in.Previous = nil
	for _, f := range got {
		in.Previous = append(in.Previous, f)
	}
	in.Tunnels, in.PreviousAt = nil, at
	if again, _ := build(t, in); again["a gone"] != want["a gone"] {
		t.Fatalf("got %+v", again)
	}
}

// §3a: two tenants use the same system addresses and transports. Each keeps its own state.
func TestTenantsWithTheSameTunnelIDStayApart(t *testing.T) {
	const id = "10.0.0.1/net-one|10.0.0.2/net-one"
	rows, _ := Build(Input{Now: at, PreviousAt: at,
		Tunnels: map[string][]tunnelview.Tunnel{
			"a": {{TunnelID: id, A: end(1, 0, 0)}}, "b": {{TunnelID: id, A: end(1, 1, 0)}}},
		SystemIPs: map[string]map[string]string{"a": {"10.0.0.1": "edge-a"}, "b": {"10.0.0.1": "edge-b"}},
		Previous:  []Fact{{TenantID: "c", Fact: FactTunnel, Tunnel: id, State: StateDown}, {TenantID: "b", Fact: FactTunnel, Tunnel: id, State: StateDown}},
	})
	want := []Fact{
		{TenantID: "a", Fact: FactTunnel, Tunnel: id, State: StateDown}, {TenantID: "a", Fact: FactName, Device: "edge-a", Also: "10.0.0.1"},
		{TenantID: "b", Fact: FactTunnel, Tunnel: id, State: StateUp, At: "2026-01-02T03:04:05Z"}, {TenantID: "b", Fact: FactName, Device: "edge-b", Also: "10.0.0.1"},
		{TenantID: "c", Fact: FactTunnel, Tunnel: id, State: StateDown, LastSeen: "2026-01-02T03:04:05Z"},
	}
	if !reflect.DeepEqual(rows, want) {
		t.Fatalf("got %+v", rows)
	}
}

// §3a: a message can name a device by its serial number. The number of another tenant's device names
// nobody here, and one that two devices claim names neither.
func TestASerialNumberIsAnotherNameOfItsDevice(t *testing.T) {
	a, b := Serials{}, Serials{}
	a.Add(" 007251000362133 ", "fw-a")
	a.Add("007251000362133", "fw-a")
	a.Add("", "fw-c")
	a.Add("0072", "fw-d")
	a.Add("0072", "fw-e")
	a.Add("0072", "fw-d")
	b.Add("007251000362133", "fw-b")
	rows, _ := Build(Input{Now: at, Serials: map[string]Serials{"a": a, "b": b}})
	want := []Fact{{TenantID: "a", Fact: FactName, Device: "fw-a", Also: "007251000362133"}, {TenantID: "b", Fact: FactName, Device: "fw-b", Also: "007251000362133"}}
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
	rows, st := Build(Input{Now: at, Tunnels: map[string][]tunnelview.Tunnel{"": ts}})
	if len(rows) != MaxTunnels || st.Cut != 5 || rows[0].Tunnel != "z" || rows[0].TenantID != "global" {
		t.Fatalf("%d rows, %+v, first %+v", len(rows), st, rows[0])
	}
}
