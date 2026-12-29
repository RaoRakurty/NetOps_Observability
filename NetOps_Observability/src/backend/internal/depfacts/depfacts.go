// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package depfacts writes what the network says about itself as rows for the correlation
// engine's dependency reader (src/correlation/dependencies.py): the state of each SD-WAN
// tunnel and of each connection to a controller, which port of an edge carries which
// transport, where a device stands, and the other names it has.
//
// Events tell the engine that something changed. These rows tell it how things stand, so a
// fault that lasts is still visible hours after its last event, and a tunnel that works
// speaks against a cause that would have taken it down.
//
// Everything here is pure: no IO, no clock. The rows mean nothing by themselves. What a
// tunnel needs is data on the engine's side (dependency_table.json).
//
// TENANT (§3a): every row carries its owner, taken from the fold and the store, which are
// both partitioned by tenant. One tenant's tunnel never decides another tenant's row.
package depfacts

import (
	"sort"
	"time"

	"netops/backend/collectors"
	"netops/backend/internal/ctloverlay"
	"netops/backend/internal/tunnelview"
	"netops/backend/nms"
)

// Kinds of row.
const (
	FactTunnel    = "tunnel"
	FactTransport = "transport port"
	FactSession   = "controller session"
	FactPlace     = "place"
	FactName      = "name"
)

// States of a tunnel, or of a transport at an edge.
const (
	StateUp     = "up"
	StateDown   = "down"
	StateAtRest = "at rest" // not up on purpose: shut, or idle until traffic needs it
)

// MaxTunnels bounds the tunnel rows of one tenant. Tunnels that are not up come first, so
// a cut only removes tunnels that work: evidence is lost, never a fault.
const MaxTunnels = 20000

// Fact is one row. Fields that do not belong to its kind are left out.
type Fact struct {
	TenantID string `json:"tenant_id"`
	Fact     string `json:"fact"`
	Tunnel   string `json:"tunnel,omitempty"`
	State    string `json:"state,omitempty"`
	// LastSeen is set when the controller no longer lists the tunnel: State is then the
	// last one it gave, at this time.
	LastSeen string `json:"last_seen,omitempty"`
	Device   string `json:"device,omitempty"`
	Also     string `json:"also,omitempty"` // another name of Device
	// Port of Device that is connected to Transport. State is told only when the edge
	// says that this connection is down, or at rest. An interface that is up does not
	// show that the transport behind it works, so "up" is never told.
	Port      string `json:"port,omitempty"`
	Transport string `json:"transport,omitempty"`
	Site      string `json:"site,omitempty"`
	// Controller that Device is connected to over Transport.
	Controller string `json:"controller,omitempty"`
}

// Input is what the reconcile cycle has. The map keys are tenants.
type Input struct {
	Tunnels   map[string][]tunnelview.Tunnel
	SystemIPs map[string]map[string]string // tenant → system address → device id
	LastKnown map[string][]nms.StateRecord
	// Transports: tenant → device id → its own list of WAN interfaces.
	Transports map[string]map[string][]collectors.OverlayTransport
	Sites      map[string]map[string]string // tenant → device id → site
	Sessions   map[string][]ctloverlay.Connection
}

// Stats says what was left out, for the log.
type Stats struct {
	Tunnels    int
	Remembered int // of those, no longer listed by the controller
	Unclear    int // the two ends report different states: no row
	Cut        int // over MaxTunnels
}

// Build returns the rows in a stable order.
func Build(in Input) ([]Fact, Stats) {
	var st Stats
	var out []Fact
	for _, tenant := range tenantsOf(in) {
		rows, listed := map[string]Fact{}, map[string]bool{}
		for _, t := range in.Tunnels[tenant] {
			if t.TunnelID == "" {
				continue // no id both ends agree on
			}
			listed[t.TunnelID] = true
			state := stateOf(t)
			if state == "" {
				st.Unclear++
				continue
			}
			rows[t.TunnelID] = Fact{Fact: FactTunnel, Tunnel: t.TunnelID, State: state}
		}
		for id, r := range newest(in.LastKnown[tenant]) {
			if listed[id] {
				continue
			}
			state := rememberedState(r.CurrentState)
			if state == "" {
				continue // it worked when it was last listed, so nothing is known now
			}
			rows[id] = Fact{Fact: FactTunnel, Tunnel: id, State: state, LastSeen: r.LastSeen.UTC().Format(time.RFC3339)}
			st.Remembered++
		}
		tunnels := make([]Fact, 0, len(rows))
		for _, f := range rows {
			tunnels = append(tunnels, f)
		}
		sort.Slice(tunnels, func(i, j int) bool {
			if ui, uj := tunnels[i].State == StateUp, tunnels[j].State == StateUp; ui != uj {
				return uj
			}
			return tunnels[i].Tunnel < tunnels[j].Tunnel
		})
		if n := len(tunnels) - MaxTunnels; n > 0 {
			st.Cut += n
			tunnels = tunnels[:MaxTunnels]
		}
		st.Tunnels += len(tunnels)
		out = append(out, owned(tenant, tunnels)...)
		out = append(out, owned(tenant, transports(in.Transports[tenant]))...)
		out = append(out, owned(tenant, sessions(in.Sessions[tenant]))...)
		out = append(out, owned(tenant, places(in.Sites[tenant]))...)
		out = append(out, owned(tenant, names(in.SystemIPs[tenant]))...)
	}
	return out, st
}

// stateOf is the tunnel's state over the ends that reported it, "" when they contradict
// each other: one end up and the other down is a change in progress or a one-way fault,
// and neither is known to be the case.
func stateOf(t tunnelview.Tunnel) string {
	var up, down, rest bool
	for _, e := range [2]tunnelview.End{t.A, t.B} {
		switch {
		case !e.Reported || e.Sessions == 0:
		case e.Up > 0:
			up = true
		case e.AtRest == e.Sessions:
			rest = true
		default:
			down = true
		}
	}
	switch {
	case rest && !up: // the other end sees the session go down (RFC 5880, 6.8.16)
		return StateAtRest
	case up && !down && !rest:
		return StateUp
	case down && !up:
		return StateDown
	}
	return ""
}

// newest is each tunnel's most recent record. On equal times the worse state stands, so
// the order of the records does not matter.
func newest(recs []nms.StateRecord) map[string]nms.StateRecord {
	out := map[string]nms.StateRecord{}
	for _, r := range recs {
		if r.TunnelID == "" {
			continue
		}
		prev, ok := out[r.TunnelID]
		if !ok || r.LastSeen.After(prev.LastSeen) ||
			(r.LastSeen.Equal(prev.LastSeen) && r.CurrentState < prev.CurrentState) {
			out[r.TunnelID] = r
		}
	}
	return out
}

func rememberedState(s string) string {
	switch s {
	case "down":
		return StateDown
	case "admin-down":
		return StateAtRest
	}
	return ""
}

func transports(byDevice map[string][]collectors.OverlayTransport) []Fact {
	var out []Fact
	for dev, ts := range byDevice {
		for _, t := range ts {
			if dev == "" || t.Interface == "" || t.Color == "" {
				continue
			}
			f := Fact{Fact: FactTransport, Device: dev, Port: t.Interface, Transport: t.Color}
			switch {
			case t.AdminState == StateDown, t.LastResort && t.OperState == StateDown:
				f.State = StateAtRest
			case t.OperState == StateDown:
				f.State = StateDown
			}
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Device != b.Device {
			return a.Device < b.Device
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Transport < b.Transport
	})
	return out
}

// sessions keeps the order of the read, which is stable.
func sessions(cs []ctloverlay.Connection) []Fact {
	out := make([]Fact, 0, len(cs))
	for _, c := range cs {
		f := Fact{Fact: FactSession, Device: c.Edge, Controller: c.Controller, Transport: c.Transport, State: StateDown}
		if c.Up {
			f.State = StateUp
		}
		out = append(out, f)
	}
	return out
}

func places(sites map[string]string) []Fact {
	out := make([]Fact, 0, len(sites))
	for dev, site := range sites {
		if dev != "" && site != "" {
			out = append(out, Fact{Fact: FactPlace, Device: dev, Site: site})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Device < out[j].Device })
	return out
}

func names(owners map[string]string) []Fact {
	out := make([]Fact, 0, len(owners))
	for ip, dev := range owners {
		if ip != "" && dev != "" {
			out = append(out, Fact{Fact: FactName, Device: dev, Also: ip})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Also < out[j].Also })
	return out
}

// owned stamps the tenant. "" is the platform's own scope, which the engine calls global.
func owned(tenant string, fs []Fact) []Fact {
	if tenant == "" {
		tenant = "global"
	}
	for i := range fs {
		fs[i].TenantID = tenant
	}
	return fs
}

func tenantsOf(in Input) []string {
	set := map[string]bool{}
	for t := range in.Tunnels {
		set[t] = true
	}
	for t := range in.SystemIPs {
		set[t] = true
	}
	for t := range in.LastKnown {
		set[t] = true
	}
	for t := range in.Transports {
		set[t] = true
	}
	for t := range in.Sites {
		set[t] = true
	}
	for t := range in.Sessions {
		set[t] = true
	}
	out := make([]string, 0, len(set))
	for t := range set {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}
