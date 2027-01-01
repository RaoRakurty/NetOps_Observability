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
	"strings"
	"time"

	"netops/backend/internal/tunnelview"
)

// Kinds of row.
const (
	FactTunnel    = "tunnel"
	FactTransport = "transport port"
	FactSession   = "controller session"
	FactRouting   = "routing session"
	FactPlace     = "place"
	FactName      = "name"
)

// States of a tunnel, a session, or a transport at an edge.
const (
	StateUp     = "up"
	StateDown   = "down"
	StateAtRest = "at rest" // not up on purpose: shut, or idle until traffic needs it
	// StateRefused is told of a session with a controller: down, and both sides were heard at
	// the time At. One of them did not accept the certificate or the identity of the other.
	StateRefused = "refused"
)

// MaxTunnels bounds the tunnel rows of one tenant. Tunnels that are not up come first, so
// a cut only removes tunnels that work: evidence is lost, never a fault.
const MaxTunnels = 20000

// Memory is how long a lost tunnel is told after it left its lists. An edge and a manager
// both drop a lost tunnel while the fault lasts. Measured on 2026-12-29: of 20 tunnels lost
// at 06:34 the manager listed 9 at 14:15 and 5 at 23:06, and an edge that had lost 6 of 12
// listed 4 of them over SNMP, then 3.
const Memory = 24 * time.Hour

// Fact is one row. Fields that do not belong to its kind are left out.
type Fact struct {
	TenantID string `json:"tenant_id"`
	Fact     string `json:"fact"`
	Tunnel   string `json:"tunnel,omitempty"`
	State    string `json:"state,omitempty"`
	// LastSeen is set when nobody lists the tunnel any more: State is then the last one
	// that was told, at this time.
	LastSeen string `json:"last_seen,omitempty"`
	Device   string `json:"device,omitempty"`
	Also     string `json:"also,omitempty"` // another name of Device
	// Port of Device that is connected to Transport. State is that of the port. One that is
	// down or at rest takes the connection with it. One that is up says nothing of the
	// transport behind it, and clears the port itself from the time At on.
	Port      string `json:"port,omitempty"`
	Transport string `json:"transport,omitempty"`
	Site      string `json:"site,omitempty"`
	// Controller that Device has a session with, over Transport if the session has one.
	Controller string `json:"controller,omitempty"`
	// At is when State was read, for a state that says that something worked. An edge is read
	// every minute and a half: what worked before a loss does not speak about the loss.
	At string `json:"at,omitempty"`
}

// Input is what the reconcile cycle has. The map keys are tenants.
type Input struct {
	Now       time.Time
	Tunnels   map[string][]tunnelview.Tunnel
	Edges     map[string]map[string]Edge   // device id → what its one route says (routes.go)
	SystemIPs map[string]map[string]string // system address → device id
	Serials   map[string]Serials
	Sites     map[string]map[string]string // device id → site
	// Previous are the rows of the last export, made at PreviousAt. They are the memory of
	// the tunnels that nobody lists any more, on either route.
	Previous   []Fact
	PreviousAt time.Time
}

// Serials are the serial numbers of one tenant's devices: some messages name a device by it.
type Serials map[string]string

// Add records whose serial number it is. Two devices with one number (an asset that was entered
// twice) leave it without an owner.
func (s Serials) Add(serial, device string) {
	serial = strings.TrimSpace(serial)
	if serial == "" || device == "" {
		return
	}
	if held, ok := s[serial]; ok && held != device {
		device = ""
	}
	s[serial] = device
}

// Stats says what was left out, for the log.
type Stats struct {
	Tunnels    int
	Remembered int // of those, no longer listed by anyone
	Unclear    int // the two ends report different states: no row
	Cut        int // over MaxTunnels
}

// Build returns the rows in a stable order.
func Build(in Input) ([]Fact, Stats) {
	var st Stats
	var out []Fact
	oldest := in.Now.Add(-Current)
	previous := map[string][]Fact{}
	for _, f := range in.Previous {
		if f.Fact == FactTunnel && f.Tunnel != "" && (f.State == StateDown || f.State == StateAtRest) {
			previous[f.TenantID] = append(previous[f.TenantID], f)
		}
	}
	for _, tenant := range tenantsOf(in) {
		rows, listed := map[string]Fact{}, map[string]bool{}
		for _, t := range in.Tunnels[tenant] {
			if t.TunnelID == "" {
				continue // no id both ends agree on
			}
			state, at, told := stateOf(t, oldest)
			if !told {
				continue
			}
			listed[t.TunnelID] = true
			if state == "" {
				st.Unclear++
				continue
			}
			f := Fact{Fact: FactTunnel, Tunnel: t.TunnelID, State: state}
			if state == StateUp {
				f.At = at.UTC().Format(time.RFC3339)
			}
			rows[t.TunnelID] = f
		}
		for _, f := range previous[owner(tenant)] {
			if listed[f.Tunnel] {
				continue
			}
			seen := in.PreviousAt
			if f.LastSeen != "" {
				at, err := time.Parse(time.RFC3339, f.LastSeen)
				if err != nil {
					continue
				}
				seen = at
			}
			if seen.Before(in.Now.Add(-Memory)) {
				continue
			}
			rows[f.Tunnel] = Fact{Fact: FactTunnel, Tunnel: f.Tunnel, State: f.State, LastSeen: seen.UTC().Format(time.RFC3339)}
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
		out = append(out, owned(tenant, edges(in.Edges[tenant]))...)
		out = append(out, owned(tenant, places(in.Sites[tenant]))...)
		out = append(out, owned(tenant, names(in.SystemIPs[tenant]))...)
		out = append(out, owned(tenant, names(in.Serials[tenant]))...)
	}
	return out, st
}

// stateOf is the tunnel's state over the ends that were read since oldest. told is false
// when no end was: then nothing is known of it now. The state is "" when the ends
// contradict each other: one end up and the other down is a change in progress or a one-way
// fault, and neither is known to be the case. at is when an end last said that it is up.
func stateOf(t tunnelview.Tunnel, oldest time.Time) (state string, at time.Time, told bool) {
	var up, down, rest bool
	for _, e := range [2]tunnelview.End{t.A, t.B} {
		switch {
		case !e.Reported || e.Sessions == 0 || e.ReadAt.Before(oldest):
		case e.Up > 0:
			up = true
			if e.ReadAt.After(at) {
				at = e.ReadAt
			}
		case e.AtRest == e.Sessions:
			rest = true
		default:
			down = true
		}
	}
	switch {
	case rest && !up: // the other end sees the session go down (RFC 5880, 6.8.16)
		return StateAtRest, at, true
	case up && !down && !rest:
		return StateUp, at, true
	case down && !up:
		return StateDown, at, true
	}
	return "", at, up || down || rest
}

// edges tells the ports and the sessions of each device, in the order of their names.
func edges(byDevice map[string]Edge) []Fact {
	devs := make([]string, 0, len(byDevice))
	for dev := range byDevice {
		if dev != "" {
			devs = append(devs, dev)
		}
	}
	sort.Strings(devs)
	var out []Fact
	for _, dev := range devs {
		e := byDevice[dev]
		ports := make([]Fact, 0, len(e.Transports))
		for _, t := range e.Transports {
			if t.Interface == "" || t.Color == "" {
				continue
			}
			f := Fact{Fact: FactTransport, Device: dev, Port: t.Interface, Transport: t.Color}
			switch {
			case t.AdminState == StateDown, t.LastResort && t.OperState == StateDown:
				f.State = StateAtRest
			case t.OperState == StateDown:
				f.State = StateDown
			case t.OperState == StateUp && !t.ReadAt.IsZero():
				f.State, f.At = StateUp, t.ReadAt.UTC().Format(time.RFC3339)
			}
			ports = append(ports, f)
		}
		sort.Slice(ports, func(i, j int) bool {
			if ports[i].Port != ports[j].Port {
				return ports[i].Port < ports[j].Port
			}
			return ports[i].Transport < ports[j].Transport
		})
		out = append(out, ports...)
		out = append(out, sessions(FactSession, dev, e.Control)...)
		out = append(out, sessions(FactRouting, dev, e.Routing)...)
	}
	return out
}

func sessions(fact, dev string, ss []Session) []Fact {
	out := make([]Fact, 0, len(ss))
	for _, s := range ss {
		f := Fact{Fact: fact, Device: dev, Controller: s.Controller, Transport: s.Transport, State: StateDown}
		switch {
		case s.Up:
			f.State = StateUp
			if !s.ReadAt.IsZero() {
				f.At = s.ReadAt.UTC().Format(time.RFC3339)
			}
		case !s.RefusedAt.IsZero():
			f.State, f.At = StateRefused, s.RefusedAt.UTC().Format(time.RFC3339)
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

// global is what the engine calls the platform's own scope, "" here.
const global = "global"

func owner(tenant string) string {
	if tenant == "" {
		return global
	}
	return tenant
}

func owned(tenant string, fs []Fact) []Fact {
	for i := range fs {
		fs[i].TenantID = owner(tenant)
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
	for t := range in.Serials {
		set[t] = true
	}
	for t := range in.Edges {
		set[t] = true
	}
	for t := range in.Sites {
		set[t] = true
	}
	for _, f := range in.Previous { // a tenant whose edges are all out of reach
		if f.TenantID == global {
			set[""] = true
		} else if f.TenantID != "" {
			set[f.TenantID] = true
		}
	}
	out := make([]string, 0, len(set))
	for t := range set {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}
