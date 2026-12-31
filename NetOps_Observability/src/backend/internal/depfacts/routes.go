// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package depfacts

import (
	"sort"
	"time"

	"netops/backend/collectors"
	"netops/backend/internal/ctloverlay"
)

// routes.go — an SD-WAN edge is read over ONE of two routes, never over both.
//
//	SNMP      the edge's own tables (collectors/sdwan_overlay.go, _omp.go, _control.go)
//	manager   what an NMS integration lists for it (internal/ctloverlay)
//
// Most customers have one of them. Each route must therefore tell everything the engine
// needs by itself, and both end in the same `Edge`, so nothing behind this file knows which
// one it was. Where a device has both, the manager's is taken for all of it, as the
// overlay's own merge does: two lists of one device can be minutes apart, and a mix of
// them would show a state the network was never in.

// Current is how old a reading may be and still say how things stand now. Both routes are
// read every one to two minutes. An edge that stopped answering keeps its last reading, in
// which everything may still work.
const Current = 10 * time.Minute

// Edge is what one device says about its own way into the overlay.
type Edge struct {
	Transports []collectors.OverlayTransport
	Control    []Session // one per controller and transport
	Routing    []Session // one per controller, over any transport
}

// Session joins an edge to a controller.
type Session struct {
	Controller string // inventory id, else the system address
	Transport  string // "" for a routing session
	Up         bool
	ReadAt     time.Time // when it was last seen up; zero when it is not up
	// RefusedAt is set when it is not up because one side did not accept the certificate or the
	// identity of the other, and says when.
	RefusedAt time.Time
}

// Listed is what the controllers list, by tenant.
type Listed struct {
	Transports  map[string]map[string][]collectors.OverlayTransport // tenant → device
	Connections map[string][]ctloverlay.Connection
}

// Edges returns tenant → device id → what the device's one route says. tenantOf holds the
// tenant of every device in the inventory; a device outside of it is left out. systemIPs
// is tenant → system address → device id.
func Edges(facts map[string]collectors.OverlayDeviceFacts, tenantOf map[string]string, systemIPs map[string]map[string]string,
	listed Listed, now time.Time) map[string]map[string]Edge {
	out := map[string]map[string]Edge{}
	put := func(tenant, dev string, e Edge) {
		if out[tenant] == nil {
			out[tenant] = map[string]Edge{}
		}
		out[tenant][dev] = e
	}
	overSNMP := map[string]bool{}
	for dev, f := range facts {
		if tenant, known := tenantOf[dev]; known && f.Source != collectors.OverlaySourceController {
			overSNMP[dev] = true
			put(tenant, dev, snmpEdge(f, systemIPs[tenant], now))
		}
	}
	for tenant, byDevice := range listed.Transports {
		for dev, ts := range byDevice {
			if !overSNMP[dev] {
				e := out[tenant][dev]
				e.Transports = ts
				put(tenant, dev, e)
			}
		}
	}
	for tenant, cs := range listed.Connections {
		for _, c := range cs {
			if !overSNMP[c.Edge] {
				e := out[tenant][c.Edge]
				e.Control = append(e.Control, Session{Controller: c.Controller, Transport: c.Transport, Up: c.Up, ReadAt: c.ReadAt})
				put(tenant, c.Edge, e)
			}
		}
	}
	return out
}

func snmpEdge(f collectors.OverlayDeviceFacts, owners map[string]string, now time.Time) Edge {
	current := func(at time.Time) bool { return !at.Before(now.Add(-Current)) }
	name := func(sysIP string) string {
		if dev := owners[sysIP]; dev != "" {
			return dev
		}
		return sysIP
	}
	var e Edge
	for _, t := range f.Transports {
		if current(f.SessionsAt) { // read together with the sessions
			t.ReadAt = f.SessionsAt
		} else {
			t = collectors.OverlayTransport{Interface: t.Interface, Color: t.Color}
		}
		e.Transports = append(e.Transports, t)
	}
	if current(f.ControlAt) {
		// Two connections to one controller over one transport are one way to reach it.
		up, refused := map[Session]bool{}, map[Session]time.Time{}
		for _, c := range f.Control {
			k := Session{Controller: name(c.SystemIP), Transport: c.Color}
			up[k] = up[k] || c.Up
			if c.RefusedAt.After(refused[k]) {
				refused[k] = c.RefusedAt
			}
		}
		e.Control = bySession(up, f.ControlAt)
		for i, s := range e.Control {
			if !s.Up {
				e.Control[i].RefusedAt = refused[s]
			}
		}
	}
	if current(f.OMPAt) {
		up := map[Session]bool{}
		for _, p := range f.OMPPeers {
			if p.Type == "vsmart" {
				up[Session{Controller: name(p.SystemIP)}] = p.Up()
			}
		}
		e.Routing = bySession(up, f.OMPAt)
	}
	return e
}

func bySession(up map[Session]bool, readAt time.Time) []Session {
	out := make([]Session, 0, len(up))
	for s, ok := range up {
		if s.Up = ok; ok {
			s.ReadAt = readAt
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Controller != out[j].Controller {
			return out[i].Controller < out[j].Controller
		}
		return out[i].Transport < out[j].Transport
	})
	return out
}
