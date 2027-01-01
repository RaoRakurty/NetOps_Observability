// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ctloverlay

import (
	"context"
	"net"
	"sort"
	"strings"
	"time"

	"netops/backend/collectors"
	"netops/backend/nms"
)

// standing.go — how the controllers' stored records say the overlay stands now, for the
// engine's shared-cause step (internal/depfacts): the ports and transports of each edge,
// and its connections to the controllers.

// sameReading is how far apart the times of the rows of one reading can be.
const sameReading = time.Minute

// Connection is one control connection of an edge that is known to stand, or to be lost.
type Connection struct {
	Edge, Controller string // inventory id, else the system address
	Transport        string
	Up               bool
	ReadAt           time.Time // when it was last listed as up; zero when it is not up
}

// StandingStore is the slice of the NMS store these reads use.
type StandingStore interface {
	SessionStore
	ControlSessions(ctx context.Context, tenant string, since time.Time, limit int) ([]nms.StateRecord, bool, error)
	WANInterfaces(ctx context.Context, tenant string, since time.Time, limit int) ([]nms.StateRecord, bool, error)
}

// Transports returns tenant → device id → the edge's WAN interfaces, as its controller
// last listed them. Which port carries which transport lasts for LinkWindow, so that it
// outlives the outage it explains. Its state is told only from a reading within Window.
func Transports(ctx context.Context, st StandingStore, res KeyResolver, now time.Time) (map[string]map[string][]collectors.OverlayTransport, LinkStats, error) {
	var stats LinkStats
	out := map[string]map[string][]collectors.OverlayTransport{}
	err := eachTenant(ctx, st, func(tenant string, enabled map[string]bool) error {
		recs, truncated, err := st.WANInterfaces(ctx, tenant, now.Add(-LinkWindow), RowCap)
		if err != nil {
			return err
		}
		if truncated {
			stats.Truncated++
		}
		newest := map[string]time.Time{} // edge → its last reading
		for _, r := range recs {
			if sys, _, ok := nms.WANInterfaceOf(r); ok && enabled[r.IntegrationID] && r.LastSeen.After(newest[sys]) {
				newest[sys] = r.LastSeen
			}
		}
		seen := map[[2]string]bool{}
		for _, r := range recs { // newest first: of two integrations the last reading stands
			sys, port, ok := nms.WANInterfaceOf(r)
			if !ok || !enabled[r.IntegrationID] || r.LocalColor == "" || seen[[2]string{sys, port}] ||
				r.LastSeen.Before(newest[sys].Add(-sameReading)) {
				continue // the last one: no longer in the edge's list
			}
			seen[[2]string{sys, port}] = true
			t := collectors.OverlayTransport{Interface: port, Color: r.LocalColor}
			if !r.LastSeen.Before(now.Add(-Window)) {
				t.ReadAt = r.LastSeen
				switch r.CurrentState {
				case "up":
					t.AdminState, t.OperState = "up", "up"
				case "down":
					t.AdminState, t.OperState = "up", "down"
				case "admin-down":
					t.AdminState = "down"
				case nms.WANStandby:
					t.OperState, t.LastResort = "down", true
				}
			}
			if out[tenant] == nil {
				out[tenant] = map[string][]collectors.OverlayTransport{}
			}
			dev := deviceOf(res, tenant, sys)
			out[tenant][dev] = append(out[tenant][dev], t)
		}
		return nil
	})
	if err != nil {
		return nil, stats, err
	}
	return out, stats, nil
}

// Connections returns, per tenant, the control connections whose state now is known.
//
// A controller drops a lost connection from its list, and one that moved to another
// transport as well. So a connection stands only when every end that ever reported it still
// has it in its last reading. An edge that cannot be reached keeps an old reading in which
// everything works; the controller's end of the same connection contradicts it.
//
// Only edges build tunnels, so the end that has one is the edge. The other end is the
// controller, and a connection between two controllers is left out.
func Connections(ctx context.Context, st StandingStore, res KeyResolver, now time.Time) (map[string][]Connection, LinkStats, error) {
	var stats LinkStats
	out := map[string][]Connection{}
	err := eachTenant(ctx, st, func(tenant string, enabled map[string]bool) error {
		tunnels, cut1, err := st.OverlaySessions(ctx, tenant, now.Add(-LinkWindow), RowCap)
		if err != nil {
			return err
		}
		recs, cut2, err := st.ControlSessions(ctx, tenant, now.Add(-LinkWindow), RowCap)
		if err != nil {
			return err
		}
		if cut1 || cut2 {
			stats.Truncated++
		}
		edges := map[string]bool{}
		for _, r := range tunnels {
			if a, b, ok := TunnelEnds(r.TunnelID, r.PeerID); ok {
				edges[a], edges[b] = true, true
			}
		}
		if found := standing(recs, enabled, edges, now); len(found) > 0 {
			for i := range found {
				found[i].Edge, found[i].Controller = deviceOf(res, tenant, found[i].Edge), deviceOf(res, tenant, found[i].Controller)
			}
			out[tenant] = found
		}
		return nil
	})
	if err != nil {
		return nil, stats, err
	}
	return out, stats, nil
}

// standing folds one tenant's rows. Its ends are system addresses.
func standing(recs []nms.StateRecord, enabled, edges map[string]bool, now time.Time) []Connection {
	type reading struct{ integration, reporter string }
	newest := map[reading]time.Time{}
	keep := make([]nms.StateRecord, 0, len(recs))
	for _, r := range recs {
		by := reading{r.IntegrationID, reportingKey(r)}
		if r.StateKind != "control_conn" || !enabled[r.IntegrationID] || by.reporter == "" {
			continue
		}
		keep = append(keep, r)
		if r.LastSeen.After(newest[by]) {
			newest[by] = r.LastSeen
		}
	}
	type verdict struct {
		up, down, unsure bool
		upAt             time.Time
	}
	said := map[Connection]*verdict{}
	for _, r := range keep {
		reporter, peer := reportingKey(r), strings.TrimSpace(r.PeerID)
		c := Connection{Edge: reporter, Controller: peer, Transport: r.LocalColor}
		if edges[peer] {
			c = Connection{Edge: peer, Controller: reporter, Transport: r.RemoteColor}
		}
		if edges[reporter] == edges[peer] || c.Transport == "" {
			continue
		}
		if ip := net.ParseIP(c.Controller); ip == nil || ip.IsUnspecified() {
			continue // the orchestrator gives no address of its own
		}
		v := said[c]
		if v == nil {
			v = &verdict{}
			said[c] = v
		}
		last := newest[reading{r.IntegrationID, reporter}]
		switch {
		case last.Before(now.Add(-Window)) || r.LastSeen.Before(last.Add(-sameReading)):
			v.unsure = true
		case r.CurrentState == "up":
			v.up = true
			if r.LastSeen.After(v.upAt) {
				v.upAt = r.LastSeen
			}
		default:
			v.down = true
		}
	}
	out := make([]Connection, 0, len(said))
	for c, v := range said {
		if v.up != v.down && (v.down || !v.unsure) {
			if c.Up = v.up; v.up {
				c.ReadAt = v.upAt
			}
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Edge != b.Edge {
			return a.Edge < b.Edge
		}
		if a.Controller != b.Controller {
			return a.Controller < b.Controller
		}
		return a.Transport < b.Transport
	})
	return out
}

// eachTenant calls do once per tenant with an enabled integration, in a stable order,
// with the ids of all enabled integrations.
func eachTenant(ctx context.Context, st SessionStore, do func(tenant string, enabled map[string]bool) error) error {
	ints, err := st.ListEnabled(ctx)
	if err != nil {
		return err
	}
	enabled, tenants := map[string]bool{}, map[string]bool{}
	for _, ic := range ints {
		enabled[ic.ID], tenants[ic.Tenant] = true, true
	}
	order := make([]string, 0, len(tenants))
	for t := range tenants {
		order = append(order, t)
	}
	sort.Strings(order)
	for _, t := range order {
		if err := do(t, enabled); err != nil {
			return err
		}
	}
	return nil
}

// deviceOf is the inventory id of a system address in the tenant, else the address.
func deviceOf(res KeyResolver, tenant, sysIP string) string {
	if res != nil {
		if dev, ok := res.ResolveDevice(tenant, nms.KeySystemIP, sysIP, ""); ok && dev != "" {
			return dev
		}
	}
	return sysIP
}
