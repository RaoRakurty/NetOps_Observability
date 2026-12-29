// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ctloverlay

// Package ctloverlay projects an NMS integration's stored BFD sessions into
// the SD-WAN overlay — the SD-WAN overlay from the NMS integration
// (NMS-first plan T4b, 2026-10-25).
//
// Until now the overlay was inferred ONLY from SNMP walks of each edge's SD-WAN
// MIB. An NMS-only customer has no SNMP, and IOS XE before 17.6.1a exposes no
// SD-WAN tables at all (the lab's cEDGEs run 17.03.02), so the topology said
// "N SD-WAN edge(s) are shown without their tunnels" while vManage was
// reporting every one of those tunnels.
//
// This projects the controller's stored BFD sessions (controller_state_current,
// T4a) into the SAME per-device facts the SNMP collector publishes
// (collectors.OverlayDeviceFacts), so topology.InferOverlay — its system-ip
// resolution, transport nodes, scale shapes and tenant partitioning — runs
// unchanged on both sources. Per device, controller facts replace SNMP facts:
// the integration is the source of record, and two sources must never both
// count one device's sessions.
//
// IDENTITY: only NATIVE keys are used. The canonical tunnel id carries both
// ends' system-ips; the reporting end is the one that is not the peer. Each
// system-ip is resolved to an inventory id within the integration's OWN tenant
// (nms.InventoryResolver), so a session never attaches to another tenant's
// device (§3a).

import (
	"context"
	"net"
	"sort"
	"strings"
	"time"

	"netops/backend/collectors"
	"netops/backend/nms"
)

// Window is how far back a stored session still draws. BFD
// state is re-polled every cycle (default 120 s), but a large fabric is polled
// 200 devices per cycle, so a session can legitimately be minutes old. Older
// than this, the controller has stopped reporting it and it is not drawn.
const Window = 30 * time.Minute

// LinkWindow is how far back a stored session still EXPORTS as a tunnel↔endpoint
// row for the engine (Links). Wider than Window on purpose, as ControlWindow is:
// the rows must survive the outage they describe. With the 30-minute Window,
// half an hour into a controller outage the trap lane's tunnel lost the row its
// identity is scoped from (tracker 430) and the tunnel node lost its rank-3 edge
// to its endpoints. A stale row costs nothing: it grounds only a tunnel node that
// names it. The read stays newest-first under RowCap.
const LinkWindow = 24 * time.Hour

// RowCap bounds one tenant's read (≈ 10k edges × 2 ends).
const RowCap = 20000

// Stats is what the projection could not place, for the log.
type Stats struct {
	Tenants    int
	Sessions   int
	Unresolved int // a system-ip no device of the integration's tenant owns
	Malformed  int // a stored tunnel id that does not parse
	Truncated  int // tenants whose read hit the row cap
}

// SessionStore is the slice of the NMS store the projection reads.
type SessionStore interface {
	ListEnabled(ctx context.Context) ([]nms.Integration, error)
	OverlaySessions(ctx context.Context, tenant string, since time.Time, limit int) ([]nms.StateRecord, bool, error)
}

// KeyResolver maps a native controller key to an inventory id in a tenant.
type KeyResolver interface {
	ResolveDevice(tenant string, kind nms.KeyKind, key, name string) (string, bool)
}

// Facts returns per-device overlay facts built from the
// controller sessions of every tenant with an enabled integration. A store
// error is returned, never folded into "no overlay" (an unread source keeps
// the previous snapshot — tracker 307).
func Facts(ctx context.Context, st SessionStore, res KeyResolver, now time.Time) (map[string]collectors.OverlayDeviceFacts, Stats, error) {
	var stats Stats
	ints, err := st.ListEnabled(ctx)
	if err != nil {
		return nil, stats, err
	}
	tenants := map[string]bool{}
	for _, ic := range ints {
		tenants[ic.Tenant] = true
	}
	order := make([]string, 0, len(tenants))
	for t := range tenants {
		order = append(order, t)
	}
	sort.Strings(order)

	out := map[string]collectors.OverlayDeviceFacts{}
	for _, tenant := range order {
		recs, truncated, err := st.OverlaySessions(ctx, tenant, now.Add(-Window), RowCap)
		if err != nil {
			return nil, stats, err
		}
		stats.Tenants++
		if truncated {
			stats.Truncated++
		}
		projectTenantSessions(tenant, recs, res, out, &stats)
	}
	return out, stats, nil
}

// projectTenantSessions folds one tenant's sessions into out. Pure apart from
// the resolver.
func projectTenantSessions(tenant string, recs []nms.StateRecord, res KeyResolver, out map[string]collectors.OverlayDeviceFacts, stats *Stats) {
	resolve := func(sys string) (string, bool) {
		if res == nil {
			return "", false
		}
		return res.ResolveDevice(tenant, nms.KeySystemIP, sys, "")
	}
	type peerKey struct{ dev, peerSys string }
	type colorKey struct {
		peerKey
		local, remote string
	}
	cp := map[colorKey]*collectors.OverlayColorPairs{}
	peerSite := map[peerKey]string{} // what this device's rows say the peer's site is
	for _, r := range recs {
		local, peer, ok := TunnelEnds(r.TunnelID, r.PeerID)
		if !ok {
			stats.Malformed++
			continue
		}
		stats.Sessions++
		dev, ok := resolve(local)
		if !ok {
			stats.Unresolved++
			continue
		}
		f := out[dev]
		if f.DeviceID == "" {
			f = collectors.OverlayDeviceFacts{DeviceID: dev, MIB: "controller", Capability: "available",
				Personality: "controller", SystemIP: local, DetailRead: true, Source: collectors.OverlaySourceController}
		}
		if r.LastSeen.After(f.DetailAt) {
			f.DetailAt, f.WalkedAt = r.LastSeen, r.LastSeen
		}
		// A session row's site-id is the FAR end's (vManage BFD sessions, like
		// `show bfd sessions`, list the remote system-ip and the remote
		// site-id). It is evidence about the peer, never the reporting device's
		// own site: until 2026-12-20 it was stamped on the reporter, so on a
		// hub-and-spoke lab every spoke read the hub's site 100 and the hub its
		// first spoke's. The device's own site comes from its peers' rows
		// (topology.InferOverlay 2b, which leaves conflicting reports unknown)
		// or from the controller's inventory record.
		if site := strings.TrimSpace(r.SiteID); site != "" {
			pk := peerKey{dev, peer}
			if prev, seen := peerSite[pk]; !seen {
				peerSite[pk] = site
			} else if prev != site {
				peerSite[pk] = "" // the rows disagree: claim nothing
			}
		}
		f.SessionsRead++
		out[dev] = f
		pk := peerKey{dev, peer}
		ck := colorKey{pk, r.LocalColor, r.RemoteColor}
		c := cp[ck]
		if c == nil {
			c = &collectors.OverlayColorPairs{LocalColor: r.LocalColor, RemoteColor: r.RemoteColor, Proto: "ipsec"}
			cp[ck] = c
		}
		c.Sessions++
		switch r.CurrentState {
		case "up":
			c.Up++
		case "admin-down":
			c.AtRest++
		}
		// The far end may not have reported this cycle (vManage is polled 200
		// devices per cycle): give it an explicit, resolved system-ip so the
		// pair still resolves. It adds no sessions of its own.
		if pdev, ok := resolve(peer); ok {
			if pf, have := out[pdev]; !have || pf.SystemIP == "" {
				if !have {
					pf = collectors.OverlayDeviceFacts{DeviceID: pdev, MIB: "controller", Capability: "partial",
						Personality: "controller", Source: collectors.OverlaySourceController}
				}
				pf.SystemIP = peer
				out[pdev] = pf
			}
		}
	}
	// Attach peers and colour pairs in a stable order.
	keys := make([]colorKey, 0, len(cp))
	for k := range cp {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.dev != b.dev {
			return a.dev < b.dev
		}
		if a.peerSys != b.peerSys {
			return a.peerSys < b.peerSys
		}
		if a.local != b.local {
			return a.local < b.local
		}
		return a.remote < b.remote
	})
	peerAt := map[peerKey]int{}
	for _, k := range keys {
		f := out[k.dev]
		i, ok := peerAt[k.peerKey]
		if !ok {
			i = len(f.Peers)
			f.Peers = append(f.Peers, collectors.OverlayPeer{SystemIP: k.peerSys, SiteID: peerSite[k.peerKey]})
			peerAt[k.peerKey] = i
		}
		f.Peers[i].ColorPairs = append(f.Peers[i].ColorPairs, *cp[k])
		out[k.dev] = f
	}
}

// TunnelEnds splits a canonical tunnel id ("<ipA>/<colA>|<ipB>/<colB>") into
// the reporting end's system-ip and the peer's, using the stored peer key to
// tell them apart. A malformed id, or a peer that is neither end, is refused.
func TunnelEnds(tunnelID, peer string) (local, remote string, ok bool) {
	a, b, found := strings.Cut(tunnelID, "|")
	if !found {
		return "", "", false
	}
	ipA, _, okA := strings.Cut(a, "/")
	ipB, _, okB := strings.Cut(b, "/")
	if !okA || !okB || ipA == "" || ipB == "" || ipA == ipB {
		return "", "", false
	}
	switch peer {
	case ipA:
		return ipB, ipA, true
	case ipB:
		return ipA, ipB, true
	}
	return "", "", false
}

// Link is one topology_links.json row (the root writer's topologyLinkExport
// shape: tenant_id, a, b, proto).
type Link struct {
	TenantID string
	A, B     string
	Proto    string
}

// LinkStats is what Links could not read in full, for the log.
type LinkStats struct {
	Truncated int // tenants whose session read hit RowCap (rows beyond it are not exported)
}

// LastKnown is each tenant's stored tunnel sessions of the last LinkWindow, whether the
// controller still lists them or not. A controller drops a lost tunnel from its list while
// the fault lasts (measured 2026-12-29: of 20 tunnels lost at 06:34, 9 were listed at 14:15
// and 5 at 23:06), so the last state it gave has to outlive the listing.
func LastKnown(ctx context.Context, st SessionStore, now time.Time) (map[string][]nms.StateRecord, LinkStats, error) {
	var stats LinkStats
	ints, err := st.ListEnabled(ctx)
	if err != nil {
		return nil, stats, err
	}
	enabled := make(map[string]bool, len(ints))
	out := map[string][]nms.StateRecord{}
	for _, ic := range ints {
		enabled[ic.ID] = true
	}
	for _, ic := range ints {
		if _, done := out[ic.Tenant]; done {
			continue
		}
		recs, truncated, err := st.OverlaySessions(ctx, ic.Tenant, now.Add(-LinkWindow), RowCap)
		if err != nil {
			return nil, stats, err
		}
		if truncated {
			stats.Truncated++
		}
		kept := make([]nms.StateRecord, 0, len(recs))
		for _, r := range recs {
			if enabled[r.IntegrationID] {
				kept = append(kept, r)
			}
		}
		out[ic.Tenant] = kept
	}
	return out, stats, nil
}

// ── T4c: tunnel ↔ endpoint adjacency for the correlation engine ─────────────

// SpecFor returns the connector spec for a vendor id.
type SpecFor func(vendor string) (nms.ConnectorSpec, bool)

// Links returns topology_links.json rows that tie each
// controller TUNNEL node to the two edge devices it runs between, so the
// engine's adjacency rung (rank 3) grounds a tunnel incident to its devices
// instead of through a rank-7 shared token (NMS-first plan T4c).
//
// Each row's `a` is byte-for-byte the engine's PATH entity id for that tunnel —
// "<canonical tunnel id>@<controller instance>" (controller_events.py) — and
// `b` is the endpoint's inventory id from the SAME resolver canonicalize uses,
// so the engine's device nodes carry it. Device↔device rows are deliberately
// NOT exported: on a full mesh they would make every edge adjacent to every
// other and weld the fabric into one component (the #99 weld class).
//
// TENANT: a row carries its integration's owner, never "" — the engine merges
// ""-tenant rows into EVERY tenant's adjacency. An end that does not resolve
// within the integration's own tenant gets no row.
//
// The read reaches back LinkWindow, not Window: the drawing shows what the
// controller reports now, but the engine needs the row through the outage the
// tunnel's evidence describes.
func Links(ctx context.Context, st SessionStore, spec SpecFor, res KeyResolver, now time.Time) ([]Link, LinkStats, error) {
	var stats LinkStats
	ints, err := st.ListEnabled(ctx)
	if err != nil {
		return nil, stats, err
	}
	byID := make(map[string]nms.Integration, len(ints))
	tenants := map[string]bool{}
	for _, ic := range ints {
		byID[ic.ID] = ic
		tenants[ic.Tenant] = true
	}
	order := make([]string, 0, len(tenants))
	for t := range tenants {
		order = append(order, t)
	}
	sort.Strings(order)
	instance := map[string]string{} // integration id → controller instance ("" = none)
	seen := map[string]bool{}
	var out []Link
	for _, tenant := range order {
		recs, truncated, err := st.OverlaySessions(ctx, tenant, now.Add(-LinkWindow), RowCap)
		if err != nil {
			return nil, stats, err
		}
		if truncated {
			stats.Truncated++ // a capped read is partial: counted, the caller logs it
		}
		owner := tenant
		if owner == "" {
			owner = "global"
		}
		for _, r := range recs {
			ic, ok := byID[r.IntegrationID]
			if !ok {
				continue // the integration was disabled or deleted since the row was written
			}
			ci, done := instance[ic.ID]
			if !done {
				if sp, ok := spec(ic.Vendor); ok {
					if id, _, err := nms.ControllerInstanceID(sp, ic.BaseURL); err == nil {
						ci = id
					}
				}
				instance[ic.ID] = ci
			}
			if ci == "" || res == nil {
				continue // no instance ⇒ the engine's entity carries no "@instance" to match
			}
			local, peer, ok := TunnelEnds(r.TunnelID, r.PeerID)
			if !ok {
				continue
			}
			node := r.TunnelID + "@" + ci
			for _, sys := range [2]string{local, peer} {
				dev, ok := res.ResolveDevice(tenant, nms.KeySystemIP, sys, "")
				if !ok || dev == "" {
					continue
				}
				key := owner + "\x00" + node + "\x00" + dev
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, Link{TenantID: owner, A: node, B: dev, Proto: "sdwan_bfd"})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TenantID != out[j].TenantID {
			return out[i].TenantID < out[j].TenantID
		}
		if out[i].A != out[j].A {
			return out[i].A < out[j].A
		}
		return out[i].B < out[j].B
	})
	return out, stats, nil
}

// ── tracker 397: edge ↔ controller control sessions for the engine ──────────

// ControlWindow is how far back a stored control session still exports. Wider
// than Window on purpose: the rows must survive the outage they describe, and
// whether a controller keeps listing a session after it went down is not
// established (INVARIANTS §31, drill item 6). A stale row costs nothing — it
// grounds only a control-connection loss that names it.
const ControlWindow = 24 * time.Hour

// ControlRowCap bounds one tenant's control-session read.
const ControlRowCap = 20000

// SessionProto is the topology_links.json proto of a control-session row; the
// engine (engine.SESSION_PROTO) keeps such rows out of its device adjacency.
const SessionProto = "sdwan_control"

// ControlSessionStore is the slice of the NMS store ControlLinks reads.
type ControlSessionStore interface {
	ListEnabled(ctx context.Context) ([]nms.Integration, error)
	ControlSessions(ctx context.Context, tenant string, since time.Time, limit int) ([]nms.StateRecord, bool, error)
}

// SessionLink is one control-session row: the two ends' engine device ids
// (SA < SB) and their native session keys (system-ips — what the engine's
// signals.controller_peer returns). It deliberately has no a/b: an engine that
// does not know the proto must skip it, never read it as a device adjacency.
type SessionLink struct {
	TenantID     string
	SA, SAKey    string
	SB, SBKey    string
	Integrations int // distinct integrations that reported it (for the log)
}

// ControlStats is what ControlLinks could not place, for the log.
type ControlStats struct {
	Sessions   int // records read
	Malformed  int // no reporting system-ip, a peer that is not an address, or one box at both ends
	NoInstance int // the integration has no controller instance (cannot be told apart)
	Collisions int // a raw (unresolved) end two controller instances claim: no row
	Truncated  int // tenants whose read hit ControlRowCap
}

// ControlLinks returns one row per (tenant, unordered device pair) that a
// controller reports a control session between, so the engine's stage [4]
// control-session rung can ground an edge's control-connection loss to the
// controller it names (tracker 397).
//
// IDENTITY. The reporting end is the record's stored device, re-resolved by its
// system-ip (the entity key's first field, or the device id itself when that is
// an address); the far end is the peer key resolved within the integration's
// OWN tenant, else the native key — a controller is not inventoried as a managed
// edge, and the engine's controller-side nodes carry exactly that address.
//
// TWO FABRICS IN ONE TENANT. A device node carries no "@instance", so a raw
// address that two controller instances both report could be two boxes. Such
// an end gets no row (counted): that tenant keeps the pre-397 behaviour.
//
// TENANT: a row carries its integration's owner, never "" (the engine merges
// ""-tenant rows into every tenant's adjacency).
func ControlLinks(ctx context.Context, st ControlSessionStore, spec SpecFor, res KeyResolver, now time.Time) ([]SessionLink, ControlStats, error) {
	var stats ControlStats
	ints, err := st.ListEnabled(ctx)
	if err != nil {
		return nil, stats, err
	}
	byID := make(map[string]nms.Integration, len(ints))
	tenants := map[string]bool{}
	for _, ic := range ints {
		byID[ic.ID] = ic
		tenants[ic.Tenant] = true
	}
	order := make([]string, 0, len(tenants))
	for t := range tenants {
		order = append(order, t)
	}
	sort.Strings(order)
	instance := map[string]string{}
	var out []SessionLink
	for _, tenant := range order {
		recs, truncated, err := st.ControlSessions(ctx, tenant, now.Add(-ControlWindow), ControlRowCap)
		if err != nil {
			return nil, stats, err
		}
		if truncated {
			stats.Truncated++
		}
		owner := tenant
		if owner == "" {
			owner = "global"
		}
		out = append(out, controlTenantLinks(tenant, owner, recs, byID, instance, spec, res, &stats)...)
	}
	return out, stats, nil
}

type sessionEnd struct{ dev, key string }

// controlTenantLinks builds one tenant's rows. Pure apart from the resolver and
// the instance cache.
func controlTenantLinks(tenant, owner string, recs []nms.StateRecord, byID map[string]nms.Integration,
	instance map[string]string, spec SpecFor, res KeyResolver, stats *ControlStats) []SessionLink {
	resolve := func(key string) (string, bool) {
		if res == nil {
			return "", false
		}
		dev, ok := res.ResolveDevice(tenant, nms.KeySystemIP, key, "")
		return dev, ok && dev != ""
	}
	type pairKey struct{ a, b sessionEnd }
	pairs := map[pairKey]map[string]bool{} // pair → integrations
	rawBy := map[string]map[string]bool{}  // unresolved address → controller instances claiming it
	pairRaw := map[pairKey][]string{}
	for _, r := range recs {
		stats.Sessions++
		ic, ok := byID[r.IntegrationID]
		if !ok {
			continue // the integration was disabled or deleted since the row was written
		}
		ci, done := instance[ic.ID]
		if !done {
			if spec != nil {
				if sp, ok := spec(ic.Vendor); ok {
					if id, _, err := nms.ControllerInstanceID(sp, ic.BaseURL); err == nil {
						ci = id
					}
				}
			}
			instance[ic.ID] = ci
		}
		if ci == "" {
			stats.NoInstance++
			continue
		}
		repKey := reportingKey(r)
		farKey := strings.TrimSpace(r.PeerID)
		if repKey == "" || net.ParseIP(farKey) == nil {
			stats.Malformed++
			continue
		}
		var raw []string
		rep := sessionEnd{key: repKey}
		if dev, ok := resolve(repKey); ok {
			rep.dev = dev
		} else if d := strings.TrimSpace(r.DeviceID); d != "" {
			rep.dev = d
			if d == repKey {
				raw = append(raw, d)
			}
		} else {
			stats.Malformed++
			continue
		}
		far := sessionEnd{key: farKey}
		if dev, ok := resolve(farKey); ok {
			far.dev = dev
		} else {
			far.dev = farKey
			raw = append(raw, farKey)
		}
		if rep.dev == far.dev {
			stats.Malformed++
			continue
		}
		for _, a := range raw {
			if rawBy[a] == nil {
				rawBy[a] = map[string]bool{}
			}
			rawBy[a][ci] = true
		}
		pk := pairKey{rep, far}
		if far.dev < rep.dev {
			pk = pairKey{far, rep}
		}
		if pairs[pk] == nil {
			pairs[pk] = map[string]bool{}
		}
		pairs[pk][ic.ID] = true
		pairRaw[pk] = append(pairRaw[pk], raw...)
	}
	out := make([]SessionLink, 0, len(pairs))
	collided := map[string]bool{}
	for pk, by := range pairs {
		bad := false
		for _, a := range pairRaw[pk] {
			if len(rawBy[a]) > 1 {
				bad = true
				collided[a] = true
			}
		}
		if bad {
			continue
		}
		out = append(out, SessionLink{TenantID: owner, SA: pk.a.dev, SAKey: pk.a.key,
			SB: pk.b.dev, SBKey: pk.b.key, Integrations: len(by)})
	}
	stats.Collisions += len(collided)
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.SA != b.SA {
			return a.SA < b.SA
		}
		if a.SB != b.SB {
			return a.SB < b.SB
		}
		if a.SAKey != b.SAKey {
			return a.SAKey < b.SAKey
		}
		return a.SBKey < b.SBKey
	})
	return out
}

// reportingKey is the reporting device's system-ip: the device id itself when
// that is an address (a controller is not inventoried), else the entity key's
// first field ("<system-ip>-<index>-<color>-<peer>-<peer color>", vManage
// control-connections), else "".
func reportingKey(r nms.StateRecord) string {
	if d := strings.TrimSpace(r.DeviceID); net.ParseIP(d) != nil {
		return d
	}
	head, _, _ := strings.Cut(r.EntityKey, "-")
	if net.ParseIP(head) != nil {
		return head
	}
	return ""
}
