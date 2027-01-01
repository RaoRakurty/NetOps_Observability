// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"context"
	"os"
	"time"

	"netops/backend/collectors"
	"netops/backend/internal/ctloverlay"
	"netops/backend/internal/tunnelview"
	"netops/backend/models"
	"netops/backend/nms"
	"netops/backend/topology"
)

// topology_reconcile.go — the background reconciler that gives the topology graph
// a persistent spine (#77). Every interval it gathers the live OBSERVED graph
// platform-wide (all devices + deduped adjacencies, via the same helpers /view
// uses), folds it into the PERSISTED graph (topology.Reconcile: preserve
// first_seen, advance last_seen, mark last-not-observed rows stale after a grace
// window, prune the long-gone), and ReplaceAll's the result. Readers then serve
// from the store (GET /api/topology/graph) with stable ids + freshness metadata.
//
// Single writer by design, so a wholesale replace is correct and race-free. The
// reconciler runs platform-wide (no per-request claims); each record is stamped
// with its device's tenant, and RLS / the in-memory filter scope reads per tenant.

const (
	topologyReconcileDefault = 60 * time.Second
	topologyStaleAfter       = 15 * time.Minute   // unobserved longer than this → stale (smooths a missed poll)
	topologyPruneAfter       = 7 * 24 * time.Hour // stale longer than this → dropped
)

// topologyReconcileInterval resolves the cadence from TOPOLOGY_RECONCILE_SEC
// (default 60s; <=0 disables the loop).
func topologyReconcileInterval() time.Duration {
	v := os.Getenv("TOPOLOGY_RECONCILE_SEC")
	if v == "" {
		return topologyReconcileDefault
	}
	n, err := parseIntStrict(v)
	if err != nil {
		return topologyReconcileDefault
	}
	if n <= 0 {
		return 0
	}
	return time.Duration(n) * time.Second
}

// startTopologyReconciler runs an initial reconcile then loops until ctx is
// cancelled. Errors are logged and the loop continues (a transient backend blip
// must not wedge the spine; the last good snapshot keeps serving).
func (s *server) startTopologyReconciler(ctx context.Context) {
	interval := topologyReconcileInterval()
	if interval <= 0 || s.topology == nil {
		return
	}
	go func() {
		s.reconcileTopologyOnce(ctx) // seed immediately so the first /graph isn't empty
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.reconcileTopologyOnce(ctx)
			}
		}
	}()
}

func (s *server) reconcileTopologyOnce(ctx context.Context) {
	prev, err := s.topology.Snapshot(ctx, "", true) // platform-wide
	if err != nil {
		logError("topology", "reconcile snapshot", map[string]any{"error": err.Error()})
		return
	}
	observed, obsErr := s.observeTopology(ctx)
	merged := topology.Reconcile(prev, observed, time.Now(), topologyStaleAfter, topologyPruneAfter)
	if obsErr != nil {
		// REFUSAL, for the EDGE HALF ONLY (tracker 290). This is the one caller
		// that WRITES. Reconcile ages out every persisted record it does not
		// observe — stale after topologyStaleAfter, dropped after
		// topologyPruneAfter — so an unread adjacency channel does not merely
		// draw an empty map for one request: it marks the entire persisted spine
		// stale within 15 minutes and DELETES it within 7 days, while the
		// Persisted tab stamps the graph as freshly reconciled. An observation
		// that never happened must not be able to age anything out, so the
		// previous edges are carried forward exactly as they were.
		//
		// The node half still reconciles: nodes come from the device registry,
		// which is a different source and was read successfully. Refusing the
		// whole cycle would let the inventory rot for the sake of the links.
		merged.Edges = prev.Edges
		logError("topology", "adjacency evidence unread — the persisted edges are carried forward unaged, and this cycle observed no adjacency",
			map[string]any{"error": obsErr.Error(), "carried_edges": len(prev.Edges)})
	}
	if !s.discovery.Ready("snmp") {
		// The same refusal for the NODE half, while the SNMP inventory is not
		// complete (tracker 366): at boot, before the scan memory is restored
		// or a sweep has finished, a scanned device that is not in the registry
		// YET is not evidence that it left. Ageing the nodes on that would mark
		// exactly the devices an outage is about stale, and an edge to them
		// would point at a node that is going away. The previous nodes are
		// carried forward unaged; the next cycle after the inventory completes
		// reconciles them normally.
		merged.Nodes = prev.Nodes
		logWarn("topology", "SNMP inventory not complete yet — the persisted nodes are carried forward unaged this cycle",
			map[string]any{"carried_nodes": len(prev.Nodes)})
	}
	if err := s.topology.ReplaceAll(ctx, merged); err != nil {
		logError("topology", "reconcile replace", map[string]any{"error": err.Error()})
	}
	s.refreshSDWANOverlay(ctx)
}

// sdwanOverlaySnapshot is the last inferred SD-WAN overlay (tracker 349),
// platform-wide and partitioned by tenant inside. The inference is O(pairs)
// and can take seconds on a large mesh, so it runs once per reconcile cycle
// and every /view request only FILTERS it to what the caller can see.
type sdwanOverlaySnapshot struct {
	at  time.Time
	res topology.OverlayResult
	// facts: the device ids that published overlay facts this cycle.
	facts map[string]bool
	// devFacts: the published facts themselves (per-session detail the Tunnels
	// view lists; the topology only needs the folded pairs).
	devFacts map[string]collectors.OverlayDeviceFacts
	// tunnels: tenant → one row per SD-WAN tunnel, both ends folded under the
	// engine's tunnel id (Paths P4, internal/tunnelview). Folded once per cycle
	// so /api/tunnels, polled every 15–30 s by several widgets, never re-walks
	// every colour pair per request.
	tunnels map[string][]tunnelview.Tunnel
}

// newSDWANOverlaySnapshot builds a snapshot and folds its tunnels.
// devTenant is every device's normalised tenant.
func newSDWANOverlaySnapshot(at time.Time, res topology.OverlayResult, facts map[string]collectors.OverlayDeviceFacts, devTenant map[string]string) (*sdwanOverlaySnapshot, tunnelview.FoldStats) {
	have := make(map[string]bool, len(facts))
	for id := range facts {
		have[id] = true
	}
	tun, st := tunnelview.Fold(tunnelview.FoldInput{DevTenant: devTenant, Facts: facts, SystemIPs: res.SystemIPs})
	return &sdwanOverlaySnapshot{at: at, res: res, facts: have, devFacts: facts, tunnels: tun}, st
}

// refreshSDWANOverlay re-infers the overlay from the collector's published
// facts. An unread facts channel keeps the previous snapshot (unread is not
// "no overlay" — tracker 307) and is logged.
func (s *server) refreshSDWANOverlay(ctx context.Context) {
	facts, err := collectors.FetchOverlayFacts(ctx)
	if err != nil {
		logWarn("topology", "SD-WAN overlay facts unread — the previous overlay is kept", map[string]any{"error": err.Error()})
		return
	}
	// NMS-first (T4b): the integrations' stored BFD sessions are a source of
	// record. Per device they replace the SNMP facts, so one device's sessions
	// are never counted from both. An unread session store keeps the previous
	// snapshot, exactly like an unread facts channel.
	snmpFacts := len(facts)
	ctl, cst, cerr := s.controllerOverlay(ctx)
	if cerr != nil {
		logWarn("topology", "controller BFD sessions unread — the previous overlay is kept", map[string]any{"error": cerr.Error()})
		return
	}
	merged := make(map[string]collectors.OverlayDeviceFacts, len(facts)+len(ctl))
	for id, f := range facts {
		merged[id] = f
	}
	for id, f := range ctl {
		merged[id] = f
	}
	facts = merged
	devs := s.discovery.Devices() // platform-wide: the reconciler has no principal
	in := topology.OverlayInput{
		DevTenant: make(map[string]string, len(devs)),
		Facts:     facts,
		IfAddrs:   map[string][]string{},
	}
	for _, d := range devs {
		in.DevTenant[d.ID] = normTenant(d.TenantID)
	}
	ifaddr, ierr := fetchIfAddrMap(ctx)
	if ierr != nil {
		logWarn("topology", "interface addresses unread — SD-WAN edges that answer no SD-WAN MIB cannot be resolved this cycle", map[string]any{"error": ierr.Error()})
	}
	for dev, m := range ifaddr {
		for ip := range m {
			in.IfAddrs[dev] = append(in.IfAddrs[dev], ip)
		}
	}
	start := time.Now()
	res := topology.InferOverlay(in)
	snap, fst := newSDWANOverlaySnapshot(time.Now(), res, facts, in.DevTenant)
	s.sdwanOverlay.Store(snap)
	s.sendTunnelChanges(ctx, tunnelview.FoldInput{DevTenant: in.DevTenant, Facts: facts, SystemIPs: res.SystemIPs}, snap.at, produceJSON)
	if fst.Conflicts > 0 || fst.NoTenant > 0 {
		logInfo("topology", "SD-WAN tunnels folded with gaps", map[string]any{
			"folded": fst.Folded, "unfolded": fst.Unfolded, "end_conflicts": fst.Conflicts, "facts_without_tenant": fst.NoTenant})
	}
	if res.Stats.Unresolved > 0 || res.Stats.Ambiguous > 0 || cst.Unresolved > 0 || cst.Malformed > 0 || cst.Truncated > 0 {
		logInfo("topology", "SD-WAN overlay inferred with gaps", map[string]any{
			"pairs": res.Stats.PairsObserved, "drawn": res.Stats.PairsDrawn, "unresolved_system_ips": res.Stats.Unresolved,
			"ambiguous": res.Stats.Ambiguous, "took_ms": time.Since(start).Milliseconds(),
			"snmp_devices": snmpFacts, "controller_devices": len(ctl), "controller_sessions": cst.Sessions,
			"controller_unresolved": cst.Unresolved, "controller_malformed": cst.Malformed, "controller_truncated_tenants": cst.Truncated})
	}
}

// tunnelEventBatch is how many tunnel events go to the bus in one request.
const tunnelEventBatch = 500

// sendTunnelChanges tells the correlation engine which tunnels were lost or came back, as the
// polled edges recorded it (internal/tunnelview, changes.go). What cannot be delivered goes with
// the next cycle: an edge tells a change for ten minutes.
func (s *server) sendTunnelChanges(ctx context.Context, in tunnelview.FoldInput, now time.Time,
	produce func(context.Context, string, []proxyRecord) (int, error)) {
	if s.tunnelsSent == nil {
		s.tunnelsSent = tunnelview.Sent{}
	}
	byTenant, st := tunnelview.Changes(in, s.tunnelsSent)
	total := 0
	for tenant, events := range byTenant {
		for len(events) > 0 {
			batch := events[:min(tunnelEventBatch, len(events))]
			events = events[len(batch):]
			recs := make([]proxyRecord, 0, len(batch))
			for _, e := range batch {
				recs = append(recs, proxyRecord{Key: tenant, Value: e})
			}
			if _, err := produce(ctx, nms.TopicMetrics, recs); err != nil {
				logWarn("topology", "tunnel changes not delivered to the correlation engine — sent again with the next cycle",
					map[string]any{"error": err.Error(), "events": len(batch) + len(events)})
				break
			}
			s.tunnelsSent.Mark(batch, now)
			total += len(batch)
		}
	}
	s.tunnelsSent.Mark(nil, now)
	if total > 0 || st != (tunnelview.ChangeStats{}) {
		logInfo("topology", "tunnel changes read from the edges", map[string]any{
			"sent": total, "waiting": st.Waiting, "without_tunnel_id": st.NoTunnel, "device_not_in_inventory": st.NoTenant})
	}
}

// observeTopology builds the current OBSERVED graph across ALL tenants: a node per
// managed device (tenant stamped from the device), and an edge per deduped
// adjacency (tenant = the source device's tenant). first_seen/last_seen/stale are
// filled by topology.Reconcile, not here.
func (s *server) observeTopology(ctx context.Context) (topology.GraphRecords, error) {
	devs := s.discovery.Devices() // platform-wide (the reconciler has no claims)
	tenantByDev := make(map[string]string, len(devs))
	for _, d := range devs {
		tenantByDev[d.ID] = normTenant(d.TenantID)
	}

	var g topology.GraphRecords
	neighbors, linksErr := s.fetchTopoLinks(ctx)
	// The interface registry only NAMES ports, so an unread registry does not stop
	// this cycle — but on the one caller that WRITES it is not free either, and
	// that is why it is logged rather than dropped (tracker 307). topoEdgeID is
	// built from the port names, and NormalizeLLDP resolves a BGP-LS link
	// descriptor's interface IP to an ifName through this map: without it the same
	// physical adjacency is observed under a DIFFERENT edge id, so the persisted
	// edge is not observed this cycle, goes Stale at topologyStaleAfter, and a
	// duplicate id appears beside it. Renaming ports is not a reason to refuse a
	// reconcile, but an operator reading two ids for one link must be able to find
	// out why.
	ifaddr, ifaddrErr := fetchIfAddrMap(ctx)
	reportIfRegistryUnread("topology", "BGP-LS edge ports stay raw interface IPs this cycle, so those edges reconcile under a different id and the previous one ages toward Stale", ifaddrErr,
		map[string]any{"devices": len(devs)})
	links := observeTopoLinks(devs, neighbors, ifaddr)
	// The reconciler has no principal: the WAN-fact BGP read is platform-wide BY
	// DESIGN (nil filters, explicit here), and ExternalBGPPeerCounts still scopes
	// "external" to each device's own tenant (§3a). cpu/mem stay nil — structural only.
	for _, f := range toDeviceFacts(devs, nil, nil, links, s.gatherWANFacts(ctx, devs, nil)) {
		rr := topology.ClassifyDeviceRole(f)
		n := topology.NodeRecord{
			TenantID:  tenantByDev[f.ID],
			ID:        f.ID,
			Label:     f.Name,
			Kind:      topology.KindOf(f),
			Role:      f.Role,
			Vendor:    f.Vendor,
			Model:     f.Model,
			Site:      f.Site,
			Rack:      f.Rack,
			MgmtIP:    f.MgmtIP,
			Owner:     f.Owner,
			WANFlavor: rr.WANFlavor,
		}
		if rr.Role != topology.DevRoleUnknown {
			n.DeviceRole, n.RoleConfidence = rr.Role, rr.Confidence
		}
		g.Nodes = append(g.Nodes, n)
	}
	for _, l := range links {
		g.Edges = append(g.Edges, topology.EdgeRecord{
			TenantID:      tenantByDev[l.Source], // edge belongs to its source device's tenant
			ID:            topoEdgeID(l),
			Source:        l.Source,
			Target:        l.Target,
			SourcePort:    l.LocalPort,
			TargetPort:    l.RemotePort,
			Protocol:      l.SourceProto,
			IGP:           l.IGP,
			Area:          l.Area,
			Resolved:      l.Resolved,
			Bidirectional: l.Bidirectional,
		})
	}
	if errTopoLinksUnread(linksErr) {
		return g, linksErr
	}
	return g, nil
}

// observeTopoLinks resolves the raw neighbour set into adjacencies PER TENANT
// (§3a). gatherTopoLinks builds its name/address resolution maps from the
// device slice it is given; passing the reconciler's platform-wide slice let a
// neighbour advertised to tenant A resolve to tenant B's device id whenever
// hostnames/mgmt-IPs collided — A's persisted edge then carried another
// tenant's device identifier (and was later pruned client-side, so A also
// silently lost the adjacency /view correctly shows as an ext: boundary). Raw
// neighbours are fetched once by the caller; only the resolution universe is
// partitioned. Pure — unit-tested by topology_reconcile_test.go.
func observeTopoLinks(devs []models.Device, neighbors []collectors.LLDPNeighbor, ifaddr map[string]map[string]string) []topoLink {
	devsByTenant := map[string][]models.Device{}
	for _, d := range devs {
		t := normTenant(d.TenantID)
		devsByTenant[t] = append(devsByTenant[t], d)
	}
	var links []topoLink
	for _, tdevs := range devsByTenant {
		ownedID, byName, byAddr := topoLinkMaps(tdevs)
		links = append(links, topology.NormalizeLLDP(neighbors, ownedID, byName, byAddr, ifaddr)...)
	}
	return links
}

// topoEdgeID is a deterministic, orientation-independent id for an adjacency, so
// the same link keeps the same id across reconcile cycles (required for an RCA
// overlay to bind to it). Endpoints are canonicalized (canonIface) and sorted.
func topoEdgeID(l topoLink) string {
	a := l.Source + "|" + canonIface(l.LocalPort)
	b := l.Target + "|" + canonIface(l.RemotePort)
	if a > b {
		a, b = b, a
	}
	return a + "--" + b
}

// controllerOverlay reads the controller overlay facts (NMS-first T4b,
// internal/ctloverlay), or none when NMS is off.
func (s *server) controllerOverlay(ctx context.Context) (map[string]collectors.OverlayDeviceFacts, ctloverlay.Stats, error) {
	if s.nms == nil {
		return nil, ctloverlay.Stats{}, nil
	}
	var res ctloverlay.KeyResolver
	if s.nmsResolver != nil {
		res = s.nmsResolver
	}
	return ctloverlay.Facts(ctx, s.nms.Store(), res, time.Now().UTC())
}
