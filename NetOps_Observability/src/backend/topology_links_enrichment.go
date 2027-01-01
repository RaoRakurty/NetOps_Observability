// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"time"

	"netops/backend/collectors"
	"netops/backend/internal/ctloverlay"
	"netops/backend/internal/depfacts"
	"netops/backend/nms"
)

// topology_links_enrichment.go — exports the L2/L3 device adjacency (LLDP/CDP/BGP-LS
// links) to the shared enrichment dir as topology_links.json, so the correlation
// engine can use it as the "L2/L3 adjacent device" grounding rung (G1 —
// correlation-engine.md §4.2). This is what lets a fabric link-flap / IGP adjacency
// fault correlate across the two ENDS of a link (different devices), which seam +
// same-device containment alone cannot.
//
// Mirrors startSeamEnrichment: atomic write, 60s refresh, no-op without the shared
// volume. TENANT-SCOPED: each link carries its local device's tenant so the engine
// grounds within a tenant (a tenant's links ∪ global) — adjacency never crosses
// tenants (zero-leak bar). Absent file → engine falls back to seam/containment.

type topologyLinkExport struct {
	TenantID string `json:"tenant_id"`       // local device's tenant ("" = global)
	A        string `json:"a,omitempty"`     // local device id (correlation entity device-part)
	B        string `json:"b,omitempty"`     // neighbour device id
	AIf      string `json:"a_if,omitempty"`  // local interface
	BIf      string `json:"b_if,omitempty"`  // neighbour interface
	Proto    string `json:"proto,omitempty"` // lldp | cdp | bgp_ls | sdwan_bfd | sdwan_control
	// Tracker 397, proto sdwan_control only: an edge ↔ controller control session.
	// NO a/b on purpose — an engine that does not know the proto skips the row
	// instead of reading it as a device adjacency (which would weld the fabric).
	SA    string `json:"sa,omitempty"`     // one end's engine device id (sa < sb)
	SAKey string `json:"sa_key,omitempty"` // its session key (system-ip)
	SB    string `json:"sb,omitempty"`     // the other end's engine device id
	SBKey string `json:"sb_key,omitempty"` // its session key
}

// adjacencyRows keeps one row per link. Two devices joined by two links are two rows: the
// engine confirms a link fault only with the port at the other end of the same link, so it
// needs the ports of each (engine 3.22.0). Each link is reported from both ends; the second
// report is the same row.
func adjacencyRows(links []collectors.LLDPNeighbor, tenantBy map[string]string) []topologyLinkExport {
	seen := map[string]bool{}
	out := make([]topologyLinkExport, 0, len(links))
	for _, l := range links {
		a := firstNonEmpty(l.LocalDevice, l.LocalName)
		b := l.RemSysName
		if a == "" || b == "" || a == b {
			continue // need both ends, and a self-link is not an adjacency
		}
		lo, hi := a+"\x00"+l.LocalPort, b+"\x00"+l.RemPort
		if lo > hi {
			lo, hi = hi, lo
		}
		key := lo + "\x00" + hi
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, topologyLinkExport{
			TenantID: tenantBy[a], A: a, B: b, AIf: l.LocalPort, BIf: l.RemPort, Proto: l.Proto,
		})
	}
	return out
}

func (s *server) startTopologyLinksEnrichment(ctx context.Context) {
	dir := os.Getenv("TENANT_ENRICHMENT_DIR")
	if dir == "" || s.discovery == nil {
		return
	}
	write := func() {
		links, err := collectors.FetchTopologyLinks(ctx)
		if err != nil {
			log.Printf("topology-links-enrichment: fetch: %v", err)
			return
		}
		// device id/name → tenant, so each link is scoped to its local device's tenant.
		tenantBy := map[string]string{}
		for _, d := range s.discovery.Devices() {
			t := deviceTenant(d)
			if d.ID != "" {
				tenantBy[d.ID] = t
			}
			if d.Name != "" {
				tenantBy[d.Name] = t
			}
		}
		out := adjacencyRows(links, tenantBy)
		// NMS-first T4c: controller tunnels ground to their edge devices. An
		// unread session store skips this write and keeps the previous file —
		// dropping the tunnel rows would collapse grounding mid-incident.
		ctl, cerr := s.controllerLinks(ctx)
		if cerr != nil {
			log.Printf("topology-links-enrichment: controller tunnels unread, keeping the previous file: %v", cerr)
			return
		}
		out = append(out, ctl...)
		// Tracker 397: edge ↔ controller control sessions. Same rule: unread →
		// keep the previous file rather than drop rows mid-incident.
		sess, serr := s.controlSessionLinks(ctx)
		if serr != nil {
			log.Printf("topology-links-enrichment: control sessions unread, keeping the previous file: %v", serr)
			return
		}
		out = append(out, sess...)
		data, err := json.Marshal(out)
		if err != nil {
			log.Printf("topology-links-enrichment: marshal: %v", err)
			return
		}
		if err := writeFileAtomic(filepath.Join(dir, "topology_links.json"), data, 0o644); err != nil {
			log.Printf("topology-links-enrichment: write: %v", err)
			return
		}
		log.Printf("topology-links-enrichment: exported %d adjacency link(s) (%d controller tunnel, %d control session)", len(out), len(ctl), len(sess))
	}
	both := func() {
		write()
		s.writeDependencyFacts(ctx, dir)
	}
	go func() {
		both()
		t := time.NewTicker(60 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				both()
			}
		}
	}()
}

// dependencyFactsFile is dependency_facts.json: how the overlay stood at AsOf.
type dependencyFactsFile struct {
	AsOf  time.Time       `json:"as_of"` // when the overlay was read, not when the file was written
	Facts []depfacts.Fact `json:"facts"`
}

// writeDependencyFacts exports how the SD-WAN overlay stands now (internal/depfacts), for
// the engine's shared-cause step. It writes nothing until the overlay has been read once,
// and keeps the previous file when the stored sessions cannot be read: an unread store is
// no healthy network. The previous file is also the memory of the tunnels that are gone
// from every list, so it survives a restart.
func (s *server) writeDependencyFacts(ctx context.Context, dir string) {
	snap := s.sdwanOverlay.Load()
	if snap == nil {
		return
	}
	path, now := filepath.Join(dir, "dependency_facts.json"), time.Now().UTC()
	in := depfacts.Input{Now: now, Tunnels: snap.tunnels, SystemIPs: snap.res.SystemIPs, Sites: map[string]map[string]string{},
		Serials: map[string]depfacts.Serials{}}
	if raw, err := os.ReadFile(path); err == nil { // #nosec G304 -- fixed name under the enrichment directory
		var last dependencyFactsFile
		if err := json.Unmarshal(raw, &last); err != nil {
			log.Printf("dependency-facts: the previous file is unreadable, lost tunnels in it are forgotten: %v", err)
		} else {
			in.Previous, in.PreviousAt = last.Facts, last.AsOf
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		log.Printf("dependency-facts: the previous file is unread, lost tunnels in it are forgotten: %v", err)
	}
	tenantOf, bindings := map[string]string{}, map[string]map[string]string{}
	for _, d := range s.discovery.Devices() {
		t := normTenant(d.TenantID)
		tenantOf[d.ID] = t
		if in.Serials[t] == nil {
			in.Serials[t] = depfacts.Serials{}
		}
		// What the device printed, or else what the importer was told.
		in.Serials[t].Add(cmp.Or(d.SerialNumber, d.Labels["serial"]), d.ID)
		if _, read := bindings[t]; !read {
			bindings[t] = s.geoAssignments(t, false)
		}
		// The operator's site first, then the number the overlay itself uses. The free
		// text of an SNMP location is no site: many devices share an "unknown".
		site := sotSiteFor(d, bindings[t])
		if site == "" && snap.res.DeviceSites[d.ID] != "" {
			site = "sd-wan site " + snap.res.DeviceSites[d.ID]
		}
		if site != "" {
			if in.Sites[t] == nil {
				in.Sites[t] = map[string]string{}
			}
			in.Sites[t][d.ID] = site
		}
	}
	var listed depfacts.Listed
	if s.nms != nil {
		var res ctloverlay.KeyResolver
		if s.nmsResolver != nil {
			res = s.nmsResolver
		}
		transports, st1, err1 := ctloverlay.Transports(ctx, s.nms.Store(), res, now)
		connections, st2, err2 := ctloverlay.Connections(ctx, s.nms.Store(), res, now)
		if err := errors.Join(err1, err2); err != nil {
			log.Printf("dependency-facts: stored sessions unread, keeping the previous file: %v", err)
			return
		}
		if n := st1.Truncated + st2.Truncated; n > 0 {
			log.Printf("dependency-facts: stored records PARTIAL: %d read(s) hit the %d-row cap", n, ctloverlay.RowCap)
		}
		listed = depfacts.Listed{Transports: transports, Connections: connections}
	}
	in.Edges = depfacts.Edges(snap.devFacts, tenantOf, snap.res.SystemIPs, listed, now)
	facts, stats := depfacts.Build(in)
	data, err := json.Marshal(dependencyFactsFile{snap.at.UTC().Truncate(time.Second), facts})
	if err != nil {
		log.Printf("dependency-facts: marshal: %v", err)
		return
	}
	if err := writeFileAtomic(path, data, 0o644); err != nil {
		log.Printf("dependency-facts: write: %v", err)
		return
	}
	if stats.Unclear > 0 || stats.Cut > 0 {
		log.Printf("dependency-facts: %d tunnel(s) exported, %d remembered; left out %d whose ends disagree and %d over the cap",
			stats.Tunnels, stats.Remembered, stats.Unclear, stats.Cut)
	}
}

// controllerLinks wires ctloverlay.Links to the running NMS framework
// (NMS-first T4c).
func (s *server) controllerLinks(ctx context.Context) ([]topologyLinkExport, error) {
	if s.nms == nil {
		return nil, nil
	}
	var res ctloverlay.KeyResolver
	if s.nmsResolver != nil {
		res = s.nmsResolver
	}
	reg := s.nms.Registry()
	spec := func(vendor string) (nms.ConnectorSpec, bool) {
		c, ok := reg.Get(vendor)
		if !ok {
			return nms.ConnectorSpec{}, false
		}
		return c.Spec(), true
	}
	links, stats, err := ctloverlay.Links(ctx, s.nms.Store(), spec, res, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if stats.Truncated > 0 {
		log.Printf("topology-links-enrichment: controller tunnels PARTIAL: %d tenant(s) hit the %d-row cap; rows beyond it are not exported", stats.Truncated, ctloverlay.RowCap)
	}
	out := make([]topologyLinkExport, 0, len(links))
	for _, l := range links {
		out = append(out, topologyLinkExport{TenantID: l.TenantID, A: l.A, B: l.B, Proto: l.Proto})
	}
	return out, nil
}

// controlSessionLinks wires ctloverlay.ControlLinks to the running NMS framework
// (tracker 397): one sdwan_control row per tenant and device pair.
func (s *server) controlSessionLinks(ctx context.Context) ([]topologyLinkExport, error) {
	if s.nms == nil {
		return nil, nil
	}
	var res ctloverlay.KeyResolver
	if s.nmsResolver != nil {
		res = s.nmsResolver
	}
	reg := s.nms.Registry()
	spec := func(vendor string) (nms.ConnectorSpec, bool) {
		c, ok := reg.Get(vendor)
		if !ok {
			return nms.ConnectorSpec{}, false
		}
		return c.Spec(), true
	}
	links, stats, err := ctloverlay.ControlLinks(ctx, s.nms.Store(), spec, res, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if stats.Truncated > 0 || stats.Collisions > 0 || stats.Malformed > 0 || stats.NoInstance > 0 {
		log.Printf("topology-links-enrichment: control sessions: %d read, %d row(s); skipped %d malformed, %d without a controller instance, %d address(es) two controller instances claim; %d tenant(s) PARTIAL at the %d-row cap",
			stats.Sessions, len(links), stats.Malformed, stats.NoInstance, stats.Collisions, stats.Truncated, ctloverlay.ControlRowCap)
	}
	out := make([]topologyLinkExport, 0, len(links))
	for _, l := range links {
		out = append(out, topologyLinkExport{TenantID: l.TenantID, Proto: ctloverlay.SessionProto,
			SA: l.SA, SAKey: l.SAKey, SB: l.SB, SBKey: l.SBKey})
	}
	return out, nil
}
