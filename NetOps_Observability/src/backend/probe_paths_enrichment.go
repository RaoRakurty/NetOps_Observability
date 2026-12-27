// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"time"

	"netops/backend/collectors"
)

// probe_paths_enrichment.go — exports measured forwarding paths (traceroute / probe
// hop sequences) to the shared enrichment dir as probe_paths.json, for the C7.4
// active-path-trace direction source. Hop order IS direction: an earlier hop is
// upstream of a later one — the highest-precedence (measured) direction signal.
//
// Mirrors the other enrichment exporters: atomic write, 60s refresh, no-op without
// the shared volume. TENANT-SCOPED: each path carries its owner (probePathOwner, the
// rule GET /api/probe/paths serves by), and the engine reads a tenant's own rows only:
// two tenants often use the same private addresses. Absent paths → the source abstains.

type probePathExport struct {
	TenantID string   `json:"tenant_id"` // the path's owner ("" = the platform)
	Hops     []string `json:"hops"`      // ordered hop IPs = the measured forwarding path
}

// probePathExports keeps the paths that can order two devices, each with its owner.
func probePathExports(paths []collectors.PathResult) []probePathExport {
	out := make([]probePathExport, 0, len(paths))
	for _, p := range paths {
		ips := make([]string, 0, len(p.Hops))
		for _, h := range p.Hops {
			if h.IP != "" { // skip unresponsive hops; relative order is preserved
				ips = append(ips, h.IP)
			}
		}
		if len(ips) >= 2 { // need ≥2 resolvable hops for any direction
			out = append(out, probePathExport{TenantID: probePathOwner(p), Hops: ips})
		}
	}
	return out
}

func (s *server) startProbePathsEnrichment(ctx context.Context) {
	dir := os.Getenv("TENANT_ENRICHMENT_DIR")
	if dir == "" {
		return
	}
	write := func() {
		// Tracker 475: only the prober's VERIFIED path sets orient pairs — hop
		// order is the engine's highest-precedence direction signal, so an
		// unsigned set must never reach it.
		paths, err := collectors.FetchProbePathsAll(ctx, s.probePaths)
		if err != nil {
			// The publisher did not answer. The last file is kept either way (the
			// correlation source keeps its previous facts), but a broken fetch and
			// "traceroute is off" are different facts and no longer share a
			// branch — the first is a fault an operator must be able to see (§10).
			logWarn("probe.paths", "probe-path fetch failed — the enrichment file is left at its previous contents", errf(err))
			return
		}
		if len(paths) == 0 {
			return // answered: no verified paths published (traceroute off, or refused) → keep last file
		}
		out := probePathExports(paths)
		data, err := json.Marshal(out)
		if err != nil {
			log.Printf("probe-paths-enrichment: marshal: %v", err)
			return
		}
		if err := writeFileAtomic(filepath.Join(dir, "probe_paths.json"), data, 0o644); err != nil {
			log.Printf("probe-paths-enrichment: write: %v", err)
			return
		}
		log.Printf("probe-paths-enrichment: exported %d path(s)", len(out))
	}
	go func() {
		write()
		t := time.NewTicker(60 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				write()
			}
		}
	}()
}
