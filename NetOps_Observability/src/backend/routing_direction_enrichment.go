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
	"netops/backend/models"
)

// routing_direction_enrichment.go — exports the directed forwarding pairs computed by
// the BGP-LS collector's SPF (collectors.FetchRoutingDirection) to the shared
// enrichment dir as routing_direction.json, for the correlation engine's C7.5
// routing-direction source (the precedence-3, computed-direction signal).
//
// Mirrors the other enrichers: atomic write, 60s refresh, no-op without the shared
// volume. The pairs are device names (BGP-LS hostnames = correlation device ids), so
// no further resolution is needed. TENANT-SCOPED: each pair carries its owner, and the
// engine reads a tenant's own rows only. Empty (no LSDB) → an empty file → the source
// abstains, exactly the engine's pre-C7.5 behaviour.

type routingPairExport struct {
	TenantID string `json:"tenant_id"` // the owner of both devices ("" = the platform)
	collectors.RoutingPair
}

// routingPairExports gives each pair its owner: the one tenant both devices belong to. A
// name that two tenants use, or that the inventory does not know, has no owner, and a pair
// without one stays with the platform.
func routingPairExports(pairs []collectors.RoutingPair, devices []models.Device) []routingPairExport {
	owners := map[string]string{}
	for _, d := range devices {
		for _, name := range []string{d.ID, d.Name} {
			owner := deviceTenant(d)
			if prev, seen := owners[name]; seen && prev != owner {
				owner = "" // two owners: nobody's, and it stays so for the devices after this one
			}
			owners[name] = owner
		}
	}
	out := make([]routingPairExport, 0, len(pairs))
	for _, p := range pairs {
		row := routingPairExport{RoutingPair: p}
		if t := owners[p.From]; t == owners[p.To] {
			row.TenantID = t
		}
		out = append(out, row)
	}
	return out
}

func (s *server) startRoutingDirectionEnrichment(ctx context.Context) {
	dir := os.Getenv("TENANT_ENRICHMENT_DIR")
	if dir == "" {
		return
	}
	write := func() {
		pairs, err := collectors.FetchRoutingDirection(ctx)
		if err != nil {
			// KEEP THE LAST FILE, AND SAY WHY (tracker 307). This is the caller the
			// fold hurt most: FetchRoutingDirection used to answer an unread channel
			// with an empty slice and a nil error, so this enricher overwrote
			// routing_direction.json with `[]` — the C7.5 direction source then
			// abstained on every pair in the estate, and abstaining is silent by
			// design. Keeping the previous file degrades to "stale direction" instead
			// of "no direction", which is recoverable; the log line is the only thing
			// that distinguishes this from a genuinely empty LSDB.
			if errShareChannelUnread(err) {
				logWarn("enrichment", "routing-direction evidence unread — routing_direction.json is left as it was, so the C7.5 direction source is working from the PREVIOUS SPF result, not this one",
					map[string]any{"error": err.Error()})
			}
			return
		}
		var devices []models.Device
		if s.discovery != nil {
			devices = s.discovery.Devices()
		}
		data, err := json.Marshal(routingPairExports(pairs, devices))
		if err != nil {
			log.Printf("routing-direction-enrichment: marshal: %v", err)
			return
		}
		if err := writeFileAtomic(filepath.Join(dir, "routing_direction.json"), data, 0o644); err != nil {
			log.Printf("routing-direction-enrichment: write: %v", err)
			return
		}
		if len(pairs) > 0 {
			log.Printf("routing-direction-enrichment: exported %d forwarding pair(s)", len(pairs))
		}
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
