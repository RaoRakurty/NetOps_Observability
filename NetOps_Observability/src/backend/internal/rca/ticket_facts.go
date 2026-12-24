// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"netops/backend/internal/ticketing"
)

// ticket_facts.go — the ONE builder of the facts the ticket policy judges
// (governance policy 3, P3-1). The ticket sweeper, the policy preview and the
// RCA report's ticket recommendation all read it, so the report never
// recommends what the sweeper would not do.

// TicketFacts projects the RCA object into policy-relevant facts. It
// takes the already-built PathView (the RCA decision) plus the raw meta/
// signals it was built from (for severity, authority and window, which the view
// doesn't surface). No RCA re-decision — verdict/confidence/internal come
// straight from the view.
func TicketFacts(meta map[string]any, sigRows []map[string]any, view PathView) ticketing.CorrFacts {
	f := ticketing.CorrFacts{
		Verdict:    view.Verdict,
		Confidence: view.Confidence,
		Internal:   view.Internal,
		Validation: view.Validation,
		Signature:  strings.TrimSpace(fmt.Sprintf("%v", meta["top_hypothesis"])),
	}
	if f.Signature == "<nil>" {
		f.Signature = ""
	}
	// The engine lifecycle state: a closed/merged object never creates or
	// updates a ticket (ticketing.DecideSweepAction).
	if st, ok := meta["state"].(string); ok {
		f.ObjectState = strings.ToLower(strings.TrimSpace(st))
	}

	// attached, non-clear signals = the evidence the engine actually used (same
	// filter buildRcaPathView applies).
	attached := attachedTicketSignals(sigRows)
	probes, others, authority := 0, 0, false
	for _, sig := range attached {
		if fmt.Sprintf("%v", sig["modality_class"]) == "active_probe" {
			probes++
			if a := strings.ToLower(fmt.Sprintf("%v", sig["probe_authority"])); a != "" && a != "none" && a != "low" && a != "<nil>" {
				authority = true
			}
		} else {
			others++
		}
	}
	// The report's own incident severity (owner decision 2026-12-23): one
	// severity in the report, the ticket and the page.
	f.PeakSeverity = caseSeverityOf(meta, sigRows, f.Verdict)
	f.ProbeOnly = probes > 0 && others == 0
	f.LowAuthorityProbe = f.ProbeOnly && !authority

	// affected scope/entities come from the object's authoritative `affected`
	// projection (the engine's blast radius) plus the impacted apps the view
	// already named. Path src→dst is the most operator-legible scope.
	devices, paths, ifaces, further := parseAffectedScope(meta)
	f.AffectedEntities = dedupeNonEmpty(append(append(append(append([]string{}, devices...), ifaces...), paths...), further...))
	f.ImpactedApps = append(f.ImpactedApps, view.AppImpact.AppNames()...)
	switch {
	case view.Path.Source != "" && view.Path.Destination != "":
		f.AffectedScope = view.Path.Source + " → " + view.Path.Destination
	case len(ifaces) > 0:
		f.AffectedScope = ifaces[0]
	case len(devices) > 0:
		f.AffectedScope = devices[0]
	case len(paths) > 0:
		f.AffectedScope = paths[0]
	case len(further) > 0:
		f.AffectedScope = further[0]
	case len(f.ImpactedApps) > 0:
		f.AffectedScope = f.ImpactedApps[0]
	}
	f.HasAffectedEntity = len(f.AffectedEntities) > 0 || len(f.ImpactedApps) > 0 ||
		(view.Path.Source != "" || view.Path.Destination != "")

	// observed window → persistence.
	f.WindowStart = ParseCorrTime(meta["window_start"])
	f.WindowEnd = ParseCorrTime(meta["window_end"])

	// Emitter-side consistency gate (audit D11 follow-through): the same facts
	// every destination system's message is built from are validated once, here,
	// so the sweeper/notify emitters can hold contradictory state with a reason.
	f.ConsistencyIssues = TicketFactConsistencyIssues(
		strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", meta["state"]))), sigRows)
	return f
}

// attachedTicketSignals mirrors buildRcaPathView's attached filter: signals the
// engine attached, excluding *_clear recoveries.
func attachedTicketSignals(sigRows []map[string]any) []map[string]any {
	var out []map[string]any
	for _, sig := range sigRows {
		if b, _ := sig["attached"].(bool); !b {
			continue
		}
		if strings.HasSuffix(fmt.Sprintf("%v", sig["kind"]), "_clear") {
			continue
		}
		out = append(out, sig)
	}
	return out
}

// parseAffectedScope reads the object's `affected` JSON projection: every kind of
// object the engine writes there (engine.py `affected()`). `others` holds the
// kinds after devices, interfaces and paths, the most specific first. Reading only
// the first three made a ticket say "no affected device" about a case whose title
// names a cloud circuit or an access point. Wireless clients are never in the
// projection (personal data).
func parseAffectedScope(meta map[string]any) (devices, paths, ifaces, others []string) {
	s, _ := meta["affected"].(string)
	if s == "" || s == "{}" {
		return nil, nil, nil, nil
	}
	var af struct {
		Devices    []string `json:"devices"`
		Paths      []string `json:"paths"`
		Interfaces []string `json:"interfaces"`

		CloudResources  []string `json:"cloud_resources"`
		RoutingSessions []string `json:"routing_sessions"`
		AccessPoints    []string `json:"access_points"`
		Radios          []string `json:"radios"`
		BSSIDs          []string `json:"bssids"`
		WLANs           []string `json:"wlans"`
		Controllers     []string `json:"wireless_controllers"`
		Services        []string `json:"services"`
		Apps            []string `json:"apps"`
		Segments        []string `json:"segments"`
		Prefixes        []string `json:"prefixes"`
		Sites           []string `json:"sites"`
	}
	if json.Unmarshal([]byte(s), &af) != nil {
		return nil, nil, nil, nil
	}
	for _, more := range [][]string{af.CloudResources, af.RoutingSessions, af.AccessPoints, af.Radios, af.BSSIDs,
		af.WLANs, af.Controllers, af.Services, af.Apps, af.Segments, af.Prefixes, af.Sites} {
		others = append(others, more...)
	}
	return af.Devices, af.Paths, af.Interfaces, others
}

// ParseCorrTime reads a stored correlation time (ClickHouse or RFC 3339 text);
// the zero time when it is empty or unreadable.
func ParseCorrTime(v any) time.Time {
	s := strings.TrimSpace(fmt.Sprintf("%v", v))
	if s == "" || s == "<nil>" {
		return time.Time{}
	}
	for _, layout := range []string{"2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05", time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func dedupeNonEmpty(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
