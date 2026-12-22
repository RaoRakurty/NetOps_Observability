// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"encoding/json"
	"fmt"
	"netops/backend/internal/rca"
	"netops/backend/internal/ticketing"
	"sort"
	"strings"
	"time"
)

// ticketing_payload.go — pure assembly of the RCA correlation object into the
// facts the incident policy decides on, and the provider-agnostic ticket body.
//
// Single source of truth: buildRcaPathView already maps (meta, signals, edges)
// into the operator-facing RCA diagnosis (verdict, confidence, internal, title,
// summary, action, evidence, missing evidence, affected path, impacted apps).
// We REUSE that view rather than re-deriving any RCA decision here (no second
// brain that can drift). The functions below are deterministic and I/O-free, so
// they are unit-tested in isolation.

var corrSevRank = map[string]int{"info": 0, "warn": 1, "high": 2, "crit": 3}

// buildCorrTicketFacts projects the RCA object into policy-relevant facts. It
// takes the already-built rcaPathView (the RCA decision) plus the raw meta/
// signals it was built from (for severity, authority and window, which the view
// doesn't surface). No RCA re-decision — verdict/confidence/internal come
// straight from the view.
func buildCorrTicketFacts(meta map[string]any, sigRows []map[string]any, view rcaPathView) ticketing.CorrFacts {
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
	peak := -1
	lanes, observers := map[string]bool{}, map[string]bool{}
	for _, sig := range attached {
		if r, ok := corrSevRank[strings.ToLower(fmt.Sprintf("%v", sig["severity"]))]; ok && r > peak {
			peak = r
		}
		lanes[fmt.Sprintf("%v", sig["modality_class"])] = true
		if o := fmt.Sprintf("%v", sig["observer_id"]); o != "" && o != "<nil>" {
			observers[o] = true
		}
		if fmt.Sprintf("%v", sig["modality_class"]) == "active_probe" {
			probes++
			if a := strings.ToLower(fmt.Sprintf("%v", sig["probe_authority"])); a != "" && a != "none" && a != "low" && a != "<nil>" {
				authority = true
			}
		} else {
			others++
		}
	}
	// P1.11 severity discipline on the ticketing path too: a single
	// uncorroborated evidence stream (one modality class, one observer) never
	// carries CRIT into the ticket policy for an unconfirmed verdict — the same
	// generic cap the report's incident-severity model applies.
	if peak == corrSevRank["crit"] && f.Verdict != "confirmed" && len(lanes) <= 1 && len(observers) <= 1 {
		peak = corrSevRank["high"]
	}
	for sev, r := range corrSevRank {
		if r == peak {
			f.PeakSeverity = sev
		}
	}
	f.ProbeOnly = probes > 0 && others == 0
	f.LowAuthorityProbe = f.ProbeOnly && !authority

	// affected scope/entities come from the object's authoritative `affected`
	// projection (the engine's blast radius) plus the impacted apps the view
	// already named. Path src→dst is the most operator-legible scope.
	devices, paths, ifaces := parseAffectedScope(meta)
	f.AffectedEntities = dedupeNonEmpty(append(append(append([]string{}, devices...), ifaces...), paths...))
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
	case len(f.ImpactedApps) > 0:
		f.AffectedScope = f.ImpactedApps[0]
	}
	f.HasAffectedEntity = len(f.AffectedEntities) > 0 || len(f.ImpactedApps) > 0 ||
		(view.Path.Source != "" || view.Path.Destination != "")

	// observed window → persistence.
	f.WindowStart = parseCorrTime(meta["window_start"])
	f.WindowEnd = parseCorrTime(meta["window_end"])

	// Emitter-side consistency gate (audit D11 follow-through): the same facts
	// every destination system's message is built from are validated once, here,
	// so the sweeper/notify emitters can hold contradictory state with a reason.
	f.ConsistencyIssues = rca.TicketFactConsistencyIssues(
		strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", meta["state"]))), sigRows)
	return f
}

// buildTicketPayload assembles the provider-agnostic ticket body from the RCA
// view + facts + the deciding policy. Title is the RCA narration's title
// (worded from the claims since C4-5); the body carries the diagnosis, the
// claims (C5) and a deep link, never raw alert text.
func buildTicketPayload(view rcaPathView, facts ticketing.CorrFacts, policy ticketing.IncidentPolicy, rcaBaseURL string) ticketing.Payload {
	p := ticketing.Payload{
		CorrObjectID:      view.CorrObjectID,
		ExternalSystem:    policy.ExternalSystem,
		Title:             view.Title,
		Verdict:           view.Verdict,
		Confidence:        view.Confidence,
		Signature:         facts.Signature,
		Summary:           view.Summary,
		RecommendedAction: view.RecommendedAction,
		Owner:             rca.OwnerOf(view.Annotations),
		AffectedScope:     facts.AffectedScope,
		AffectedEntities:  facts.AffectedEntities,
		MissingEvidence:   view.MissingEvidenceSummary,
		ImpactedApps:      facts.ImpactedApps,
		RCAURL:            rcaDeepLink(rcaBaseURL, view.CorrObjectID),
		AssignmentGroup:   policy.AssignmentGroup,
	}
	// RCA claims C5 (governance policies 2 + 4): the ticket words the fault and
	// its cause from the case's claims — the same set the RCA page, the list
	// and Iris read. The tier above stays the policy input only.
	c := view.Claims
	p.ClaimsVersion, p.HeadlineKey, p.Headline = c.Version, c.Headline.Key, c.Headline.Line()
	p.FaultClaim, p.CauseClaim = c.Fault.State, c.RootCause.State
	if c.RootCause.State != rca.CauseNotDetermined {
		p.Cause = c.RootCause.Subject
	}
	p.Impact, p.Urgency, p.PriorityBasis = ticketImpactUrgency(policy, view.Verdict, facts.PeakSeverity)
	p.EvidenceUsed = evidenceUsedLines(view.EvidenceSummary)
	if p.Title == "" {
		// Defensive: never ship a blank short description. "Confirmed" only
		// when the Fault claim is (never from the tier alone).
		verb := "Suspected"
		if c.Fault.State == rca.FaultConfirmed {
			verb = "Confirmed"
		}
		subj := facts.AffectedScope
		if subj == "" {
			subj = "network path"
		}
		p.Title = verb + " network fault on " + subj
	}
	return p
}

// ── helpers (pure) ───────────────────────────────────────────────────────────

// ticketImpactUrgency derives the ServiceNow impact/urgency from the RCA
// verdict + peak severity, and says why (owner governance policy 3,
// 2026-12-20: technical severity is not business priority).
//
// URGENCY is technical: a confirmed fault is urgent (the engine already did the
// triage a human would do), so the automatic escalation raises it — urgent
// technical alerts are never suppressed because impact is unknown.
//
// IMPACT is business: it rises only from measured customer impact or from this
// policy's explicit per-verdict mapping (the customer decides). Correlix does
// not measure customer impact at ticket time, so with no mapping the impact
// stays at the policy default and an automatic P1 is never produced. ServiceNow
// computes Priority from Impact×Urgency, so with the 2/2 defaults:
//
//	confirmed + critical → 2/1 → P2 High   (was 1/1 → P1 before policy 3)
//	confirmed (other)    → 2/1 → P2 High
//	suspected            → policy defaults (2/2 → P3 Moderate)
//
// The policy's explicit mapping still wins per slot, including demoting.
func ticketImpactUrgency(p ticketing.IncidentPolicy, verdict, peakSeverity string) (int, int, string) {
	const unmeasured = " Customer impact was not measured, so impact stays at this policy's default: Correlix never raises a ticket to P1 on its own."
	if verdict != "confirmed" {
		return p.DefaultImpact, p.DefaultUrgency, "Suspected fault: this policy's default impact and urgency."
	}
	impactSlot, urgencySlot, what := p.ImpactConfirmed, p.UrgencyConfirmed, "confirmed"
	if peakSeverity == "crit" {
		impactSlot, urgencySlot, what = p.ImpactConfirmedCritical, p.UrgencyConfirmedCritical, "confirmed and critical"
	}
	impact := orInt(impactSlot, p.DefaultImpact)
	urgency := orInt(urgencySlot, moreSevere(p.DefaultUrgency, 1))
	basis := "Urgency high: the fault is " + what + "."
	if urgencySlot > 0 {
		basis = "Urgency from this policy's " + what + " mapping."
	}
	if impactSlot > 0 {
		return impact, urgency, basis + " Impact from this policy's " + what + " mapping."
	}
	return impact, urgency, basis + unmeasured
}

// orInt returns v when set (>0), else the fallback.
func orInt(v, fallback int) int {
	if v > 0 {
		return v
	}
	return fallback
}

// moreSevere picks the more severe of two ServiceNow impact/urgency values
// (lower = more severe; 0 means "unset" and never wins).
func moreSevere(a, b int) int {
	if a <= 0 {
		return b
	}
	if b <= 0 || a <= b {
		return a
	}
	return b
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

// parseAffectedScope reads the object's `affected` JSON projection.
func parseAffectedScope(meta map[string]any) (devices, paths, ifaces []string) {
	s, _ := meta["affected"].(string)
	if s == "" || s == "{}" {
		return nil, nil, nil
	}
	var af struct {
		Devices    []string `json:"devices"`
		Paths      []string `json:"paths"`
		Interfaces []string `json:"interfaces"`
	}
	if json.Unmarshal([]byte(s), &af) != nil {
		return nil, nil, nil
	}
	return af.Devices, af.Paths, af.Interfaces
}

// evidenceUsedLines surfaces the human-legible evidence the engine actually used
// (verdict reason + the independent confirming pair + decisive modalities),
// pulled from the RCA view's evidence_summary. Order is stable for hashing.
func evidenceUsedLines(summary map[string]any) []string {
	if summary == nil {
		return nil
	}
	var out []string
	if r, ok := summary["verdict_reason"].(string); ok && r != "" {
		out = append(out, r)
	}
	if pair, ok := summary["confirming_pair"].([]string); ok && len(pair) == 2 {
		out = append(out, "confirmed by "+pair[0]+" ⟂ "+pair[1])
	}
	if mods, ok := summary["decisive_modalities"].([]string); ok && len(mods) > 0 {
		out = append(out, "decisive: "+strings.Join(mods, ", "))
	}
	return out
}

func rcaDeepLink(base, id string) string {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if base == "" {
		base = "/app"
	}
	return base + "/correlations/" + id
}

func parseCorrTime(v any) time.Time {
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
