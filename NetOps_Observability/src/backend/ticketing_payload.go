// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"context"
	"net/url"
	"netops/backend/internal/casebrief"
	"netops/backend/internal/rca"
	"netops/backend/internal/ticketing"
	"slices"
	"strconv"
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

// buildCorrTicketFacts is the one ticket-facts builder (rca.TicketFacts), which
// the RCA report's ticket recommendation reads too.
func buildCorrTicketFacts(meta map[string]any, sigRows []map[string]any, view rcaPathView) ticketing.CorrFacts {
	return rca.TicketFacts(meta, sigRows, view)
}

// buildTicketPayload assembles the provider-agnostic ticket body from the RCA
// view + facts + the deciding policy. Title is the RCA narration's title
// (worded from the claims since C4-5); the body carries the diagnosis, the
// claims (C5) and a deep link, never raw alert text.
func buildTicketPayload(view rcaPathView, facts ticketing.CorrFacts, policy ticketing.IncidentPolicy, baseURL string) ticketing.Payload {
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
		AffectedScope:     ticketScope(facts.AffectedScope, view.Brief),
		AffectedEntities:  facts.AffectedEntities,
		MissingEvidence:   view.MissingEvidenceSummary,
		ImpactedApps:      facts.ImpactedApps,
		RCAURL:            rcaDeepLink(baseURL, view.CorrObjectID),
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
	p.Brief = ticketBrief(view.Brief)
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

// ticketScope is what failed, for the one-line field of a ticket. The case's own scope is the
// first name in a list of every event of the case, so it stands only when it lies on the failed
// device and names what failed there, or when it is a path.
func ticketScope(scope string, b *casebrief.Brief) string {
	if b == nil || b.Primary == nil || len(b.Primary.Devices) == 0 || strings.Contains(scope, " → ") {
		return scope
	}
	d := b.Primary.Devices
	if part, ok := strings.CutPrefix(scope, d[0]+":"); ok && len(d) == 1 && slices.Contains(b.Primary.Objects, part) {
		return scope
	}
	if len(d) > 4 {
		return strings.Join(d[:4], ", ") + " and " + strconv.Itoa(len(d)-4) + " more"
	}
	return strings.Join(d, ", ")
}

// ticketBrief is the ticket's copy of the case brief: its sentences, unchanged.
func ticketBrief(b *casebrief.Brief) *ticketing.BriefText {
	if b == nil {
		return nil
	}
	t := &ticketing.BriefText{Key: b.Key, Marker: b.Marker, Finding: b.Finding.Text, Location: b.Location.Text, Escalate: b.Escalate.Text, Now: b.Now.Text, Impact: b.Impact.Text, Team: b.Next.Owner, Check: b.Next.Check}
	for _, o := range b.Next.Outcomes {
		t.Outcomes = append(t.Outcomes, o.If+": "+o.Then)
	}
	for _, l := range b.Evidence {
		t.Seen = append(t.Seen, l.Text)
	}
	for _, l := range b.Boundary {
		t.Proves = append(t.Proves, l.Text)
	}
	return t
}

// ownerCaseBrief writes the brief for a ticket or for Iris from the same reads the RCA
// report makes: recoveries after the case window and the measured path. Both
// are read in the case owner's scope. A failed read is said, never guessed.
// Configured credentials are masked before a word is written: the text leaves the
// platform (tickets, chat, a model provider).
func (s *server) ownerCaseBrief(ctx context.Context, id string, meta map[string]any, sigRows, edgeRows []map[string]any, now time.Time) casebrief.Brief {
	scope := asString(meta["tenant_id"])
	if canonicalCorrTenant(scope) == canonicalCorrTenant("") {
		scope = "__all__" // a platform-owned case has no tenant row scope of its own
	}
	later, read, err := rca.ReadLaterRecoveries(meta, sigRows, now, now, func(q string) ([]map[string]any, error) {
		return s.chRowsScope(ctx, scope, q, "case-brief")
	})
	if err != nil && !read.Expired {
		logWarn("ticketing", "recoveries after the case window unread — the ticket says so", map[string]any{"corr_object_id": id, "error": err.Error()})
	}
	if s.credScrub != nil {
		owner := canonicalCorrTenant(asString(meta["tenant_id"]))
		mask := s.credScrub.For(owner, owner == canonicalCorrTenant(""))
		maskSignalRows(mask, sigRows)
		maskSignalRows(mask, later)
	}
	return rca.BuildCaseBrief(rca.ReportInput{
		ID: id, Meta: meta, Signals: sigRows, Edges: edgeRows, DeviceIDs: s.caseDeviceIDs(meta), Now: now,
		LaterRecoveries: later, LaterRecoveriesUnread: read.Unread, LaterRecoveriesExpired: read.Expired,
		PathFinding: s.ownerPathFinding(ctx, meta, sigRows, rca.TopologyContext{}),
	})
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

// rcaBaseURL is the public address of the dashboard for links in tickets and
// messages: its own setting, else the address the report links already use.
func rcaBaseURL() string { return envOr("RCA_BASE_URL", envOr("REPORT_PUBLIC_BASE_URL", "")) }

// rcaDeepLink opens the case in the dashboard. A ticket is read elsewhere, so
// without a full web address there is no link: a relative one leads nowhere.
func rcaDeepLink(base, id string) string {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return ""
	}
	return base + "/#/investigate/rca?id=" + url.QueryEscape(id)
}
