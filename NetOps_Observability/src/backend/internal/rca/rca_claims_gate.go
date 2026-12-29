// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_claims_gate.go — the report gate's claim rules (governance policies 2
// and 4, C2-2). C2-1 words the report from the claims; these rules make sure
// no sentence says more than the claims do. Rules 1–4 and 6 are P1 errors: the
// report is held at draft (applyReportQualityGate), never failed or rewritten.
// Rule 5 is a P2 warning: a confirmed tier recorded without its coverage is an
// engine-record defect that C2-1 already words as suspected, so the record is
// flagged, not the document held.
//
// The text rules read the NARRATIVE fields (claimTexts) one sentence at a
// time. A sentence that negates or hedges ("not localized", "no independent
// pair confirms the fault yet", "would confirm it") states an absence or a
// condition, not a claim, and is exempt. The localization statement and the
// escalation conditions are not narrative: they are governed by their own
// rules (fault localization, decision).

import (
	"regexp"
	"slices"
	"strings"

	"netops/backend/internal/casebrief"
)

// rcaVerdictCoverage is what the headline verdict recorded with its tier.
// Unexported: the gate runs inside BuildReport only, never on a decoded report.
type rcaVerdictCoverage struct {
	Modalities, Observers, Pair int
}

type claimText struct{ field, text string }

// claimTexts are the narrative sentences a reader takes as the report's claims.
func claimTexts(rep *Report) []claimText {
	texts := []claimText{
		{"title", rep.Title},
		{"summary.management", rep.Summary.Management},
		{"at_a_glance.what", rep.AtAGlance.What},
		{"root_cause.statement", rep.RootCause.Statement},
		{"decision.reason", rep.Decision.Reason},
		{"evidence_summary.verdict_reason", rep.Evidence.VerdictReason},
		{"states.confidence_basis", rep.States.ConfidenceBasis},
		{"document.what_broke", rep.Document.WhatBroke},
		{"document.when.status", rep.Document.When.Status},
		{"document.cause.phrase", rep.Document.Cause.Phrase},
		{"document.cause.statement", rep.Document.Cause.Statement},
	}
	// The brief's first view is summary.management; these are its other layers.
	for _, layer := range []struct {
		field string
		lines []casebrief.Line
	}{
		{"brief.first_view", []casebrief.Line{rep.Brief.Finding, rep.Brief.Location, rep.Brief.Escalate}},
		{"brief.evidence", rep.Brief.Evidence}, {"brief.boundary", rep.Brief.Boundary},
		{"brief.missing", rep.Brief.Missing}, {"brief.executive", rep.Brief.Executive},
	} {
		for _, l := range layer.lines {
			texts = append(texts, claimText{layer.field, l.Text})
		}
	}
	return texts
}

var (
	claimSentenceEnd = regexp.MustCompile(`[.!?;]+(?:\s+|$)`)
	// A hedge or negation in the sentence makes it a statement of absence or
	// a condition. "likely" is NOT a hedge (it is a confidence label).
	claimHedge = regexp.MustCompile(`(?i)\b(?:not|never|no|none|nothing|yet|cannot|unconfirmed|unproven|unknown|undetermined|possibly|possible|perhaps|may|might|could|would|needs?|needed|requires?|required|if|until|whether)\b|n't`)

	reConfirmedCause = regexp.MustCompile(`(?i)\bconfirmed cause\b|\broot cause (?:has been|was|is) (?:identified|confirmed|determined)\b`)
	reLikelyCause    = regexp.MustCompile(`(?i)\blikely cause\b`)
	reLocalized      = regexp.MustCompile(`(?i)\blocali[sz]ed to\b|\b(?:has been|is|was) locali[sz]ed\b`)
	reIndependent    = regexp.MustCompile(`(?i)\bindependent (?:evidence|sources|confirmation)\b|\bindependently confirmed\b|\bcross-checked by\b`)
	reRecovered      = regexp.MustCompile(`(?i)\b(?:has |have )?recovered\b`)
	// An IMPACT sentence ("customer impact is confirmed by independent
	// evidence, including real user traffic") is about measured impact, which
	// has its own evidence and rules; it says nothing of the fault's pair.
	reImpactSentence = regexp.MustCompile(`(?i)\bimpact\b`)
	// A partial count ("1 of 2 service faults recovered") states what part
	// recovered, which a partially recovered closed case may say.
	rePartialCount = regexp.MustCompile(`(?i)\b\d+ of \d+\b|\bpartial(?:ly)?\b|\bpartly\b|\bsome\b`)
)

// unhedgedMatch returns the first sentence of text that matches re and is
// neither hedged nor negated.
func unhedgedMatch(text string, re, exempt *regexp.Regexp) (string, bool) {
	if !re.MatchString(text) { // a sentence cannot match what its text does not
		return "", false
	}
	for _, s := range claimSentenceEnd.Split(text, -1) {
		s = strings.TrimSpace(s)
		if s != "" && re.MatchString(s) && !claimHedge.MatchString(s) && (exempt == nil || !exempt.MatchString(s)) {
			return s, true
		}
	}
	return "", false
}

// validateClaims adds the claim rules' errors.
func validateClaims(rep *Report, errf, warnf func(code, field, detail string, args ...any)) {
	c := rep.Claims
	// (1) The headline is the claims' own, and so is the document's phrase.
	if c.Version == "" {
		errf("headline_not_from_claims", "claims.version", "the report carries no claims, so its headline has no basis")
		return
	}
	if want := headlineFor(c); c.Headline != want || rep.Document.Cause.Phrase != want.Phrase {
		errf("headline_not_from_claims", "document.cause.phrase",
			"headline %q / document phrase %q, but the claims give %q", c.Headline.Phrase, rep.Document.Cause.Phrase, want.Phrase)
	}

	texts := claimTexts(rep)
	lower := make([]string, len(texts))
	for i, t := range texts {
		lower[i] = strings.ToLower(t.text)
	}
	// Every match of re contains one of words; the plain search for them is what
	// keeps the gate cheap on a case with hundreds of evidence lines.
	scan := func(code string, words []string, re, exempt *regexp.Regexp, allowed bool, why string) {
		if allowed {
			return
		}
		for i, t := range texts {
			if !slices.ContainsFunc(words, func(w string) bool { return strings.Contains(lower[i], w) }) {
				continue
			}
			if s, ok := unhedgedMatch(t.text, re, exempt); ok {
				errf(code, t.field, "%q — %s", s, why)
				return // one error per rule names the first offending field
			}
		}
	}
	// (2) No cause wording above the RootCause claim.
	scan("cause_phrase_without_cause_claim", []string{"cause"}, reConfirmedCause, nil, c.RootCause.State == CauseConfirmed,
		"the root cause claim is "+c.RootCause.State)
	scan("cause_phrase_without_cause_claim", []string{"cause"}, reLikelyCause, nil, c.RootCause.State == CauseConfirmed || c.RootCause.State == CauseLikely,
		"the root cause claim is "+c.RootCause.State)
	// (3) "Localized" only when the Localization claim is.
	scan("localized_wording_without_localization", []string{"locali"}, reLocalized, nil, c.Localization.State == LocalizationLocalized,
		"the localization claim is "+c.Localization.State)
	// (4) Independence only when the Fault claim rests on a recorded pair.
	scan("independent_wording_without_pair", []string{"independent", "cross-checked"}, reIndependent, reImpactSentence, c.Fault.State == FaultConfirmed,
		"the fault claim is "+c.Fault.State+", with no recorded independent pair")
	// (5) A confirmed tier needs the coverage the engine records with it
	// (src/correlation/CLAUDE.md §5): an independent pair across two
	// modalities and two observers.
	if rep.States.Analysis == "confirmed" {
		cov := rep.verdictCoverage
		if c.Fault.State != FaultConfirmed || cov.Pair < 2 || cov.Modalities < 2 || cov.Observers < 2 {
			warnf("confirmed_verdict_without_recorded_coverage", "states.analysis",
				"the tier is confirmed, but the verdict recorded a pair of %d, %d modalities and %d observers (needs 2, 2 and 2)",
				cov.Pair, cov.Modalities, cov.Observers)
		}
	}
	// (6) A closed case without recovery evidence is never worded as recovered.
	// The failure the case leads with may have its own recorded recovery while another finding
	// of the case is still open: the text speaks of the first, the claim of both.
	leadRecovered := rep.Brief.Primary != nil && rep.Brief.Primary.State == "recovered"
	if c.Case.State == CaseClosed && c.Recovery.State != RecoveryRecovered && !leadRecovered {
		for _, t := range []claimText{texts[0], texts[1], texts[2], texts[4], texts[8]} {
			if s, ok := unhedgedMatch(t.text, reRecovered, rePartialCount); ok {
				errf("closed_worded_as_recovered", t.field, "%q — the case is closed with recovery %s", s, c.Recovery.State)
				break
			}
		}
	}
}
