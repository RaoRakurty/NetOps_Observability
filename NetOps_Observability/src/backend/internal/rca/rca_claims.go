// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_claims.go — the canonical claim model (owner governance policies 2 and 4,
// 2026-12-20; RCA claims C1).
//
// One case makes several DIFFERENT claims, and each needs its own evidence:
//
//	Fault         is there a fault condition, and how sure are we?
//	Localization  do we know WHERE it is (one object), or only a domain?
//	Mechanism     do we know HOW it failed?
//	RootCause     do we know WHY — the originating cause?
//	Observation   is the fault still being observed?
//	Recovery      did recovery evidence arrive (component level)?
//	Service       was end-to-end service restoration verified?
//	Case          the case's own lifecycle (open, closed, merged).
//
// The engine's CONFIRMED tier means two independent witnesses saw the same
// FAULT (src/correlation/CLAUDE.md §5). It is never evidence of a cause:
// corroborating the same fault again cannot move Mechanism or RootCause. Those
// rise above "possible" only from causal evidence of their own (engine E8
// mechanism / cause clauses, not built yet), so today "Confirmed cause" and
// "Likely cause" are unreachable — which is the honest answer.
//
// Claims are computed ONCE here. C1 adds them beside the existing report
// states without changing any wording; C2 moves every surface onto them.

import (
	"fmt"
	"strings"
)

// ClaimsVersion is the claim model's version, carried on every report so a
// reader (a ticket, a cache) can tell which rules produced the claims.
const ClaimsVersion = "claims/1"

// Claim states. Each claim has its own closed vocabulary.
const (
	FaultObserved  = "observed"
	FaultSuspected = "suspected"
	FaultConfirmed = "confirmed"

	LocalizationNone      = "not_localized"
	LocalizationSuspected = "suspected"
	LocalizationLocalized = "localized"

	CauseNotDetermined = "not_determined"
	CausePossible      = "possible"
	CauseLikely        = "likely"
	CauseConfirmed     = "confirmed"

	ObservationStill = "still_observed"
	ObservationGone  = "no_longer_observed"

	RecoveryNotObserved = "not_observed"
	RecoveryPartial     = "partial"
	RecoveryRecovered   = "recovered"

	ServiceNotApplicable    = "not_applicable"
	ServiceNotVerified      = "not_verified"
	ServiceRestored         = "restored"
	ServiceFailedValidation = "failed_validation"

	CaseOpen   = "open"
	CaseClosed = "closed"
	CaseMerged = "merged"
)

// Headline keys and phrases. PhraseConfirmedFault is the exact wording owner
// governance policy 2 requires for a confirmed fault whose cause is unknown.
const (
	HeadlineConfirmedCause = "confirmed_cause"
	HeadlineLikelyCause    = "likely_cause"
	HeadlineConfirmedFault = "confirmed_fault"
	HeadlinePossibleCause  = "possible_cause"
	HeadlineNotDetermined  = "not_determined"

	PhraseConfirmedFault = "Confirmed fault — cause not determined."
)

// Claim is one claim: its state, the sentence that says what it rests on, and
// the evidence behind it (observer ids, engine clause ids or object names).
type Claim struct {
	State string `json:"state"`
	Basis string `json:"basis"`
	// Subject is what the claim is about, in NOC words, when it names one (the
	// possible cause of a RootCause claim; the object of a Localization claim).
	Subject  string   `json:"subject,omitempty"`
	Evidence []string `json:"evidence,omitempty"`
}

// Headline is the case's one-line answer, generated from the claims only.
type Headline struct {
	Key string `json:"key"`
	// Phrase is the fixed headline phrase.
	Phrase string `json:"phrase"`
	// Cause is the possible cause in NOC words ("" = none named).
	Cause string `json:"cause,omitempty"`
	// Secondary is the unconfirmed-cause line shown under a confirmed fault:
	// "Possibly because of X (unconfirmed)". Empty when there is none.
	Secondary string `json:"secondary,omitempty"`
}

// Claims is the canonical claim set of one case.
type Claims struct {
	Version      string   `json:"version"`
	Fault        Claim    `json:"fault"`
	Localization Claim    `json:"localization"`
	Mechanism    Claim    `json:"mechanism"`
	RootCause    Claim    `json:"root_cause"`
	Observation  Claim    `json:"observation"`
	Recovery     Claim    `json:"recovery"`
	Service      Claim    `json:"service"`
	Case         Claim    `json:"case"`
	Headline     Headline `json:"headline"`
}

// ClaimsFromMeta derives the verdict claims — Fault, Mechanism, RootCause and
// the headline — from a correlation object's own row, failing closed. It needs
// no signals, so the correlation list and the report use the same rule. The
// lifecycle claims and Localization need the report's evidence; from the row
// alone they say what the row can establish and no more.
func ClaimsFromMeta(meta map[string]any) Claims {
	hbAll := decodeHypotheses(meta)
	hb, _ := splitContextStories(hbAll)
	verdict := headlineVerdict(fmt.Sprintf("%v", meta["verdict_tier"]), hbAll, hb)
	c := verdictClaims(hb, verdict)
	c.Case = caseClaim(strings.ToLower(fmt.Sprintf("%v", meta["state"])))
	c.Observation = observationClaim(c.Case.State)
	c.Localization = Claim{State: LocalizationNone, Basis: "Localization needs the case's evidence; the object row alone does not establish it."}
	c.Recovery = Claim{State: RecoveryNotObserved, Basis: "Recovery needs the case's evidence; the object row alone does not establish it."}
	c.Service = Claim{State: ServiceNotApplicable, Basis: "No recovery was established, so there is no service restoration to verify."}
	c.Headline = headlineFor(c)
	return c
}

// FaultFromProjection is the Fault claim a reader may state from a NARROW
// projection row (corr_current / the list), which carries the verdict tier and
// the engine's recorded Fault claim (`fault_claim`, RCA claims C4) but never
// the hypotheses blob. It fails closed:
//
//   - a recorded claim counts only if it is one of the closed vocabulary, and
//     "confirmed" only while the tier is confirmed too (a recorded value can
//     never lift a case above the engine's current tier);
//   - a row with no recorded claim (” — written before C4 or by an older
//     engine) states what the tier can establish WITHOUT the independent pair:
//     a confirmed or suspected tier is a suspected fault, anything else only
//     observed evidence. A confirmed tier is never a confirmed fault on its
//     own, because the seed verdict floor can carry the tier without a pair.
//
// The full report recomputes the claim from the blob (ClaimsFromMeta); the
// shared fixture testdata/fault_claim_parity.json keeps the engine's recorded
// value and that recomputation in step.
func FaultFromProjection(tier, recorded string) string {
	tier = strings.ToLower(strings.TrimSpace(tier))
	ceiling := FaultSuspected
	if tier == "confirmed" {
		ceiling = FaultConfirmed
	}
	switch strings.ToLower(strings.TrimSpace(recorded)) {
	case FaultConfirmed:
		return ceiling
	case FaultSuspected:
		return FaultSuspected
	case FaultObserved:
		return FaultObserved
	}
	if tier == "confirmed" || tier == "suspected" {
		return FaultSuspected
	}
	return FaultObserved
}

// verdictClaims is the fault / mechanism / cause rule over the causal ranking
// (background stories already removed) and the headline verdict tier.
func verdictClaims(hb rcaHypBlob, verdict string) Claims {
	c := Claims{Version: ClaimsVersion}
	tier := strings.ToLower(strings.TrimSpace(verdict))
	var top *rcaHypEntry
	if len(hb.Ranking.Hypotheses) > 0 {
		top = &hb.Ranking.Hypotheses[0]
	}

	// ---- Fault: the fault condition, from the engine's verdict gate --------
	c.Fault = Claim{State: FaultObserved, Basis: "Anomalous evidence was observed; no fault verdict was reached."}
	alive := top != nil && !(top.Contradicted && !anyLiveHypothesis(hb))
	switch {
	case !alive:
		if top != nil {
			c.Fault.Basis = "Every ranked explanation was ruled out by contradicting evidence, so no fault verdict stands."
		}
	case tier == "confirmed":
		pair := distinctNonEmpty(top.Verdict.IndependentPair)
		if len(pair) >= 2 {
			c.Fault = Claim{State: FaultConfirmed, Evidence: pair[:2],
				Basis: fmt.Sprintf("Two independent sources (%s and %s) observed the same fault. This confirms the fault condition, not its cause.", pair[0], pair[1])}
		} else {
			// The engine emits CONFIRMED only with an independent pair
			// (verdicts.py gate). A confirmed tier without one is an older or
			// malformed record: it is downgraded, never trusted.
			c.Fault = Claim{State: FaultSuspected,
				Basis: "The case is marked confirmed, but no independent confirming pair was recorded with it, so the fault is treated as suspected."}
		}
	case tier == "suspected" || strings.EqualFold(top.ConfidenceLabel, "likely"):
		c.Fault = Claim{State: FaultSuspected, Evidence: distinctNonEmpty(top.Verdict.ObserverCoverage),
			Basis: "The evidence points to a fault but has not been confirmed by two independent sources."}
	}

	// ---- Mechanism and RootCause: only from causal evidence ---------------
	// A live causal hypothesis (not a symptom classification, not ruled out,
	// not a nearest competitor) is a POSSIBLE cause and a possible mechanism.
	// Nothing in the record today is causal evidence of its own, so neither
	// rises above "possible", however strongly the fault is corroborated.
	c.Mechanism = Claim{State: CauseNotDetermined, Basis: "No failure mechanism is supported by evidence."}
	c.RootCause = Claim{State: CauseNotDetermined, Basis: "No cause hypothesis has supporting evidence."}
	// (firstLiveCauseHypothesis skips ruled-out rows, so a fully ruled-out
	// ranking names no cause.)
	if h := firstLiveCauseHypothesis(buildHypothesesView(hb, nil, nil)); h != nil {
		// The cause is named by the hypothesis title (what it proposes, the
		// NOC document's words); the catalog's problem prose is the possible
		// MECHANISM — it often narrates impact too, so it never names the cause.
		cause := strings.TrimRight(strings.TrimSpace(orDefault(h.Title, h.Problem)), ".")
		var ev []string
		for _, e := range hb.Ranking.Hypotheses {
			if e.ID == h.ID {
				ev = distinctNonEmpty(e.Satisfied)
				break
			}
		}
		if cause != "" {
			c.RootCause = Claim{State: CausePossible, Evidence: ev, Subject: rcaMidSentence(cause),
				Basis: fmt.Sprintf("The best live explanation is %s. It is unconfirmed: no evidence of the cause itself was collected.", rcaMidSentence(cause))}
			c.Mechanism = Claim{State: CausePossible, Evidence: ev,
				Subject: strings.TrimRight(strings.TrimSpace(h.Problem), "."),
				Basis:   "A possible mechanism follows from that explanation; it is not established by evidence of its own."}
		}
	}
	return c
}

// anyLiveHypothesis reports whether any ranked hypothesis still stands.
func anyLiveHypothesis(hb rcaHypBlob) bool {
	for _, h := range hb.Ranking.Hypotheses {
		if !h.Contradicted && (h.Confidence > 0 || len(h.Satisfied) > 0) {
			return true
		}
	}
	return false
}

// CauseLine is the one sentence a brief may print about the cause ("" = none).
func (c Claims) CauseLine() string {
	subject := strings.TrimRight(strings.TrimSpace(c.RootCause.Subject), ".")
	if subject == "" {
		return ""
	}
	switch c.RootCause.State {
	case CauseConfirmed:
		return "Confirmed cause: " + subject + "."
	case CauseLikely:
		return "Likely cause: " + subject + ". It is not proven."
	case CausePossible:
		return "Possible cause: " + subject + ". It is not proven."
	}
	return ""
}

// caseClaim is the case lifecycle from the stored object state.
func caseClaim(state string) Claim {
	if _, merged := MergeIncidentState(state); merged {
		return Claim{State: CaseMerged, Basis: "This case was merged into another; the surviving case carries it."}
	}
	if state == "closed" {
		return Claim{State: CaseClosed, Basis: "The case is closed."}
	}
	return Claim{State: CaseOpen, Basis: "The case is open."}
}

// observationClaim: an open case is still being observed; a closed or merged
// one is not. Not being observed is never recovery.
func observationClaim(caseState string) Claim {
	if caseState == CaseOpen {
		return Claim{State: ObservationStill, Basis: "The fault is still being observed."}
	}
	return Claim{State: ObservationGone, Basis: "The fault is no longer being observed. That alone is not recovery."}
}

// claimInputs are the report-level facts the lifecycle and localization claims
// need. BuildReport fills them from the values it already computed.
type claimInputs struct {
	loc            FaultLocalization
	rootIdentified bool
	topIsSymptom   bool
	ra             RecoveryAssessment
	recoveryState  string // the report's States.Recovery
}

// finishClaims completes the verdict claims with the report's evidence.
func finishClaims(c Claims, in claimInputs) Claims {
	// ---- Localization: an object only when the evidence converges ---------
	switch {
	case c.Fault.State == FaultConfirmed && in.loc.Localized && !in.topIsSymptom:
		c.Localization = Claim{State: LocalizationLocalized, Evidence: in.loc.Evidence, Subject: in.loc.Object,
			Basis: fmt.Sprintf("The confirmed fault is localized to %s.", orDefault(in.loc.Object, "one object"))}
	case c.Fault.State != FaultObserved && !in.topIsSymptom && c.RootCause.State != CauseNotDetermined:
		c.Localization = Claim{State: LocalizationSuspected,
			Basis: "The evidence points to a fault domain but does not converge on a single object."}
	default:
		c.Localization = Claim{State: LocalizationNone, Basis: "The fault is not localized."}
	}

	// ---- RootCause: confirmed only with an identified mechanism + object --
	if in.rootIdentified {
		c.RootCause.State = CauseConfirmed
		c.RootCause.Basis = "The causal mechanism and the originating object are both established by evidence."
	}

	// ---- Recovery (component level) and Service (end to end) --------------
	switch in.recoveryState {
	case "explicitly_confirmed":
		c.Recovery = Claim{State: RecoveryRecovered, Basis: fmt.Sprintf("Recovery evidence was observed at %s, after the last fault observation, in every kind of evidence the case had.", FmtUTC(in.ra.At))}
	case "component_only", "partial", "failed_validation":
		c.Recovery = Claim{State: RecoveryPartial, Basis: "Some recovery evidence was observed, but not in every kind of evidence the case had."}
	default:
		c.Recovery = Claim{State: RecoveryNotObserved, Basis: "No recovery evidence was observed."}
	}
	switch {
	case in.ra.ServiceVerified():
		c.Service = Claim{State: ServiceRestored, Basis: "An end-to-end check took part in the case and was seen to recover."}
	case in.ra.Service.State == "failed_validation":
		c.Service = Claim{State: ServiceFailedValidation, Basis: in.ra.Service.Basis}
	case c.Recovery.State != RecoveryNotObserved:
		c.Service = Claim{State: ServiceNotVerified, Basis: "No end-to-end check verified that the service was restored."}
	default:
		c.Service = Claim{State: ServiceNotApplicable, Basis: "No recovery was observed, so there is no service restoration to verify."}
	}
	c.Headline = headlineFor(c)
	return c
}

// headlineFor generates the headline from the claims alone.
func headlineFor(c Claims) Headline {
	cause := ""
	if c.RootCause.State != CauseNotDetermined {
		cause = c.RootCause.Subject
	}
	switch {
	case c.RootCause.State == CauseConfirmed:
		return Headline{Key: HeadlineConfirmedCause, Phrase: "Confirmed cause", Cause: cause}
	case c.RootCause.State == CauseLikely:
		return Headline{Key: HeadlineLikelyCause, Phrase: "Likely cause", Cause: cause}
	case c.Fault.State == FaultConfirmed:
		h := Headline{Key: HeadlineConfirmedFault, Phrase: PhraseConfirmedFault, Cause: cause}
		if cause != "" {
			h.Secondary = "Possibly because of " + cause + " (unconfirmed)"
		}
		return h
	case c.Fault.State == FaultSuspected && cause != "":
		return Headline{Key: HeadlinePossibleCause, Phrase: "Possibly because of " + cause, Cause: cause}
	}
	return Headline{Key: HeadlineNotDetermined, Phrase: "Cause not determined"}
}

// Line is the headline as one sentence, composed from its own fields only
// (RCA claims C5: the ticket's lead line): "Confirmed cause: X", "Confirmed
// fault — cause not determined. Possibly because of X (unconfirmed).",
// "Possibly because of X", "Cause not determined". Iris composes the same
// sentence from the same fields (ai.CaseClaims.Line).
func (h Headline) Line() string {
	switch h.Key {
	case HeadlineConfirmedCause, HeadlineLikelyCause:
		if h.Cause != "" {
			return h.Phrase + ": " + h.Cause
		}
	case HeadlineConfirmedFault:
		if h.Secondary != "" {
			return h.Phrase + " " + h.Secondary + "."
		}
	}
	return h.Phrase
}

// wordingAnalysis is the analysis a report may WORD (C2): the engine's tier,
// except that a confirmed tier the Fault claim does not uphold (no recorded
// independent pair) is worded as suspected. The tier itself is kept as the
// engine's record (States.Analysis) and still drives policy.
func wordingAnalysis(analysis string, c Claims) string {
	if analysis == "confirmed" && c.Fault.State != FaultConfirmed {
		return "suspected"
	}
	return analysis
}

// documentLevel maps the headline to the NOC document's cause level (the CSS
// class and the rule for appending the cause): a confirmed or likely CAUSE is
// "confirmed"/"likely"; a confirmed FAULT is its own level; a possible cause is
// "suspected"; otherwise "undetermined".
func documentLevel(h Headline) string {
	switch h.Key {
	case HeadlineConfirmedCause:
		return "confirmed"
	case HeadlineLikelyCause:
		return "likely"
	case HeadlineConfirmedFault:
		return "confirmed_fault"
	case HeadlinePossibleCause:
		return "suspected"
	}
	return "undetermined"
}

// distinctNonEmpty returns the trimmed, non-empty, first-seen-unique values.
func distinctNonEmpty(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		x = strings.TrimSpace(x)
		if x == "" || seen[x] {
			continue
		}
		seen[x] = true
		out = append(out, x)
	}
	return out
}
