// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ai

// change_assist_route.go — the deterministic router's rules for read-only
// change assistance (owner decision 2026-11-18; tracker 337 residue).
//
// With the AI add-on on, the model planner (planner.go) reads meaning and picks
// change_review, upgrade_procedure, upgrade_readiness, baseline_take or
// baseline_compare. With it off there is no model, and before this file the
// regex router sent "review this change plan" and "upgrade steps for an ASR
// 1000" to the upgrade-readiness METHOD (its `change` symptom word matched) —
// a readiness check of nothing, not a review and not a procedure. These rules
// give the obvious phrasings the same arms the planner selects, so an
// operator without the add-on gets the same read-only answer:
//
//   - change_review     → answerChangeReviewGoverned (no model call at all; a
//     pasted plan is data, change_review.go)
//   - upgrade_procedure → answerUpgradeProcedure (built-in procedures)
//   - upgrade_readiness → the upgrade-readiness compiled method
//
// The baseline rules live beside the baseline arm (baseline_answer.go).
//
// Precision over recall: each rule needs BOTH a subject (a change plan, an
// upgrade) and an ask about it (review / readiness / procedure). A question
// about the PRODUCT's own upgrade ("how do I upgrade Correlix") is never a
// device upgrade, and a listing of past changes ("what changed on edge-1") is
// never a review. What these rules miss still reaches the old path unchanged.

import (
	"context"
	"regexp"
)

// Intents of the change-assistance rules (the planner routes' ids).
const (
	intentChangeReview     = PlanRouteChangeReview
	intentUpgradeProcedure = PlanRouteUpgradeProcedure
	intentUpgradeReadiness = PlanRouteUpgrade
)

// changeAssistLead bounds how much of a question the change rules read: a
// pasted plan follows the ask ("review this change plan: …") and its own text
// — which may say "take a baseline" or "upgrade" — is data, never routing.
const changeAssistLead = 200

var (
	// The thing a change review reads: a plan, a request, a ticket, a MOP.
	reChangePlanNoun = regexp.MustCompile(`\b((change|maintenance|cutover|cut-over|implementation|migration|rollout|mw)\s+(plan|request|ticket|record)s?|mops?|method of procedure|change board|change advisory board|cab|(this|my|our|the|that) plan)\b`)
	// What the operator wants done to it.
	reChangeReviewCue = regexp.MustCompile(`\b(review|check|look over|go through|sanity[- ]check|vet|ready|readiness|complete|missing|risky|risks?|rollback|roll back|backout|back-out|good enough|approve|approval|clash|conflicts?|cover|covers|gaps?)\b`)
	// The direct forms: "review this change", "chg review", "pre-change review".
	reChangeReviewDirect = regexp.MustCompile(`\b((review|vet|sanity[- ]check|check|look over|go through|assess)\s+(this|my|the|our|that)\s+(proposed |planned |upcoming |pending |next )?change|chg review|change review|pre-?change review|readiness (check|review) (on|of|for) (this|my|the|our) change|(this|my|our) (proposed |planned )?change\b[^?]{0,40}\b(clash|conflict)\w*)\b`)
	// What makes a named change ticket a review ask.
	reTicketReviewCue = regexp.MustCompile(`\b(ready|readiness|review|rollback|roll back|backout|back-out|approve|approval|risky|risk)\b`)

	// An upgrade of a device's software, including the common transposed and
	// dropped-letter typos.
	reUpgradeWord = regexp.MustCompile(`\b(upg(ra|ar|r)d\w*|issu|new (code|image|release|version|software|firmware)|install (add|activate|commit))\b`)
	// The PRODUCT's own upgrade is a product question, not a device's.
	// So is a tenant runbook that stopped running after the PLATFORM upgraded
	// (its proof is re-checked against the new release): "why did my runbook
	// stop running after an upgrade" is about Iris, not a device.
	reProductUpgrade = regexp.MustCompile(`\b(correlix|the platform|the product|collectors?|licen[cs]es?|the app|the appliance|this install\w*|helm|the chart|the agent|the dashboard|the ui|the console|my plan|subscription|tier|(my|our|the|a) runbooks? (stop\w*|broke\w*|fail\w*|no longer|is not|isn't|doesn't|won't|need\w* (a )?re-?check)|stop(ped|s)? running)\b`)
	// How it is done.
	reUpgradeProcedureCue = regexp.MustCompile(`\b(how (do|can|should|would) (i|we|you)|how to|procedures?|process|steps?|mop|runbook|walk me through|guide|instructions|before and after|install (add|activate|commit))\b`)
	// Whether a device is ready for it.
	reUpgradeReadinessCue = regexp.MustCompile(`\b(ready|readiness|readines|safe to|clear to|ok to|okay to|fit to|good candidate|go/no-go|go-no-go|no-go|pre-?upgrade|pre-?check|blocking|stop me|enough (flash|disk|space|room|bootflash|memory)|can (i|we) (upgrade|do)|can ([a-z0-9._-]+ )?take|check\w* (before|ahead of)|before (i|we) upgrade|before (the|this|that|an?) upgrade|disk space|free space|boot var\w*|hitless|redundancy)\b`)
)

// classifyChangeAssist returns the change-assistance intent q (the classifier's
// folded text) asks for, or "". raw is the question as typed (a change ticket
// reference is case-sensitive).
func classifyChangeAssist(q, raw string) string {
	lead := q
	if len(lead) > changeAssistLead {
		lead = lead[:changeAssistLead]
	}
	rawLead := raw
	if len(rawLead) > changeAssistLead {
		rawLead = rawLead[:changeAssistLead]
	}
	switch {
	case reChangeReviewDirect.MatchString(lead),
		reChangePlanNoun.MatchString(lead) && reChangeReviewCue.MatchString(lead),
		changeTicketRef(rawLead) != "" && reTicketReviewCue.MatchString(lead):
		return intentChangeReview
	}
	// A baseline ask that mentions an upgrade ("capture a pre-upgrade snapshot
	// of edge-1") is a baseline: the baseline rule follows this one.
	if !reUpgradeWord.MatchString(lead) || reProductUpgrade.MatchString(lead) || classifyBaseline(lead) != "" {
		return ""
	}
	switch {
	case reUpgradeProcedureCue.MatchString(lead):
		return intentUpgradeProcedure
	case reUpgradeReadinessCue.MatchString(lead):
		return intentUpgradeReadiness
	}
	return ""
}

// changeAssistPlan is the Plan a change-assistance intent answers with.
func changeAssistPlan(intent string, ent map[string]string) Plan {
	switch intent {
	case intentChangeReview:
		return Plan{Intent: intent, Modules: []string{changeReviewModule}, Mode: ModeChangeReview,
			Entities: ent, Freshness: FreshnessLive}
	case intentUpgradeProcedure:
		return Plan{Intent: intent, Modules: []string{"network_expert_kb"}, Mode: ModeUpgradeProcedure,
			Entities: ent, Freshness: FreshnessConfig}
	default: // upgrade readiness: a compiled method gathers live device facts
		return Plan{Intent: intentUpgradeReadiness, Modules: []string{}, Mode: ModeTroubleshootFinding,
			Entities: ent, Freshness: FreshnessLive}
	}
}

// answerChangeAssist answers a change-assistance plan on the deterministic
// path through exactly the arms the planner selects for the same routes
// (planner.go answerPlanned). handled=false leaves the question to the rest of
// the router; for an upgrade-readiness ask whose method could not gather
// anything, plan is rewritten to the unrecognised-question plan so the old
// path (model, vendor knowledge, clarification) answers it as before.
func (o *Orchestrator) answerChangeAssist(ctx context.Context, p Principal, question string, plan *Plan, uiContext map[string]string) (Answer, bool, error) {
	switch plan.Intent {
	case intentChangeReview:
		o.routed(ArmClassic, ModeChangeReview)
		ans, err := o.answerChangeReviewGoverned(ctx, p, question)
		return ans, true, err
	case intentUpgradeProcedure:
		o.routed(ArmClassic, ModeUpgradeProcedure)
		ans, err := o.answerUpgradeProcedure(ctx, p, question, *plan, nil)
		return ans, true, err
	case intentUpgradeReadiness:
		if o.Skills != nil {
			if sk, ok := o.Skills.Get(upgradeReadinessSkill); ok {
				o.routed(ArmSkill, ModeTroubleshootFinding)
				match := SkillMatch{Skill: sk, Score: skillKeywordWeight,
					Reason: "the question asks whether a device is ready for a software upgrade"}
				if ans, handled := o.answerSkill(ctx, p, question, *plan, match, uiContext, nil); handled {
					return ans, true, nil
				}
			}
		}
		*plan = Plan{Intent: "capability", Modules: []string{}, Mode: ModeUnavailable, Entities: plan.Entities}
	}
	return Answer{}, false, nil
}
