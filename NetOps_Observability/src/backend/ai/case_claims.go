// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ai

// case_claims.go — the case's canonical claims, as Iris reads them (RCA claims
// C4-4a, owner governance policies 2 and 4, 2026-12-20).
//
// The claim model lives in internal/rca (rca_claims.go): one case makes
// separate claims — is there a fault, where is it, how did it fail, why — and
// each needs its own evidence. The engine's CONFIRMED tier confirms the FAULT,
// never its cause. Iris must speak from those claims, not from the tier.
//
// This package does not import internal/rca (it would pull the collectors and
// topology into the assistant). The server converts rca.Claims into CaseClaims
// (ai_troubleshoot_deps.go aiCaseClaimsOf) and a root test pins the two
// vocabularies together. Nothing here words a claim: the headline phrases are
// the claim model's, carried as data.
//
// Fail closed. A claim set that is missing, of another version, or carries a
// state outside its closed vocabulary is read as NOT READ — no fault confirmed,
// no cause established — never partly trusted.

import "strings"

// CaseClaimsVersion is the claim model version this reader understands
// (rca.ClaimsVersion). A set of any other version is not read.
const CaseClaimsVersion = "claims/1"

// MaxCaseClaimText bounds every text field of a claim set, in runes. The
// values are the engine's catalog wording, but they reach a prompt, so they
// are bounded and flattened to one line like any other untrusted value.
const MaxCaseClaimText = 300

// Claim states and headline keys, mirroring internal/rca (pinned by the root
// parity test TestAICaseClaimsVocabularyMatchesRCA).
const (
	ClaimFaultObserved  = "observed"
	ClaimFaultSuspected = "suspected"
	ClaimFaultConfirmed = "confirmed"

	ClaimNotLocalized       = "not_localized"
	ClaimLocalizedSuspected = "suspected"
	ClaimLocalized          = "localized"

	ClaimCauseNotDetermined = "not_determined"
	ClaimCausePossible      = "possible"
	ClaimCauseLikely        = "likely"
	ClaimCauseConfirmed     = "confirmed"

	ClaimHeadlineConfirmedCause = "confirmed_cause"
	ClaimHeadlineLikelyCause    = "likely_cause"
	ClaimHeadlineConfirmedFault = "confirmed_fault"
	ClaimHeadlinePossibleCause  = "possible_cause"
	ClaimHeadlineNotDetermined  = "not_determined"
)

// CaseClaims is the verdict half of one case's claim set: the four claims Iris
// may state and the headline the claim model generated from them.
type CaseClaims struct {
	Version      string `json:"version"`
	Fault        string `json:"fault"`
	Localization string `json:"localization"`
	Mechanism    string `json:"mechanism"`
	RootCause    string `json:"root_cause"`
	// FaultBasis / CauseBasis are the claim model's own sentences saying what
	// the Fault and RootCause claims rest on.
	FaultBasis string `json:"fault_basis,omitempty"`
	CauseBasis string `json:"cause_basis,omitempty"`
	// HeadlineKey is one of the ClaimHeadline* keys; Headline the claim model's
	// fixed phrase for it; Cause the possible cause it names ("" = none);
	// Secondary the unconfirmed-cause line under a confirmed fault.
	HeadlineKey string `json:"headline_key"`
	Headline    string `json:"headline"`
	Cause       string `json:"cause,omitempty"`
	Secondary   string `json:"secondary,omitempty"`
}

var (
	claimFaultStates = map[string]bool{ClaimFaultObserved: true, ClaimFaultSuspected: true, ClaimFaultConfirmed: true}
	claimLocStates   = map[string]bool{ClaimNotLocalized: true, ClaimLocalizedSuspected: true, ClaimLocalized: true}
	claimCauseStates = map[string]bool{ClaimCauseNotDetermined: true, ClaimCausePossible: true,
		ClaimCauseLikely: true, ClaimCauseConfirmed: true}
	claimHeadlineKeys = map[string]bool{ClaimHeadlineConfirmedCause: true, ClaimHeadlineLikelyCause: true,
		ClaimHeadlineConfirmedFault: true, ClaimHeadlinePossibleCause: true, ClaimHeadlineNotDetermined: true}
)

// NormalizeCaseClaimText flattens one claim text to a single prompt-safe line
// and bounds it to MaxCaseClaimText runes. The converter applies it to every
// text field, so a valid set never carries a line break or an unbounded value.
func NormalizeCaseClaimText(s string) string {
	s = promptLine(s)
	if r := []rune(s); len(r) > MaxCaseClaimText {
		s = strings.TrimSpace(string(r[:MaxCaseClaimText-1])) + "…"
	}
	return s
}

// ValidCaseClaims reports whether a claim set may be read: the version this
// reader understands, every state and the headline key inside its closed
// vocabulary, a headline phrase present, every text already normalized, and
// no claim stronger than the claim model can produce (a cause established
// without a confirmed fault, a confirmed-fault headline without a confirmed
// fault). Anything else drops the whole set.
func ValidCaseClaims(c CaseClaims) bool {
	if c.Version != CaseClaimsVersion ||
		!claimFaultStates[c.Fault] || !claimLocStates[c.Localization] ||
		!claimCauseStates[c.Mechanism] || !claimCauseStates[c.RootCause] ||
		!claimHeadlineKeys[c.HeadlineKey] || strings.TrimSpace(c.Headline) == "" {
		return false
	}
	for _, s := range []string{c.FaultBasis, c.CauseBasis, c.Headline, c.Cause, c.Secondary} {
		if s != NormalizeCaseClaimText(s) {
			return false
		}
	}
	switch c.HeadlineKey {
	case ClaimHeadlineConfirmedFault:
		return c.Fault == ClaimFaultConfirmed
	case ClaimHeadlineConfirmedCause:
		return c.RootCause == ClaimCauseConfirmed
	case ClaimHeadlineLikelyCause:
		return c.RootCause == ClaimCauseLikely
	}
	return true
}

// Read returns the claim set when it is valid, else the zero set and false.
func (c CaseClaims) Read() (CaseClaims, bool) {
	if !ValidCaseClaims(c) {
		return CaseClaims{}, false
	}
	return c, true
}

// FaultConfirmed: two independent sources confirmed the fault condition. Says
// nothing about its cause.
func (c CaseClaims) FaultConfirmed() bool {
	r, ok := c.Read()
	return ok && r.Fault == ClaimFaultConfirmed
}

// CauseEstablished: the root cause is confirmed by evidence of its own AND the
// fault it explains is confirmed. Only then may Iris state a cause as fact.
// (The claim model can mark a root cause confirmed from the report's mechanism
// and object alone; without a confirmed fault that is not read as established.)
func (c CaseClaims) CauseEstablished() bool {
	r, ok := c.Read()
	return ok && r.RootCause == ClaimCauseConfirmed && r.Fault == ClaimFaultConfirmed
}

// ClaimsUnreadLine is what Iris says about fault and cause when a case's
// claims cannot be read: nothing is established.
const ClaimsUnreadLine = "fault and cause not established (claims unavailable)"

// LineOrUnread is Line, or ClaimsUnreadLine when the set is not read.
func (c CaseClaims) LineOrUnread() string {
	if l := c.Line(); l != "" {
		return l
	}
	return ClaimsUnreadLine
}

// Line is the case's one-line answer, composed from the claim model's own
// headline fields only: "Confirmed cause: X", "Confirmed fault — cause not
// determined. Possibly because of X (unconfirmed).", "Possibly because of X",
// "Cause not determined". "" when the set is not read — the caller then says
// nothing about fault or cause.
func (c CaseClaims) Line() string {
	r, ok := c.Read()
	if !ok {
		return ""
	}
	switch r.HeadlineKey {
	case ClaimHeadlineConfirmedCause, ClaimHeadlineLikelyCause:
		if r.Cause != "" {
			return r.Headline + ": " + r.Cause
		}
	case ClaimHeadlineConfirmedFault:
		if r.Secondary != "" {
			return r.Headline + " " + r.Secondary + "."
		}
	}
	return r.Headline
}

// FaultState is the case's Fault claim — observed | suspected | confirmed —
// for wording (RCA claims C4-4c), fail closed:
//
//  1. readable claims (a single-case read) decide;
//  2. else a recorded list-row Fault in the closed set, under the tier's
//     ceiling (confirmed only while the tier is confirmed);
//  3. else the tier's floor: a confirmed or suspected tier is a SUSPECTED
//     fault (a tier alone never confirms one), anything else observed.
//
// Steps 2–3 mirror rca.FaultFromProjection line for line (ai cannot import
// internal/rca); TestAIProblemFaultMatchesProjection pins the two together.
func (p Problem) FaultState() string {
	if r, ok := p.Claims.Read(); ok {
		return r.Fault
	}
	return faultFromProjection(p.Verdict, p.Fault)
}

func faultFromProjection(tier, recorded string) string {
	tier = strings.ToLower(strings.TrimSpace(tier))
	ceiling := ClaimFaultSuspected
	if tier == "confirmed" {
		ceiling = ClaimFaultConfirmed
	}
	switch strings.ToLower(strings.TrimSpace(recorded)) {
	case ClaimFaultConfirmed:
		return ceiling
	case ClaimFaultSuspected:
		return ClaimFaultSuspected
	case ClaimFaultObserved:
		return ClaimFaultObserved
	}
	if tier == "confirmed" || tier == "suspected" {
		return ClaimFaultSuspected
	}
	return ClaimFaultObserved
}

// FaultProjection exposes the list-row rule to the server's parity test.
func FaultProjection(tier, recorded string) string { return faultFromProjection(tier, recorded) }

// FaultLabel words a Fault claim for a status badge or list line — the same
// words the dashboards use (rcaPhrases.ts FAULT_NOC). A confirmed fault is
// never a confirmed cause.
func FaultLabel(fault string) string {
	switch fault {
	case ClaimFaultConfirmed:
		return "Confirmed fault"
	case ClaimFaultSuspected:
		return "Suspected"
	}
	return "Not confirmed"
}
