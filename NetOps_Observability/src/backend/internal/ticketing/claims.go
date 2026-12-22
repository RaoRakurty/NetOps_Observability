// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ticketing

// claims.go — what a ticket says about the fault and its cause (RCA claims C5,
// owner governance policies 2 and 4, 2026-12-20).
//
// One case makes separate claims, each on its own evidence: is there a fault,
// and why. The engine's CONFIRMED verdict confirms the FAULT (two independent
// sources saw it), never its cause. So a ticket, a chat card or a page words
// the fault and the cause from the case's claim set — never from the verdict
// tier, and never with the hypothesis rank shown as a percentage (it is a
// ranking score, not a probability).
//
// The claim model lives in internal/rca, which this package must not import
// (rca's tests import ticketing). The server copies the claims onto the
// Payload as plain strings; the vocabulary below mirrors rca's and a root test
// pins the two together. Rendering fails closed: a payload with no claims (an
// outbox item queued before C5) or an unknown state never reads as a
// confirmed fault or an established cause.

import "strings"

// Claim states as the claim model writes them (internal/rca rca_claims.go).
const (
	ClaimFaultObserved  = "observed"
	ClaimFaultSuspected = "suspected"
	ClaimFaultConfirmed = "confirmed"

	ClaimCauseNotDetermined = "not_determined"
	ClaimCausePossible      = "possible"
	ClaimCauseLikely        = "likely"
	ClaimCauseConfirmed     = "confirmed"
)

// FaultWords is the fault claim in a ticket's words. Missing or unknown claims
// fall back to what the verdict tier can establish WITHOUT the independent
// pair (rca.FaultFromProjection): a confirmed or suspected tier is a suspected
// fault, anything else only observed evidence.
func (p Payload) FaultWords() string {
	switch p.faultState() {
	case ClaimFaultConfirmed:
		return "Confirmed (independent sources)"
	case ClaimFaultSuspected:
		return "Suspected"
	}
	return "Observed, not confirmed"
}

func (p Payload) faultState() string {
	switch f := strings.ToLower(strings.TrimSpace(p.FaultClaim)); f {
	case ClaimFaultConfirmed, ClaimFaultSuspected, ClaimFaultObserved:
		return f
	}
	switch strings.ToLower(strings.TrimSpace(p.Verdict)) {
	case "confirmed", "suspected":
		return ClaimFaultSuspected
	}
	return ClaimFaultObserved
}

// CauseWords is the root-cause claim in a ticket's words. A cause is stated
// as fact only when the claim is confirmed AND the fault it explains is
// confirmed; otherwise a confirmed or likely cause reads as a possible one. A
// claim with no named cause, a missing claim and an unknown state are "Not
// determined".
func (p Payload) CauseWords() string {
	cause := strings.TrimSpace(p.Cause)
	state := strings.ToLower(strings.TrimSpace(p.CauseClaim))
	if cause == "" {
		return "Not determined"
	}
	switch state {
	case ClaimCauseConfirmed:
		if p.faultState() == ClaimFaultConfirmed {
			return "Confirmed: " + cause
		}
		return "Possibly " + cause + " (unconfirmed)"
	case ClaimCauseLikely:
		if p.faultState() == ClaimFaultConfirmed {
			return "Likely " + cause
		}
		return "Possibly " + cause + " (unconfirmed)"
	case ClaimCausePossible:
		return "Possibly " + cause + " (unconfirmed)"
	}
	return "Not determined"
}

// ClaimsLine is the ticket's one-line statement of the two claims:
// "Fault: Confirmed (independent sources) · Cause: Not determined".
func (p Payload) ClaimsLine() string {
	return "Fault: " + p.FaultWords() + " · Cause: " + p.CauseWords()
}

// LeadLine is the claim model's headline when the payload carries one, else
// the claims line. A payload queued before C5 has no headline.
//
// A headline that states a cause ("Confirmed cause", "Likely cause") over a
// fault that is not confirmed is not used: the claims line says it honestly.
func (p Payload) LeadLine() string {
	h := strings.TrimSpace(p.Headline)
	switch p.HeadlineKey {
	case "confirmed_cause", "likely_cause", "confirmed_fault":
		if p.faultState() != ClaimFaultConfirmed {
			h = ""
		}
	}
	if h != "" {
		return h
	}
	return p.ClaimsLine()
}
