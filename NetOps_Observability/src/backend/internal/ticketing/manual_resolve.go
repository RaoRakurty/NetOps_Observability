// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ticketing

// Operator resolve (governance policy 1, owner 2026-12-20, P1-3).
//
// Correlix resolves a page on its own only on validated recovery
// (resolution_gate.go). A person may resolve any live ticket or page Correlix
// opened, and the trail must say who, when, why and on what basis. The
// operator's statement about recovery is recorded as THEIR statement — it is
// never turned into a Correlix recovery measurement (policy 5: operator MTTR
// stays separate).

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// Operator verification: what the operator says they checked.
const (
	VerificationServiceRestored    = "service_restored"
	VerificationComponentRecovered = "component_recovered"
	VerificationNotVerified        = "not_verified"
)

// MaxResolveReason bounds the operator's reason (migration 0091 CHECK).
const MaxResolveReason = 500

// AuditActionResolveRequested records the request itself, before delivery.
const AuditActionResolveRequested = "resolve_requested"

// actorRE: an authenticated person, as the api stamps it (user:<subject>).
var actorRE = regexp.MustCompile(`^user:[A-Za-z0-9._@:+-]{1,200}$`)

// OperatorResolve is one person's resolve request. Actor and At come from the
// authenticated request, never from its body.
type OperatorResolve struct {
	Actor        string
	Reason       string
	Verification string
	At           time.Time
}

// Errors the api maps to 400 / 409.
var (
	ErrResolveReasonRequired = errors.New("a reason is required to resolve")
	ErrResolveVerification   = errors.New("verification must be service_restored, component_recovered or not_verified")
	ErrResolveActor          = errors.New("an operator resolve needs an authenticated person")
	ErrResolveNotLive        = errors.New("the ticket is not open, so there is nothing to resolve")
)

// cleanReason strips control characters and bounds the text by runes.
func cleanReason(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > MaxResolveReason {
		s = string(r[:MaxResolveReason])
	}
	return s
}

// boundReason is what the store writes: cleaned and bounded, whatever the caller.
func boundReason(s string) string { return cleanReason(s) }

// auditBasis keeps the column's closed vocabulary; anything else is "".
func auditBasis(s string) string {
	switch s {
	case ResolutionBasisRecoveryValidated, ResolutionBasisOperator:
		return s
	}
	return ""
}

// Validate checks the request and returns it cleaned.
func (o OperatorResolve) Validate() (OperatorResolve, error) {
	o.Actor = strings.TrimSpace(o.Actor)
	if !actorRE.MatchString(o.Actor) {
		return o, ErrResolveActor
	}
	o.Reason = cleanReason(o.Reason)
	if o.Reason == "" {
		return o, ErrResolveReasonRequired
	}
	switch o.Verification {
	case VerificationServiceRestored, VerificationComponentRecovered, VerificationNotVerified:
	default:
		return o, ErrResolveVerification
	}
	if o.At.IsZero() {
		return o, errors.New("resolve time missing")
	}
	o.At = o.At.UTC()
	return o, nil
}

// Text is the note the destination receives: the operator's statement, in
// their name, never worded as a Correlix measurement.
func (o OperatorResolve) Text() string {
	var check string
	switch o.Verification {
	case VerificationServiceRestored:
		check = "The operator reports that service is restored."
	case VerificationComponentRecovered:
		check = "The operator reports that the component recovered; service restoration was not verified."
	default:
		check = "Recovery was not verified."
	}
	return fmt.Sprintf("Resolved by %s at %s. Reason: %s %s Correlix did not measure this recovery.",
		strings.TrimPrefix(o.Actor, "user:"), o.At.Format("2006-01-02 15:04 UTC"), o.Reason, check)
}

// resolveProvenance is who and why for an outbox item's audit rows. Only an
// operator resolve whose payload carries a valid person and reason is
// attributed to that person; everything else is the system.
func resolveProvenance(it OutboxItem) (actor, basis, reason string) {
	if it.Action != ActionResolve {
		return "system", "", ""
	}
	b, _ := it.Payload[ResolutionBasisKey].(string)
	switch b {
	case ResolutionBasisRecoveryValidated:
		return "system", b, ""
	case ResolutionBasisOperator:
		a, _ := it.Payload["actor"].(string)
		r, _ := it.Payload["reason"].(string)
		if actorRE.MatchString(a) && cleanReason(r) != "" {
			return a, b, cleanReason(r)
		}
	}
	return "system", "", ""
}

// operatorResolveKey: one operator resolve per link (a repeat is a no-op).
func operatorResolveKey(l Link) string { return closeIdempotencyKey(l, "resolve_operator") }

// EnqueueOperatorResolve queues a person's resolve for one live link and
// audits the request at once, in the person's name, whether or not it was
// newly queued. enqueued is false when the same link already has one queued.
func EnqueueOperatorResolve(ctx context.Context, store Store, l Link, req OperatorResolve) (enqueued bool, err error) {
	o, err := req.Validate()
	if err != nil {
		return false, err
	}
	if !closeEligibleLink(l) {
		return false, ErrResolveNotLive
	}
	system := orDefaultStr(l.ExternalSystem, "servicenow")
	enqueued, err = store.EnqueueOutbox(ctx, OutboxItem{
		TenantID:       l.TenantID,
		ID:             randHexID(),
		CorrObjectID:   l.CorrObjectID,
		ExternalSystem: system,
		Action:         ActionResolve,
		IdempotencyKey: operatorResolveKey(l),
		Payload: map[string]any{
			"corr_object_id":   l.CorrObjectID,
			ResolutionBasisKey: ResolutionBasisOperator,
			"actor":            o.Actor,
			"reason":           o.Reason,
			"verification":     o.Verification,
			"resolved_at":      o.At.Format(time.RFC3339),
			"note":             o.Text(),
		},
		Status: "pending",
	})
	if err != nil {
		return false, err
	}
	result := "queued"
	if !enqueued {
		result = "already_queued"
	}
	if aerr := store.AppendAudit(ctx, AuditEntry{
		TenantID: l.TenantID, ID: randHexID(), CorrObjectID: l.CorrObjectID, ExternalSystem: system,
		Action: AuditActionResolveRequested, Actor: o.Actor, OldStatus: l.Status, NewStatus: l.Status,
		Result: result, Basis: ResolutionBasisOperator, Reason: o.Reason, At: o.At,
	}); aerr != nil {
		// The resolve is queued; its delivery is audited by the worker. A lost
		// request row is still a compliance gap, so it is returned (§10).
		return enqueued, fmt.Errorf("resolve queued, but its request was not audited: %w", aerr)
	}
	return enqueued, nil
}
