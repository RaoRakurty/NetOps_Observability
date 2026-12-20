// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ticketing

// resolution_gate.go — when a page may resolve on its own (owner governance
// policy 1, 2026-12-20): only after recovery was VALIDATED, never because the
// evidence went quiet.
//
// A page resolves automatically only when all of these hold for the case it
// was filed for:
//
//   - the object is closed (not open, not merged: a merged page is carried by
//     its survivor), and its settle window has passed;
//   - its recovery was read (a failed read holds, it never passes);
//   - the incident recovered from OBSERVED recovery evidence, at or after the
//     last qualifying anomaly in every participating scope (the RCA report's
//     "recovered", rca.ReconcileRecovery) — not "no longer observed";
//   - the post-recovery monitoring window ENDED with "completed, no
//     recurrence", which the report states only when the faulted devices kept
//     answering their collectors for the whole window and no recovered fault
//     came back.
//
// The verdict comes from the same report builder the RCA page uses (the root
// package's RecoveryReader), so a page never resolves on a case whose report
// says anything else. Every hold carries a stable reason; a resolve carries
// resolution_basis=recovery_validated and the facts it rests on, which the
// worker requires before it calls the destination.
//
// Service restoration is NOT required: a case with no end-to-end evidence can
// recover at component level and resolve, and the resolve says the service was
// not verified. (A case that HAD end-to-end evidence cannot be "recovered"
// until that evidence recovered too — the reconciler's own rule.)

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// RecoveryVerdict is what the case's report says about its recovery, read at
// the sweep's clock in the case owner's tenant scope.
type RecoveryVerdict struct {
	// Read: the report was built. False = the read failed; the gate holds.
	Read bool
	// Recovered: the report's incident state is "recovered" (observed recovery
	// in every participating scope, object closed).
	Recovered bool
	// RecoveredAt is the incident-level recovery time (zero unless Recovered).
	RecoveredAt time.Time
	// ServiceVerified: an end-to-end check took part and recovered.
	ServiceVerified bool
	// Monitoring is the report's monitoring state: not_started | active |
	// completed_no_recurrence | recurred | not_verified.
	Monitoring string
	// MonitoringUntil is when the monitoring window ended.
	MonitoringUntil time.Time
}

// RecoveryReader builds the verdict for one case of one tenant. It is called
// only for links the close decision already found closed and settled.
type RecoveryReader func(ctx context.Context, tenant, corrID string, now time.Time) (RecoveryVerdict, error)

// Monitoring state the gate accepts (rca.MonitoringCompleted; ticketing
// cannot import rca, which imports ticketing).
const MonitoringCompletedNoRecurrence = "completed_no_recurrence"

// Resolution gate reasons (stable tokens: logged and counted, never shown raw).
const (
	ResolveReasonValidated         = "recovery_validated"
	ResolveReasonUnread            = "recovery_unread"
	ResolveReasonNotRecovered      = "recovery_not_verified"
	ResolveReasonMonitoringActive  = "monitoring_active"
	ResolveReasonMonitoringFailed  = "monitoring_not_completed"
	ResolveReasonRecurred          = "recurred"
	ResolveReasonNotResolveCapable = "destination_does_not_resolve"
)

// ResolvesOnRecovery reports whether a destination is one Correlix resolves
// when recovery is validated. Only PagerDuty: ServiceNow and Jira tickets are
// closed by a person with a resolution code (they get a recovery note).
func ResolvesOnRecovery(system string) bool {
	return orDefaultStr(system, "servicenow") == "pagerduty"
}

// DecideResolve is the I/O-free gate for one link whose object the close
// decision found closed and settled. Deterministic; a hold always has a reason.
func DecideResolve(l Link, v RecoveryVerdict) CloseDecision {
	hold := func(reason string) CloseDecision { return CloseDecision{Reason: reason} }
	switch {
	case !ResolvesOnRecovery(l.ExternalSystem):
		return hold(ResolveReasonNotResolveCapable)
	case !closeEligibleLink(l):
		return hold(CloseReasonNotLive)
	case !v.Read:
		return hold(ResolveReasonUnread)
	case !v.Recovered || v.RecoveredAt.IsZero():
		return hold(ResolveReasonNotRecovered)
	}
	switch v.Monitoring {
	case MonitoringCompletedNoRecurrence:
		if !v.MonitoringUntil.After(v.RecoveredAt) {
			return hold(ResolveReasonMonitoringFailed) // contradictory facts never pass
		}
		return CloseDecision{Action: ActionResolve, Reason: ResolveReasonValidated}
	case "recurred":
		return hold(ResolveReasonRecurred)
	case "active", "not_started", "":
		return hold(ResolveReasonMonitoringActive)
	}
	return hold(ResolveReasonMonitoringFailed)
}

// ResolutionText is the resolve's note: what was validated, and what was not.
func (v RecoveryVerdict) ResolutionText(evidenceURL string) string {
	s := fmt.Sprintf("Recovered: recovery was observed at %s and monitoring through %s found no recurrence.",
		v.RecoveredAt.UTC().Format("2006-01-02 15:04 UTC"), v.MonitoringUntil.UTC().Format("2006-01-02 15:04 UTC"))
	if !v.ServiceVerified {
		s += " Service restoration was not verified: no end-to-end check covered this incident."
	}
	if u := strings.TrimSpace(evidenceURL); u != "" {
		s += " Correlix evidence: " + u
	}
	return s
}

// resolveIdempotencyKey: one validated resolve per ticket. It is NOT the close
// key: a silence-resolve queued before policy 1 holds that key (and was
// refused), and must not block the validated one.
func resolveIdempotencyKey(l Link) string {
	return closeIdempotencyKey(l, "resolve_validated")
}

// EnqueueValidatedResolve enqueues the resolve for one live link, stamped with
// the link's own tenant and carrying the basis the worker requires.
func EnqueueValidatedResolve(ctx context.Context, store Store, l Link, v RecoveryVerdict, evidenceURL string) (bool, error) {
	if d := DecideResolve(l, v); d.Action != ActionResolve {
		return false, fmt.Errorf("resolve refused: %s", d.Reason)
	}
	return store.EnqueueOutbox(ctx, OutboxItem{
		TenantID:       l.TenantID,
		ID:             randHexID(),
		CorrObjectID:   l.CorrObjectID,
		ExternalSystem: orDefaultStr(l.ExternalSystem, "servicenow"),
		Action:         ActionResolve,
		IdempotencyKey: resolveIdempotencyKey(l),
		Payload: map[string]any{
			"corr_object_id":     l.CorrObjectID,
			ResolutionBasisKey:   ResolutionBasisRecoveryValidated,
			"recovered_at":       v.RecoveredAt.UTC().Format(time.RFC3339),
			"monitoring_until":   v.MonitoringUntil.UTC().Format(time.RFC3339),
			"service_verified":   v.ServiceVerified,
			"note":               v.ResolutionText(evidenceURL),
			"rca_url":            evidenceURL,
			"resolution_gate_id": "resolution-gate/1",
		},
		Status: "pending",
	})
}
