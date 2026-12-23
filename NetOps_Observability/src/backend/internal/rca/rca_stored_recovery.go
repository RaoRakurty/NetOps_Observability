// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_stored_recovery.go — the RCA report states the recovery Correlix
// reconciled for a case while the evidence after its window was still kept
// (TRACKER 555).
//
// Past the later-evidence edge (LaterRecoveriesExpired) the report can no
// longer read the recoveries that came after the case window, so it says
// whether it recovered later "is not known". The recovery reconciler
// (timeintel_backfill.go, P5-3) computed the answer while that evidence was
// kept and stored it per case version. The report now shows that answer — as
// a DATED, ATTRIBUTED statement ("reconciled on <date> while the evidence was
// kept"), beside its own assessment, never as observations:
//
//   - the report's own recovery state, its recovery evidence, its timeline,
//     its phases and every decision stay what the evidence in hand shows;
//   - only the sentence that explained the gap changes, and a structured
//     copy rides States.RecoveryStored for readers that need the fields;
//   - recovery and service restoration are named only as the stored answer
//     names them (owner governance policies 1 and 5), each time with its
//     provenance class.
//
// Fail closed: the stored row is used only when the later read was declined
// as expired, the slice's own evidence did not already confirm recovery, and
// the row is a reconciled answer for exactly this tenant, case and version,
// with a known state and times consistent with the slice. Anything else
// leaves the report as it was ("no longer kept … not known").

import (
	"fmt"
	"strings"
	"time"

	"netops/backend/timeintel"
)

// StoredRecoveryStatement is the reconciled recovery a case had while the
// evidence after its window was kept, as the report attributes it.
type StoredRecoveryStatement struct {
	// ReconciledAt is when the reconciler computed the answer (UTC).
	ReconciledAt string `json:"reconciled_at"`
	// Recovery is the stored assessment, in the report's own vocabulary
	// (explicitly_confirmed | component_only | partial | failed_validation |
	// inferred | not_observed).
	Recovery string `json:"recovery"`
	// RecoveredAt / RecoveredClass: the incident-level recovery time and its
	// provenance class (governance policy 5). Empty unless confirmed.
	RecoveredAt    string `json:"recovered_at,omitempty"`
	RecoveredClass string `json:"recovered_provenance,omitempty"`
	// ServiceVerified: an end-to-end check took part and recovered.
	ServiceVerified bool `json:"service_verified"`
	// ComponentRecoveredAt / ComponentClass: the component recovery, stamped
	// only when the stored component state is explicitly confirmed.
	ComponentRecoveredAt string `json:"component_recovered_at,omitempty"`
	ComponentClass       string `json:"component_provenance,omitempty"`
	// Statement is the sentence the report shows in place of "not known".
	Statement string `json:"statement"`
}

// storedRecoveryStates is the closed vocabulary a stored row may carry.
var storedRecoveryStates = map[string]bool{
	"explicitly_confirmed": true, "component_only": true, "partial": true,
	"failed_validation": true, "inferred": true, "not_observed": true,
}

// storedRecoveryFor builds the statement, or nil when the stored row may not
// be used (see the file header).
func storedRecoveryFor(meta map[string]any, id string, row *timeintel.StoredRecovery, read LaterRead,
	rs recoverySplit, liveConfirmed bool) *StoredRecoveryStatement {
	if row == nil || !read.Expired || liveConfirmed {
		return nil
	}
	if row.Outcome != timeintel.OutcomeReconciled || row.ReconciledAt.IsZero() || row.LaterUnread ||
		!storedRecoveryStates[row.RecoveryState] {
		return nil
	}
	// §3a and version: the row must be this case's, under its owner, for the
	// version shown. The HTTP layer reads it in the caller's scope already;
	// this is the second, independent check.
	if row.CorrelationID != id ||
		row.TenantID != timeintel.NormTenant(asString(meta["tenant_id"])) ||
		row.CaseVersion != int64(asFloat(meta["version"])) {
		return nil
	}
	// The stored answer was computed from this very slice: a recovery before
	// the first or the last anomaly the slice holds is a corrupt row.
	consistent := func(at time.Time) bool {
		return !at.IsZero() && !rs.firstObs.IsZero() && !at.Before(rs.firstObs) &&
			(rs.lastObs.IsZero() || !at.Before(rs.lastObs))
	}
	st := &StoredRecoveryStatement{
		ReconciledAt: FmtUTC(row.ReconciledAt),
		Recovery:     row.RecoveryState,
	}
	// The provenance class is the time view's own (timeintel.ClassOf over the
	// event it stamps from a reconciled recovery), so the two never disagree.
	classOf := func(ev timeintel.EventType) string {
		return string(timeintel.ClassOf(ev, timeintel.SrcObserved,
			timeintel.MeasurementRef{Kind: timeintel.KindRecoveryReconciled}))
	}
	var what string
	switch row.RecoveryState {
	case "explicitly_confirmed":
		if !consistent(row.RecoveredAt) {
			return nil
		}
		ev := timeintel.EvRecovered
		if row.ServiceVerified {
			ev = timeintel.EvServiceRestored
		}
		st.RecoveredAt, st.RecoveredClass = FmtUTC(row.RecoveredAt), classOf(ev)
		st.ServiceVerified = row.ServiceVerified
		what = fmt.Sprintf("recovery evidence confirmed the recovery at %s (measured from telemetry)", st.RecoveredAt)
		if row.ServiceVerified {
			what += ", and an end-to-end check verified the service"
		} else {
			what += "; service restoration was not verified by an end-to-end check"
		}
	case "component_only":
		if row.ComponentState != "explicitly_confirmed" || !consistent(row.ComponentRecoveredAt) {
			return nil
		}
		st.ComponentRecoveredAt, st.ComponentClass = FmtUTC(row.ComponentRecoveredAt), classOf(timeintel.EvComponentRecovered)
		what = fmt.Sprintf("a component recovered at %s (measured from telemetry); end-to-end service recovery was not confirmed", st.ComponentRecoveredAt)
	case "partial":
		what = "recovery evidence was seen only in part of the case's evidence; recovery was not confirmed"
	case "failed_validation":
		what = "recovery evidence was seen, but a later check still failed; recovery was not confirmed"
	default: // inferred, not_observed
		what = "no recovery evidence was found after the case window; recovery was not confirmed"
	}
	st.Statement = fmt.Sprintf(
		"Recoveries after the case window are no longer kept (the signals are older than their retention). "+
			"While they were kept, Correlix reconciled this case on %s: %s.", st.ReconciledAt, what)
	return st
}

// withStoredStatement replaces the "no longer kept … not known" sentence of a
// recovery basis with the stored statement. The basis is the report's own
// sentence; only the expired note is swapped, so the assessment it states is
// unchanged.
func withStoredStatement(basis string, st *StoredRecoveryStatement) string {
	if st == nil || !strings.Contains(basis, laterRecoveriesExpiredNote) {
		return basis
	}
	return strings.Replace(basis, laterRecoveriesExpiredNote, st.Statement, 1)
}
