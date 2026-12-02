// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package configdrift is the CONSUMER half of the config keystone (P3-CFG,
// design docs/design/CONFIG_BACKUP_AND_DRIFT_DESIGN_2026-08-25.md §4): it turns
// each capture internal/configstore takes into a per-device SYNC VERDICT (the
// inventory badge), a bus SIGNAL (the ConfigDrift event) and a hardening
// ConfigSource (so the §5e rules stop reporting Unknown once a backup exists).
//
// ── WHY IT IS ITS OWN PACKAGE ───────────────────────────────────────────────
// The design's module boundary: config backup is FOUNDATIONAL, and security /
// compliance / RCA are CONSUMERS of it. Keeping the consumer wiring here means
// internal/configstore imports nothing security-specific and stays a pure NMS
// module. Deleting THIS package removes the security/RCA consumption and leaves
// backup, versioning, diff and retention fully working.
//
// ── THE BUS EVENT (and why netops.security, not netops.controller_events) ───
// The drift signal is emitted as a secfindings.Finding produced through the
// EXISTING internal/secbus producer onto netops.security. Three reasons, all
// from the design:
//
//  1. §4 of the design names the consumers of a ConfigDrift event: the security
//     lane, compliance and RCA. All three already read the ONE normalized
//     evidence shape (secfindings.Finding → secbus.EvidenceEvent);
//     netops.controller_events is stack control-plane telemetry with no
//     grounding path into any of them, so publishing there would produce a
//     signal with no consumer.
//  2. secbus.FromFinding is what lets the correlation engine ground this as a
//     fourth evidence class with ZERO drift-specific code (T2b) — exactly the
//     "one capture, four beneficiaries" property. A bespoke event shape would
//     require an engine change per producer.
//  3. The router already persists netops.security into netops-secfindings-<seg>-*
//     (SECURITY_FINDINGS_STORE_DECISION 2026-08-28), so the same emission ALSO
//     lands the drift verdict in the findings index the Security surface reads.
//
// The event carries a diff SUMMARY (counts, in the control title) and a
// BY-REFERENCE pointer to the sealed version. It NEVER carries configuration
// text — not a line of it, redacted or otherwise (§5c evidence by reference,
// LLM06/§8 no payloads on the bus). The bus-event test asserts exactly that.
//
// ── ISOLATION ───────────────────────────────────────────────────────────────
// §3a throughout: the drift state row is stamped with the DEVICE's tenant, the
// state store filters by the caller's principal (PG tenant_iso FORCE-RLS via
// WithTenant; file backend by a tenant-keyed map), the bulk list is own-only,
// a cross-tenant device id answers 404, and the bus record's partition key is
// the tenant id — the same keying every other lane uses.
//
// The caller's Principal also carries the OPERATOR-VISIBILITY restriction, and
// this package obeys it exactly as it obeys the tenant. A drift row names a
// device and the fingerprint of the configuration running on it — the same data
// family as the stored configuration itself — so a tenant that has switched the
// compliance restriction on is invisible to the platform operator here too. The
// restriction is RESOLVED by the composition root (it owns the tenant store) and
// applied in Principal.Admits, which both store backends ask. The COUNT obeys it
// as well: a tally of a restricted tenant's drifted devices is a disclosure in
// its own right.
package configdrift

import (
	"strings"
	"time"
)

// The SYNC verdict vocabulary (owner requirement 2026-12-02: "Sync is just
// verifying of any config changes to golden config"). It answers ONE question —
// is the device's running configuration the golden one?
//
//	in_sync     — a FULL comparison (Equivalent(golden, running)) found them
//	              equal. Nothing else may write it.
//	drifted     — the running configuration differs from the golden baseline.
//	no_baseline — no golden baseline is set, so there is nothing to compare
//	              with. Decided WITHOUT dialling the device, and a sync check
//	              never stores a version to make one.
//	unknown     — the comparison could not be made (the device could not be
//	              read, the CLI refused, the golden could not be opened); the
//	              reason rides in last_error. Never rendered green.
//
// It duplicates internal/configstore's constants rather than importing them so
// the two API surfaces stay independent, and a test pins them equal.
const (
	StateInSync     = "in_sync"
	StateDrifted    = "drifted"
	StateNoBaseline = "no_baseline"
	StateUnknown    = "unknown"

	// StateChanged is NOT a sync state. It survives for two reasons only: the
	// version TIMELINE verdict a backup stamps on its version row ("differs from
	// the previous capture"), and the ConfigDrift `changed` finding the evidence
	// lane keeps receiving when a backup sees the configuration move. A stored
	// sync row carrying it is legacy (before migration 0083) and is read through
	// legacyState.
	StateChanged = "changed"
)

// States is the closed SYNC vocabulary in render order (metrics + filter
// validation).
var States = []string{StateInSync, StateDrifted, StateNoBaseline, StateUnknown}

// ValidState reports whether s is in the closed vocabulary. Every state that
// arrives from a query string goes through this before it reaches a store.
func ValidState(s string) bool {
	for _, v := range States {
		if v == s {
			return true
		}
	}
	return false
}

// How a verdict was reached (config_drift_state.check_method).
const (
	// MethodCheck is a read-only pull compared with golden: nothing stored.
	MethodCheck = "check"
	// MethodBackup is a backup capture feeding the same verdict writer.
	MethodBackup = "backup"
)

// TriggerBackup is the checked_by of a verdict a scheduled backup produced.
const TriggerBackup = "backup"

// ReasonAwaitingCheck is the reason a legacy `changed` row reads until the next
// check (see legacyState).
const ReasonAwaitingCheck = "Waiting for the next configuration check."

// ReasonGoldenUnreadable is the unknown reason when a golden baseline is set but
// its sealed text cannot be opened.
const ReasonGoldenUnreadable = "The golden baseline could not be read, so the configuration was not compared with it."

// legacyState maps a row written before the 2026-12-02 vocabulary. `changed`
// meant "differs from the previous capture", which says nothing about golden:
//
//   - golden set and the last capture IS the golden → in_sync (this is exactly
//     the restored-to-golden device the old badge called "Not in sync");
//   - no golden → no_baseline;
//   - otherwise → unknown, "waiting for the next check" — honest, and the next
//     check or backup replaces it.
//
// Migration 0083 rewrites the Postgres rows the same way; this is the file
// backend's and the reader's copy of that rule.
func legacyState(st State) State {
	if st.State != StateChanged {
		return st
	}
	switch {
	case st.GoldenSHA != "" && st.GoldenSHA == st.LastSHA:
		st.State = StateInSync
	case st.GoldenSHA == "":
		st.State = StateNoBaseline
	default:
		st.State, st.LastError = StateUnknown, ReasonAwaitingCheck
	}
	return st
}

// RulesetVersion pins the drift ruleset stamped on every emitted finding's
// evidence reference, so a past verdict stays replayable (§5c version pinning).
const RulesetVersion = "configdrift-1.0.0"

// ControlID / ControlCategory are the owned control-layer identity of the drift
// verdict. They are Correlix's own control ids, not a copied framework's text.
const (
	ControlID       = "CFG-DRIFT-001"
	ControlCategory = "drift"
	// SourceConfigDrift names the provider that produced the finding (§5h). It
	// is a plain string on the model, so this module declares its own identity
	// without editing the shared finding package.
	SourceConfigDrift = "correlix-configdrift"
)

// State is one device's stored sync status — the row behind the inventory badge.
//
// It is a STORE ROW, not a response body: the JSON tags are the file backend's
// on-disk format and no handler marshals this type. Responses are projected
// explicitly (toStatus → configstore.DriftStatus, and driftItem for the list),
// which is what keeps the owner stamp off the wire while still round-tripping
// through the state file.
type State struct {
	// TenantID is stamped from the DEVICE record (§3a rule 2).
	TenantID string `json:"tenant_id"`
	DeviceID string `json:"device_id"`
	State    string `json:"state"`

	LastSHA   string `json:"last_sha,omitempty"`
	GoldenSHA string `json:"golden_sha,omitempty"`

	Added   int `json:"lines_added,omitempty"`
	Removed int `json:"lines_removed,omitempty"`

	// LastError is the scrubbed reason the last capture failed. Present only in
	// the unknown state; an empty string means "never captured".
	LastError string `json:"last_error,omitempty"`

	LastCapture time.Time `json:"last_capture_at,omitempty"`
	ChangedAt   time.Time `json:"changed_at,omitempty"`
	UpdatedAt   time.Time `json:"updated_at,omitempty"`

	// The sync-check stamps (migration 0083).
	//
	// LastCheckedAt is when the verdict was last computed, by a check or a
	// backup; LastVerifiedAt is the last FULL comparison that found the device
	// in sync. Both are batched per tenant when the verdict did not change
	// (Evaluator.FlushTouches) — never one write per device per check.
	LastCheckedAt  time.Time `json:"last_checked_at,omitempty"`
	LastVerifiedAt time.Time `json:"last_verified_at,omitempty"`
	// CheckedBy is the trigger ("scheduled", "manual:<principal>",
	// "hint:<source>", "backup"); CheckMethod is MethodCheck or MethodBackup.
	CheckedBy   string `json:"checked_by,omitempty"`
	CheckMethod string `json:"check_method,omitempty"`
	// DriftSince is when the device entered `drifted`; zero otherwise.
	DriftSince time.Time `json:"drift_since,omitempty"`
	// ObservedSHA / ObservedAt index the ONE sealed observed configuration kept
	// for a drifted device (configstore.ObservedStore). The text is never here.
	ObservedSHA string    `json:"observed_sha,omitempty"`
	ObservedAt  time.Time `json:"observed_at,omitempty"`
}

// NormTenant is the canonical tenant spelling for store keys and the RLS GUC.
func NormTenant(t string) string { return strings.ToLower(strings.TrimSpace(t)) }

// visible reports whether a caller scoped to `tenant` (or cross-tenant) may see
// rows owned by `owner`.
func visible(tenant string, cross bool, owner string) bool {
	return cross || owner == NormTenant(tenant)
}
