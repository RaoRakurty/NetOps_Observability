// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"netops/backend/internal/ticketing"
	"sort"
	"strings"
	"time"

	"netops/backend/internal/chschema"
	"netops/backend/internal/rca"
	"netops/backend/timeintel"
)

// timeintel_api.go — GET /api/correlations/{id}/time-metrics : RCA Time Intelligence
// for one incident. Decomposes the correlation object's lifecycle into phase metrics
// (TTD/TTC/TTI/TTE/TTA/TTM/recovery/resolution) + a "where did the time go" driver,
// derived from engine + ITSM facts (see timeintel_derive.go). Read-only and
// tenant-scoped via chRows (chTenantScope) — a correlation the caller can't see
// returns 404, so there is no cross-tenant metric leak.

// timeIntelCalcVersion: ti-2 (governance policy 5, 2026-12-20) adds the
// telemetry MTTR family (ttr_service, ttr_component) and stops reading a closed
// window as a recovery (last_observed). ti-1 rows stay readable: ListWindow
// prefers ti-2 per incident and falls back, and their inferred recovery is
// excluded by RollupDurations either way, so no re-backfill is needed.
const timeIntelCalcVersion = "ti-2"

// parseCHTime parses a ClickHouse DateTime64 string ("2026-06-24 12:00:00.000",
// UTC). Returns the zero time on anything unparseable/empty (→ absent event).
func parseCHTime(v any) time.Time {
	s := strings.TrimSpace(asString(v))
	if s == "" || strings.HasPrefix(s, "0000-00-00") || strings.HasPrefix(s, "1970-01-01") {
		return time.Time{}
	}
	for _, layout := range []string{"2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05", time.RFC3339Nano} {
		if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// (asString + asFloat are shared helpers from health_score.go.)

// ownerFromHypotheses pulls the top hypothesis's seam owner out of the hypotheses
// JSON blob (ranking.hypotheses[0].verdict.owner). Best-effort: "" when absent.
func ownerFromHypotheses(blob string) string {
	blob = strings.TrimSpace(blob)
	if blob == "" {
		return ""
	}
	var h struct {
		Ranking struct {
			Hypotheses []struct {
				Verdict struct {
					Owner string `json:"owner"`
				} `json:"verdict"`
			} `json:"hypotheses"`
		} `json:"ranking"`
	}
	if err := json.Unmarshal([]byte(blob), &h); err != nil {
		return ""
	}
	if len(h.Ranking.Hypotheses) == 0 {
		return ""
	}
	return h.Ranking.Hypotheses[0].Verdict.Owner
}

// seamTypeFromHypotheses pulls the grounded seam TYPE (DIA / SDWAN / VPN / DX /
// CLOUD_BACKBONE / …) from the hypotheses blob (grounding_context.seams[0].seam_type).
// "" when the object isn't grounded on a seam (most LAN/DC incidents).
func seamTypeFromHypotheses(blob string) string {
	blob = strings.TrimSpace(blob)
	if blob == "" {
		return ""
	}
	var h struct {
		GroundingContext struct {
			Seams []struct {
				SeamType string `json:"seam_type"`
			} `json:"seams"`
		} `json:"grounding_context"`
	}
	if err := json.Unmarshal([]byte(blob), &h); err != nil {
		// Our OWN stored blob failed to parse — that is corruption, not "this
		// incident is not grounded on a seam". Both still answer "" (never guess
		// a seam type), but the corrupt case is now observable (§10).
		logWarn("timeintel", "hypotheses blob unparseable — seam type reported as UNGROUNDED", errf(err))
		return ""
	}
	if len(h.GroundingContext.Seams) == 0 {
		return "" // parsed: this object genuinely is not grounded on a seam
	}
	return strings.TrimSpace(h.GroundingContext.Seams[0].SeamType)
}

// evidenceMissingFromBlob reports whether the evidence_missing JSON array is
// non-empty (evidence not yet sufficient).
func evidenceMissingFromBlob(blob string) bool {
	blob = strings.TrimSpace(blob)
	if blob == "" || blob == "[]" {
		return false
	}
	var arr []string
	if err := json.Unmarshal([]byte(blob), &arr); err != nil {
		// Unparseable but non-empty → treat as present (conservative/honest).
		return true
	}
	return len(arr) > 0
}

type timeIntelLifecycleRow struct {
	EventType  timeintel.EventType       `json:"event_type"`
	At         time.Time                 `json:"at"`
	Source     timeintel.TimestampSource `json:"timestamp_source"`
	Confidence float64                   `json:"confidence"`
	// Class is the stamp's provenance class (governance policy 5).
	Class timeintel.ProvenanceClass `json:"provenance_class"`
}

// timeIntelRecovery is the case's reconciled recovery as the RCA report states
// it (rca.CaseRecoveryOf over the same slice and later-recovery read), so the
// time view and the report can never disagree about when service came back.
type timeIntelRecovery struct {
	// Reconciled is false when the case's evidence could not be read: no
	// telemetry outage boundary is stamped, and Unavailable says why.
	Reconciled  bool   `json:"reconciled"`
	Unavailable string `json:"unavailable,omitempty"`
	// LaterUnread: the read of recoveries after the case window failed, so a
	// recovery may exist that this view does not show.
	LaterUnread bool `json:"later_recoveries_unread,omitempty"`
	// LaterExpired: the evidence after the case window is past its retention
	// (TRACKER 555), so it was not read. FromStore: the answer shown is the
	// one reconciled while that evidence was kept (P5-3), dated ReconciledAt.
	LaterExpired         bool       `json:"later_evidence_expired,omitempty"`
	FromStore            bool       `json:"from_stored_reconcile,omitempty"`
	ReconciledAt         *time.Time `json:"reconciled_at,omitempty"`
	Incident             string     `json:"incident,omitempty"`
	State                string     `json:"state,omitempty"`
	Basis                string     `json:"basis,omitempty"`
	ServiceVerified      bool       `json:"service_verified"`
	FirstObserved        *time.Time `json:"first_observed,omitempty"`
	RecoveredAt          *time.Time `json:"recovered_at,omitempty"`
	ComponentRecoveredAt *time.Time `json:"component_recovered_at,omitempty"`
	ComponentState       string     `json:"component_state,omitempty"`
	ServiceState         string     `json:"service_state,omitempty"`
	// fault is the Fault claim of the case read with its evidence, as the report reads it.
	fault string
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

// caseRecoveryFor reads the case exactly as the RCA report does — the slice
// under the caller's scope, the evidence stamps, the later-recovery read — and
// returns its reconciled recovery. A slice that cannot be read returns nil
// facts and the reason; the view then stamps no outage boundary rather than
// guess one.
func (s *server) caseRecoveryFor(r *http.Request, claims jwtClaims, id string) (*timeintel.RecoveryFacts, timeIntelRecovery) {
	meta, sigRows, evRows, edgeRows, _, err := s.loadCorrSlice(r.Context(), claims, id, 0)
	if err != nil {
		slog.Warn("time view: case evidence unavailable; no telemetry recovery stamped", "correlation_id", id, "error", err)
		return nil, timeIntelRecovery{Unavailable: "the case evidence could not be read"}
	}
	// Stamps attached/link_status onto sigRows in place; the merged result is
	// the timeline's and is not needed here.
	_ = rca.MergeTimelineEvidence(sigRows, evRows, edgeRows, fmt.Sprintf("%v", meta["trigger_signal"]))
	// The report withdraws a fault its evidence rules out, such as a link fault that a restart
	// explains. That needs the evidence; the stored row alone still suspects it.
	fault := rca.ClaimsFromMeta(rca.SettleConfirmation(meta, sigRows, edgeRows)).Fault.State
	now := s.reportNow()
	later, laterRead, rerr := rca.ReadLaterRecoveries(meta, sigRows, now, now,
		func(q string) ([]map[string]any, error) { return s.chRows(r, q) })
	if rerr != nil && !laterRead.Expired {
		slog.Warn("time view: recoveries after the case window unavailable", "correlation_id", id, "error", rerr)
	}
	laterUnread := laterRead.Unread
	if laterRead.Expired {
		// The live read can no longer see the recovery; the answer reconciled
		// while the evidence was kept can (TRACKER 555).
		if rec, ok := s.storedRecoveryFor(r.Context(), claims, meta, id); ok {
			return rec.Facts(), timeIntelRecovery{
				Reconciled: true, LaterExpired: true, FromStore: true, ReconciledAt: timePtr(rec.ReconciledAt),
				Incident: rec.IncidentState, State: rec.RecoveryState, Basis: rec.RecoveryBasis,
				ServiceVerified:      rec.ServiceVerified,
				FirstObserved:        timePtr(rec.FirstObserved),
				RecoveredAt:          timePtr(rec.RecoveredAt),
				ComponentRecoveredAt: timePtr(rec.ComponentRecoveredAt),
				ComponentState:       rec.ComponentState, ServiceState: rec.ServiceState, fault: fault,
			}
		}
	}
	cr := rca.CaseRecoveryOfRead(meta, sigRows, later, laterRead, now)
	facts := &timeintel.RecoveryFacts{
		FirstObserved:        cr.FirstObserved,
		RecoveredAt:          cr.RecoveredAt,
		ServiceVerified:      cr.ServiceVerified,
		ComponentRecoveredAt: cr.ComponentRecoveredAt,
		ComponentConfirmed:   cr.ComponentState == "explicitly_confirmed",
		Incident:             cr.Incident, State: cr.Recovery, Basis: cr.RecoveryBasis,
	}
	return facts, timeIntelRecovery{
		Reconciled: true, LaterUnread: laterUnread, LaterExpired: laterRead.Expired,
		Incident: cr.Incident, State: cr.Recovery, Basis: cr.RecoveryBasis,
		ServiceVerified:      cr.ServiceVerified,
		FirstObserved:        timePtr(cr.FirstObserved),
		RecoveredAt:          timePtr(cr.RecoveredAt),
		ComponentRecoveredAt: timePtr(cr.ComponentRecoveredAt),
		ComponentState:       cr.ComponentState, ServiceState: cr.ServiceState, fault: fault,
	}
}

// storedRecoveryFor returns this case's reconciled recovery from the store,
// read in the CALLER's scope (default-closed; §3a), and only when it was
// computed for the version being shown. A pending, expired or other
// version's row is not an answer.
func (s *server) storedRecoveryFor(ctx context.Context, claims jwtClaims, meta map[string]any, id string) (timeintel.StoredRecovery, bool) {
	if s.incidentRecovery == nil {
		return timeintel.StoredRecovery{}, false
	}
	tenant, cross := principalTenant(claims)
	key := timeintel.RecoveryKey{TenantID: timeintel.NormTenant(asString(meta["tenant_id"])), CorrelationID: id}
	got, err := s.incidentRecovery.GetMany(ctx, tenant, cross, []timeintel.RecoveryKey{key}, timeintel.ReconVersion)
	if err != nil {
		slog.Warn("time view: stored recovery unavailable", "correlation_id", id, "error", err)
		return timeintel.StoredRecovery{}, false
	}
	rec, ok := got[key]
	if !ok || rec.Outcome != timeintel.OutcomeReconciled || rec.CaseVersion != int64(asFloat(meta["version"])) {
		return timeintel.StoredRecovery{}, false
	}
	return rec, true
}

type timeIntelResponse struct {
	CorrelationID string `json:"correlation_id"`
	VerdictTier   string `json:"verdict_tier"`
	// Fault is the case's Fault claim, the word a client shows (RCA claims
	// C4-5); verdict_tier stays the engine's record.
	Fault           string                  `json:"fault"`
	Owner           string                  `json:"owner,omitempty"`
	OwnerDomain     timeintel.OwnerDomain   `json:"owner_domain"`
	OwnerLabel      string                  `json:"owner_label"`         // operator-facing (never lowercase raw)
	SeamType        string                  `json:"seam_type,omitempty"` // DIA/SDWAN/VPN/DX/CLOUD_BACKBONE (grounded seam)
	RootDomain      string                  `json:"root_domain,omitempty"`
	ConfidenceLbl   string                  `json:"confidence_label"` // Evidence-backed | Candidate | Insufficient evidence
	EvidenceMissing bool                    `json:"evidence_missing"`
	Lifecycle       []timeIntelLifecycleRow `json:"lifecycle"`
	Metrics         []timeintel.TimeMetric  `json:"metrics"`
	// Current bottleneck = the EARLIEST incomplete lifecycle phase (phase-consistent).
	CurrentBottleneck  timeintel.TimeLossDriver `json:"current_bottleneck"`
	BottleneckMessage  string                   `json:"bottleneck_message"`
	WorkflowConnected  bool                     `json:"workflow_connected"`
	CalculationVersion string                   `json:"calculation_version"`
	// Recovery is the case's reconciled recovery (governance policy 5).
	Recovery timeIntelRecovery `json:"recovery"`
}

// confidenceLabel maps a verdict tier to operator-facing evidence-strength copy.
func confidenceLabel(tier string) string {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case "confirmed":
		return "Evidence-backed"
	case "suspected":
		return "Candidate"
	case "undetermined":
		return "Insufficient evidence"
	default:
		return ""
	}
}

// serveCorrelationTimeMetrics handles GET /api/correlations/{id}/time-metrics.
func (s *server) serveCorrelationTimeMetrics(w http.ResponseWriter, r *http.Request, id string) {
	objSQL := `
SELECT ` + chschema.ISO("window_start") + ` AS window_start,
       ` + chschema.ISO("window_end") + `   AS window_end,
       ` + chschema.ISO("created_at") + `   AS created_at,
       verdict_tier, top_confidence, state,
       hypotheses, evidence_missing, affected
  FROM netops.corr_objects
 WHERE correlation_id = '` + id + `'
 ORDER BY version DESC
 LIMIT 1
 FORMAT JSON`
	rows, err := s.chRows(r, objSQL)
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	if len(rows) == 0 {
		// Not found OR not visible to this tenant — same 404 either way (no id leak).
		writeError(w, http.StatusNotFound, errors.New("correlation object not found"))
		return
	}
	o := rows[0]
	owner := ownerFromHypotheses(asString(o["hypotheses"]))
	group := timeintel.GroupKeysFromAffected(asString(o["affected"]))
	facts := timeintel.CorrTimeFacts{
		WindowStart:     parseCHTime(o["window_start"]),
		FirstIngest:     s.minIngestTS(r, id), // detection latency (best-effort)
		CreatedAt:       parseCHTime(o["created_at"]),
		VerdictTier:     asString(o["verdict_tier"]),
		Owner:           owner,
		EvidenceMissing: evidenceMissingFromBlob(asString(o["evidence_missing"])),
		Confidence:      asFloat(o["top_confidence"]),
		// Engine lifecycle (DeriveLifecycle's v3 mapping): outage boundaries
		// only from the reconciled recovery below; a closed case without one
		// gets last_observed = window_end, never a recovery.
		State:     asString(o["state"]),
		WindowEnd: parseCHTime(o["window_end"]),
	}
	claims, hasClaims := userFrom(r.Context())
	var recovery timeIntelRecovery
	if hasClaims {
		facts.Recovery, recovery = s.caseRecoveryFor(r, claims, id)
	} else {
		recovery = timeIntelRecovery{Unavailable: "no caller identity"}
	}
	fault := recovery.fault
	if fault == "" { // the evidence was not read: the row may suspect a fault, never confirm one
		if fault = rca.ClaimsFromMeta(o).Fault.State; fault == rca.FaultConfirmed {
			fault = rca.FaultSuspected
		}
	}
	ownerDomain, _ := timeintel.ClassifyOwnerDomain(owner, group)

	// ITSM facts: per-correlation ticket lifecycle, derived from the #78 ticket
	// audit ledger (tenant-scoped). "ticket filed" + "resolved" populate from the
	// outbound worker today; the human phases (acknowledged/mitigated/…) populate
	// the moment an inbound ServiceNow sync appends those audit rows. workflow
	// Connected is true once a ticket exists, so the bottleneck logic stops reading
	// "workflow not connected" instead of inventing a phase that can't move.
	itsm, workflowConnected := s.itsmFactsFor(r, id)

	lc := timeintel.DeriveLifecycle(facts, itsm)
	// Overlay the caller's stored MANUAL events (operator-supplied recovery/closure/
	// ack timestamps) — tenant-scoped, user-entered wins. Unblocks the human phases.
	if hasClaims {
		s.manualLifecycle(r, claims, id, lc)
	}
	now := time.Now().UTC()
	metrics := timeintel.ComputeTimeMetrics(lc, timeIntelCalcVersion, now)
	bottleneck, message := timeintel.DeriveCurrentBottleneck(lc, timeintel.DriverContext{
		EvidenceMissing:   facts.EvidenceMissing,
		Owner:             facts.Owner,
		WorkflowConnected: workflowConnected,
		Fault:             fault,
	})

	// Lifecycle → sorted rows (chronological) for the UI timeline.
	lcRows := make([]timeIntelLifecycleRow, 0, len(lc))
	for ev, st := range lc {
		lcRows = append(lcRows, timeIntelLifecycleRow{EventType: ev, At: st.At, Source: st.Source, Confidence: st.Confidence,
			Class: timeintel.ClassOf(ev, st.Source, timeintel.MeasurementRef{Kind: st.Kind, Actor: st.Actor})})
	}
	sort.Slice(lcRows, func(i, j int) bool {
		if lcRows[i].At.Equal(lcRows[j].At) {
			return lcRows[i].EventType < lcRows[j].EventType
		}
		return lcRows[i].At.Before(lcRows[j].At)
	})

	writeJSON(w, http.StatusOK, timeIntelResponse{
		CorrelationID:      id,
		VerdictTier:        facts.VerdictTier,
		Fault:              fault,
		Owner:              facts.Owner,
		OwnerDomain:        ownerDomain,
		OwnerLabel:         timeintel.OwnerLabel(facts.Owner),
		SeamType:           seamTypeFromHypotheses(asString(o["hypotheses"])),
		RootDomain:         group["root_entity"],
		ConfidenceLbl:      confidenceLabel(facts.VerdictTier),
		EvidenceMissing:    facts.EvidenceMissing,
		Lifecycle:          lcRows,
		Metrics:            metrics,
		CurrentBottleneck:  bottleneck,
		BottleneckMessage:  message,
		WorkflowConnected:  workflowConnected,
		CalculationVersion: timeIntelCalcVersion,
		Recovery:           recovery,
	})
}

// minIngestTS returns the earliest signal ingest time for the object (detection
// latency input). Best-effort: zero time on any error / no archive rows.
func (s *server) minIngestTS(r *http.Request, id string) time.Time {
	sql := `SELECT ` + chschema.ISO("min(ingest_ts)") + ` AS fi
              FROM netops.corr_signals_archive
             WHERE toString(archived_for) = '` + id + `'
             FORMAT JSON`
	rows, err := s.chRows(r, sql)
	if err != nil {
		// The archive did not answer. Detection latency stays UNSET (the zero
		// time the calculator reads as "incomplete"), which is also what "no
		// archived signals" produces — but only one of the two is a fault, and
		// it is no longer silent (§10).
		logWarn("timeintel", "earliest-ingest read failed — detection latency left INCOMPLETE, never zero",
			map[string]any{"correlation_id": id, "err": err.Error()})
		return time.Time{}
	}
	if len(rows) == 0 {
		return time.Time{} // answered: no archived signals for this object
	}
	return parseCHTime(rows[0]["fi"])
}

// timeintel.ITSMTimeFacts resolves the per-correlation ticket lifecycle from the #78 ticket
// audit ledger + link, scoped to the caller's tenant (a cross-tenant id simply
// resolves to no link → empty facts, never a leak). Returns the human-phase
// timestamps plus whether the ITSM workflow is connected (a ticket exists).
// Best-effort: any store error degrades to empty/unconnected rather than failing
// the whole time-metrics read. Phases with no timestamp stay INCOMPLETE in the
// calculator — honest, never guessed.
func (s *server) itsmFactsFor(r *http.Request, id string) (timeintel.ITSMTimeFacts, bool) {
	if s.ticketing == nil {
		return timeintel.ITSMTimeFacts{}, false
	}
	claims, ok := userFrom(r.Context())
	if !ok {
		return timeintel.ITSMTimeFacts{}, false
	}
	tenant, cross := principalTenant(claims)
	link, found, err := s.ticketing.GetLink(r.Context(), tenant, cross, id, "servicenow")
	if err != nil {
		return timeintel.ITSMTimeFacts{}, false
	}
	// Per-object ledger (one row per action) — the max page covers it whole.
	audit, _, err := s.ticketing.ListAudit(r.Context(), tenant, cross, id, ticketing.MaxPage, 0)
	if err != nil {
		audit = nil
	}
	return ticketAuditToITSMFacts(audit, link, found)
}
