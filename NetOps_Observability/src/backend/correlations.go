// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// Correlations inspector API (#67 build ⑦ follow-up) — the first owner-facing
// surface for Correlation Engine v2 objects. Read-only: the engine owns the
// object lifecycle; these handlers only render what ClickHouse holds, plus a
// replay proxy to the correlation service (design §5: the Go API fronts the
// internal replay endpoint with authz).
//
//   GET /api/correlations              latest version of every object
//   GET /api/correlations/{id}         one object + its edges (latest version)
//   GET /api/correlations/{id}/replay  drift report from the correlation service
//
// Tenant isolation is enforced by the ClickHouse row policies via the
// tenant_scope setting (proxyClickHouse/chTenantScope), same as flows/findings.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"netops/backend/ai"
	"netops/backend/internal/chschema"
	"netops/backend/internal/credscrub"
	"netops/backend/internal/httppage"
	"netops/backend/internal/incidentfp"
	"netops/backend/internal/metricval"
	"netops/backend/internal/owner"
	"netops/backend/internal/platformdb"
	"netops/backend/internal/priorityeval"
	"netops/backend/internal/rca"
	"netops/backend/internal/rcaresolution"
	"netops/backend/internal/signaltext"
	"netops/backend/rcafeedback"
	"netops/backend/timeintel"
)

// The RCA Path View mapping moved to internal/rca (path_view.go, Phase-2 W1).
// Aliases keep the wide main-package consumers (ticketing payload/sweeper and
// their tests) source-compatible — the jwtClaims technique.
type (
	rcaPathView = rca.PathView
	rcaPath     = rca.Path
)

// serveRcaPathView renders the UI-ready path view for one correlation object:
// load the bounded object slice, enrich signals in place, then the pure
// rca.BuildPathView mapping.
func (s *server) serveRcaPathView(w http.ResponseWriter, r *http.Request, id string) {
	version, errVersion := intQuery(r, "version", 0, 0, 1<<30)
	if errVersion != nil {
		writeError(w, http.StatusBadRequest, errVersion)
		return
	}
	meta, sigRows, evRows, edgeRows, status, err := s.loadCorrSlice(r.Context(), claimsOf(r), id, version)
	if err != nil {
		writeError(w, status, err)
		return
	}
	trigger := fmt.Sprintf("%v", meta["trigger_signal"])
	// enrich sigRows IN PLACE with attached/link_status (read-side derivation).
	rca.MergeTimelineEvidence(sigRows, evRows, edgeRows, trigger)
	view := rca.BuildPathView(id, meta, sigRows, edgeRows)
	// RCA v2 §2: the SAME topology context the RCA report carries — one
	// builder (rcaTopologyContext), same inputs (the unstamped spine), so the
	// path view and the document can never draw two different topologies.
	spine := rcaTopologyFromSpine(s.rcaPathBlock(r.Context(), r, id))
	tc := s.rcaTopologyContext(r.Context(), claimsOf(r), meta, sigRows, edgeRows, &spine, s.reportNow())
	view.TopologyContext = &tc
	finding := s.rcaPathFinding(r.Context(), claimsOf(r), meta, sigRows, tc)
	view.PathFinding = &finding
	// The words come from the same reads as the report's: without the recoveries
	// after the case window and the measured path, this view said "no recovery"
	// for a case the report calls recovered.
	now := s.reportNow()
	later, read, err := rca.ReadLaterRecoveries(meta, sigRows, now, now, func(q string) ([]map[string]any, error) { return s.chRows(r, q) })
	if err != nil && !read.Expired {
		logWarn("rca", "recoveries after the case window unread — the path view says so", map[string]any{"corr_object_id": id, "error": err.Error()})
	}
	policy, _ := s.reportTicketPolicy(r.Context(), claimsOf(r))
	view = view.WithBrief(rca.BuildCaseBrief(rca.ReportInput{
		ID: id, Meta: meta, Signals: sigRows, Edges: edgeRows, DeviceIDs: s.caseDeviceIDs(meta), Now: now, PathFinding: finding, Policy: policy,
		Ticket: s.ticketStatusForObject(r, id), SurvivingIncidentID: s.survivingIncident(r, meta, id),
		LaterRecoveries: later, LaterRecoveriesUnread: read.Unread, LaterRecoveriesExpired: read.Expired,
	}))
	writeJSON(w, http.StatusOK, view)
}

// isUUIDToken allowlists a canonical UUID string before it is interpolated
// into ClickHouse SQL or a proxied URL (SR-011 discipline: shape-validate,
// never quote-escape).
func isUUIDToken(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			switch {
			case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
			default:
				return false
			}
		}
	}
	return true
}

// tenantRcaSince resolves the read window for an RCA surface.
//
// F-80: /api/settings/rca-window persisted correctly and was honoured by SEVEN
// cloud endpoints via tenantWindowHours — and by ZERO RCA endpoints, which are
// what the setting is NAMED for. A tenant setting its RCA window to 7 days kept
// getting 24 hours on the Correlations pages, with the response reporting the
// window it actually used, so the number looked authoritative.
//
// Precedence: an explicit ?since= wins; else the tenant's custom rca-window if
// one is set; else this surface's own default (the pre-existing behaviour, so a
// tenant that never touched the setting sees no change).
//
// Fails CLOSED on a malformed ?since= — durationQuery falls back to the default
// on junk, which is the F-71 shape: the caller asks for 90 days, silently gets
// 24 hours behind a 200, and reads it as the whole window.
func (s *server) tenantRcaSince(r *http.Request, def time.Duration) (time.Duration, error) {
	if raw := strings.TrimSpace(r.URL.Query().Get("since")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 || d > 30*24*time.Hour {
			return 0, fmt.Errorf("since must be a positive duration up to 720h (got %q)", raw)
		}
		return d, nil
	}
	claims, _ := userFrom(r.Context())
	tenant, _ := principalTenant(claims)
	if hours, custom := s.governance.RcaWindowHours(tenant); custom && hours > 0 {
		return time.Duration(hours) * time.Hour, nil
	}
	return def, nil
}

// claimsOf is the request's principal. A request that reaches an authed handler
// always has one; the zero value is a tenantless principal, which every
// derivation below fails closed on.
func claimsOf(r *http.Request) jwtClaims {
	claims, _ := userFrom(r.Context())
	return claims
}

// corrExcludeCond is the restricted-tenant exclusion for ONE correlation read,
// ready to AND into a WHERE clause. "" means there is nothing to exclude.
//
// The as_tenant half of the operator-visibility restriction is already closed
// underneath every read here: s.chTenantScopeFor hands a denied operator the
// read-nothing scope and the corr_* STRICT row policies enforce it server-side.
// This is the Global half, which '__all__' cannot express.
func (s *server) corrExcludeCond(r *http.Request) string {
	return s.tenantIDExcludeCondFor(claimsOf(r), "tenant_id")
}

// corrExcludeCondQualified is corrExcludeCond for a query that table-qualifies
// its columns.
func (s *server) corrExcludeCondQualified(r *http.Request, alias string) string {
	return s.tenantIDExcludeCondFor(claimsOf(r), alias+".tenant_id")
}

func (s *server) handleCorrelations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET only"))
		return
	}
	if _, ok := s.requirePerm(w, r, "infrastructure", LevelRead); !ok {
		return
	}
	limit, errLimit := intQuery(r, "limit", 100, 1, 500)
	if errLimit != nil {
		writeError(w, http.StatusBadRequest, errLimit)
		return
	}
	since, serr := s.tenantRcaSince(r, 24*time.Hour)
	if serr != nil {
		writeError(w, http.StatusBadRequest, serr)
		return
	}
	// The created_at bound prunes the base-table scan BEFORE the latest-version
	// fold; state/tier apply AFTER it (they describe the latest version, and
	// pushing them into the base scan would surface a stale version whose state
	// happens to match). Equivalent to filtering corr_objects_latest: versions
	// are append-only in time, so the max-created_at row in the window IS the
	// object's latest version, and an object whose latest version predates the
	// window has no in-window rows at all.
	sinceCond := "created_at >= now() - INTERVAL " + intToString(int(since.Seconds())) + " SECOND"
	latestConds := []string{"1"}
	if st := strings.TrimSpace(r.URL.Query().Get("state")); st != "" {
		if !isAlphaToken(st) {
			writeError(w, http.StatusBadRequest, errors.New("invalid state"))
			return
		}
		latestConds = append(latestConds, "state = '"+st+"'")
	}
	if tier := strings.TrimSpace(r.URL.Query().Get("tier")); tier != "" {
		if !isAlphaToken(tier) {
			writeError(w, http.StatusBadRequest, errors.New("invalid tier"))
			return
		}
		latestConds = append(latestConds, "verdict_tier = '"+tier+"'")
	}
	// RCA claims C4-3: filter by the Fault claim each row states.
	if f := strings.TrimSpace(r.URL.Query().Get("fault")); f != "" {
		cond, ok := corrFaultFilter(f)
		if !ok {
			writeError(w, http.StatusBadRequest, errors.New("invalid fault: want observed, suspected or confirmed"))
			return
		}
		latestConds = append(latestConds, cond)
	}
	// Operator-visibility (Global half): a restricted tenant's cases are dropped
	// at the source, in the pick, so they cannot reach the page through any of
	// the joins below either.
	if ex := s.corrExcludeCond(r); ex != "" {
		latestConds = append(latestConds, ex)
	}
	// Keyset pagination (owner directive: DON'T HIDE — a capped list must offer
	// the rest). The cursor is the house (ts DESC, id DESC) keyset over
	// (created_at, correlation_id), same wire form as the events feed cursor.
	// An invalid cursor is ignored (first page) — fail-open to page 1, never 500.
	if cur := strings.TrimSpace(r.URL.Query().Get("cursor")); cur != "" {
		if ms, cid, ok := decodeFeedCursor(cur); ok {
			ets := time.UnixMilli(ms).UTC().Format("2006-01-02 15:04:05.000")
			latestConds = append(latestConds,
				"(created_at < '"+ets+"' OR (created_at = '"+ets+"' AND toString(correlation_id) < '"+cid+"'))")
		}
	}
	// Triage enrichment (left-table badges): edge count + grounding kinds from
	// corr_edges; the top hypothesis's verdict coverage (planes / owner /
	// low-authority / debug-excluded) comes from the projection's narrow badge
	// columns, written by the engine at persist time. All read-only.
	rows, err := s.chRows(r, correlationsListSQL(sinceCond, latestConds, limit))
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	// next_cursor only on a FULL page (house style, cloud_signals.go): a short
	// page IS the end of the window — never dangle a cursor that returns nothing.
	next := ""
	if len(rows) == limit {
		last := rows[len(rows)-1]
		ms, _ := strconv.ParseInt(fmt.Sprintf("%v", last["created_at_ms"]), 10, 64) // best-effort: non-numeric → 0
		if cid := fmt.Sprintf("%v", last["correlation_id"]); ms > 0 && isUUIDToken(cid) {
			next = encodeFeedCursor(ms, cid)
		}
	}
	stateCorrelationFaults(rows)
	writeJSON(w, http.StatusOK, map[string]any{"data": rows, "next_cursor": next})
}

// stateCorrelationFaults replaces each list row's recorded `fault_claim` with
// `fault`, the Fault claim the row may STATE (RCA claims C4-3, governance
// policies 2 + 4): rca.FaultFromProjection over the tier and the engine's
// recorded claim, fail-closed (a row written before C4 never reads as a
// confirmed fault). The raw column is not served: `fault` is the only claim a
// client may word, so the list and the report cannot disagree by a client
// re-deriving it from the tier.
func stateCorrelationFaults(rows []map[string]any) {
	for _, row := range rows {
		row["fault"] = rca.FaultFromProjection(asString(row["verdict_tier"]), asString(row["fault_claim"]))
		delete(row, "fault_claim")
	}
}

// corrFaultExpr is rca.FaultFromProjection in ClickHouse SQL, branch for
// branch (same trimming and case folding), over the corr_current columns. The
// counts and the list's ?fault= filter use it so a count, a filter and a row's
// `fault` cannot disagree. TestCorrFaultExprMatchesTheReaderInClickHouse
// (integration) evaluates it for every (tier, recorded) pair against the Go
// reader.
const corrFaultExpr = `multiIf(` +
	`lower(trimBoth(fault_claim)) = 'confirmed', if(lower(trimBoth(toString(verdict_tier))) = 'confirmed', 'confirmed', 'suspected'), ` +
	`lower(trimBoth(fault_claim)) = 'suspected', 'suspected', ` +
	`lower(trimBoth(fault_claim)) = 'observed', 'observed', ` +
	`lower(trimBoth(toString(verdict_tier))) IN ('confirmed', 'suspected'), 'suspected', ` +
	`'observed')`

// corrConfirmedFaultCond counts confirmed FAULTS. A row with no recorded claim
// (the empty default before C4) is never one, matching the fail-closed reader.
const corrConfirmedFaultCond = corrFaultExpr + ` = 'confirmed'`

// corrFaultFilter maps a ?fault= value to its condition; only the closed
// vocabulary is accepted, so nothing from the request reaches the SQL text.
func corrFaultFilter(v string) (string, bool) {
	switch v {
	case rca.FaultObserved, rca.FaultSuspected, rca.FaultConfirmed:
		return corrFaultExpr + " = '" + v + "'", true
	}
	return "", false
}

// correlationsListSQL builds the Command Center correlation list query. Pure so
// bounded_io_test.go can assert its shape stays within the #100 budget rules.
//
// Bounded read (2026-07-09 incident): the edges aggregation is scoped to the
// picked objects — the previous shape GROUP BY'd the ENTIRE corr_edges table
// (771k rows, ~1.5 GiB hash of groupUniqArray strings) to decorate ≤limit
// rows, and concurrent Command Center polls pinned ClickHouse.
//
// Narrow pick (#100 hardening): the whole page is served from the corr_current
// HOT projection — one narrow row per object, O(active objects) not O(history),
// triage badges included as narrow columns so the ~5.7KB hypotheses blob is
// NEVER read here (JSONExtract'ing it keyed still dragged ~1.3 GiB of blob
// granules per page at storm size — measured over the 100 MiB endpoint
// budget). The only history touch is app_impact, a tiny (~84B avg) column
// fetched keyed by the picked (id, version) pairs. FINAL is cheap by
// construction (the projection holds only current state); ANY LEFT JOIN
// guards the app_impact fetch against duplicate (id, version) history rows
// (engine restarts reset the in-memory version counter, so v1 can exist twice).
func correlationsListSQL(sinceCond string, latestConds []string, limit int) string {
	return `
WITH picked AS (
     SELECT correlation_id, version, created_at
       FROM netops.corr_current FINAL
      WHERE ` + sinceCond + `
        AND ` + strings.Join(latestConds, " AND ") + `
      ORDER BY created_at DESC, correlation_id DESC
      LIMIT ` + intToString(limit) + `
)
SELECT toString(c.correlation_id)  AS correlation_id,
       c.version                    AS version,
       c.state                      AS state,
       ` + chschema.ISO("c.window_start") + ` AS window_start,
       ` + chschema.ISO("c.window_end") + `   AS window_end,
       c.top_hypothesis             AS top_hypothesis,
       c.top_confidence             AS top_confidence,
       c.verdict_tier               AS verdict_tier,
       c.evidence_missing           AS evidence_missing,
       c.affected                   AS affected,
       coalesce(a.app_impact, '{}') AS app_impact,
       c.signal_count               AS signal_count,
       c.node_count                 AS node_count,
       c.engine_version             AS engine_version,
       c.catalog_version            AS catalog_version,
       ` + chschema.ISO("c.created_at") + ` AS created_at,
       toUnixTimestamp64Milli(c.created_at) AS created_at_ms,
       coalesce(e.edge_count, 0)    AS edge_count,
       coalesce(e.grounding, 'none') AS grounding,
       c.plane_count                AS plane_count,
       c.owner                      AS owner,
       c.debug_excluded > 0         AS debug_excluded,
       c.low_authority > 0          AS low_authority,
       c.chaos_fixture              AS chaos_fixture,
       c.fault_claim                AS fault_claim
  FROM netops.corr_current AS c FINAL
  LEFT JOIN (
       SELECT correlation_id, version, count() AS edge_count,
              arrayStringConcat(arraySort(groupUniqArray(grounding_kind)), '+') AS grounding
         FROM netops.corr_edges
        WHERE (correlation_id, version) IN (SELECT correlation_id, version FROM picked)
        GROUP BY correlation_id, version
  ) AS e ON e.correlation_id = c.correlation_id AND e.version = c.version
  ANY LEFT JOIN (
       SELECT correlation_id, version, app_impact
         FROM netops.corr_objects
        WHERE ` + sinceCond + `
          AND (correlation_id, version) IN (SELECT correlation_id, version FROM picked)
  ) AS a ON a.correlation_id = c.correlation_id AND a.version = c.version
 WHERE (c.correlation_id, c.version) IN (SELECT correlation_id, version FROM picked)
 ORDER BY c.created_at DESC, c.correlation_id DESC
 FORMAT JSON`
	// NOTE: ORDER BY must qualify c.created_at — the SELECT aliases
	// toString(c.created_at) AS created_at, and a bare created_at would hit
	// the String alias, ordering lexically instead of temporally.
}

// handleCorrelationStats serves GET /api/correlations/stats — the cheap CH
// aggregates behind the Front Page "RCA coverage" panel (#69 panel 5). Honest by
// construction: a low actionable/confirmed ratio is *displayed*, that's the point.
// Tenant-scoped by the corr_objects row policy (chTenantScope). One row, one query:
// the open-object counts span ALL open objects (an open issue may be old), while
// the window counts (confirmed/total/signatures) are bounded inside countIf so the
// two views don't fight over a single WHERE clause.
func (s *server) handleCorrelationStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET only"))
		return
	}
	if _, ok := s.requirePerm(w, r, "infrastructure", LevelRead); !ok {
		return
	}
	since, serr := s.tenantRcaSince(r, 7*24*time.Hour)
	if serr != nil {
		writeError(w, http.StatusBadRequest, serr)
		return
	}
	win := intToString(int(since.Seconds()))
	statsCond := "1"
	if ex := s.corrExcludeCond(r); ex != "" {
		statsCond = ex
	}
	sql := `
SELECT countIf(state='open')                                          AS open,
       countIf(state='open' AND verdict_tier='confirmed')             AS open_confirmed,
       countIf(state='open' AND verdict_tier='suspected')             AS open_suspected,
       countIf(state='open' AND verdict_tier='undetermined')          AS open_undetermined,
       countIf(state='open' AND ` + corrConfirmedFaultCond + `)           AS open_confirmed_fault,
       countIf(state='open' AND ` + corrFaultExpr + ` = 'suspected')       AS open_suspected_fault,
       countIf(state='open' AND top_confidence >= 0.5)                AS open_actionable,
       countIf(created_at >= now() - INTERVAL ` + win + ` SECOND)                              AS total_window,
       countIf(created_at >= now() - INTERVAL ` + win + ` SECOND AND verdict_tier='confirmed') AS confirmed_window,
       countIf(created_at >= now() - INTERVAL ` + win + ` SECOND AND ` + corrConfirmedFaultCond + `) AS confirmed_fault_window,
       uniqExactIf(top_hypothesis, top_hypothesis != 'undetermined'
                   AND created_at >= now() - INTERVAL ` + win + ` SECOND)                       AS signatures_seen
  FROM netops.corr_current FINAL
 WHERE ` + statsCond + `
 FORMAT JSON`
	rows, err := s.chRows(r, sql)
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	row := map[string]any{}
	if len(rows) > 0 {
		row = rows[0]
	}
	num := func(k string) float64 {
		switch v := row[k].(type) {
		case float64:
			return metricval.Sanitize(v)
		case string:
			// F-21: a ClickHouse aggregate over an empty window returns "nan",
			// which ParseFloat accepts. It then rides into the summary response
			// and json.Marshal refuses the WHOLE body — the endpoint answered
			// 200 with zero bytes and the UI showed an empty Command Center.
			return metricval.FiniteOrZero(v)
		}
		return 0
	}
	open := num("open")
	totalWin := num("total_window")
	pct := func(n, d float64) float64 {
		if d <= 0 {
			return 0
		}
		return (n / d) * 100
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"open":              open,
		"open_confirmed":    num("open_confirmed"),
		"open_suspected":    num("open_suspected"),
		"open_undetermined": num("open_undetermined"),
		// RCA claims C4-3: the tier counts above stay the engine's record (a
		// confirmed TIER); these count confirmed FAULTS (tier AND recorded
		// claim), which is what a "Confirmed faults" label may show.
		"open_confirmed_fault":   num("open_confirmed_fault"),
		"open_suspected_fault":   num("open_suspected_fault"),
		"confirmed_fault_7d_pct": pct(num("confirmed_fault_window"), totalWin),
		"actionable_pct":         pct(num("open_actionable"), open),
		"confirmed_7d_pct":       pct(num("confirmed_window"), totalWin),
		"total_window":           totalWin,
		"signatures_matched":     num("signatures_seen"),
		"window_days":            int(since.Hours() / 24),
	})
}

// correlationsSummarySQL builds the tenant-scoped window rollup behind the
// Correlations page stat-chip row: REAL COUNTs over corr_current (never the
// capped list length) — total in window, split by verdict tier and by state.
// state='merged' rows are engine tombstones (an ongoing condition re-detected
// and folded into its open object, #111) — NOT candidates. They are excluded
// from total/tier/closed and disclosed separately as `merged` (don't-hide:
// the page shows "N merged duplicates" instead of silently dropping them).
// Pure so its bounded shape is unit-testable. extraConds are pre-validated
// (allowlisted) filter clauses; pass nil for the unfiltered rollup.
func correlationsSummarySQL(sinceCond string, extraConds []string) string {
	conds := append([]string{sinceCond}, extraConds...)
	return `
SELECT countIf(state != 'merged')                                     AS total,
       countIf(verdict_tier = 'confirmed' AND state != 'merged')      AS confirmed,
       countIf(verdict_tier = 'suspected' AND state != 'merged')      AS suspected,
       countIf(verdict_tier = 'undetermined' AND state != 'merged')   AS undetermined,
       countIf(` + corrConfirmedFaultCond + ` AND state != 'merged') AS confirmed_fault,
       countIf(` + corrFaultExpr + ` = 'suspected' AND state != 'merged') AS suspected_fault,
       countIf(` + corrFaultExpr + ` = 'observed' AND state != 'merged') AS observed_fault,
       countIf(state = 'open')                                        AS open,
       countIf(state NOT IN ('open', 'merged'))                       AS closed,
       countIf(state = 'merged')                                      AS merged
  FROM netops.corr_current FINAL
 WHERE ` + strings.Join(conds, " AND ") + `
 FORMAT JSON`
}

// handleCorrelationsSummary serves GET /api/correlations/summary — the honest
// companion to the capped /api/correlations list (owner directive: the page must
// show how many objects EXIST, not how many one page holds). Same bounded window
// + optional state filter as the list; tenant isolation via the corr_current row
// policy (chRows → chTenantScope), identical to every other correlations read.
func (s *server) handleCorrelationsSummary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET only"))
		return
	}
	if _, ok := s.requirePerm(w, r, "infrastructure", LevelRead); !ok {
		return
	}
	since, serr := s.tenantRcaSince(r, 24*time.Hour)
	if serr != nil {
		writeError(w, http.StatusBadRequest, serr)
		return
	}
	sinceCond := "created_at >= now() - INTERVAL " + intToString(int(since.Seconds())) + " SECOND"
	var extra []string
	if st := strings.TrimSpace(r.URL.Query().Get("state")); st != "" {
		if !isAlphaToken(st) {
			writeError(w, http.StatusBadRequest, errors.New("invalid state"))
			return
		}
		extra = append(extra, "state = '"+st+"'")
	}
	if ex := s.corrExcludeCond(r); ex != "" {
		extra = append(extra, ex)
	}
	rows, err := s.chRows(r, correlationsSummarySQL(sinceCond, extra))
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	row := map[string]any{}
	if len(rows) > 0 {
		row = rows[0]
	}
	num := func(k string) int64 {
		switch v := row[k].(type) {
		case float64:
			return int64(v)
		case string:
			n, _ := strconv.ParseInt(v, 10, 64) // best-effort: non-numeric → 0
			return n
		}
		return 0
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"total":        num("total"),
		"confirmed":    num("confirmed"),
		"suspected":    num("suspected"),
		"undetermined": num("undetermined"),
		// RCA claims C4-3: confirmed FAULTS (tier AND recorded claim), beside
		// the tier count above.
		"confirmed_fault": num("confirmed_fault"),
		"suspected_fault": num("suspected_fault"),
		"observed_fault":  num("observed_fault"),
		"open":            num("open"),
		"closed":          num("closed"),
		"merged":          num("merged"),
		"window_seconds":  int(since.Seconds()),
	})
}

// handleCorrelationByID serves GET /api/correlations/{id} (object + edges) and
// GET /api/correlations/{id}/replay (drift report, proxied).
func (s *server) handleCorrelationByID(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/correlations/")
	id, sub, _ := strings.Cut(rest, "/")
	if !isUUIDToken(id) {
		writeError(w, http.StatusBadRequest, errors.New("invalid correlation id"))
		return
	}
	// Manual lifecycle-event writes (#84 P1d) — POST/DELETE, own auth (write) + audit.
	if sub == "time-events" || strings.HasPrefix(sub, "time-events/") {
		s.handleCorrelationTimeEvents(w, r, id, strings.TrimPrefix(strings.TrimPrefix(sub, "time-events"), "/"))
		return
	}
	// RCA auto-ticketing subresources (#78 P3) — GET tickets, POST ticket[/sync],
	// own auth (read/write) inside the handler since they mix GET + POST.
	if sub == "tickets" || sub == "ticket" || sub == "ticket/sync" {
		s.handleCorrelationTickets(w, r, id, sub)
		return
	}
	// RCA-document promotion (#113 point 3) — GET status / POST promote /
	// DELETE revoke; own auth (read/write) + audit inside the handler.
	if sub == "rca-promotion" {
		s.handleRcaPromotion(w, r, id)
		return
	}
	// Active Verification (RCA spec item 8) — GET latest run / POST "Verify
	// now"; own auth (read/write), rate-limited + audited inside the handler.
	if sub == "verify" {
		s.handleCorrelationVerify(w, r, id)
		return
	}
	// Postmortem action items (Phase 1, spec §3/§7) — tenant-scoped register;
	// own auth (read/write) + audit inside the handler (mixed methods).
	if sub == "actions" || strings.HasPrefix(sub, "actions/") {
		s.handleRcaActionItems(w, r, id, strings.TrimPrefix(strings.TrimPrefix(sub, "actions"), "/"))
		return
	}
	// Operator verdict feedback (Project 2 P7) — GET list / POST record; own
	// auth (read vs incident-action write) + audit inside the handler.
	if sub == "feedback" {
		s.handleCorrelationFeedback(w, r, id)
		return
	}
	// How the case was resolved (tracker 337 N-F4 residue) — GET list / POST
	// record; own auth (read vs incident-action write) + audit in the handler.
	if sub == "resolution" {
		s.handleCorrelationResolution(w, r, id)
		return
	}
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET only"))
		return
	}
	if _, ok := s.requirePerm(w, r, "infrastructure", LevelRead); !ok {
		return
	}
	switch sub {
	case "":
		s.serveCorrelationDetail(w, r, id)
	case "timeline":
		s.serveCorrelationTimeline(w, r, id)
	case "rca-path-view":
		s.serveRcaPathView(w, r, id)
	case "rca-report":
		s.serveRcaReport(w, r, id)
	case "rca-revisions":
		// Postmortem Phase 1 immutability: the per-case report revision register.
		s.serveRcaRevisions(w, r, id)
	case "time-metrics":
		s.serveCorrelationTimeMetrics(w, r, id)
	case "similar":
		// N-F4: earlier closed incidents of the same tenant that look alike.
		s.serveCorrelationSimilar(w, r, id)
	case "replay":
		s.proxyCorrelationReplay(w, r, id)
	default:
		writeError(w, http.StatusNotFound, errors.New("unknown subresource"))
	}
}

// isDatetimeToken allowlists a ClickHouse DateTime64 string ("2026-06-14
// 05:11:39.836") before interpolation — these come from our own DB, but
// shape-validate per SR-011 rather than quote-escape.
func isDatetimeToken(s string) bool {
	if len(s) < 10 || len(s) > 32 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9', c == '-', c == ':', c == '.', c == ' ', c == 'T', c == 'Z':
		default:
			return false
		}
	}
	return true
}

// serveCorrelationTimeline renders the RCA Inspector's primary view: the FULL
// window slice of signals for one object (corr_signals_archive — every signal in
// the window, attached or not), each enriched with its evidence role(s) from
// corr_evidence so the UI can answer "what happened first/next, which planes
// agree, which signals contradict, what the engine attached vs ignored, how
// certain the timing is". Read-only; the engine owns all of this.
//
// Bounded scan: corr_signals_archive is ordered by (tenant_id, ts, signal_id),
// so the query is constrained to the object's [window_start, window_end] (the
// order key) AND archived_for/version — never a full-table scan.
func (s *server) serveCorrelationTimeline(w http.ResponseWriter, r *http.Request, id string) {
	version, errVersion := intQuery(r, "version", 0, 0, 1<<30)
	if errVersion != nil {
		writeError(w, http.StatusBadRequest, errVersion)
		return
	}
	meta, sigRows, evRows, edgeRows, status, err := s.loadCorrSlice(r.Context(), claimsOf(r), id, version)
	if err != nil {
		writeError(w, status, err)
		return
	}
	trigger := fmt.Sprintf("%v", meta["trigger_signal"])
	counts := rca.MergeTimelineEvidence(sigRows, evRows, edgeRows, trigger)

	writeJSON(w, http.StatusOK, map[string]any{
		"correlation_id":   id,
		"version":          meta["version"],
		"window_start":     meta["window_start"],
		"window_end":       meta["window_end"],
		"trigger_signal":   trigger,
		"verdict_tier":     meta["verdict_tier"],
		"top_hypothesis":   meta["top_hypothesis"],
		"top_confidence":   meta["top_confidence"],
		"evidence_missing": meta["evidence_missing"],
		"signals":          sigRows,
		"evidence":         evRows,
		"edges":            edgeRows,
		"counts":           counts,
		// Service Path Graph (frozen contract §7): the ORDERED spine for this object,
		// computed SERVER-SIDE. The renderer lays this out; it never derives hop order
		// from entity_id strings or node degree again. nil/spine_available=false is an
		// honest "no measured path for this object" — the UI says so, it does not
		// invent a star.
		"path": s.rcaPathBlock(r.Context(), r, id),
	})
}

// loadCorrSlice loads one correlation object's window slice — meta (version,
// window, verdict, trigger, missing-evidence), the full archived signal slice,
// the evidence rows, and the edges of that version. Shared by the timeline and
// rca-path-view endpoints so the (bounded, RLS-scoped) read SQL lives once.
// Returns an HTTP status + error for the caller to surface.
//
// It takes the CLAIMS rather than an already-derived scope string, because it is
// the one function that owns this read and every caller had the claims anyway.
// Both halves of the operator-visibility restriction are therefore resolved
// here, once: the scope closes the as_tenant door, and the meta query carries
// the Global-view exclusion. A restricted tenant's object answers the SAME 404
// a missing one does, and the four sub-reads below never run, because they key
// off the meta row this query refused to return.
//
// The signal rows leave through the CALLER's community mask (internal/credscrub):
// a structured attr picked out of a line (a ConfD session's user) can name an
// SNMP community. The line's own text never leaves: loadCorrSliceAtScope drops
// attrs.text / attrs.message (internal/signaltext, decision 12). Every principal reader of a
// slice goes through here: the correlation detail and timeline, the RCA report,
// the similar-incidents recall and Iris's case timeline.
func (s *server) loadCorrSlice(ctx context.Context, claims jwtClaims, id string, version int) (map[string]any, []map[string]any, []map[string]any, []map[string]any, int, error) {
	meta, sigRows, evRows, edgeRows, status, err := s.loadCorrSliceAtScope(ctx, s.chTenantScopeFor(claims), s.tenantIDExcludeCondFor(claims, "tenant_id"), id, version)
	if err == nil && s.credScrub != nil {
		tenant, cross := principalTenant(claims)
		maskSignalRows(s.credScrub.For(tenant, cross), sigRows)
	}
	return meta, sigRows, evRows, edgeRows, status, err
}

// maskSignalRows masks a View's values in every string of each signal row, in
// place. attrs is a JSON string: it is masked as JSON first (a value spelled
// with an escape inside it is still found), then as text with the rest.
func maskSignalRows(v credscrub.View, rows []map[string]any) {
	for i, row := range rows {
		if raw, ok := row["attrs"].(string); ok && raw != "" {
			row["attrs"] = string(v.MaskJSON([]byte(raw)))
		}
		if masked, changed := v.MaskValue(row); changed {
			if m, ok := masked.(map[string]any); ok {
				rows[i] = m
			}
		}
	}
}

// loadCorrSliceAtScope is the same read at an EXPLICIT scope, for the two
// callers that have no principal: the ticketing sweeper and the ticket-payload
// builder, which read cross-tenant on purpose and take the object's authority
// from the candidate row rather than from this read. exclude may be "".
func (s *server) loadCorrSliceAtScope(ctx context.Context, scope, exclude, id string, version int) (map[string]any, []map[string]any, []map[string]any, []map[string]any, int, error) {
	metaCond := ""
	if version > 0 {
		metaCond = " AND version = " + intToString(version)
	}
	firstCond := ""
	if exclude != "" {
		metaCond += " AND " + exclude
		firstCond = " AND " + exclude
	}
	// 1) Object meta: version + window bounds + verdict + missing evidence + trigger.
	// first_version_created_at (RCA v2 §3.5): when Correlix created the case —
	// version 1's created_at. Same table, same statement, same tenant scope and
	// the same exclusion as the outer read, so it can only see the row the caller
	// could already read; no rows → min() returns the epoch, which the report
	// treats as absent.
	metaSQL := `
SELECT version, tenant_id, state,
       (SELECT ` + chschema.ISO("min(created_at)") + ` FROM netops.corr_objects
         WHERE correlation_id = '` + id + `' AND version = 1` + firstCond + `) AS first_version_created_at,
       coalesce(toString(merged_into), '') AS merged_into,
       ` + chschema.ISO("window_start") + ` AS window_start,
       ` + chschema.ISO("window_end") + `   AS window_end,
       toString(trigger_signal) AS trigger_signal,
       verdict_tier, top_hypothesis, top_confidence, evidence_missing,
       hypotheses, affected, layer_coverage, app_impact, attribution, counts
  FROM netops.corr_objects
 WHERE correlation_id = '` + id + `'` + metaCond + `
 ORDER BY version DESC
 LIMIT 1
 FORMAT JSON`
	metaRows, err := s.chRowsScope(ctx, scope, metaSQL)
	if err != nil {
		return nil, nil, nil, nil, http.StatusBadGateway, err
	}
	if len(metaRows) == 0 {
		return nil, nil, nil, nil, http.StatusNotFound, errors.New("correlation object not found")
	}
	meta := metaRows[0]
	ver := fmt.Sprintf("%v", meta["version"])
	ws, _ := meta["window_start"].(string)
	we, _ := meta["window_end"].(string)
	if !isDatetimeToken(ws) || !isDatetimeToken(we) {
		return nil, nil, nil, nil, http.StatusBadGateway, errors.New("malformed object window")
	}
	// The window bounds arrive RFC 3339 UTC on the wire (chISO, S3); re-render
	// them as ClickHouse-native zone-less UTC literals for the range filter
	// below — the `ts` there must stay the raw DateTime column (pruning + no
	// dependence on how CH resolves alias-vs-column in WHERE).
	wsT, weT := parseCHTime(ws), parseCHTime(we)
	if wsT.IsZero() || weT.IsZero() {
		return nil, nil, nil, nil, http.StatusBadGateway, errors.New("malformed object window")
	}
	wsQ := wsT.UTC().Format("2006-01-02 15:04:05.000")
	weQ := weT.UTC().Format("2006-01-02 15:04:05.000")

	// 1b) Resolve the archive slice version. The object's `version` increments on
	// every persist, but each window slice is archived under its own
	// `archived_version` — the two are NOT 1:1 (the object can be a version ahead
	// of its latest archived slice, and legacy rows carry version 0). Use the
	// greatest archived_version for this object (≤ the requested object version),
	// i.e. the most recent complete slice — never an empty exact-match.
	avCond := ""
	if version > 0 {
		avCond = " AND archived_version <= " + intToString(version)
	}
	avSQL := `SELECT max(archived_version) AS av FROM netops.corr_signals_archive
 WHERE archived_for = '` + id + `'` + avCond + ` FORMAT JSON`
	avRows, err := s.chRowsScope(ctx, scope, avSQL)
	if err != nil {
		return nil, nil, nil, nil, http.StatusBadGateway, err
	}
	// Numeric, not toString(): a function wrapped around the column defeats
	// granule pruning and forces evaluating every row the archived_for index
	// let through (2026-07-09 read-path incident).
	archiveVer := 0
	if len(avRows) > 0 && avRows[0]["av"] != nil {
		switch v := avRows[0]["av"].(type) {
		case float64:
			archiveVer = int(v)
		case string:
			if n, err := strconv.Atoi(v); err == nil {
				archiveVer = n
			}
		}
	}

	// 2) Full window slice (attached or not), ordered by event time = the cascade.
	sigSQL := `
SELECT toString(a.signal_id)  AS signal_id,
       ` + chschema.ISO("a.ts") + `         AS ts_iso,
       ` + chschema.ISO("ingest_ts") + `  AS ingest_ts_iso,
       source, kind, observer_type, observer_id, collection_path, modality_class,
       source_clock_quality AS clock_quality,
       entity_type, entity_id, entity_tokens, severity,
       value, baseline, deviation, metric_name, attrs,
       JSONExtractFloat(attrs, 'onset_uncertainty_s') AS onset_uncertainty_s,
       JSONExtractString(attrs, 'phase')              AS phase,
       JSONExtractString(attrs, 'clear_ts')           AS clear_ts,
       JSONExtractString(attrs, 'probe_scope')        AS probe_scope,
       JSONExtractString(attrs, 'probe_authority')    AS probe_authority,
       JSONExtractString(attrs, 'classification_source') AS classification_source
  FROM netops.corr_signals_archive AS a
 WHERE archived_for = '` + id + `' AND archived_version = ` + intToString(archiveVer) + `
   AND ts >= '` + wsQ + `' AND ts <= '` + weQ + `'
 ORDER BY a.ts ASC, a.signal_id ASC
 FORMAT JSON`
	sigRows, err := s.chRowsScope(ctx, scope, sigSQL)
	if err != nil {
		return nil, nil, nil, nil, http.StatusBadGateway, err
	}
	// Decision 12: a row stored before the engine stopped copying the log line
	// (attrs.text / attrs.message) loses it here, for every reader of the slice,
	// the cross-tenant sweeper and ticket builder included.
	signaltext.StripRows(sigRows)
	// De-shadowed aliases (see the SELECT): expose them under their wire names.
	// Conditional so stores that already return `ts` directly stay untouched.
	for _, row := range sigRows {
		if v, ok := row["ts_iso"]; ok {
			row["ts"] = v
			delete(row, "ts_iso")
		}
		if v, ok := row["ingest_ts_iso"]; ok {
			row["ingest_ts"] = v
			delete(row, "ingest_ts_iso")
		}
	}

	// 3) Evidence rows for this version (signal → role/subject); joined in Go so
	//    every signal carries an authoritative attached flag + its role(s).
	//    Scoped by the caller (row policy) AND by the object's owning tenant
	//    (defence in depth, RCA v3 E6): the meta read above already proved the
	//    caller may see this object, so its rows are exactly the owner's.
	evSQL := `
SELECT toString(signal_id) AS signal_id, tenant_id, subject_kind, subject_id, role, note
  FROM netops.corr_evidence
 WHERE correlation_id = '` + id + `' AND toString(version) = '` + ver + `'
   AND tenant_id = ` + chStringLiteral(fmt.Sprintf("%v", meta["tenant_id"])) + `
 FORMAT JSON`
	evRows, err := s.chRowsScope(ctx, scope, evSQL)
	if err != nil {
		return nil, nil, nil, nil, http.StatusBadGateway, err
	}

	// 4) Edges of this exact version — the authoritative graph membership. A
	//    signal is "attached" iff its episode (entity_type:entity_id:kind) is a
	//    node on an edge; the engine writes evidence only at the edge level, so
	//    per-signal linkage is DERIVED here at read time (no engine change).
	edgeSQL := `
SELECT from_node, to_node, grounding_kind, grounding_ref,
       round(weight,4) AS weight, direction_conf, direction_basis
  FROM netops.corr_edges
 WHERE correlation_id = '` + id + `' AND toString(version) = '` + ver + `'
 ORDER BY from_node, to_node
 FORMAT JSON`
	edgeRows, err := s.chRowsScope(ctx, scope, edgeSQL)
	if err != nil {
		return nil, nil, nil, nil, http.StatusBadGateway, err
	}
	// normalize the window strings onto meta so callers don't re-cast.
	meta["window_start"] = ws
	meta["window_end"] = we
	return rca.SettleConfirmation(meta, sigRows, edgeRows), sigRows, evRows, edgeRows, http.StatusOK, nil
}

// signalNodeKey reconstructs the engine's graph-node key for a signal exactly as
// build_nodes() does in engine.py: entity_type:entity_id:kind. Faithful because
// the archive stores the same entity_type enum value the engine used.
func (s *server) serveCorrelationDetail(w http.ResponseWriter, r *http.Request, id string) {
	version, errVersion := intQuery(r, "version", 0, 0, 1<<30)
	if errVersion != nil {
		writeError(w, http.StatusBadRequest, errVersion)
		return
	}
	verCond := ""
	if version > 0 {
		verCond = " AND version = " + intToString(version)
	}
	// A restricted tenant's object answers the SAME 404 a missing one does: the
	// exclusion is in the WHERE, not a refusal after the fact.
	objExclude := ""
	if ex := s.corrExcludeCondQualified(r, "o"); ex != "" {
		objExclude = " AND " + ex
	}
	objSQL := `
SELECT toString(o.correlation_id)  AS correlation_id,
       version, state,
       ` + chschema.ISO("window_start") + ` AS window_start,
       ` + chschema.ISO("window_end") + `   AS window_end,
       toString(trigger_signal)  AS trigger_signal,
       top_hypothesis, top_confidence, verdict_tier,
       hypotheses, evidence_missing, affected,
       signal_count, node_count,
       engine_version, topology_version, catalog_version,
       ` + chschema.ISO("created_at") + `   AS created_at
  FROM netops.corr_objects AS o
 WHERE o.correlation_id = '` + id + `'` + verCond + objExclude + `
 ORDER BY version DESC
 LIMIT 1
 FORMAT JSON`
	objRows, err := s.chRows(r, objSQL)
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	if len(objRows) == 0 {
		writeError(w, http.StatusNotFound, errors.New("correlation object not found"))
		return
	}
	ver := fmt.Sprintf("%v", objRows[0]["version"])
	edgeSQL := `
SELECT from_node, to_node, grounding_kind, grounding_ref,
       weight, w_temporal, w_topo, w_reinforce,
       direction_conf, direction_basis
  FROM netops.corr_edges
 WHERE correlation_id = '` + id + `' AND toString(version) = '` + ver + `'
 ORDER BY from_node, to_node
 FORMAT JSON`
	edgeRows, err := s.chRows(r, edgeSQL)
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"object":        objRows[0],
		"edges":         edgeRows,
		"ticket_status": s.ticketStatusForObject(r, id),
	})
}

// proxyCorrelationReplay fronts the correlation service's internal replay
// endpoint with platform authz. Replay re-runs the engine over the archived
// window — bounded but not free, hence the longer timeout.
func (s *server) proxyCorrelationReplay(w http.ResponseWriter, r *http.Request, id string) {
	// SEC: authorize the ID under the CALLER's tenant scope before proxying.
	//
	// The correlation service is unauthenticated and reads at
	// tenant_scope=__all__ (correlation/main.py CH.query), and its replay
	// queries filter on correlation_id with no tenant predicate — so it will
	// happily return another tenant's object for any id it is handed. This
	// handler's requirePerm gate is a PERMISSION check, not an OWNERSHIP one,
	// so without the read below a tenant-A caller holding infrastructure:read
	// received tenant-B data (and the 404-vs-200 difference against the
	// sibling route leaked the existence of any id, contra CLAUDE.md §3a
	// rule 1).
	//
	// chRows applies s.chTenantScope(r), so the row policies filter server-side:
	// zero rows means "not yours OR does not exist" — deliberately the same
	// 404 the sibling detail route returns, so no existence oracle remains.
	// Same prefilter-then-authorize pattern as rca_reports_list.go.
	ownExclude := ""
	if ex := s.corrExcludeCondQualified(r, "o"); ex != "" {
		ownExclude = " AND " + ex
	}
	ownSQL := `
SELECT toString(o.correlation_id) AS correlation_id
  FROM netops.corr_objects AS o
 WHERE o.correlation_id = '` + id + `'` + ownExclude + `
 LIMIT 1
 FORMAT JSON`
	ownRows, err := s.chRows(r, ownSQL)
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	if len(ownRows) == 0 {
		writeError(w, http.StatusNotFound, errors.New("correlation object not found"))
		return
	}

	base := envOr("CORRELATION_URL", "http://correlation:8000")
	url := strings.TrimRight(base, "/") + "/correlations/" + id + "/replay"
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, url, nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	client := backendHTTPClient(60 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 1<<20)) // best-effort: proxy stream; a failed copy means the client is gone
}

// ── RCA operator verdict feedback (Project 2, P7) ────────────────────────────
//
// The instrument behind the "false-positive RCA rate" success metric and the
// design-partner loop: an operator who has read a case tells us whether the
// engine got it right, and when it did not, WHICH claim was wrong.
//
//	POST /api/correlations/{id}/feedback   record a verdict (write perm, audited)
//	GET  /api/correlations/{id}/feedback   this case's verdicts, newest first
//	GET  /api/correlations/feedback/summary?days=  windowed rate for the tenant
//
// The domain (vocabulary, validation, the append-only file/PG store with
// tenant_iso FORCE-RLS, the summary arithmetic, the counter) lives in
// rcafeedback/ — a real package boundary. What stays here is the HTTP shell:
// RBAC, the ClickHouse ownership pre-read, audit, and the response shape. The
// root package is at its decomposition ceiling, so this shell extends the file
// that already owns the /api/correlations surface rather than adding a new one.
//
// Isolation (§3a): a write and a per-case list both resolve the object under
// the caller's ClickHouse row-policy scope FIRST — a correlation id outside the
// caller's tenant answers 404 before the store is touched, so existence is
// never revealed. The row is then stamped with the OBJECT's owning tenant
// (never the request body, never the caller's own tenant for a platform admin
// acting on someone else's case) — the rca_action_items.go precedent.

// newRcaFeedbackStore selects the Postgres register under the Postgres backend
// (migration 0036, RLS), else the tenant-keyed file store so the default build
// works unchanged.
func newRcaResolutionStore() rcaresolution.Store {
	if ps, ok := platformdb.ActivePG(); ok {
		return rcaresolution.NewPGStore(ps.DB())
	}
	return rcaresolution.NewFileStore(envOr("RCA_RESOLUTION_FILE", "/data/rca_resolutions.json"))
}

// handleCorrelationResolution serves /api/correlations/{id}/resolution
// (tracker 337 N-F4 residue): how an operator recorded the case was fixed.
//
//	GET  — the case's recorded resolutions, newest first (infrastructure:read)
//	POST — record one {kind, note?, change_id?} (alerts:write, like a verdict)
//
// §3a: the case is read under the caller's scope first (loadCorrFeedbackObject:
// a foreign or restricted case is the same 404 as a missing one), the row is
// stamped with the case's OWNING tenant and the caller's subject — never a
// request field. The note is operator prose: it is not copied into the audit
// detail and never reaches an AI provider.
func (s *server) handleCorrelationResolution(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET or POST"))
		return
	}
	module, level := "infrastructure", LevelRead
	if r.Method == http.MethodPost {
		module, level = "alerts", LevelWrite
	}
	claims, ok := s.requirePerm(w, r, module, level)
	if !ok {
		return
	}
	if s.rcaResolutions == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("incident resolution store unavailable"))
		return
	}
	if err := httppage.RejectUnknownQuery(r); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	obj, visible, err := s.loadCorrFeedbackObject(r, id)
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	if !visible {
		writeError(w, http.StatusNotFound, errors.New("correlation object not found"))
		return
	}
	if r.Method == http.MethodGet {
		items, listErr := s.rcaResolutions.List(r.Context(), obj.tenant, false, id)
		if listErr != nil {
			writeError(w, http.StatusInternalServerError, listErr)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"correlation_id": id, "resolutions": items, "count": len(items)})
		return
	}
	var in rcaresolution.Request
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	dec.DisallowUnknownFields() // a smuggled tenant_id or created_by is refused, not ignored
	if decErr := dec.Decode(&in); decErr != nil {
		writeError(w, http.StatusBadRequest, errors.New("invalid JSON body: expected {kind, note, change_id}"))
		return
	}
	res, valErr := rcaresolution.FromRequest(in)
	if valErr != nil {
		writeError(w, http.StatusBadRequest, valErr)
		return
	}
	res.TenantID, res.CorrelationID = obj.tenant, id
	res.CreatedBy = claims.Sub
	res.CreatedAt = time.Now().UTC()
	saved, addErr := s.rcaResolutions.Add(r.Context(), obj.tenant, res)
	if errors.Is(addErr, rcaresolution.ErrLimit) {
		writeError(w, http.StatusBadRequest, addErr)
		return
	}
	if addErr != nil {
		writeError(w, http.StatusInternalServerError, addErr)
		return
	}
	s.auditManualEdit(r, claims, obj.tenant, "rca_resolution_create", id, map[string]any{
		"resolution_id": saved.ID,
		"kind":          string(saved.Kind),
		"change_id":     saved.ChangeID,
		"has_note":      saved.Note != "",
	})
	writeJSON(w, http.StatusCreated, saved)
}

// attachRecordedFixes adds each match's newest recorded resolution, read in
// the subject's OWN tenant (recall never compares across tenants). A store
// failure is logged and the answer goes out without fixes — absence is said
// honestly downstream ("no fix was recorded"), never invented.
func (s *server) attachRecordedFixes(ctx context.Context, tenant string, res *incidentfp.Result) {
	if s.rcaResolutions == nil || len(res.Matches) == 0 {
		return
	}
	ids := make([]string, 0, len(res.Matches))
	for _, m := range res.Matches {
		ids = append(ids, m.CorrelationID)
	}
	latest, err := s.rcaResolutions.Latest(ctx, tenant, ids)
	if err != nil {
		logWarn("rcaresolution", "recorded fixes could not be read for similar incidents; answering without them", errf(err))
		return
	}
	for i := range res.Matches {
		rr, ok := latest[res.Matches[i].CorrelationID]
		if !ok {
			continue
		}
		res.Matches[i].Resolution = &incidentfp.PastResolution{Kind: string(rr.Kind), Label: rcaresolution.Label(rr.Kind),
			Note: rr.Note, ChangeID: rr.ChangeID, RecordedAt: rr.CreatedAt}
	}
}

func newRcaFeedbackStore() rcafeedback.Store {
	if ps, ok := platformdb.ActivePG(); ok {
		return rcafeedback.NewPGStore(ps.DB())
	}
	return rcafeedback.NewFileStore(envOr("RCA_FEEDBACK_FILE", "/data/rca_feedback.json"))
}

// corrFeedbackObject is the object context a verdict is written against, read
// once under the caller's tenant scope.
type corrFeedbackObject struct {
	tenant        string
	version       int
	topHypothesis string
	verdictTier   string
}

// loadCorrFeedbackObject resolves one correlation object under the caller's
// ClickHouse row-policy scope. ok=false means "not visible to you" — the caller
// answers 404 for BOTH a missing object and another tenant's object, which is
// the whole point (§3a rule 1: never reveal another tenant's id).
func (s *server) loadCorrFeedbackObject(r *http.Request, id string) (corrFeedbackObject, bool, error) {
	// id is shape-validated by isUUIDToken before it reaches here (SR-011).
	fbExclude := ""
	if ex := s.corrExcludeCond(r); ex != "" {
		fbExclude = " AND " + ex
	}
	rows, err := s.chRowsScope(r.Context(), s.chTenantScope(r), `
SELECT tenant_id, version, top_hypothesis, verdict_tier
  FROM netops.corr_objects
 WHERE correlation_id = '`+id+`'`+fbExclude+`
 ORDER BY version DESC
 LIMIT 1
 FORMAT JSON`, "api:/api/correlations")
	if err != nil {
		return corrFeedbackObject{}, false, err
	}
	if len(rows) == 0 {
		return corrFeedbackObject{}, false, nil
	}
	obj := corrFeedbackObject{
		tenant:        canonicalCorrTenant(asString(rows[0]["tenant_id"])),
		topHypothesis: asString(rows[0]["top_hypothesis"]),
		verdictTier:   asString(rows[0]["verdict_tier"]),
	}
	// ClickHouse renders UInt32 as a JSON string; a malformed value leaves the
	// version at 0, which Validate reads as "unknown" rather than as a ceiling.
	if v, convErr := strconv.Atoi(asString(rows[0]["version"])); convErr == nil && v > 0 {
		obj.version = v
	}
	return obj, true, nil
}

// rcaFeedbackRequest is the accepted write body. It deliberately has NO tenant
// field: a tenant supplied by a client is not rejected, it is IGNORED — the
// owner is stamped from the resolved object (§3a rule 2).
type rcaFeedbackRequest struct {
	Verdict            string `json:"verdict"`
	WrongPart          string `json:"wrong_part"`
	Reason             string `json:"reason"`
	CorrelationVersion *int   `json:"correlation_version"`
}

// handleCorrelationFeedback serves GET/POST /api/correlations/{id}/feedback.
//
// Permissions follow the operator-action split already in force: reading a case
// is the correlations read permission (infrastructure:read, the same gate as
// the case itself); recording a verdict is the incident-action write permission
// (alerts:write, the gate ack/assign use) — judging the engine is an operator
// action on an incident, not a change to infrastructure.
func (s *server) handleCorrelationFeedback(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET or POST"))
		return
	}
	module, level := "infrastructure", LevelRead
	if r.Method == http.MethodPost {
		module, level = "alerts", LevelWrite
	}
	claims, ok := s.requirePerm(w, r, module, level)
	if !ok {
		return
	}
	if s.rcaFeedback == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("rca feedback store unavailable"))
		return
	}
	if err := httppage.RejectUnknownQuery(r); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	obj, visible, err := s.loadCorrFeedbackObject(r, id)
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	if !visible {
		writeError(w, http.StatusNotFound, errors.New("correlation object not found"))
		return
	}

	if r.Method == http.MethodGet {
		items, listErr := s.rcaFeedback.List(r.Context(), obj.tenant, false, id)
		if listErr != nil {
			writeError(w, http.StatusInternalServerError, listErr)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"correlation_id": id,
			"feedback":       items,
			"count":          len(items),
		})
		return
	}

	var in rcaFeedbackRequest
	if decErr := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&in); decErr != nil {
		writeError(w, http.StatusBadRequest, errors.New("invalid JSON body"))
		return
	}
	f := rcafeedback.Feedback{
		Verdict:            in.Verdict,
		WrongPart:          in.WrongPart,
		Reason:             in.Reason,
		CorrelationVersion: in.CorrelationVersion,
	}
	if valErr := rcafeedback.Validate(&f, obj.version); valErr != nil {
		writeError(w, http.StatusBadRequest, valErr)
		return
	}
	// Server-owned fields: owner, case, engine context, author, stamp.
	f.TenantID = obj.tenant
	f.CorrelationID = id
	f.TopHypothesis, f.VerdictTier = obj.topHypothesis, obj.verdictTier
	f.CreatedBy = claims.Sub
	f.CreatedAt = time.Now().UTC()

	saved, addErr := s.rcaFeedback.Add(r.Context(), obj.tenant, false, f)
	if errors.Is(addErr, rcafeedback.ErrLimit) {
		writeError(w, http.StatusBadRequest, addErr)
		return
	}
	if addErr != nil {
		writeError(w, http.StatusInternalServerError, addErr)
		return
	}
	s.rcaFeedbackMetrics.Inc(saved.Verdict)
	// The reason is operator prose — it is NOT copied into the audit detail
	// (§8 log sanitation); the audited fact is who judged what, and how.
	s.auditManualEdit(r, claims, obj.tenant, "rca_feedback_create", id, map[string]any{
		"feedback_id": saved.ID,
		"verdict":     saved.Verdict,
		"wrong_part":  saved.WrongPart,
	})
	writeJSON(w, http.StatusCreated, saved)
}

// handleRcaFeedbackSummary serves GET /api/correlations/feedback/summary?days=N
// — the false-positive rate for the CALLER'S tenant over a window, with the
// per-template breakdown. A platform owner sees the cross-tenant aggregate;
// narrowing with ?as_tenant= (applied by the tenancy middleware, which a
// non-owner's request can never use) scopes it to one tenant.
func (s *server) handleRcaFeedbackSummary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET only"))
		return
	}
	claims, ok := s.requirePerm(w, r, "infrastructure", LevelRead)
	if !ok {
		return
	}
	if s.rcaFeedback == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("rca feedback store unavailable"))
		return
	}
	if err := httppage.RejectUnknownQuery(r, "days"); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	days, err := intQuery(r, "days", 30, 1, 365)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	since := time.Now().UTC().AddDate(0, 0, -days)
	tenant, cross := principalTenant(claims)
	buckets, err := s.rcaFeedback.Buckets(r.Context(), tenant, cross, since)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	sum := rcafeedback.Summarize(buckets)
	writeJSON(w, http.StatusOK, map[string]any{
		"days":                days,
		"since":               since.Format(time.RFC3339),
		"n":                   sum.N,
		"counts":              map[string]int{"correct": sum.Correct, "wrong": sum.Wrong, "partial": sum.Partial},
		"false_positive_rate": sum.FalsePositiveRate,
		"by_template":         sum.ByTemplate,
	})
}

// ── Similar past incidents (tracker 337 N-F4, internal/incidentfp) ─────────
//
// GET /api/correlations/{id}/similar?window=180d — "have we seen this before?"
//
// §3a: the SUBJECT is read under the caller's own scope and restriction
// exclusion (loadCorrSlice), so a foreign or restricted incident is the same
// 404 as a missing one. Only once that access is proven are candidates read —
// always within the subject's OWNING tenant, cross=false, even for the
// platform owner: another tenant's incidents are never compared.

func newIncidentFingerprintStore() incidentfp.Store {
	if ps, ok := platformdb.ActivePG(); ok {
		return incidentfp.NewPGStore(ps.DB())
	}
	return incidentfp.NewMemStore(0)
}

// incidentFingerprintFrom derives an incident's fingerprint from its slice.
func incidentFingerprintFrom(id string, meta map[string]any, sigRows, evRows, edgeRows []map[string]any, now time.Time) (incidentfp.Fingerprint, string, bool) {
	// The same evidence stamping the RCA report builder does, so the symptoms
	// and chain kinds read here are the ones the workspace shows.
	_ = rca.MergeTimelineEvidence(sigRows, evRows, edgeRows, fmt.Sprintf("%v", meta["trigger_signal"])) // result unused: it stamps sigRows in place
	rep := rca.BuildReport(rca.ReportInput{ID: id, Meta: meta, Signals: sigRows, Edges: edgeRows, Now: now})
	affected := asString(meta["affected"])
	group := timeintel.GroupKeysFromAffected(affected)
	owner := asString(meta["owner"])
	domain, _ := timeintel.ClassifyOwnerDomain(owner, group)
	var a struct {
		Devices    []string `json:"devices"`
		Interfaces []string `json:"interfaces"`
		Paths      []string `json:"paths"`
		Sites      []string `json:"sites"`
	}
	_ = json.Unmarshal([]byte(affected), &a) // best-effort: a blob that does not parse contributes no entities
	var chain [][]string
	for _, st := range rep.CausalChain.Steps {
		chain = append(chain, st.Kinds)
	}
	var symptoms []string
	for _, sy := range rep.Evidence.Symptoms {
		symptoms = append(symptoms, sy.Kind)
	}
	state := asString(meta["state"])
	occurred := parseCHTime(meta["window_start"])
	f := incidentfp.FromParts(incidentfp.Parts{
		CorrelationID: id, Signature: asString(meta["top_hypothesis"]), OwnerDomain: string(domain),
		SeamType: asString(meta["seam_type"]), Owner: owner,
		Devices: append(a.Devices, rep.Scope.Devices...), Interfaces: a.Interfaces,
		Sites: append(a.Sites, rep.Scope.Sites...), Services: rep.Scope.Services, Seams: rep.Scope.Seams, Paths: a.Paths,
		ChainStepKinds: chain, ChainContradicted: rep.CausalChain.PrimaryContradicted, SymptomKinds: symptoms,
		VerdictTier: asString(meta["verdict_tier"]), State: state, OccurredAt: occurred,
	}, now)
	return f, canonicalCorrTenant(asString(meta["tenant_id"])), strings.EqualFold(state, "closed")
}

func (s *server) incidentRecallDeps() incidentfp.Deps {
	return incidentfp.Deps{
		Store: s.incidentFP,
		Candidates: func(ctx context.Context, tenant string, since time.Time) ([]incidentfp.Fingerprint, error) {
			if s.incidentTimeMetrics == nil {
				return nil, nil
			}
			rows, err := s.incidentTimeMetrics.ListWindow(ctx, tenant, false, since, timeIntelCalcVersion, timeIntelBackfillCap)
			if err != nil {
				return nil, err
			}
			out := make([]incidentfp.Fingerprint, 0, len(rows))
			for _, r := range rows {
				if !strings.EqualFold(r.State, "closed") || r.Internal || r.TenantID != "" && r.TenantID != tenant {
					continue // open, merged, platform-internal, or (defensively) another tenant's row
				}
				g := r.Group
				out = append(out, incidentfp.FromParts(incidentfp.Parts{
					CorrelationID: r.CorrelationID, Signature: g["signature"], OwnerDomain: r.OwnerDomain, SeamType: r.SeamType,
					Owner: r.Owner, Devices: []string{g["device"]}, Interfaces: []string{g["interface"]}, Paths: []string{g["app_path"]},
					State: r.State, OccurredAt: r.OccurredAt,
				}, r.CalculatedAt))
			}
			return out, nil
		},
		// A candidate is read under ITS tenant (proven reachable by the subject
		// read) with that tenant's exact scope — never "__all__".
		Build: func(ctx context.Context, tenant, id string) (incidentfp.Fingerprint, error) {
			meta, sigRows, evRows, edgeRows, _, err := s.loadCorrSliceAtScope(ctx, tenant, "", id, 0)
			if err != nil {
				return incidentfp.Fingerprint{}, err
			}
			f, owner, closed := incidentFingerprintFrom(id, meta, sigRows, evRows, edgeRows, time.Now())
			if owner != tenant || !closed {
				return incidentfp.Fingerprint{}, errors.New("not a closed incident of this tenant")
			}
			return f, nil
		},
	}
}

// similarIncidentsFor is THE recall for one case — the route and the Iris
// tool both call it, so the two cannot disagree about scope or threshold.
func (s *server) similarIncidentsFor(ctx context.Context, claims jwtClaims, id, window string) (incidentfp.Result, int, error) {
	if _, ok := incidentfp.WindowFor(window); !ok {
		return incidentfp.Result{}, http.StatusBadRequest, errors.New("window must be one of 30d, 90d, 180d, 365d")
	}
	meta, sigRows, evRows, edgeRows, status, err := s.loadCorrSlice(ctx, claims, id, 0)
	if err != nil {
		return incidentfp.Result{}, status, err
	}
	subject, tenant, _ := incidentFingerprintFrom(id, meta, sigRows, evRows, edgeRows, time.Now())
	res, err := s.incidentRecallDeps().Recall(ctx, tenant, subject, window)
	if err != nil {
		logError("incidentfp", "similar-incident recall failed", errf(err))
		return incidentfp.Result{}, http.StatusInternalServerError, errors.New("similar incidents could not be read")
	}
	s.attachRecordedFixes(ctx, tenant, &res)
	return res, http.StatusOK, nil
}

func (s *server) serveCorrelationSimilar(w http.ResponseWriter, r *http.Request, id string) {
	claims, _ := userFrom(r.Context()) // the dispatcher already required infrastructure:read
	res, status, err := s.similarIncidentsFor(r.Context(), claims, id, r.URL.Query().Get("window"))
	if err != nil {
		writeError(w, status, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// aiSimilarIncidents binds find_similar_incidents (N-F4) to the caller.
func (s *server) aiSimilarIncidents(claims jwtClaims) func(context.Context, ai.Principal, string, string) (ai.SimilarIncidents, error) {
	return func(ctx context.Context, _ ai.Principal, id, window string) (ai.SimilarIncidents, error) {
		if !isUUIDToken(id) {
			return ai.SimilarIncidents{}, ai.ErrNotFound
		}
		res, status, err := s.similarIncidentsFor(ctx, claims, id, window)
		switch {
		case status == http.StatusNotFound:
			return ai.SimilarIncidents{}, ai.ErrNotFound
		case err != nil:
			return ai.SimilarIncidents{}, err
		}
		out := ai.SimilarIncidents{Verdict: res.Verdict, Note: res.Note, Caveat: res.Caveat, Examined: res.Examined}
		for _, m := range res.Matches {
			sm := ai.SimilarMatch{CorrelationID: m.CorrelationID, Strength: m.Strength,
				MatchedOn: m.MatchedOn, OccurredAt: m.OccurredAt}
			if fx := m.Resolution; fx != nil {
				// Kind, label, change id and date only — the operator's note
				// never enters a model path.
				sm.Fix = &ai.PastFix{Kind: fx.Kind, Label: fx.Label, ChangeID: fx.ChangeID, RecordedAt: fx.RecordedAt}
			}
			out.Matches = append(out.Matches, sm)
		}
		return out, nil
	}
}

// ---- incident priority: the case reads (tracker 551 step 3) ---------------------

// priorityCaseReads are the reads the priority evaluator makes about open cases.
// The listing names cases across tenants (like the ticketing sweeper); each case is
// then read in its OWN tenant's scope. A platform-owned case (tenant_id "") is only
// visible to the cross scope, so it is read there by id — the slice is keyed by the
// case, and the later-recovery read names the owner's tenant in its own statement.
func (s *server) priorityCaseReads() priorityeval.CaseReads {
	return priorityeval.CaseReads{
		OpenCases: s.priorityOpenCases,
		Slice:     s.priorityCaseSlice,
		Planned: func(ctx context.Context) func(string, string, time.Time) bool {
			return s.timeIntelMaintenanceLookup(ctx)
		},
		Roles:      s.priorityRoles,
		WAN:        s.priorityWAN,
		Sessions:   s.prioritySessions,
		CanonIface: canonIface,
	}
}

// priorityWAN lists the tenant's confirmed WAN interfaces with their oper state,
// read as the tenant's fact principal. An interface listed only because it faces
// a WAN device (ConnectedToWAN) is not itself a WAN link and is left out. Either
// read failing fails the whole list: a partial list could make "no other path"
// look true.
// priorityIncidentReads are the platform reads behind alert-born incident
// priority. The listing names incidents across tenants (cross scope, like the
// case listing); every fact is then read in the incident's own tenant scope.
func (s *server) priorityIncidentReads() priorityeval.IncidentReads {
	return priorityeval.IncidentReads{
		Active:    s.priorityActiveIncidents,
		Answering: s.priorityAnswering,
		Roles:     s.priorityRoles,
	}
}

// priorityActiveIncidents pages through the active incidents the named alert
// rules opened (incident.ClampLimit caps a page at 500), up to limit+1.
func (s *server) priorityActiveIncidents(ctx context.Context, rules []string, limit int) ([]priorityeval.AlertIncident, error) {
	if s.incidents == nil {
		return nil, nil
	}
	const page = 500
	var out []priorityeval.AlertIncident
	for offset := 0; len(out) <= limit; offset += page {
		rows, err := s.incidents.List(ctx, "", true, IncidentQuery{SourceType: "alert", SourceIDs: rules, Active: true, Limit: page, Offset: offset})
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			out = append(out, priorityeval.AlertIncident{Tenant: r.TenantID, ID: r.ID, Rule: r.SourceID,
				Device: r.DeviceID, Title: r.Title, Updated: r.UpdatedAt})
		}
		if len(rows) < page {
			break
		}
	}
	return out, nil
}

// priorityAnsweringQuery: does each device answer a polling collector now
// (netconf is a capability probe, not reachability — as DeviceUnreachable).
const priorityAnsweringQuery = `max by (device) (last_over_time(collector_target_up{collector!="netconf"}[2m]))`

// priorityAnswering reads which of the tenant's devices answer now, in the
// tenant's own metric scope.
func (s *server) priorityAnswering(ctx context.Context, tenant string) (map[string]bool, error) {
	if s.discovery == nil {
		return nil, nil
	}
	samples, err := s.vmInstantScoped(ctx, priorityAnsweringQuery, s.metricsScopeFiltersFor(priorityFactClaims(tenant)))
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, sm := range samples {
		if dev := strings.ToLower(strings.TrimSpace(sm.Labels["device"])); dev != "" {
			out[dev] = sm.Value == 1
		}
	}
	return out, nil
}

// prioritySessionQueries are the session reads, each over the last 15 minutes:
// every BGP session (any VRF; a peer seen in two keeps its best state), and the
// SD-WAN BFD and OMP peer counts by state.
const (
	priorityBGPQuery     = `max by (device, peer) (last_over_time(device_bgp_peer_state[15m]))`
	priorityTunnelsQuery = `max by (device, state) (last_over_time(device_sdwan_bfd_peers[15m]))`
	priorityOMPQuery     = `max by (device, state) (last_over_time(device_omp_peers[15m]))`
)

// prioritySessions reads one tenant's device sessions in that tenant's metric
// scope (§3a: the owner's filter, never the platform's). Any read failing fails
// the whole read: a missing BGP row could make "every session is down" look true.
func (s *server) prioritySessions(ctx context.Context, tenant string) (map[string]priorityeval.Sessions, error) {
	if s.discovery == nil {
		return nil, nil // no inventory: no device scope, so nothing is read
	}
	filters := s.metricsScopeFiltersFor(priorityFactClaims(tenant))
	var res [3][]vmSample
	for i, q := range [3]string{priorityBGPQuery, priorityTunnelsQuery, priorityOMPQuery} {
		samples, err := s.vmInstantScoped(ctx, q, filters)
		if err != nil {
			return nil, err
		}
		res[i] = samples
	}
	out := map[string]priorityeval.Sessions{}
	at := func(dev string) (string, priorityeval.Sessions) {
		k := strings.ToLower(strings.TrimSpace(dev))
		return k, out[k]
	}
	for _, sm := range res[0] {
		dev, peer := sm.Labels["device"], strings.ToLower(strings.TrimSpace(sm.Labels["peer"]))
		if dev == "" || peer == "" {
			continue
		}
		k, cur := at(dev)
		if cur.BGP == nil {
			cur.BGP = map[string]int{}
		}
		cur.BGP[peer] = int(sm.Value)
		out[k] = cur
	}
	for i, sm := range append(append([]vmSample{}, res[1]...), res[2]...) {
		dev, state := sm.Labels["device"], sm.Labels["state"]
		if dev == "" || (state != "up" && state != "not_up") {
			continue
		}
		k, cur := at(dev)
		n := int(sm.Value)
		if i < len(res[1]) {
			cur.HasTunnels = true
			if state == "up" {
				cur.TunnelsUp = n
			} else {
				cur.TunnelsDown = n
			}
		} else {
			cur.HasControllers = true
			if state == "up" {
				cur.ControllersUp = n
			} else {
				cur.ControllersDown = n
			}
		}
		out[k] = cur
	}
	return out, nil
}

func (s *server) priorityWAN(ctx context.Context, tenant string) ([]priorityeval.WANPort, error) {
	if s.discovery == nil || s.wanPolicy == nil {
		return nil, nil // no inventory: nothing is a known WAN link
	}
	claims := priorityFactClaims(tenant)
	proj, err := s.wanProjectAll(ctx, s.deviceVisibilityFor(claims))
	if err != nil {
		return nil, err
	}
	if len(proj.Endpoints) == 0 {
		return nil, nil
	}
	samples, err := s.vmInstantScoped(ctx, `device_if_oper_status`, s.metricsScopeFiltersFor(claims))
	if err != nil {
		return nil, err
	}
	oper := make(map[string]float64, len(samples))
	for _, sm := range samples {
		if dev, ifn := sm.Labels["device"], sm.Labels["ifName"]; dev != "" && ifn != "" {
			oper[wanSeriesKey(dev, ifn)] = sm.Value
		}
	}
	out := make([]priorityeval.WANPort, 0, len(proj.Endpoints))
	for _, e := range proj.Endpoints {
		if e.ConnectedToWAN {
			continue
		}
		p := priorityeval.WANPort{Device: e.Device, DeviceID: e.DeviceID, Interface: canonIface(e.Interface), Site: e.Site}
		for _, dev := range []string{e.DeviceID, e.Device} {
			if v, ok := oper[wanSeriesKey(dev, e.Interface)]; ok && dev != "" {
				p.HasOper, p.OperUp = true, v == 1
				break
			}
		}
		out = append(out, p)
	}
	return out, nil
}

// priorityFactClaims is the principal the priority evaluator reads a tenant's
// facts as: read-only, bound to exactly that tenant ("" is the platform's), never
// cross-tenant and never the platform owner.
func priorityFactClaims(tenant string) jwtClaims {
	return jwtClaims{Sub: "system:case-priority", Role: RoleReadOnly, Tenant: owner.Of(tenant)}
}

// priorityRoles classifies the tenant's own devices for the role questions.
func (s *server) priorityRoles(ctx context.Context, tenant string) (map[string]priorityeval.DeviceRole, error) {
	idx := s.deviceRoleIndex(ctx, priorityFactClaims(tenant))
	out := make(map[string]priorityeval.DeviceRole, len(idx))
	for k, r := range idx {
		out[strings.ToLower(k)] = priorityeval.DeviceRole{Role: r.Role, Confidence: r.Confidence}
	}
	return out, nil
}

// priorityOpenCases lists the open, unmerged cases. There is no time window: an
// outage open for a day is still open. Chaos fixtures and debug-excluded cases are
// left out, as everywhere else a case reaches people.
func (s *server) priorityOpenCases(ctx context.Context, limit int) ([]priorityeval.OpenCase, error) {
	sql := `
SELECT toString(correlation_id) AS case_id,
       tenant_id                AS tenant_id,
       toString(version)        AS case_version,
       ` + chschema.ISO("created_at") + ` AS case_written
  FROM netops.corr_current FINAL
 WHERE state = 'open'
   AND merged_into IS NULL
   AND chaos_fixture = ''
   AND debug_excluded = 0
 ORDER BY tenant_id ASC, correlation_id ASC
 LIMIT ` + intToString(limit+1) + `
 FORMAT JSON`
	rows, err := s.chRowsScope(ctx, "__all__", sql)
	if err != nil {
		return nil, err
	}
	out := make([]priorityeval.OpenCase, 0, len(rows))
	for _, row := range rows {
		id := asString(row["case_id"])
		if !isUUIDToken(id) {
			continue
		}
		out = append(out, priorityeval.OpenCase{
			Tenant:  strings.ToLower(strings.TrimSpace(asString(row["tenant_id"]))),
			ID:      id,
			Version: asString(row["case_version"]) + "@" + asString(row["case_written"]),
		})
	}
	return out, nil
}

// priorityCaseSlice reads one case's signals and the recoveries seen after its
// window, in the case's own tenant. A meta row naming another tenant is refused.
func (s *server) priorityCaseSlice(ctx context.Context, tenant, id string) (priorityeval.CaseSlice, error) {
	scope := tenant
	if tenant == "" {
		scope = "__all__"
	}
	meta, sigRows, evRows, edgeRows, _, err := s.loadCorrSliceAtScope(ctx, scope, "", id, 0)
	if err != nil {
		return priorityeval.CaseSlice{}, err
	}
	if got := strings.ToLower(strings.TrimSpace(asString(meta["tenant_id"]))); got != tenant {
		return priorityeval.CaseSlice{}, fmt.Errorf("case %s belongs to another tenant", id)
	}
	rca.MergeTimelineEvidence(sigRows, evRows, edgeRows, fmt.Sprintf("%v", meta["trigger_signal"]))
	now := time.Now().UTC()
	later, _, err := rca.ReadLaterRecoveries(meta, sigRows, now, now,
		func(q string) ([]map[string]any, error) { return s.chRowsScope(ctx, scope, q) })
	if err != nil {
		return priorityeval.CaseSlice{}, err // recovery unknown (unread or expired): the facts are unknown
	}
	return priorityeval.CaseSlice{Meta: meta, Signals: sigRows, Later: later}, nil
}
