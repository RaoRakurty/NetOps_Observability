// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package chschema

// corr_reconcile.go — the corr_current drift/orphan reconciliation SQL
// (Phase-2 W4.10, extracted from package main's corr_current_reconcile.go):
// the #101 projection-drift detect/repair statements and the orphan-close
// pick/insert/count set (append-only close rows stamped with the reconciler
// marker). Pure SQL construction over the corr schema this package owns; the
// reconcile loop, budgets and metrics stay in main.

import (
	"strconv"
)

// CorrDriftSelect picks (tenant, id, version, created_at) of objects whose
// latest in-window history row is NEWER than the corr_current row — i.e. a
// projection write was lost. Missing rows also match (the LEFT JOIN default
// epoch created_at is older than any real row), so one statement repairs both
// inside the window. Narrow fold, created_at-bounded base scan.
//
// "Latest" is the newest created_at, NOT the highest version: engine restarts
// reset version counters (measured on the lab 2026-10-10: an object whose
// highest version is not its newest row), so a version-ordered pick chose a
// stale pre-restart row, saw it as older than the projection, and never
// repaired the object (tracker 328).
func CorrDriftSelect(lookbackDays int) string {
	d := strconv.Itoa(lookbackDays)
	return `
       SELECT l.tenant_id, l.correlation_id, l.version, l.created_at
         FROM (
              SELECT tenant_id, correlation_id, version, created_at
                FROM netops.corr_objects
               WHERE created_at >= now() - INTERVAL ` + d + ` DAY
               ORDER BY tenant_id, correlation_id, created_at DESC
               LIMIT 1 BY tenant_id, correlation_id
         ) AS l
         LEFT JOIN (
              SELECT tenant_id, correlation_id, created_at
                FROM netops.corr_current FINAL
         ) AS c ON c.tenant_id = l.tenant_id AND c.correlation_id = l.correlation_id
        WHERE c.created_at < l.created_at`
}

// ── Bounded repair batches (tracker 328) ─────────────────────────────────────
//
// Every repair statement is capped at `limit` picked objects, oldest first.
// The repair runs under the api's exec budget (chDDLBudget, 10 s) and reads the
// wide hypotheses blob for every picked row: measured on the lab 2026-11-12,
// the restamped repair's SELECT side costs ~1.2 s / 74 MiB per 17k rows, so the
// 2026-09-19 backlog (56k rows) as ONE statement sits near the budget on a busy
// 4-core host and, failing, would fail again every pass. A bounded batch always
// fits; the reconciler loops batches (each re-pick excludes rows the previous
// one repaired: they leave the drift set), so a large backlog drains in a few
// passes instead of never.
//
// The count statements stay UNBOUNDED: the gauge reports the whole backlog, not
// one batch of it.

// CorrRepairBatchFloor is the smallest batch a repair statement accepts; a
// non-positive limit is raised to it (bounded is the only shape — a typo can
// slow the repair down, never make it unbounded).
const CorrRepairBatchFloor = 1

// corrRepairBatch appends the oldest-first LIMIT to a pick. `created` and the
// tie-breakers are the pick's own output columns (qualified for the drift
// pick's join). Deterministic order: a capped pass always repairs the oldest
// drift first, and a batch re-run picks the same rows.
func corrRepairBatch(created, tenant, id string, limit int) string {
	if limit < CorrRepairBatchFloor {
		limit = CorrRepairBatchFloor
	}
	return `
        ORDER BY ` + created + `, ` + tenant + `, ` + id + `
        LIMIT ` + strconv.Itoa(limit)
}

// CorrDriftRepairSQL re-projects up to `limit` drifted/missing in-window
// objects, oldest first.
func CorrDriftRepairSQL(lookbackDays, limit int) string {
	return CorrCurrentNarrowInsertPrefix + CorrDriftSelect(lookbackDays) +
		corrRepairBatch("l.created_at", "l.tenant_id", "l.correlation_id", limit) + `)`
}

// CorrDriftCountSQL measures drift without repairing (observability +
// dry-run; also what the runbook uses to verify projection health).
func CorrDriftCountSQL(lookbackDays int) string {
	return `SELECT count() AS drifted FROM (` + CorrDriftSelect(lookbackDays) + `) FORMAT JSON`
}

// ── State drift: open in the projection, terminal in history (tracker 328) ───
//
// The created_at drift scan above cannot see two shapes, and on the lab
// (2026-09-19) 56,397 of 56,402 'open' projection rows were one of them:
//
//  1. the terminal version is OLDER than the drift lookback — the scan only
//     reads corr_objects inside the window, so drift that outlives it is
//     permanent;
//  2. the stale projection row is NEWER than the terminal version — a heartbeat
//     touch writes corr_current only, with a fresh created_at, so
//     c.created_at < l.created_at is false and the row is never "drifted".
//
// The orphan sweep skips both on purpose (it only closes objects whose history
// is still open). So decide by STATE, keyed to the projection's open set —
// small in a healthy system, and the same pre-keyed fold shape as the orphan
// pick — with no age bound on history. The repair restamps created_at to
// now64(3) so it wins the fold over a newer stale row.

// CorrStateDriftSelect picks the exact latest history row of every object the
// projection calls open but whose newest history row is terminal.
func CorrStateDriftSelect() string {
	return `
       SELECT tenant_id, correlation_id, version, created_at
         FROM (
              SELECT tenant_id, correlation_id, version, state, created_at
                FROM netops.corr_objects
               WHERE (tenant_id, correlation_id) IN (
                     SELECT tenant_id, correlation_id
                       FROM netops.corr_current FINAL
                      WHERE state = 'open')
               ORDER BY tenant_id, correlation_id, created_at DESC
               LIMIT 1 BY tenant_id, correlation_id
         )
        WHERE state != 'open'`
}

// CorrStateDriftRepairSQL re-projects up to `limit` state-drifted objects,
// restamped, oldest terminal version first.
func CorrStateDriftRepairSQL(limit int) string {
	return CorrCurrentRestampedInsertPrefix + CorrStateDriftSelect() +
		corrRepairBatch("created_at", "tenant_id", "correlation_id", limit) + `)`
}

// CorrStateDriftCountSQL measures state drift without repairing.
func CorrStateDriftCountSQL() string {
	return `SELECT count() AS state_drifted FROM (` + CorrStateDriftSelect() + `) FORMAT JSON`
}

// ── Orphaned-open sweep ───────────────────────────────────────────────────────
//
// The engine closes an object when its window quiesces — but only for objects
// it TRACKS. An engine restart drops the in-memory windows, so any object that
// was open at restart time never receives a closing version: it sits "open"
// on the Command Center forever (live incident 2026-07-15: open+confirmed rows
// from June still in the action queue). A live open object is re-persisted at
// least every CORR_VERSION_HEARTBEAT_S (900s), so an open projection row with
// no persist for many hours is definitively abandoned. The sweep writes an
// AUDITABLE closing version into history (engine_version marks the janitor),
// then the drift repair re-projects it — Command Center state stays backed by
// corr_objects history, never a projection-only edit.

// CorrOrphanCloseMarker identifies janitor-authored closing versions in history.
const CorrOrphanCloseMarker = "reconciler/orphan-close"

// corrOrphanCloseInsertHead copies every history column of the picked latest
// versions into a closing version (state='closed', version+1, fresh
// created_at). Wide columns are carried VERBATIM — no fold in this literal
// (#100 rule 2: the fold lives in CorrOrphanClosePickSQL, narrow keys only).
// "Every" is enforced: TestOrphanCloseCarriesEveryHistoryColumn derives the
// column set from the corr_objects CREATE, which is how `attribution` (path
// causality P2) was found missing here when significance PR 4 added its seven
// columns — the janitor's closing version used to reset it to '{}'.
const corrOrphanCloseInsertHead = `INSERT INTO netops.corr_objects
    (tenant_id, correlation_id, version, state, window_start, window_end, trigger_signal,
     top_hypothesis, top_confidence, verdict_tier, hypotheses, evidence_missing, affected,
     signal_count, node_count, engine_version, topology_version, catalog_version,
     layer_coverage, app_impact, attribution, merged_into,
     significance_current, significance_peak, problem_basis, reclass_reason,
     problem_since, first_fault_at, first_impact_at, fault_claim, counts, created_at)
SELECT tenant_id, correlation_id, version + 1, 'closed', window_start, window_end, trigger_signal,
       top_hypothesis, top_confidence, verdict_tier, hypotheses, evidence_missing, affected,
       signal_count, node_count, '` + CorrOrphanCloseMarker + `', topology_version, catalog_version,
       layer_coverage, app_impact, attribution, merged_into,
       significance_current, significance_peak, problem_basis, reclass_reason,
       problem_since, first_fault_at, first_impact_at, fault_claim, counts, now64(3)
  FROM netops.corr_objects
 WHERE (tenant_id, correlation_id, version, created_at) IN (`

// CorrOrphanClosePickSQL picks the exact latest history row of every orphaned
// open object: projection rows still 'open' whose last persist is older than
// the threshold. Narrow fold, keyed to the (small) orphan set — never a
// whole-history scan; created_at ordering because engine restarts reset
// version counters. The outer state filter skips objects whose history is
// already terminal (a lost projection write — the drift repair owns those).
func CorrOrphanClosePickSQL(hours int) string {
	h := strconv.Itoa(hours)
	return `
       SELECT tenant_id, correlation_id, version, created_at
         FROM (
              SELECT tenant_id, correlation_id, version, state, created_at
                FROM netops.corr_objects
               WHERE (tenant_id, correlation_id) IN (
                     SELECT tenant_id, correlation_id
                       FROM netops.corr_current FINAL
                      WHERE state = 'open'
                        AND created_at < now() - INTERVAL ` + h + ` HOUR)
               ORDER BY tenant_id, correlation_id, created_at DESC
               LIMIT 1 BY tenant_id, correlation_id
         )
        WHERE state = 'open'`
}

// CorrOrphanCloseSQL writes closing versions for up to `limit` orphaned open
// objects, oldest last version first. Bounded like the repairs: it copies
// every wide history column verbatim.
func CorrOrphanCloseSQL(hours, limit int) string {
	return corrOrphanCloseInsertHead + CorrOrphanClosePickSQL(hours) +
		corrRepairBatch("created_at", "tenant_id", "correlation_id", limit) + `)`
}

// CorrOrphanCountSQL measures the orphan backlog without writing (logging +
// dry-run; the runbook's verify step).
func CorrOrphanCountSQL(hours int) string {
	return `SELECT count() AS orphaned FROM (` + CorrOrphanClosePickSQL(hours) + `) FORMAT JSON`
}

// corrCurrentReconcileLoop runs the drift detect/repair on a timer.
// CORR_CURRENT_RECONCILE_INTERVAL (default 1h, 0 = disabled) /
// CORR_CURRENT_RECONCILE_LOOKBACK_DAYS (default 7, floor 1) /
// CORR_ORPHAN_OPEN_CLOSE_HOURS (default 24, 0 = orphan sweep disabled) /
// CORR_CURRENT_RECONCILE_BATCH (rows per repair statement, default 5000) /
// CORR_CURRENT_RECONCILE_MAX_BATCHES (statements per step per pass, default 20).
