# MTTR provenance classes

**Owner policy:** governance policy 5, 2026-12-20.
**Status:** the classes and the one mapping are built (P5-1:
`src/backend/timeintel/provenance.go`, mirror
`src/frontend/src/lib/provenance.ts`). The per-incident time view stamps and
reports them (P5-2, calculation version `ti-2`). P5-3 to P5-5 store
recoveries, carry them into rollups and show coverage.

## The seven classes

Each lifecycle time gets one class, which says how much it can be trusted as a
measurement.

| Class | Meaning | Feeds |
|---|---|---|
| `telemetry_verified` | Correlix measured it. Onset and recovery count only from qualifying evidence of the right scope. | Telemetry MTTR |
| `externally_measured` | Another system measured it and says how (a monitor, a paging system's acknowledgement time). | External MTTR |
| `operator_confirmed` | A named operator recorded it, or ServiceNow's `u_correlix_recovered_at`. | Operator MTTR |
| `administrative` | A process step: ticket resolved, case closed, post-mortem done. | Nothing |
| `inferred` | Derived from indirect evidence: the last anomaly, the end of a quiet window. | Nothing |
| `estimated` | Generated or approximated. | Nothing |
| `unknown` | Nobody can say how it was obtained. | Nothing |

The three MTTR families never mix. An MTTR built from operator times is
reported as the operator MTTR, never as the telemetry MTTR.

## The mapping

`ClassOf(event, source, ref)` is the only place a time gets its class. It errs
low: when the evidence for a higher class is missing, the time gets the lower
one.

- **Never a restoration.** A ticket resolution or case closure is
  `administrative`; a last anomaly or quiet-window end is `inferred`. This holds
  whoever entered the time, operators included. The `resolved`, `closed` and
  `postmortem_completed` events are always `administrative`.
- **Correlix's own processing times** are `telemetry_verified`: first signal,
  detection, correlation, RCA candidate, root domain, owner, evidence ready.
- **Onset** is `telemetry_verified` only when it is the first qualifying
  anomaly; **recovery** only when `rca.ReconcileRecovery` found qualifying
  evidence. Otherwise both are `inferred`.
- **Operator entry** is `operator_confirmed` only with a named actor; without
  one it is `unknown`.
- **ITSM**:
  - ServiceNow's restoration field on a recovery → `operator_confirmed`;
  - a monitor's measurement, or a ticket's creation or acknowledgement time →
    `externally_measured`;
  - anything else → `administrative`.
- **Imported** times keep their original class only when both that class and a
  reference to their origin come with them. Otherwise they are `unknown`.
- **Synthetic** times are `estimated`.

## Per-incident stamps (P5-2)

`GET /api/correlations/{id}/time-metrics` reads the case as the RCA report
does: the same slice, the same evidence stamps, the same later-recovery read.
It then calls `rca.CaseRecoveryOf`, the computation `BuildReport` itself uses
(`internal/rca/rca_case_recovery.go`).

`DeriveLifecycle` maps the result (`CorrTimeFacts.Recovery`):

| Event | From | Kind | Class |
|---|---|---|---|
| `first_observed` | first qualifying anomaly | `onset_qualified` | `telemetry_verified` |
| `service_restored` | incident recovery, only when `ServiceVerified` | `recovery_reconciled` | `telemetry_verified` |
| `component_recovered` | component recovery, only when the component state is `explicitly_confirmed` | `recovery_reconciled` | `telemetry_verified` |
| `last_observed` | window end of a closed case with no `service_restored` | `quiet_window_end` | `inferred` |
| `recovered` (ITSM) | ServiceNow's restoration field | `restoration_field` | `operator_confirmed` |

- Merged and superseded cases get none of them.
- A recovery before the onset, or one with no onset, is not stamped.
- `ttr_service` = `first_observed` → `service_restored`; `ttr_component` =
  `first_observed` → `component_recovered`.
- Each metric carries `start_class` and `end_class`.
- `RollupDurations(metrics, state)` counts a closed case as excluded when it
  has neither a measured `ttr_recovery` nor a `ttr_service`.
- ti-1 rows stay readable. Their inferred `ttr_recovery` was already excluded,
  so no re-backfill is needed.

## Stored recoveries (P5-3)

The fleet rollups read the persisted snapshots, and the backfill cannot read
every case's evidence on each pass. So each finished case's reconciled
recovery is stored once (`incident_recovery`, migration 0092, FORCE RLS;
`timeintel/recovery_store.go`, mem + PG). Plan:
`lab-state/plan-2026-12-20-p5-3.md`.

- **PR 1, store and fold (built).**
  - Per page, the fold reads the stored rows by (tenant, case).
  - It uses a row only if it was computed for this exact persist
    (`case_written` = the corr object's `created_at`). That row's
    `RecoveryFacts` feed `DeriveLifecycle`, so `ttr_service` lands in the
    snapshot through the one derivation path.
  - Every other case is queued as `pending`. A merged or superseded case is
    stored as `merged` straight away.
  - A newer persist resets the row to pending. A save for an older persist is
    refused.
  - If the store cannot answer, the page fails and the cursor stays where it
    was. A snapshot is never rewritten without the recovery it had.
  - The snapshot gains `window_end` and `recovery_reason` (written from PR 3).
- **PR 2, the reconcile phase (built).** `reconcileIncidentRecoveries`
  (`timeintel_backfill.go`) runs at the start of each backfill tick under the
  pass lock. The pure policy is `timeintel/reconcile.go`.
  - A case is final at window end + `rca.RecoverySearchHorizon` + 1 h.
  - It is checked against the later-evidence horizon *before* any read:
    window end + `chschema.CorrSignalsTTLDays` − 1 d, with the TTL pinned to
    init.sql by a test.
  - Each case is read at its own tenant's scope, pinned to the queued version.
  - 404 → `object_gone`; an empty slice → `archive_gone`.
  - Any read failure → pending, with backoff 15 min·2^(n−1), capped at 12 h,
    ±20 %.
  - A tenant mismatch → refused and counted.
  - Then `rca.CaseRecoveryOf`. The save is conditional, so an answer for an
    older persist is discarded. The answered cases are then re-folded.
  - Bounded: 1000 cases, 5 min, 100 ms pacing, a stop after 5 consecutive
    failures.
  - Metrics `netops_timeintel_recovery_*`, three warnings
    (`TimeIntelRecovery*`, promtool-tested) and the runbook
    `docs/runbooks/recovery-reconcile.md`.
- **PR 3, coverage (built).** `timeintel/coverage.go` defines
  `ClassifyRecovery`, which gives every case exactly one `RecoveryReason`
  (`measured` or one of 12 exclusions; the first rule that applies wins). The
  fold stores it in the snapshot's `recovery_reason`. `ReasonForSnapshot`
  fails closed: a legacy row, or one claiming `measured` without a verified
  `ttr_service`, reads as measured only if the metric proves it.
  - `RecoveryCoverage{eligible, measured, component_measured, excluded}`
    sits on `ReliabilityRollup`, on each `DomainStat` (with
    `service_recovery_p90_ms`) and on each trend bucket. measured + Σ excluded
    == eligible holds, and a 200-trial property test checks it.
  - The cold-start live scan reads no stored recovery, so a closed case there
    is `not_final` or `not_reconciled`, never measured.
  - Scorecard: the "Median service restoration time" card and a "Service
    restoration p90" column; explain topic `rsc.service-restoration`.

`recon_version` (`rr-1`) works like `calculation_version`: a new reconciliation
algorithm re-reconciles whatever evidence is still readable.

## The three MTTRs (P5-4)

`RollupDurations` (`timeintel/rollup.go`) keeps a recovery duration only when
its end's class is a measurement of the right family (`mttrFamilyOK`):
- `ttr_service` and `ttr_component` need `telemetry_verified`;
- `ttr_recovery` needs `operator_confirmed` or `externally_measured`;
- a missing class fails closed. This is safe because rollups read only ti-2
  rows, and ti-2 always stamps one.

`RecoveryFamilyOf` gives each incident's `ttr_recovery` family, and flags one
dropped for unverifiable provenance. `Rollup` then reports:
- `recovery_by_family` with three separate stats;
- `metrics.ttr_recovery` = the operator family only;
- `recovery_unverified_excluded`.

The scorecard trend applies the same rule (`timeMetricsSeries.countsAsMeasured`)
and draws service restoration as its own line.

## Expired later evidence (TRACKER 555)

The read of recoveries after a case's window searches `netops.corr_signals`,
which is kept `chschema.CorrSignalsTTLDays` (30) days. Past that edge an empty
answer means the evidence is gone, not that nothing recovered.
`rca.ReadLaterRecoveries` is now the only way to make that read:
- It declines without querying from `window_end + TTL − LaterEvidenceMargin`
  (1 d), judged at the read clock. Its answer is `LaterRead{Expired}` and the
  error `ErrLaterEvidenceExpired`.
- The reconcile phase gives up at the same edge, because
  `timeIntelReconcilePolicy` takes `rca.LaterEvidenceMargin`.

What each reader does past the edge:

| Reader | Past the edge |
|---|---|
| RCA report | Recovery basis says the later evidence is no longer kept. What the case's own slice proves still stands. |
| Time view | Shows the answer reconciled while the evidence was kept (`from_stored_reconcile`, `reconciled_at`), read in the caller's scope for the version shown. With no such answer it reports `later_evidence_expired`. |
| Resolution gate, priority facts | Hold or fail (the error): they never act on it. |

## Tests

- `timeintel/provenance_test.go`: positive, negative, contradictory and
  missing-evidence cases; 17 mutants, all killed.
- `src/frontend/src/lib/provenance.test.ts` and the Go test both check against
  `timeintel/testdata/provenance-classes.json`, so the two lists cannot drift
  apart.

## Limits

- The classes are computed on read, not stored; `timestamp_source` stays as it
  is.
- The fleet rollups carry `ttr_service` only for cases with a stored
  reconciled recovery: about a day after the window, once the case is final.
- Past the later-evidence edge the RCA report says the evidence expired. It does
  not yet show the stored reconciled answer the time view shows (TRACKER 555).
- A ticket still open past the edge is held by the resolution gate until an
  operator resolves it (audited).
