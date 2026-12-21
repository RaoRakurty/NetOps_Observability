# Recovery reconcile is behind or failing

Fires as `TimeIntelRecoveryBacklog`, `TimeIntelRecoveryReconcileFailing` or
`TimeIntelRecoveryTenantMismatch`. All three are warnings, not pages.

## What it means

Fleet MTTR counts a case only when its recovery was reconciled from its own
evidence (governance policy 5). The backfill queues each finished case in
`incident_recovery`. Once the case is final, one day after its window ends
(`rca.RecoverySearchHorizon`) plus one hour for late ingest, the reconcile
phase reads the case's evidence the way the RCA report does, stores the answer
and re-folds the snapshot.

The phase runs at the start of every backfill tick (`TIMEINTEL_BACKFILL_INTERVAL`,
default 15 min). Each run works at most 1000 cases, oldest window first, for up
to 5 minutes, pausing 100 ms between cases. It stops after 5 read failures in a
row.

| Outcome | Meaning |
|---|---|
| `reconciled` | Answered from the evidence. `service_verified` decides whether it counts toward `ttr_service`. |
| `evidence_expired` / `later_horizon_passed` | The case waited until the evidence after its window (30-day `corr_signals` TTL, minus a 1-day margin) may be dropping. It was not read, because an empty answer would be wrong. |
| `evidence_expired` / `object_gone` | The case object no longer reads. |
| `evidence_expired` / `archive_gone` | The case's signal archive was dropped (archive TTL per profile). |
| `merged` | A merged or superseded case. It recovers only in the case it was merged into. |
| `pending` + `attempts` | A read failed. The case is retried after `15 min · 2^(n−1)`, capped at 12 h, ±20 %. A failed read is never an answer. |

## Metrics

- `netops_timeintel_recovery_pending`: cases waiting.
- `netops_timeintel_recovery_oldest_final_pending_seconds`: age of the oldest
  final, still-pending case's window end (0 = none).
- `netops_timeintel_recovery_reconciled_total{outcome}`: `reconciled`,
  `evidence_expired`, `retry`, `superseded` (the case was persisted again
  while being read, so the answer was discarded and the new persist is queued).
- `netops_timeintel_recovery_failures_total`: failed reads or saves.
- `netops_timeintel_recovery_tenant_mismatch_total`: refused cases.

The three alerts on these metrics resolve only on proof
(`src/config/alert-recovery.json`): the backlog back under 7 days, at most 5
failures in 3 h, or no refused case in 1 h, each on a fresh scrape. A
scrape that stops holds the alert open; it never resolves it.

## First response

1. Search the api log for `recovery reconcile`. A `stopped early` line names
   the reason: `deadline` or `consecutive read failures`.
2. **Failures:** check ClickHouse health (`clickhouse-query-budget.md`) and the
   platform Postgres. The queue is durable, so nothing is lost while either is
   down. Cases retry with backoff and drain once the store answers.
3. **Backlog with no failures:** more cases are becoming final than one run
   can work. At 1000 cases every 15 min that is about 96k a day. Look for a
   case storm (`correlation-storm.md`) before you change anything.
4. **Tenant mismatch:** a queued case's evidence names another tenant. Nothing
   was saved. This must never happen (CLAUDE.md §3a): collect the
   `correlation_id` from the log and investigate how the case was stamped. Do
   not silence it.

## Re-deriving the snapshots

A stored answer is folded into the snapshot right after it is saved, and again
by every backfill re-scan. To re-derive every snapshot inside the lookback (for
example after a calculation-version change), a platform admin can run:

```
POST /api/reliability/time-metrics?reset=true
```

That clears the backfill watermark. It does not clear `incident_recovery`:
stored answers stay valid for the persist they were computed for. A new
reconciliation algorithm takes a new `recon_version` (`rr-1` today), which
re-reconciles every case whose evidence is still readable.
