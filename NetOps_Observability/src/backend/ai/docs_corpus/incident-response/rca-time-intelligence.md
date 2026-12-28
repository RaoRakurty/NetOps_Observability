---
title: Incident timing and recovery
sidebar_label: Incident timing and recovery
description: How Correlix derives each lifecycle stamp on an incident, which ones are observed rather than inferred, and why a phase reads incomplete instead of zero.
page_type: concept
sidebar_position: 5
---

# Incident timing and recovery

Incident timing decomposes one incident's clock into phases and attributes every
timestamp to its source, so the console never reads an approximation as ground
truth. It is what the Time Impact card renders, and what the reliability rollups
aggregate.

## How it works

### The lifecycle stamps

Correlix derives the lifecycle from facts it already records. The engine supplies
the analysis side, and a linked ticket supplies the human side.

| Event | Derived from | Source |
|---|---|---|
| `first_signal` | The correlation window start, which is the earliest observation onset. | observed |
| `detected` | The earliest observation ingest time. | observed |
| `correlation_completed` | The instant the case was persisted. | observed |
| `root_domain_identified` | The persist instant, once the verdict is `suspected` or `confirmed`. | observed |
| `owner_identified` | The same instant. The owner is intrinsic to the grounded hypothesis and has no timestamp of its own. | inferred |
| `evidence_ready` | The persist instant, once nothing is missing from the evidence policy. | observed |
| `ticket_created`, `acknowledged`, `mitigation_started`, `mitigated`, `resolved`, `closed` | The linked ticket's own timestamps. | itsm |

`impact_started` is left absent on purpose. The true onset of customer impact is
unobservable, so the calculator stands in `first_signal` for it and flags the
metric as inferred rather than pretending it measured the onset.

`detected` never precedes the onset. Where clock skew would put it earlier, it is
clamped to the onset.

### Recovery

A case's recovery has three separate families of times, and they never mix
(governance policy 5, 2026-12-20).

**The telemetry family is what Correlix measured.** It comes from the same
reconciled recovery the RCA report shows, computed once for both
(`rca.CaseRecoveryOf`). The report and the time view therefore cannot disagree.

| Stamp | When Correlix sets it |
|---|---|
| `first_observed` | The first qualifying anomaly: the telemetry onset. |
| `service_restored` | The incident recovered, and an end-to-end check that failed was seen to recover. |
| `component_recovered` | The failed components were seen to recover. This bounds the component outage, never the service's. |
| `last_observed` | A closed case with no service restoration: the last time a symptom was seen. Source `inferred`, confidence capped at 0.7. |

`last_observed` is a fact about observation, not a recovery. No metric ends on
it, and the Time Impact card reads **No longer observed after …; recovery not
measured**. A merged case carries no recovery: it recovers only in the case it
was merged into. An open case carries nothing yet. A recovery time earlier than
the onset is a damaged row, and no stamp is written for it.

**The operator family is the `recovered` time.** An operator enters it, or
ServiceNow's restoration field supplies it. Correlix never sets it.

**Closing a case or resolving a ticket is never a recovery**, whoever records it.

When the case's evidence cannot be read, the time view writes no telemetry
stamp and says so in its `recovery` block (`reconciled: false`). If only the
read of later recoveries failed, `later_recoveries_unread` is set.

### The phase metrics

Ten metrics are computed from the stamps: time to detect, to correlate, to
isolate, to evidence, to acknowledge, to mitigate, to recover (the operator's
`recovered`), to resolve, and the telemetry pair:

- **`ttr_service`** runs from `first_observed` to `service_restored`. It is the
  telemetry MTTR.
- **`ttr_component`** runs from `first_observed` to `component_recovered`.

Each metric gives the provenance class of both ends (`start_class`,
`end_class`; see [MTTR provenance](#mttr-provenance)).

A metric with a missing start or end is reported **incomplete**, naming the event
that is missing. It is never reported as a duration of zero. Where clock skew
produces a negative interval, the duration clamps to zero and the metric stays
complete, with the uncertainty carried by its source and confidence rather than
by a nonsensical number.

Each metric also carries the minimum confidence of its two constituent stamps,
and is flagged inferred when either end was inferred. It also records the source
of each end separately.

### What the scorecard counts

A phase time enters the scorecard only when its **end** was measured. A start
taken from the first signal is still counted, because it is an observed time,
labelled "from first signal".

An end that was only inferred is never counted. The case window closing is the
main example: it is when the faults stopped being seen, and the real recovery
came some unknown time later, or the telemetry simply stopped. Counting it would
make the median recovery time the time a case stayed open.

So the **Median operator-reported recovery time** card counts only recoveries an
operator confirmed: entered with their name on the case, or recorded in the
ITSM restoration field. A recovery time with no named operator or verifiable
source is left out and counted. When a window has none, the card reads **Not
measured** and says how many cases only went quiet (closed cases with neither a
measured recovery nor a service restoration), or how many recovery times had no
verifiable source.

The fleet rollups carry `ttr_service` for a case once its recovery has been
**reconciled and stored**. A closed case is queued as soon as the backfill sees
it. One day after its window ends (the recovery search horizon, plus an hour
for late ingest), Correlix reads the case's own evidence once, as the RCA report
does, stores the answer and refreshes the snapshot. Until then the case is
pending and adds no service time. A case whose evidence expired before it could
be read (the evidence after a window is kept 30 days) is stored as
`evidence_expired` and never measured. Operators: see
`docs/runbooks/recovery-reconcile.md` in the repository.

Once a case is older than that, its later evidence is no longer read at all.
The RCA report then says the recoveries after the window are no longer kept,
rather than "no recovery". The case's time view shows the recovery that was
reconciled and stored while the evidence was kept, with the date it was
reconciled, or says the evidence expired if none was stored.

**Median service restoration time** is the scorecard card for this figure. The
line under it says on how many incidents it was measured and gives the two
largest reasons the others were not, for example *4 of 37 incidents measured ·
20 still open · 9 awaiting reconcile*. Every incident has exactly one reason:

| Reason | Meaning |
|---|---|
| still open | The case is open. |
| merged into another incident | It recovers in the case it joined. |
| too recent to reconcile | Its window ended less than a day ago. |
| awaiting reconcile | Final, and queued to be read. |
| evidence expired | Its evidence expired before it could be read. |
| no measurable onset | No qualifying anomaly to measure from. |
| recovery before onset | A damaged row; never measured. |
| recovery failed validation | A recovery was seen, then failed validation. |
| service not checked end to end | Recovered, but no end-to-end check saw the service come back. |
| only components seen recovering | Links or devices came back; the service was not checked. |
| partly recovered | Some scopes recovered, not all. |
| only went quiet | The symptoms stopped being seen; nothing recovered. |

The owner-domain table shows **Service restoration p90** beside the operator
**Recovery p90**, and the two are never mixed. The API carries the same counts
as `recovery_coverage` on the rollup, on each owner domain and on each trend
bucket.
On a case's Time Impact card the same stamp reads **No longer
observed after …; service recovery not measured**, never "Service recovery completed".
The trend chart and the per-owner-domain recovery p90 follow the same rule.

### MTTR provenance

Every lifecycle time carries a provenance class (`provenance_class`):
`telemetry_verified`, `externally_measured`, `operator_confirmed`,
`administrative`, `inferred`, `estimated` or `unknown`. Only the first three
feed an MTTR, each its own. A time without the evidence for a higher class gets
the lower one.

The rollup reports the three MTTRs apart, as `recovery_by_family`:

| Family | Figure | Comes from |
|---|---|---|
| `telemetry` | Median service restoration time | `ttr_service`, measured by Correlix |
| `operator` | Median operator-reported recovery time | `ttr_recovery` ending in an `operator_confirmed` time |
| `external` | (API only) | `ttr_recovery` ending in an `externally_measured` time |

`metrics.ttr_recovery` is the operator family alone. The trend chart draws
service restoration and operator-reported recovery as separate lines, and a
recovery time without a verifiable source is a stated gap ("waiting on a
recovery time from a verifiable source"), never a point.

### The current bottleneck

The bottleneck is the earliest incomplete phase, and it is phase-consistent.
Provider repair is reported only once the seam is isolated, the evidence is
ready, the ticket exists and it has been acknowledged.

A missing ITSM workflow is a measurement gap, not a bottleneck. When no workflow
is connected, the downstream phases read **Not measured**, never "workflow
required", because Correlix finished the RCA and the gap is not a NOC failure.

## Read the trend

**Analytics → Recovery Scorecard** carries **Detection and repair trend**, which
plots MTTD and MTTR over time. It charts the persisted phase-metric snapshots
rather than a live scan, so a chart point and the stat card above it are the same
number computed the same way.

- The statistic is the median, taken by nearest rank, which is the method the
  rollups use for their own p50. A point on this chart therefore agrees with the
  p50 cards beside it.
- Buckets align to the window and bucket size the page already carries. There is
  no second time picker.
- Only a phase marked complete becomes a measurement. A bucket where nothing
  completed is drawn as a gap, never as a zero, and the legend names the event
  the incomplete incidents are waiting for.
- Below the chart the panel states how many incidents in the window have an
  incomplete lifecycle, and what they are waiting on.
- One snapshot counts per incident. Where a calculation-version bump produced a
  second snapshot for the same case, the freshest one wins and the incident is
  counted once.
- Platform self-monitoring is excluded unless you include it, which matches the
  rest of the page.

## Honest limits

- **Detection latency is a per-incident figure only.** The reliability rollups
  exclude it, because the batch path does not run the per-case earliest-ingest
  query and detection would fall back to the onset, producing a misleading zero.
  It is shown on the Time Impact card, where that query does run. Every other
  metric rolls up.
- **A failed earliest-ingest read is loud.** The store failing to answer is a
  different fact from a case with no archived observations, and the failure is
  logged rather than silently blended into the second case.
- **Planned work is separated, not hidden.** An incident whose onset fell inside
  a covering [maintenance window](/monitoring/maintenance-windows) is stamped as
  maintenance and excluded from the mean-time and chronic-offender rollups, so
  planned work does not pollute the figures.
- **A merged case contributes nothing.** Merged children are excluded from the
  rollups, so one event is counted once.
- **A stamp is never invented to fill a gap.** Where nothing was recorded, the
  phase stays incomplete and says which event it is waiting for.
- **Fleet service times lag a day.** A case's service restoration reaches the
  rollups once it is final and reconciled, about a day after its window ends.
  Its own Time Impact card shows it straight away.
- **The trend reads the most recent snapshots.** The read is bounded, and where a
  tenant's incident volume exceeds that bound the panel says the chart covers the
  most recent snapshots rather than narrowing the window without saying so.

## Related

- [Read an incident](/incidents/reading-an-incident#step-4--read-the-time-impact-card)
- [Open tickets automatically from RCA](/incident-response/rca-ticketing)
- [Schedule a maintenance window](/monitoring/maintenance-windows)
- [Honest states](/reference/honest-states)
