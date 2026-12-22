---
topic: kpi.confirmed-rca
question: What makes a fault confirmed?
keywords: confirmed fault, confirmed rca, confirmed verdict, confirmed impact
---
A fault is confirmed when two independent sources measured the same fault —
for example device telemetry and an independent probe, or flows and a path
measurement. One source alone is never enough; that stays Suspected.
A confirmed fault is not a confirmed cause: it says what failed, not why. The
case reads "Confirmed fault — cause not determined" until the evidence
establishes the cause, and any explanation is shown as "possibly because of X
(unconfirmed)". Confirmed faults are the bar for opening a ticket and
escalating, because the fault and its impact are supported by evidence
rather than inferred from a single source.
