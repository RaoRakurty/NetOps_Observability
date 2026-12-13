---
title: Review detected findings
sidebar_label: Findings
description: Read the deviations the correlation engine detected, newest first, filter them by severity, and open one with its device, component and logs.
page_type: task
sidebar_position: 3
---

# Review detected findings

**Investigate → Findings** is titled **Detected Findings**. It lists the
observations that deviate from baseline and may contribute to an incident or an
RCA candidate, newest first. A finding is a deviation, not a verdict. It
becomes evidence when correlation attaches it to an RCA case. See
[Anomalies and correlation](/incidents/anomalies-and-correlations).

## Before you begin

- A signed-in account. The list is scoped to the devices you can view, so you
  see findings on your own tenant's devices only.

## Steps

1. Go to **Investigate → Findings**.
2. Read the counts: **Findings**, **Critical**, **Warning** and
   **Informational**.
3. To narrow the list, choose a severity: **All severities**, **Info**,
   **Warning** or **Critical**.
4. Select a row to open the finding. The detail shows its severity, kind,
   score, summary and description, with the time, device, component and id.
5. When the finding names a device, the detail panel offers **View logs**,
   which opens that device's syslog for the last hour in the bottom drawer.

The list refreshes every 10 seconds.

## What you see

One row per finding with **Time**, **Severity**, **Kind**, **Device**,
**Component**, **Summary** and **Score**. Sort by any sortable column.

**No findings in this window.** means the read worked and the engine wrote no
finding. **Findings could not be loaded.** means the read failed. That is not
"no findings": the queue is unknown, and any rows still shown are from the last
successful read.

## Syslog burst findings

A **Syslog burst** finding says that one device started logging much more than
it normally does. Its **Component** is `syslog` and its **Kind** is
`correlation`. One burst writes one finding when it starts, one an hour while it
lasts, and one when it ends.

| Finding | Severity | What it tells you |
|---|---|---|
| **Syslog burst on fw1: 5 messages in the last minute, worst severity critical** | Warning | The burst started. The score is the severity points of the last 60 seconds. |
| **Syslog burst on fw1 is still going after 1 hour: 3,600 messages so far** | Warning | The burst has not ended. At most one of these an hour. |
| **Syslog burst on fw1 ended after 10 minutes: 600 messages** | Info | The burst is over. The description gives the busiest minute and the worst severity. |

**When a burst starts.** Each message scores by severity: emergency 8, alert 7,
critical 6, error 5, warning 3, notice 2, informational 1, debug 0. A burst
starts when the last 60 seconds score at least 30 points and at least three
times what that device usually reaches in its busiest minutes. Correlix learns
that level from the device's own log, so a device that always logs a lot, or
logs in regular spikes, is not a burst.

**When a burst ends.** It ends after 10 minutes below half the level that starts
one, also when the device goes completely silent. A shorter pause is the same
burst.

**What is not counted.** Routine management sessions: the SNMP, NETCONF and SSH
logins and logouts that monitoring systems and controllers cause all day, when
the device logs them at notice or informational. A refused login or a wrong SNMP
community always counts, so a storm of failed logins is still a burst.

**After a restart of the correlation engine** the usual levels are learned
again, and a burst that was open is not closed by a finding. A device that logs
more than 30 points a minute all the time starts one burst, which closes within
about three hours, once Correlix has learned that this is normal for it. A burst that is
really going on is reported once more.

A syslog burst is a pointer to the device's log, not evidence. It never becomes
part of an RCA case.

## Related

- [Anomalies and correlation](/incidents/anomalies-and-correlations)
- [How root-cause analysis works](/investigate/rca-explained)
- [Investigate a symptom](/investigate/investigate-a-symptom)
