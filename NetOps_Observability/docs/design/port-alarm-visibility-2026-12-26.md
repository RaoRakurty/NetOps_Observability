<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# A critical port alarm must reach someone, whatever the RCA says

Status: route traced and tested 2026-12-26. Part 1 is a fix. Parts 3 and 4 are built (2026-12-27). Part 2 is a proposal and is not switched on.

An alarm says "this port needs attention". An RCA says why. The alarm must not wait for the RCA, and must not borrow a cause from it.

## What happens today

| Port fault | How Correlix learns of it | Reaches the operations queue? |
|---|---|---|
| Monitored port down for 2 minutes | polling | **Yes.** `InterfaceDown`, critical: notification and an incident. No RCA is needed. |
| Port shut down by an administrator | polling | No, correctly |
| Receive light below −18 dBm for 2 minutes | polling, only with "Optics readings (DOM)" on | **Yes.** `OpticRxPowerCritical` |
| Loss of light, PCS local/remote/deskew fault | the device's log | **No.** Only the correlation engine reads it. The case stays "cause not determined", and ticket policy holds such a case |
| The same, on a device that is not polled | the device's log | **No**, and nothing else reports it |

| Check | Result |
|---|---|
| Recurrence | A new failure raises the alert again. Its incident is reused while it is open, with a higher count |
| Duplicates | One alert for each port. One open incident for each alert |
| Redundancy | Never silences the alert |
| Maintenance | Pauses the notification only. **Defect:** the pause was judged once, at the first firing. A port still down when the window ended was never notified |
| Later evidence | The case and the alert are separate records. Nothing links them |
| Responsible owner | **None** when this was traced; since 2026-12-27 it shows the fallback queue. Nothing closes it when the alert recovers |

Tests: `src/config/rules-tests/port-fault-visibility.test.yaml` (down, shut down, failed again), `src/backend/alerts/engine_test.go` (maintenance),
`src/backend/incidents_device_pg_test.go` (alert to incident).

## 1. Fixed: a pause that ends

The alert engine now judges the pause on every cycle. An alert that is **still firing** when its window or snooze ends is notified once. One that
recovered inside the window, or that is only held because its data stopped, is not. Effect: at most one extra notification for each such alert.

## 2. Proposed: logged port faults raise an alert

`src/backend/internal/portalarm` decides this and is tested on its own. Nothing calls it yet.

| Situation | Decision |
|---|---|
| Fault logged, no recovery for 2 minutes | raise, critical |
| Three short faults in 10 minutes | raise |
| Recovered within 2 minutes | no alert |
| Administratively down, or not a monitored port | no alert, with the reason |
| Enabled or monitored state **not known** | raise, and say it is not known |
| Another link recorded for the traffic | raise, and say it is not verified that it carries the traffic |
| Maintenance window | keep the alert, notify at the end if the fault is still there |
| Alert already open for the port | add the evidence to it, no second alert |
| No more log lines | stays open. Silence is not a recovery |

The text names the port and what the device logged, then "Cause not determined." It sets no priority and names no part.

To switch it on: read the engine's port events per tenant, take the enabled state from polling, and pass the result through the existing alert
engine, so mute, maintenance, history and incidents work as for any alert. It needs a switch, default off, and a tenant isolation test.

## 3. Proposed: someone owns the queue

A default owner (team) for each tenant, set by an administrator and stamped on new alert incidents; until it is set the incident reads "Owner: not
assigned". And an incident whose alert has a **validated** recovery gets a "recovered" entry, so an operator can close it. It is not closed for them.

## 4. Proposed: "warning" stays a warning

Alert rules use `warning`; incidents know `info, low, medium, high, critical`. A `warning` alert is therefore stored as `info`
(`incident.NormalizeSeverity`). Proposal: store it as `medium`.

## Expected effect on tickets

| Change | Extra alerts or incidents | Extra tickets sent out |
|---|---|---|
| 1. Pause that ends | none; at most one late notification for each paused alert | 0 |
| 2. Logged port faults | one for each faulty port without a polled alert. In the 117 test scenarios: 6 | 0 |
| 3. Owner | none | 0 |
| 4. Warning | none; existing incidents are not rewritten | 0 |

Sending an alert incident to a ticket system is a separate setting (`FEATURE_LEGACY_ALERT_ITSM`), off by default. None of these changes touches it, or
the RCA ticket policy. How often parts 1 and 2 occur in a real network is not known: the lab has no optical ports.

## Decided by the owner, 2026-12-27

1. Part 2: observe for seven days in the lab first, with nothing sent. Unique faults, repeats and duplicates are counted
   apart and judged by hand. The package stays unwired until then. Not every alarm becomes a case.
2. Part 3: the fallback queue is "Network Operations" (`incident.DefaultQueue`). It is shown while nobody is assigned and
   is never presented as a diagnosis. Built; a queue of its own for each tenant is not.
3. Part 4: `warning` is stored as `medium`, and the reported word is kept on the timeline. Built. It moves no priority,
   impact or ticket urgency, and no notification threshold (`incident.DeliverySeverity`).
