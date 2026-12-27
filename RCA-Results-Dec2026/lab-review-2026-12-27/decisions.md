<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Owner decisions of 27 December, and what was done

| Decision | Condition | State |
|---|---|---|
| People | The network owner establishes what happened; an independent engineer checks the evidence; 12 operators who have not seen the answers. Unknown stays unknown | **Open.** Only placeholder names exist. Nothing is validated |
| Default owner "Network Operations" | A fallback queue, not a diagnosis or an assignment | Built. The incident shows the queue; its owner stays "Unassigned" |
| Warning is stored as medium | Keep the original severity. Do not raise priority, impact or ticket urgency | Built. The timeline keeps the alert's word. Ticket urgency and notification thresholds are unchanged |
| Alarms that devices only log | Seven days in the lab, nothing sent. Count faults, repeats and duplicates apart | A read-only counter runs with the collection of 2 January. No product alarm is on |
| Repeated faults | Count separate occurrences on the same object. Repetition is not a cause | Built for the assessment: a new occurrence needs a recorded recovery and 30 minutes without the fault. **The automatic RCA document still counts cases** |
| Checks over the SD-WAN tunnels | Define them; prove the tunnel; tell a failed checking point from a failed path | Defined, see [tunnel-checks.md](tunnel-checks.md). Not switched on |
| Architecture tables | Accepted relationships only, with source, acceptance date and validity. Review before building | Draft, see [architecture-tables.md](architecture-tables.md) |

Observation on the logged alarms: in the last 30 days the lab logged no "no light" or port-signal fault, because it has no
optical ports. It logged 7 short link-downs. The seven-day count will probably show nothing for optical alarms, so it
cannot prove their value.
