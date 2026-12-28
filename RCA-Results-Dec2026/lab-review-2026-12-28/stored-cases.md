<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Stored and captured cases, before and after

All numbers here are **measured** on 28 December, offline, with the current rules on. Each build got the same events. Nothing was replayed inside the lab engine.

Builds: `e930296c7` (in the lab, engine 3.18.0), `2b5a24139` (pushed, 3.19.0; `b4fbcd1ae` on the PR differs only in one line of an alert-rule test), `af482e1b8` (local candidate, 3.20.0).

The number of cases is not a goal. What matters is why each result changed.

## 1. The frozen set: 284 windows

The original 115 signature examples at two severities (230), 44 hard cases made by hand, 10 as collectors send them.

| Build | Cases | Windows with a case | Confirmed | Likely | Suspected | Cause unknown |
|---|---|---|---|---|---|---|
| Lab | 192 | 170 | 35 | 39 | 103 | 15 |
| Pushed | 196 | 173 | 34 | 42 | 105 | 15 |
| Candidate | 192 | 171 | 34 | 12 | 122 | 24 |

**Lab to pushed: 10 windows**

| What changed | Windows |
|---|---|
| A case now opens: two checking points see one slow path; three optical faults with two or more agreeing warnings on one port; a spanning tree change with addresses moving; an SD-WAN tunnel with loss and a path change | 0032, 0064, 0070, 0088, 0134, 0186 |
| One more case beside the first: a degraded SD-WAN tunnel is named next to the slow path | 0187 |
| No case any more: one gateway takeover while traffic moves; one spanning tree change while traffic moves | 0051, 0195 |
| No case any more, and a real loss of sight: a broadcast storm. No collector sends that event, so what remains is one spanning tree change | 0193 |

**Pushed to candidate: 13 windows, and 30 labels**

| What changed | Windows |
|---|---|
| "Cloud IPsec tunnel down" or "load balancer errors" was suggested because a check failed or a balancer logged errors, with no event from a tunnel or a target. The case stays; its cause now reads "unknown" | 0013, 0017, 0113, 0139, 0149, 0161, 0209, 0211, 10/e |
| "Slow internet path" was suggested from the FIRST slow answer of one checking point. One slow answer opens no case now | 0043, 0187, 0191, 10/c |
| "Likely" becomes "suspected". Same case, same cause. The second reading came from the same observer, or was only a change record | 30 results: 20 optical, 6 wireless, 2 OSPF, 1 duplicate address, 1 IPsec rekey |

In 0187 and 0191 the case about the real fault is unchanged. In 0043 and 10/c the stored window holds one reading only. Three slow results in a row over 120 seconds do open a case from one checking point: `test_lasting_checks.py::test_a_much_slower_path_opens_once_it_lasts`.

No window gained a confirmed cause. No window lost a case that a failed state, a loss of service or a lasting fault had opened.

## 2. Every stored example of today: 119, at two severities

This includes the 117 that the assessment names and the new "checking side" example.

| Build | As stored (warnings): with a case | At high: with a case | At high: cases |
|---|---|---|---|
| Lab | 38 | 96 | 118 |
| Pushed | 47 | 94 | 118 |
| Candidate | 47 | 93 | 115 |

At warning level the candidate opens 9 examples that the lab build misses, and loses none. At high it loses three single events that show no lasting fault (one gateway takeover, one spanning tree change, one slow answer) and the broadcast storm above, and gains one. 19 of the 93 still split into more than one case (21 in the pushed build).

## 3. Captured in the lab: 50 windows (49 cases, one captured twice)

| Build | Windows with a case | Confirmed | Likely | Suspected | Cause unknown |
|---|---|---|---|---|---|
| Lab | 41 | 0 | 3 | 27 | 11 |
| Pushed | 41 | 0 | 3 | 27 | 11 |
| Candidate | 41 | 0 | 1 | 29 | 11 |

- **The eight real noise cases open nothing on any of the three builds**: logins, small CPU rises, a tunnel rekey, one tunnel endpoint change. Neither does a ninth of the same kind, captured later. With the older rules each of them had been a case.
- No cause and no verdict level changed between the builds.
- Two cases of one controller outage go from "likely" to "suspected": eight routers that share only a site name do not support each other.
- Three cases no longer hold unrelated controller events (5 to 4, 19 to 15 and 4 to 3 events). A login or a traffic change had joined them.
- 11 cases have no known cause. The candidate does not improve that.

## 4. Harmless controls

Twelve controls must stay events: a login beside a small CPU rise, one spanning tree change, a gateway takeover seen by both gateways, small error counts on one port, two unrelated warnings, one slow answer, checks run only for debugging, and others. **0 of 12 open a case on any build.** Four look-alikes that must open do open on both newer builds. They did not on the lab build.

## Limits

The stored examples were written by hand. The captured windows come from one small lab without optical ports. Whether a cause is TRUE was not judged here: nobody has yet established what really happened in the captured cases.
