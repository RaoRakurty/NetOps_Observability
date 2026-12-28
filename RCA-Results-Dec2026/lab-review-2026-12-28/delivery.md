<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Delivery of check results, measured in the lab

**Measured:** 27 December 16:20 to 28 December 14:00 UTC. 21 hours 40 minutes, 130 slots of ten minutes. Build `e930296c7`, which does **not** hold the correction.
**Method:** read only. Expected = 8 checks x 2 programs x 10 results in ten minutes. Actual = what the queue `netops.probes` took in.
Failures = the collectors' own counter `collector_ingest_delivery_failed`.

| | Number |
|---|---|
| Expected results | 20,800 |
| Reached the queue | 20,758 |
| Missing | 42 (0.2 %) |
| Slots below 97 % | 2 of 130 |
| Failed deliveries the collectors logged | 239 |

| Slot that ended at (28 Dec) | Arrived of 160 | What happened then |
|---|---|---|
| 05:20 | 144 | A daily maintenance job restarted nine services between 05:08 and 05:19 |
| 08:00 | 155 | My test run was busy on the same machine. A cause is **not** shown |

**What this shows.** Nearly every expected result arrived, and the largest gap fell into the service restarts. **What it does not show:** that the delivery problem is solved.
- The collectors logged 239 failed attempts while 42 results are missing by count. Both can be true: a result can arrive although the sender saw a timeout, and a failed attempt can be sent again.
  The count per slot also has an error of about one result at each edge. If every failed attempt had lost a result, it would be 1.1 %.
- Results that never left the checking program are not in either count.
- My own test runs were busy on this machine for most of these hours. It is not a picture of a normal day.

**Next.** The 24 hours on this build end on 28 December at 16:20 UTC; the number follows then. 24 hours on the corrected build need a lab deployment, decision 5 in [README.md](README.md) (one program instead of two: 11,520 expected in 24 hours).
