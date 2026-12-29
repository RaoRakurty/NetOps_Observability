<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Delivery of check results, measured in the lab

**Measured:** 27 December 16:20 to 28 December 16:20 UTC, 24 hours, 144 slots of ten minutes. Build `e930296c7`, which does **not** hold the correction.
**Method:** read only. Two programs in the lab each run the same 8 checks once a minute.

**Correction, 29 December.** Failed attempts were given as 252. That was the larger of two counts: both programs write theirs to one series that does not name the program. Taken apart, they are 252 and 225; without the 2 from before the window that is 475. The results that arrived, 22,998, were counted in the queue and do not change.

## Counted by queue

The queue `netops.probes` counts records. It cannot say which result a record is, so this is a comparison of totals, no proof of complete delivery.

| | Number |
|---|---|
| Expected results (8 checks x 2 programs x 1,440 minutes) | 23,040 |
| Records the queue took in | 22,998 |
| Fewer than expected | 42 (0.18 %) |
| Slots below 97 % | 2 of 144 |
| Failed attempts the collectors logged | **475** (252 and 225 since the programs started, less 2 before the window) |

| Slot that ended at (28 Dec) | Arrived of 160 | What happened then |
|---|---|---|
| 05:20 | 144 | A daily maintenance job restarted nine services between 05:08 and 05:19 |
| 08:00 | 155 | My test run was busy on the same machine. A cause is **not** shown |

## Counted by result

A result has an identity: the check and the millisecond it ran. Only one place in the lab keeps it readable without changing anything, the metrics store, and only the first of the two programs writes there.

| Program 1 | Number |
|---|---|
| Expected (8 checks x 1,440 minutes) | 11,520 |
| Different results found | 11,520 |
| Missing | 0 |
| Same result twice | 0 |

So for program 1, every check ran in every minute and its result was stored. This is the store of the metrics, **not** the queue the correlation engine reads.

## What is known, kind by kind

| Kind | Known | Not known |
|---|---|---|
| Missing | At most 42 records fewer than expected in the queue | Which results, and of which program |
| Late or repeated at the engine | 0, by the engine's own counter | |
| Duplicated in the queue | | Records in the queue carry no readable identity. A duplicate would hide a missing one |
| Retried | This build does not send a failed result again | |
| Failed attempts | 475 | How many of them arrived all the same. If no record is a duplicate, at least 433 did: the sender gave up waiting, the queue had taken the result |

**What this shows.** Few results are missing, the largest gap falls into the service restarts, and a failed attempt is mostly not a lost result. **What it does not show:** that delivery is complete, or that the problem is solved. My own test runs were busy on this machine for most of these hours.

## Next

24 hours on the corrected build. It tries a result that was not accepted up to three times, and the engine counts a second copy of the same result (same check, same millisecond) once. The engine's counters for new and repeated results can then be compared with program 1's store, so missing, late, duplicated and retried are counted one by one. That needs the lab deployment, decision 5 in [README.md](README.md). With one program instead of two, 11,520 results are expected in 24 hours.
