<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Lab review, 28 December 2026

For the reviewer. This folder answers the review of 27 December and two later requests. Lab names, addresses and case numbers are left out or replaced.

**Status:** documents only. The code described here is commit `6a2f75a29` (engine 3.21.0), 34 commits on top of [draft pull request 661](https://github.com/RaoRakurty/NetOps_Observability/pull/661). It is **not on GitHub and not in the lab**, so commit and test names from it cannot be opened here yet.
The lab runs `e930296c7` (engine 3.18.0). The pull request is at `b4fbcd1ae` (engine 3.19.0).

This is the author's own work and checking. It is not an independent approval, it shows no production readiness, and it verifies no root cause of a real case.
In these documents "you" is the owner of the product, and "I" is the author of the work.

## Please check

| Document | Question |
|---|---|
| [minimum-response-time.md](minimum-response-time.md) | Is a minimum rise of 2 ms or 3 % right, and is the loss it causes acceptable? |
| [follow-up-review.md](follow-up-review.md) | Is every point of the follow-up review answered? |
| [reasoning-contract.md](reasoning-contract.md) | Are the changed rules for opening a case and naming a cause right? |
| [findings-22.md](findings-22.md) | Is the state of each of the 22 lab findings stated fairly? |
| [stored-cases.md](stored-cases.md), [before-after-text.md](before-after-text.md), [before-after-all.txt](before-after-all.txt) | Is any changed result worse than before? |
| [scenarios-41.csv](scenarios-41.csv) | Is each of the 41 scenarios classified correctly? |
| [tests-93.md](tests-93.md) | Did any test change hide a defect? |
| [speed.md](speed.md), [delivery.md](delivery.md) | Are the limits of these measurements clear? |
| [tunnel-checks.md](tunnel-checks.md) | Does any sentence claim more than one check can show? |
| [architecture-tables.md](architecture-tables.md), [.sql](architecture-tables.sql), [checks](architecture-tables-test.sql), [result](architecture-tables-test.out) | The tables themselves, before anything is built |
| [rollback.md](rollback.md) | Is the way back complete? |
| [signature-coverage-matrix.md](signature-coverage-matrix.md) | What Correlix can and cannot see today |

## The minimum in short

An answer of a check counts as slow from 2 ms or 3 % above the usual answer, whichever is larger. Three such answers in a row are needed. Loss, timeouts and no answer are not affected.

| Same input for all three | Lab (3.18.0) | Candidate before (3.20.0) | With the minimum (3.21.0) |
|---|---|---|---|
| Lab, 13 hours: cases | 40 | 9 | **2** |
| Lab, 21.8 hours: cases | 51 | 10 | **2** |
| Nothing wrong, but a case opened (240 examples) | 174 | 23 | **6** |
| Real lasting slowdowns found (420 examples) | 331 | 355 | **361** |
| Loss or no answer found (180 examples) | 123 | 180 | **180** |
| Slow every other minute, found (60 examples) | 53 | 43 | **13** |

The last row is what it gives up. The lab had no real failure in these hours, so only generated examples show that faults are still found.

## Decisions that are open

| # | Decision | Proposal |
|---|---|---|
| 1 | Push the candidate to the draft pull request | Yes |
| 2 | The four changed rules that suggest a cause | Yes. [follow-up-review.md](follow-up-review.md), section 10 |
| 3 | The minimum rise of a response time | Yes; the numbers for LAN and internet paths stay provisional |
| 4 | Paths that are slow every other minute | A separate rule, 5 of the last 10 answers, judged on new examples |
| 5 | Lab deployment | After GitHub's checks of the candidate pass |
| 6 | A log and a poll of one router count as two sources | Leave as it is now, compare later in the lab |
| 7 | Seven signatures confirm with background evidence only | No change now; removing it breaks 9 confirmed examples |
| 8 | An end for incidents | "Recovered, waiting for confirmation" 30 minutes after the alarm's own recovery; a person closes it |
| 9 | One case when monitoring loses many devices at once | Yes, in the lab with delivery off |
| 10 | Architecture tables: 180 and 90 days, and who approves a source | As proposed in the document |
| 11 | Wireless cases, and cases that name no device, are not taken over after an engine restart. An older gap | Correct it next |

## Not done

- The candidate has never run in the lab or on GitHub. On one machine 21 of 22 steps pass; one timing limit fails (2.05 against 2.0).
- No person has confirmed the true cause of a lab case, and nobody has taken the reading test.
- Not in this folder: the code, the seven real cases with their documents, and the raw lab measurements.
