<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Speed of the engine

**Measured** on the lab machine itself: 4 processor cores, 16 GB memory, with the whole live lab running beside it. The numbers are processor time of the engine's work on one window, in milliseconds: median / 95 of 100 runs / longest. Each build ran in its own process. Delivery, storage and the report are not included.

Columns from left to right in time. Compare a build only with the lab column **beside** it, because the machine was not equally busy each time.

| Workload (events, rounds) | Lab `e930296c7` | Pushed `2b5a24139` | Lab, fourth | `dd27afeb4` | Lab, fifth | Final candidate `6a2f75a29` |
|---|---|---|---|---|---|---|
| 150 benign (300, 15/15/8/8/8/8) | 53 / 67 / 68; 0 cases | 60 / 76 / 80; 0 cases | 82 / 102 / 116; 0 cases | 103 / 118 / 127; 0 cases | 56 / 74 / 78; 0 cases | 69 / 81 / 88; 0 cases |
| 150 unrelated warnings (300, 15/15/8/8/8/8) | 59 / 78 / 109; 0 cases | 287 / 413 / 475; 0 cases | 66 / 93 / 132; 0 cases | 100 / 112 / 138; 0 cases | 68 / 71 / 80; 0 cases | 83 / 105 / 121; 0 cases |
| 150 faults (300, 15/15/8/8/8/8) | 452 / 461 / 484; 150 cases | 603 / 708 / 733; 150 cases | 585 / 667 / 705; 150 cases | 664 / 716 / 784; 150 cases | 473 / 576 / 629; 150 cases | 599 / 717 / 720; 150 cases |
| mix of 300 (5% fault, 5% pattern, 15% warnings, 75% benign) (600, 15/15/8/8/8/8) | 168 / 190 / 211; 15 cases | 388 / 469 / 481; 30 cases | 234 / 261 / 266; 15 cases | 240 / 301 / 359; 30 cases | 159 / 171 / 176; 15 cases | 308 / 329 / 336; 30 cases |
| burst: mix of 900 (1800, 5/5/5/5/5/5) | 619 / 769 / 787; 45 cases | 1081 / 1253 / 1285; 90 cases | 655 / 705 / 743; 45 cases | 845 / 987 / 1134; 90 cases | 599 / 609 / 662; 45 cases | 747 / 750 / 782; 90 cases |
| long window: 150 warnings, 8 rounds (2400, 5/5/5/5/5/5) | 190 / 200 / 210; 0 cases | 897 / 952 / 1166; 0 cases | 180 / 185 / 234; 0 cases | 175 / 192 / 210; 0 cases | 196 / 203 / 219; 0 cases | 177 / 180 / 193; 0 cases |

## What was slow, and why

- The pushed build is 4.9 times slower with 150 unrelated warnings (287 against 59 ms). **This is a real cost, not noise.** My earlier statement of 60 to 290 ms hid it.
- Cause: every pair of a warning and a CPU reading was compared with the whole catalogue in each round, to learn whether it completes a fault pattern. Nearly all of these pairs could not.
- Correction, in the candidate only: a cheap test asks first whether any signature could open that group (`_may_complete_a_pattern`), and a group that was judged once is remembered (`ComponentMemo`). **Measured on the candidate:** with and without the cheap test, all 684 windows (284 stored, 400 random) give identical cases, whole or in batches, in five runs.
- The slow version was in pull request 661 up to `b4fbcd1ae`. The correction joined it on 28 December in the evening.

## What it costs in practice

The engine does one round every 30 seconds.

| | Extra time per round, against the lab build | Share of the 30 seconds |
|---|---|---|
| Pushed build, 150 unrelated warnings | 228 ms | 0.8 % |
| Pushed build, burst of 1,800 events | 462 ms | 1.5 % |
| Final candidate, 150 unrelated warnings | 15 ms | 0.05 % |
| Final candidate, mix of 300 | 149 ms | 0.5 % |
| Final candidate, burst of 1,800 events | 148 ms | 0.5 % |

In the run that morning, `dd27afeb4` (the same engine code) needed 34, 6 and 190 ms more. So the exact extra time is uncertain by about 150 ms.

**Correction, 28 December, evening.** I wrote here that the extra time stayed below 200 ms in every window. That no longer holds. "Final candidate" in this file is `6a2f75a29` or earlier. With `2e9464443` (engine 3.22.0) the burst of 1,800 events needed 231 ms and 351 ms more than the lab build in the two complete runs, and 252 ms (median of three) when the builds were measured in turn, up to 1.2 % of a round. The baseline `6a2f75a29`, measured in the same turns, needed 154 ms more, so the new rules for confirmation may add up to 100 ms there. That is inside the noise of this machine.

**The lab itself is far smaller than these windows.** One day, read from the engine's own counters: 2,876 rounds, 60 events in the window (median), 156 at most, 606 groups compared with the catalogue in the whole day. In the lab, nobody would notice any of the differences above.

## Limits

- One window at a time, made by script. No test with several thousand devices was run for these builds.
- The machine was busy, so a single number can be off by a fifth or more. That is why the lab build was measured more than once, before and after the candidate.
- Runs: 15 for the older columns, 8 for the newer ones; 5 for the two large windows. With so few runs, "95 of 100" is close to the longest run.
- The candidate opens 90 cases in the burst where the lab build opens 45, because warnings that complete a pattern now open one. Part of its time is that extra work.
