<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Paths that are slow again and again (decision 4)

**The owner decided on 29 December: it stays off.**

**A separate rule is built and off by default.** `CORR_INTERMITTENT_RISE=5/10` turns it on. The rule for a slowness that lasts (three in a row) is unchanged.

**My recommendation: do not turn it on yet, not in the lab either.** On steady paths it works well. On paths whose answers vary a lot it finds half and nearly doubles the false cases, and a slow checking machine gives one case for each of its checks.

## The rule

- Five of the last ten results are slow, and the newest one is. "Slow" is the same judgement as for the lasting rule: the minimum of the path, or a stated budget.
- The first and the last slow result are at least two minutes apart. A check that runs every 10 seconds therefore needs 7 of 13.
- **A missing result is not in the list.** It is neither healthy nor slow. When more than about one in three is missing, there is no finding, and that is counted.
- A repeated result adds nothing. A late one is placed by its own time and never completes the finding alone.
- A slowness that the lasting rule reported is not counted again. After ten results with at most one slow, a pattern can be reported again.
- The case says how often: "Response time increased from 28 ms to 35 ms **in 5 of its last 10 answers**".

## Measured on new examples

Generated after the rule and its numbers were fixed: 7 kinds of path (LAN, WAN, internet), 1,648 examples, then **a second set with other random numbers**. The table is the second set. The first gave the same picture (665 and 29 instead of 655 and 43).

| | Examples | Lasting rule only | With the new rule |
|---|---|---|---|
| **Should open a case** | 784 | 174 | **655** |
| Steady paths (5 kinds) | 560 | 99 | **545** |
| Paths whose answers vary a lot (2 kinds) | 224 | 75 | **110** |
| **Should not** | 736 | 25 | **43** |
| Steady paths | 520 | 2 | 2 |
| Paths whose answers vary a lot | 208 | 23 | **41** |

| Pattern | Examples | Before | Now |
|---|---|---|---|
| Slow every other result, clearly (3 x the minimum) | 56 | 11 | 47 |
| The same, just above the minimum (1.5 x) | 56 | 6 | 42 |
| Two slow, two normal | 56 | 12 | 50 |
| Every fifth result missing | 56 | 11 | 49 |
| Half of the results missing (should say nothing) | 56 | 0 | 1; counted as too few in 53 |
| All results delivered twice | 56 | 13 | 49 |
| One in ten delivered late | 56 | 12 | 49 |
| Every 10 s, 30 s, 5 minutes | 168 | 15 | 143 |
| Above a stated budget every other time, two versions | 112 | 24 | 79 |
| Normal for ten minutes, then the pattern again | 56 | | found again in 45 |
| **Must stay an event:** one slow answer | 56 | 2 | 3 |
| a spike every tenth result | 56 | 0 | 0 |
| a spike every fifth result | 56 | 3 | 6 |
| three times the usual variation, nothing slow | 56 | 6 | 7 |
| every other result a little slow (0.5 x) | 56 | 0 | 0 |

**Delay.** Half are found by the 9th result: 9 minutes for a check every minute, 2 minutes every 10 seconds, about 40 minutes every 5 minutes. The slowest took 31 results.

**Quiet days.** 42 generated days on which nothing happens: 10 cases without the rule, **14 with it**, all on the two paths that vary a lot. The rest had none.

## What it still misses

- **Paths that vary a lot:** 114 of 224. A rise of three to five times the usual variation is a warning, and a warning about response time opens no case unless the check states a budget.
- **Every third result slow:** below 5 of 10, found 14 of 56 times.
- **A slow checking machine.** When all five checks of one place are slow together, each opens its own case: five cases, cause unknown. **The lasting rule does the same today.** Correlix sees a shared cause only for checks that fail, not for slow ones (tracker 562).

## Corrected on the way

A response-time budget that a person stated is a limit. Above it for long, a check now opens a case at warning too. Before, on a path that varies, it stayed an event. No check has a budget by default, and the lab sets none.

## What this does not show

The examples are generated. I chose the paths, the variation and the patterns. More cases found is not a success by itself: whether an engineer wants these cases, only real results can show. The lab had none of these patterns that anybody confirmed.
