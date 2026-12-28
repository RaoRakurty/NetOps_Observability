<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# One reasoning contract for every network: result

> **Updated by [corrections.md](corrections.md) (28 December, evening).** The text below describes `6a2f75a29`; the final candidate is newer.

Words used here. **Measured**: a number taken on this machine. **Tested**: a test in the repository shows it. **Read**: seen in the code only. **Projected**: expected, not shown. **Not tested**: said as such.
This is my own work and my own checks. It is not an independent approval, and it verifies no root cause of a real case.

## 1. Commits

| | |
|---|---|
| Assessed by the assessment, and in the lab today | `e930296c7`, engine 3.18.0 |
| Draft PR #661 when this was written | `b4fbcd1ae`, engine 3.19.0. All 44 GitHub checks passed. Not merged, not deployed |
| **Candidate** | `6a2f75a29`, branch `fix/report-readable-sources`, engine 3.21.0, on top of the PR. **Local only**. Replays and speed were measured on `af482e1b8`; see section 1 of [follow-up-review.md](follow-up-review.md) for why they still hold |

The candidate joins three lines of work on the same base: this task (14 commits), the follow-up review (9) and the consolidated lab review (8). On top are the minimum rise of a response time (2 commits, [minimum-response-time.md](minimum-response-time.md)) and one corrected line of Go (1). `candidate-commits.txt` lists them.

## 2. Every finding of the assessment

| Finding | Was it real | What changed | Test |
|---|---|---|---|
| A. What opens a case | Real, at warning level | A complete fault pattern, a lasting fault, or two real sources may open a case at warning level. The switch between the two rule sets is gone | `test_significance_pattern.py`, `test_lasting_checks.py`, `test_collected_shapes.py` |
| B. Surfaces choose their own diagnosis | Mostly fixed before; two texts still said "root cause" for a possible cause | Those texts | `TestAnUndeterminedCaseNamesNoCause`; section 7 |
| C. Two score factors were always 1.0 | Real | The dead factors are gone and the text says what the score is. No new multiplier | `test_unrelated_events_do_not_support.py` |
| D. "Likely" without a second source | Real | It needs a second, independent and related observation | same file, `test_calibration.py` |
| E. Traffic direction read as cause | Real. Flows without a known owner counted too | Volume gives no direction. A trace or a route needs an owner | `test_direction_claims.py` |
| F. A contradiction disappeared | Real | It stays, with its reason. A weaker source no longer replaces it | `test_direction_claims.py` |
| G. Unrelated faults joined | Real. One login could join two faults and change the cause | A routine event belongs to one case. It never joins, continues or names one | `test_context_does_not_join_faults.py` (43) |
| H. What two sources share | Real | The report says what the two confirming sources have in common. **The rule itself did not change: decision 6 in [README.md](README.md)** | `TestConfirmingPairSaysWhatItRestsOn` |
| I. "Lasting" from two readings | Real. **My first correction had a defect**, found in the lab data on 28 December: faster answers counted as slow. Corrected, `f11d3d6e8` | Three results in a row over 120 seconds, none missing, all on the bad side | `test_lasting_checks.py` |
| J. Scoring looked at one case only | Real | Every case of a window counts: missed, extra, merged, split, wrong cause. Part of the data is held out | `test_calibration.py` |
| K. What each signature needs | Partly there | One contract row per signature and a readiness view per part of the network | `test_signature_contract.py` |
| L. Old and unsupported statements | Real | Corrected; claims about other products removed | text only |

## 3. What was reused

Nothing was written from scratch and nothing runs beside the engine.

- **Opening a case and naming its cause use one evaluation.** Ranking is one function (`scored`). When a group of warnings may complete a pattern, the engine ranks it once, asks whether the leading signature is complete, related and not contradicted (`_pattern_opens`), and then uses the SAME ranking for the case. Ranking does not ask whether a case is open, so there is no circle. A cheap test (`_may_complete_a_pattern`) runs first and only skips groups that no signature could open.
- The event registry, the catalogue, the relationships, the independence test, the lifecycle, the replay and the shared report writer are the ones that existed.
- The contract is a test that reads the existing definitions. There is no second list to keep up to date.

## 4. What changed in the results

Full numbers and every changed window: [stored-cases.md](stored-cases.md). In short, **measured** against the lab build:

| | Lab build | Candidate |
|---|---|---|
| 119 stored examples as warnings: open a case | 38 | 47 (9 new, none lost) |
| Same examples at high severity | 96 | 93 (4 lost, 1 new) |
| 50 windows captured in the lab: open a case | 41 | 41 |
| Eight real noise cases: open a case | 0 | 0 |
| 12 harmless controls: open a case | 0 | 0 |
| Confirmed, in the frozen set of 284 windows | 35 | 34 |

**Suppressed, for you to judge:** a gateway that takes over once; one spanning tree change; one slow answer; and a broadcast storm, which no collector reports, so in a real network nothing is lost that was visible before.

**Noise and errors that remain, measured:**
- 19 of the 93 examples that open a case still give more than one case for one fault.
- 11 of the 41 captured cases have no known cause. That did not improve.
- The new scoring test runs all 119 examples through grouping and ranking at high severity. **52 are completely right.** The rest have one or more of these errors: 26 missed, 27 with a wrong cause, 22 split, 28 with evidence left out of the case, 24 with another verdict level, and **2 confirmed although the label says otherwise**. None is merged with another fault and none adds an extra case.
- The examples were written by hand and carry no topology. So this is **not** an accuracy figure for a real network, but it is an honest list of what to improve next.

## 5. Readiness by part of the network

[signature-coverage-matrix.md](signature-coverage-matrix.md), generated from the code: 64 parts.

| State | Parts |
|---|---|
| Supported and validated on a live network | **0** |
| Shown only in a replay | 5 |
| Partly supported | 33 |
| Blocked: nobody sends the event | 26 |
| Planned | none has a date |

Among the blocked: VLANs, port channels, switch stacks, multicast, vPC and MLAG, firewall failover, MPLS and segment routing, Kubernetes, DHCP, 802.1X, quality of service.

## 6. Before and after, by part of the network

[before-after-text.md](before-after-text.md): ten examples, and [before-after-all.txt](before-after-all.txt): every difference. The text comes from each build's own report writer. 202 of 238 results read exactly the same.

## 7. Do all surfaces say the same

**Measured** on 28 December. The engine of the candidate made 162 cases from the 119 examples. Each went through every output of the candidate, and a script compared six things: headline, finding, present state, impact, next check and team.

| Surface | Cases or texts | Differences |
|---|---|---|
| Data for the browser report | 162 | reference |
| Side panel (path view) | 162 | 0 |
| Printed document (the page the PDF is made from) | 162 | 0 |
| Facts given to Iris | 162 | 0 |
| Tickets and messages: ServiceNow, Jira, Slack, Teams, PagerDuty | 810 | 0 |

- No text says "confirmed" when the fault is not confirmed.
- To show that the script can fail, one sentence was changed on purpose. It then reported all 162 cases on every surface.
- **Limits:** the PDF itself was not printed for all 162, the browser was not opened for each one, and answers that Iris writes with a language model were not judged. No ticket or message was sent.

## 8. Tests

**Measured** on the final commit `6a2f75a29`: engine 7,376 passed and 1 failed; backend, backend with Postgres, browser code, whole pages and repository tests all pass. The one failure is a timing limit for reading device alarms (2.05 against 2.0).
It also fails on the lab build on this machine, and it is not caused by this work. Commands, versions, skipped tests and what only GitHub can run: [follow-up-review.md](follow-up-review.md), section 9.

## 9. Speed

[speed.md](speed.md): six kinds of load on the lab build, the pushed build and the candidate, with the absolute cost and the limits.

## 10. Telemetry that would help most

| Next | Why |
|---|---|
| A check with large packets | Three urgent signatures are blocked without it |
| Firewall failover and denial logs | Two urgent signatures; today only cloud flow logs show a denial |
| DHCP and port-protection messages | Common campus faults that Correlix cannot name |
| Tunnel loss that arrives in time | It arrives half an hour late today |
| A real service address for a check of a customer's path | Today no measurement speaks for a customer |

27 of the 47 blocked signatures are marked urgent (P0).

## 11. Lab rollout, measurement and way back

A proposal. **Nothing is done.** It is the same plan as in [follow-up-review.md](follow-up-review.md), section 11, with [rollback.md](rollback.md). Two points from this task: the correlation service and the API go together, because the API holds the new sentences; and for 24 hours before and after, compare the cases opened, the cases that hold more than one fault, and the split between suspected, likely and confirmed.

## Risks I read in the code

**The first three confirmed too much and are corrected in engine 3.22.0:** [confirmations.md](confirmations.md). The others are unchanged.

- **Corrected.** A port of a linked router confirmed a link fault even when it is not the far end. Now only the same port does, or the one the inventory names at the other end.
- **Corrected.** OSPF loss and MAC flapping were confirmed by errors on another port of the same router.
- **Corrected.** High CPU on a linked neighbor confirmed a BGP flap.
- A link that goes down and the loss of another BGP neighbor on one router are one case.
- Two devices that share only a site name can be in one case. That never confirms anything.
- Five signatures have exclusions that can never apply, because nothing sends the event. One of them names `config_change`, while the product sends `device_config_change`. It looks like a naming slip.
- 56 port steps and 5 device steps in the reports depend on the general kind of measurement only. I found no wrong step in a report.
