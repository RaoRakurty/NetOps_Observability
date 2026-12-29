<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# The smallest rise in response time that counts (28 December 2026)

**Accepted by the owner on 29 December, for the lab candidate** (decision 3). It is not a default for everybody.

> **Updated by [corrections.md](corrections.md) (28 December, evening).** The text below describes `6a2f75a29`; the final candidate is newer.

When this was written, no code of it was pushed or deployed. It is part of the candidate that runs in the lab since 29 December ([lab-deployment.md](lab-deployment.md)).

**Recommendation: accept the minimum (in the candidate `6a2f75a29`, engine 3.21.0) as part of the candidate**, with two conditions: treat the `lan` and
`internet` numbers as provisional, and decide separately about paths that are slow every other minute, because this change finds fewer of them.

| | Deployed (3.18.0, `e930296c7`) | Candidate before (3.20.0, `b1d153189`) | With the minimum (3.21.0, `6a2f75a29`) |
|---|---|---|---|
| Lab, the same 13 h 18 min, 8 checks | 40 cases, all "internet latency suspected" | 9 cases, no cause named | **2 cases**, no cause named |
| Held-out: nothing wrong, or an improvement, or one or two slow answers | 174 false of 240 | 23 of 240 | **6 of 240** |
| Held-out: real lasting slowdowns | 331 found of 420 | 355 | **361** |
| Held-out: loss, or no answer for 10 minutes | 123 found of 180 | 180 | **180** |
| Held-out: slow every other minute | 53 found of 60 | 43 | **13** ← what it gives up |
| Held-out: a real fault while the checking machine is busy | 29 found of 30, with 218 other cases | 29, with 124 | **30, with 0** |

Correction: I reported 17 cases for `b1d153189` before. Those were 17 records. Records of one slow period belong to one case, so it is 9.

## 1. The definition

| Item | Definition |
|---|---|
| What it applies to | The **observed increase** of one answer: measured − usual, in milliseconds |
| Usual answer | The mean of up to 200 earlier answers of the same check. It is frozen when the slow period begins, so the slowness cannot become "usual" |
| Minimum | The larger of a time and a share of the usual answer. 2 ms or 3 %: up to 66.7 ms the 2 ms apply, above that the 3 % |
| Boundary | An increase of exactly the minimum counts. 0.001 ms less does not |
| Persistence | Only answers at or above the minimum count for "three in a row over at least two minutes". A normal, a smaller or a missing answer starts the count again |
| Strength | Unchanged: the peak must be at least five standard deviations above the usual answer. The standard deviation is the check's own; the minimum does not change it |
| Recovery | Unchanged: three answers in a row within one standard deviation. An increase that falls below the minimum is **not** a recovery |
| Two places | Two independent places that see the same increase open a case earlier. At least one of them must now reach its minimum |

What I measured first was a different thing: the same two numbers as the lower limit of the detector's **noise scale**. A case needs five times that scale, so the
real minimum there was 10 ms or 15 %. That is why it missed the examples below. My wording "a step of 2 ms" was wrong.

## 2. Why +2 and +5 ms on a 3 ms path were missed

Usual answer 2.98 ms, standard deviation 0.18 ms, ten minutes of slowness, one answer a minute ([stage-trace.txt](stage-trace.txt)).

| Rule | Increase | Scale used | Strength | Unusual? (starts at) | Lasts? | Large enough? | Strong enough? (5) | Case |
|---|---|---|---|---|---|---|---|---|
| Minimum on the noise scale | 2 ms | 2.00 ms | 1.1 | yes, minute 7 | not within the ten minutes | not asked | **no** | no |
| Minimum on the noise scale | 5 ms | 2.00 ms | 2.6 | yes, minute 2 | yes, minute 4 | not asked | **no** | **no** |
| Minimum on the noise scale | 10 ms | 2.00 ms | 5.1 | yes, minute 0 | yes, minute 2 | not asked | yes, just | yes, minute 2 |
| Minimum on the increase (built) | 2 ms | 0.18 ms | 12.7 | yes, minute 0 | yes, minute 3 | yes, from minute 1 | yes | yes, minute 3 |
| Minimum on the increase (built) | 5 ms | 0.18 ms | 29.6 | yes, minute 0 | yes, minute 2 | yes | yes | yes, minute 2 |
| Minimum on the increase (built) | 10 ms | 0.18 ms | 57.7 | yes, minute 0 | yes, minute 2 | yes | yes | yes, minute 2 |

So +5 ms was not lost by the baseline (it stayed at 2.98 ms) and not by persistence. The widened scale cut its strength to 2.6, the severity stayed "warning", and the
opening rule refused it. At +2 ms the first answer came to only 1.77 ms with the noise, so the count began one minute later. An increase right at the minimum flickers like that.

## 3. What is kept

- Every raw answer: `dem_probe_latency_ms`, unchanged.
- The event of every slow period: measured, usual, increase, minimum, profile and the version of the table.
- A smaller increase that lasts gets its own record (`below_minimum_since`), once per period. One slow answer never gets it. That is how the two are told apart.
- A counter: `corr_ingest_events{counter="probe_rises_below_minimum"}`.
- A smaller increase can still support a case that something else opens.

Not touched, with tests: loss, timeouts, refused connections, no answer, and an answer above the check's own response-time budget. The separate alarm for that budget
(`ExperienceLatencyOverBudget`) is unchanged. One limit: a small increase above the budget still needs the strength of five, so on noisy paths only the alarm reports it.

## 4. Not one number for every network

| Profile, set per check | Minimum | What it was judged on |
|---|---|---|
| `wan`, or none stated | 2 ms or 3 % | lab paths with 2 to 31 ms, and generated examples |
| `lan` | 1 ms or 10 % | **generated examples only: provisional** |
| `internet` | 5 ms or 5 % | **generated examples only: provisional** |

The operator sets the profile for each check through the API. No page has a field for it yet, and none has one for the response-time budget either. It is never guessed from the
address: the lab's own paths have private addresses and cross a WAN. The table has a version number and is part of the engine version, so a stored case shows which numbers judged it.

Found of 10 each, in the order deployed / candidate before / with the minimum:

| Held-out example | LAN 0.35 ms | LAN 0.8 ms, noisy | WAN 12 ms | WAN 45 ms, noisy | Internet 70 ms | Internet 160 ms, noisy |
|---|---|---|---|---|---|---|
| Lasting, 1.5 × the minimum | 9/10/10 | 10/10/10 | 10/10/10 | 6/7/**6** | 10/10/10 | 9/3/4 |
| Lasting, 3 × | 9/10/10 | 9/10/10 | 9/10/10 | 6/6/6 | 9/10/10 | 5/7/7 |
| Grows over 20 minutes to 5 × | 10/10/10 | 4/9/10 | 6/9/9 | 3/3/4 | 2/7/9 | 3/3/5 |
| Lasting, 0.5 × (should stay an event) | 10/10/0 | 3/2/0 | 5/6/0 | 5/0/0 | 2/4/0 | 7/3/1 |

On noisy paths all three versions miss lasting slowdowns, because the increase is not five times the noise. The minimum neither causes nor cures that.

## 5. The three versions on the same input

Input: 27 Dec 16:18 to 28 Dec 05:36 UTC, 8 checks, one answer a minute, 6,392 answers with their loss. Each of the 38 removed cases was read. The list holds lab measurements and stays private.

| Why the deployed version's case is gone | Cases |
|---|---|
| One large answer, never two in a row | 24 |
| Two large answers in a row, never three | 11 |
| The increase never reached the minimum | 3 |
| Three or more in a row, and still removed | **0** |
| Still a case | 2 |

8 of the 40 cases were opened by an answer that was **faster** than usual (for example 17.9 ms on a 31 ms path). The deployed version treats that as a fault; both candidates do not.

The largest single answer was 443 ms (28 Dec 03:42, one check, two large answers in a row, 20 % loss in one result). It stays visible as an event. From `b1d153189` to the
minimum 7 cases go: 0.9 to 2.2 ms above the usual answer when the case began, and never at 2 ms for three results in a row.

**Did it miss a slowdown?** I searched the input again without the engine, for three or more answers in a row at or above the minimum, measured from each path's median over all 21.8 hours. There are 31, all before the quiet hour:

- 27 on the 30 ms paths. Their average lies 0.3 to 2.7 standard deviations above the half hour before, so they are part of the normal variation there.
- 2 are the cases that remain.
- 2 are borderline, both on one 3.5 ms path: 27 Dec 21:15 (5.8, 5.8, 5.5 ms) and 28 Dec 04:44 (5.8, 5.5, 6.0, 7.6 ms). In each, one of the answers was up to 0.1 ms short of the minimum. **None of the three versions opened a case for them.**
  The new version records both as "smaller lasting rise", with the increase and the minimum.

**Later hours** (28 Dec 05:36 to 14:06 UTC, 4,088 answers, none failed): 11 cases deployed, 1 before the minimum, 0 with it. **For all 21.8 hours: 51, 10 and 2.** Of the 11, 8 had one large answer, never two in a row; 3 never reached the minimum. 7 of the 11 were opened by a faster answer.
The one case of `b1d153189` (28 Dec 12:03, a 2.5 ms path): answers of +6.6, +0.9 and +2.2 ms, then mostly +1 to +3 ms for 15 minutes. The new version opens no case and records it as "smaller lasting rise", with the increase and the minimum.

**This input cannot show that faults are still found.** In those hours no check failed and one result had loss. Only the held-out examples show that.

## 6. What it gives up

1. **Slow every other minute, normal in between: 43 of 60 before, 13 now.** The candidate before caught them by luck: it counted a normal answer in between as "still slow"
   when it happened to lie more than one standard deviation above the mean. This is a real pattern: one bad path of several looks like that. It stays an event.
   **Later the same day a separate rule was built, off by default, and measured on new examples: [intermittent.md](intermittent.md).** The first estimate, on examples I had already looked at:

   | Large answers needed | Every other minute, found of 60 | False cases in 122 check-days | Lab, 13 h |
   |---|---|---|---|
   | 3 in a row (built) | 13 | 13 | 2 |
   | 3 of the last 5 | 55 | 40 | 6 |
   | 4 of the last 7 | 55 | 20 | 4 |
   | **5 of the last 10** | 55 | 15 | 3 |

2. One lasting slowdown of 1.5 × the minimum on a noisy 45 ms path: single answers fell below the minimum. Another one was gained, and six gradual ones.
3. A gradual slowdown opens its case later: 7 minutes after it begins instead of 4 (median), because the first small steps no longer count.
4. One path that becomes slower for good by less than the minimum stays "slow" as an event until it returns. That was so in all versions.

## 7. Is it the network or the checking machine?

**The quiet hour, 28 Dec 06:33 to 07:35 UTC.** None of my work ran. The lab itself ran on: median load 6.3, and programs waited for a processor 14 % of the time.

| The checks' own results | Minutes | Short paths (2 to 4 ms): answers 2 ms or more above usual | 30 ms paths: the same | Minutes with 5 or more of 8 checks slow |
|---|---|---|---|---|
| **Quiet hour** | 62 | **1.9 %** | 11.3 % | 0 |
| No test run | 354 | 4.5 % | 16.4 % | 8 |
| Test run 3 | 323 | 3.7 % | 17.9 % | 3 |
| Test run 4 | 156 | **12.1 %** | 13.9 % | 8 |
| **Test run 6** (28 Dec 07:35 to 11:08) | 213 | 3.2 % | 10.6 % | 3 |
| **Test run 7** (28 Dec 11:20 to 14:06) | 166 | 2.3 % | 8.0 % | 1 |

- Cases in the quiet hour: 0 for each of the three versions (496 answers, none failed, no loss). This alone is weak evidence: at the usual 1.5 cases an hour, the deployed version would have an hour without a case about one time in five.
- **Ordinary test load does not explain the cases.** In test run 6 the deployed version opened 3 cases in 213 minutes, 0.8 an hour. That is fewer than without any test run (1.5). Both candidates opened none.
  In test run 7 it opened 5 in 166 minutes, 1.8 an hour, and 4 of those 5 began with a faster answer. The candidate before opened 1, the new one none.
- **Only test run 4 stands out**, on the short paths. It was the heaviest (load up to 29), and a daily maintenance job with nine service restarts fell into it.
- **Single slow answers also arise behind the first router.** My pings were 2 ms or more above usual in 2.4 % of cases at the first router in the quiet hour, 3.8 % during run 6 and 3.4 % during run 7. On the short paths behind it, it was 5 to 10 %, 4 to 9 % and 4 to 9 %. So load made almost no difference there.
  A ping from the system notices a busy processor less than the check program does, so the two are not fully comparable.

What the 13 hours show (measured):

| Period | Minutes | Load of the machine, median | Cases of the deployed version | Cases an hour |
|---|---|---|---|---|
| No test run of mine | 353 | 8.0 | 9 | 1.5 |
| Test run 3 | 324 | 10.1 | 14 | 2.6 |
| Test run 4 | 121 | 17.7 | 17 | 8.4 |

- In 29 of the 40 cases at least four of the other seven checks were 1.5 ms or more slower in the same minute.
- The 9 cases outside my test runs: 4 were opened by a faster answer. In the other 5 all eight checks were about 3 to 5 ms slower in one single minute.
- Both cases that remain began at 04:30 during my test run, with four other checks slower, and programs waiting for a processor 81 % of the time.

**Known busy times on the lab machine** (all on 27 and 28 December, UTC): my test run 3 from 22:09 to 03:32, my test run 4 from 03:35 to 06:11, a daily maintenance job with nine service restarts from 05:07 to 05:19,
short replays from 06:12 to 06:33, the first full final run from 07:35 to 11:08, and the repeated one from 11:20 to 14:06. My ping log (nine pings every 15 seconds) is the only extra traffic I sent to the lab network.

For run 4 this points to a slow measurement. It is **not proof**, and it does not explain the other hours: all eight paths share this machine, its first router and probably the host of the virtual routers. Each of them could make all paths slow in one minute.

**No independent place was available.** The two other lab servers do not answer ("no route to host", 28 Dec 06:12). The ping to the first router runs on the same machine, so it separates
the first hop from the rest and does not replace a second place.

## 8. Results and the commit they belong to

| Result | Commit |
|---|---|
| Three-version comparison, held-out examples, stage table | engine code of `69d0db15e`. The later commits change nothing in the engine: `dd27afeb4` texts only (documents and one API description), `6a2f75a29` one line of the Go report code |
| Rule fixed before the held-out examples were written | `69d0db15e`, 28 Dec 06:24 UTC |
| Frozen results: only the version text moved | checked with the old version text put back |
| Finished events: 684 stored and generated windows, 119 stored examples at two severities, 50 captured lab windows, 66 captured latency windows | `dd27afeb4` against `b1d153189`: identical. These inputs enter after the first stage, so they show that nothing else changed. They cannot show the effect of the minimum |
| Later hours to 14:06, all three versions; quiet and busy periods | `e930296c7`, `b1d153189`, `6a2f75a29` |
| First complete run of all tests | `dd27afeb4`: one mistake of mine in the Go report code, corrected in `6a2f75a29` |
| **Complete run of all tests, final** | **`6a2f75a29`**: 21 of 22 steps pass; one timing limit for reading device alarms fails (2.05 against 2.0), as it does with the lab build on this machine |

The whole test table, with commands, versions and skipped tests: [follow-up-review.md](follow-up-review.md), section 9.

## 9. How the held-out examples were made

Six paths with other usual times, noise and seeds than the ones used for the choice; 17 situations, ten times each; and 30 runs with five checks on a busy machine. What should
happen was written down from the network's side before the run. They are generated, not recorded: real faults of these kinds on a real LAN or internet path are still **untested**.

Files: [held-out-examples.txt](held-out-examples.txt), [held-out-totals.txt](held-out-totals.txt), [every-other-minute.txt](every-other-minute.txt), [stage-trace.txt](stage-trace.txt). The raw lab answers and the scripts stay private.
