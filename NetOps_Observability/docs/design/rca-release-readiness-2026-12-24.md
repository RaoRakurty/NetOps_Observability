<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# RCA quality work: release readiness

Updated 2026-12-26. The reviewed commit is `e930296c7` with engine 3.18.0. Later corrections are engine 3.19.0 and are a local candidate.

| Stage | State |
|---|---|
| Implementation | Complete for the approved scope, including the eight points of the owner's review, on the branch |
| Technical validation | All 44 CI jobs passed on commit `e930296c7` (engine 3.18.0), and on no later one. The corrections after the first lab reports (engine 3.19.0) passed local checks only. History: 43 jobs passed on `f5e6e2976` on 25 December |
| Independent engineering validation | Not done. The corrected validation sheet is ready to send |
| Reading test with operators | Not done. The package is ready |
| Product-owner acceptance | Open |
| Deployment | `e930296c7` runs on the lab since 26 December as an approved pilot, with outside delivery off. Nothing was merged. A production deployment is **not requested** |

## What still blocks a release

| Condition | State |
|---|---|
| Measured path identity | corrected and tested (`path-identity-and-time-2026-12-25.md`) |
| Path at the time of the failure | corrected and tested (the same document) |
| Reading test evidence | corrected (`rca-comprehension-test.md`) |
| Every CI job green on the final commit | green on `e930296c7`; the later corrections need your approval to push |
| Answers confirmed by an independent engineer | you name the person |
| Test with at least 12 operators | you name the people; after the engineer |
| Your approval | open |

Wireless client history stays off. It has its own conditions (`wireless-client-privacy.md`).

## Effects to expect on the first deployment

1. **More cases can be confirmed, and more tickets can be urgent.** A check now joins the path it
   measured: 8 of the 15 stored path scenarios are confirmed with engine 3.18.0, 3 before the project. Engine 3.17.0 confirmed 9; one was a
   tunnel fault that no measurement supported. An earlier version of this document said 12 and 4: that replay put route tables and services on the
   trace. Details: `confirmation-validation-2026-12-25.md`.
2. **More cases can open a ticket.** The ticket rules did not change. Before, they saw only devices, interfaces and
   paths as "affected"; a case about a BGP session, access point, cloud resource or service had none, and was held.
3. **Some confirmations become "suspected"**, where only a shared label joined the two observations.
   In the default policy such a case opens a ticket only when it is critical.
4. New supporting events: BGP flap, tunnel flap, link at high load, slow DNS, busy radio channel. None opens a case alone.
5. Anything outside Correlix that matches old report or ticket sentences must be updated.

## Open tickets at deployment

**What was expected:** one update to every open ticket, because its text changed.

**What the code does:** the sweep looks only at cases that began in the last 30 minutes, so older tickets
were never at risk. For the recent ones there is now a safeguard: when only the wording differs, Correlix stores the new
text's hash and sends nothing. A new version of the case, a different verdict or a recovery still sends an update.

## Release order

Checked against the code: the ticket sweep runs every 60 seconds (`RCA_TICKETING_SWEEP_INTERVAL`) and reads cases of the last 30 minutes
(`RCA_TICKETING_LOOKBACK`).

1. Record the baseline below for at least seven days before the release.
2. In a quiet hour, deploy the API and the pages: `scripts/deploy.sh api frontend`.
3. Wait for two sweeps (two minutes). The log says "ticket kept as it is" for each recent ticket.
4. Check in the ticket delivery page that no wave of updates went out.
5. Deploy the engine: `scripts/deploy.sh correlation`. Check that it reports the version of the release and is consuming (`docs/runbooks/engine-not-consuming.md`).
6. Expect one thing: monitoring checks get new event numbers once, so open cases that hold a check are evaluated again. A ticket is updated
   only when its verdict, signature, scope or state really changes.
7. Measure for seven days. Read every new confirmation of the first day by hand.

Monitoring agents outside the API should be updated in the same week. An older agent sends traces without a port: they are shown, but confirm nothing.

If the engine goes first, recent cases get a new version before the hashes are stored, and each of their tickets gets one update.

## Rollback

| Situation | What to do | Effect |
|---|---|---|
| Wrong or too many confirmations | Deploy the previous engine image | Cases evaluated again get the older verdict. Stored cases keep their rows |
| Wrong report or ticket text | Deploy the previous API and frontend images | One update to each ticket of the last 30 minutes, for wording |
| Both | Engine first, then API | as above |
| Mixed versions in between | Safe in every combination, see `confirmation-validation-2026-12-25.md` | Tickets 18 or 22 in the replay, none lost |
| Open tickets | Nothing | They stay open. The link between case and ticket is unchanged, so no second ticket is opened (`TestAnOpenTicketSurvivesAnotherVersion`) |
| Evidence | Nothing | There is no migration to undo, and no event is deleted or rewritten |

`CORR_DERIVED_EVENTS=0` turns off the flap and high-load events, and a very high `CORR_SYNTHETIC_DNS_HIGH_MS` the slow-DNS event, without a rollback.

## What to measure

The replay numbers are not a forecast. Record each value for seven days before the release, then compare the same weekday after it. Set a limit only when
the baseline exists.

| Measure | Source | Look closer when |
|---|---|---|
| New cases per day | stored cases, first version | it moves outside the range of the baseline week |
| Confirmed and suspected share | verdict of the last version | confirmed rises: read the new ones by hand |
| Tickets opened per day | ticket audit, action "create" | more than the four newly named object types explain |
| Urgency | ticket payload | urgency 1 rises faster than confirmed faults |
| Duplicate tickets | more than one ticket per case and system | any |
| Wrong recoveries | a recovery followed by a new failure of the same check within 10 minutes | any on a different port |
| Customer impact | the report's impact state | "confirmed" without errors on user traffic: a defect |
| Corrections by engineers | priority and case corrections in the audit log | the share of corrected cases rises |
| False positives | cases an engineer closed as "no fault" | any confirmed one |
| Time to build a report | API request time of the report | slower than the baseline week |

## Performance

Time to build one report, in milliseconds. The three versions ran in turn on the same computer, six rounds each; the table
shows the median. The lab was running beside them, so compare the columns, not the absolute values.

| Observations in the case | Before the project | Version you reviewed | Now | Memory before / reviewed / now |
|---|---|---|---|---|
| 5 | 1.8 | 3.3 | 1.7 | 0.1 / 0.2 / 0.2 MB |
| 50 | 5.2 | 11.9 | 6.4 | 0.6 / 1.4 / 1.0 MB |
| 500 | 34 | 105 | 51 | 5.1 / 12.6 / 8.9 MB |
| 2,000 | 172 | 442 | 220 | 21.7 / 55.0 / 39.5 MB |

"Now" in this table is commit `f5e6e2976`. **Repeated on 2026-12-26 with the path corrections**, both versions in turn, five rounds, median:

| Observations | `f5e6e2976` | With the corrections | Memory |
|---|---|---|---|
| 50 | 7.5 ms | 7.6 ms | 1.1 / 1.1 MB |
| 500 | 54 ms | 62 ms | 9.3 / 10.0 MB |
| 2,000 | 254 ms | 269 ms | 41.1 / 43.9 MB |

A report of 500 observations takes about 15 % longer. A report keeps each check of each service apart now, which is more work.

**Cause:** one report prepared the same facts three times, once each for the page, the ticket decision and the recovery reading, and
every sentence was checked against every wording rule. The facts are now prepared once, and a rule runs only
when its key word is present. Time grows in line with the size of the case. The rest of the increase is
new work: each event is written out with its own meaning. The benchmark is `BenchmarkBuildReport`.

## The engine tests that fail on this computer

The review counted 22. Each one now has a cause:

| Tests | Cause | Proof |
|---|---|---|
| 20: consumer supervisor, optional and required lanes, batching, poll cadence, intake deadline | This computer has Python 3.10. The product and CI use 3.12, and the code uses a cancellation function that 3.10 does not have | All 97 tests of those six files pass on the product's Python 3.12 image, without network |
| 1: parser cost at most 2 times the older code | The same old Python: 2.0 to 2.2 times here | On the 3.12 image: 1.67 times on this branch, 1.70 on `main` |
| 1: old and new engine must be equal | A stored scenario was corrected and its recorded result was old | Recorded again with the unchanged older engine, which gives the same new result |

No product defect was found. Timing tests can still fail here when other work runs; CI decides.

## Checks that need CI

They run in throwaway containers on the draft pull request, never against the lab.

| Check | Job | Passes when |
|---|---|---|
| Race detector | `backend-ci`: all packages, and the root package in 4 parts | No race reported |
| Tenant isolation on a real Postgres | `pg-integration` | Passes. This branch adds no table |
| ClickHouse statements | `ch-integration`, a throwaway container | Passes, and no test is skipped |
| Vulnerability scan | `backend-ci` govulncheck, `supply-chain` | No reachable vulnerability. No dependency was added |
| Memory-heavy syslog parser test | `ingest-contract-ci`, on its own 16 GB runner | `test_vector_unit_tests_prove_the_vrl_matches_the_python_screen` passes. It exhausts the memory of this computer beside the lab |
| Engine on Python 3.12 | `correlation-ci` | The whole suite passes |

**Plan:** the draft pull request runs every job and nothing can merge. What fails is fixed on the branch. Approval to merge is
asked for only with every job green. The deployment is a separate approval.

## Group A results

Tests: `src/correlation/test_group_a_events.py`. "Engine" means the full engine ran on the events.
"Scorer" means that only the scoring of that signature was tested. Neither is a diagnosed production fault.

| Signature | Existing telemetry | What was added | Matches | Does not match | Expected verdict | Remaining limit |
|---|---|---|---|---|---|---|
| wan-edge.routing-instability | BGP syslog and traps | three losses of one session in 10 minutes make a flap event | engine: flapping session | one loss that stays lost | suspected | one router's log cannot confirm |
| wan-edge.sdwan-tunnel-degraded | controller tunnel events | the same rule for tunnels | engine: flap with probe loss | loss alone; flap alone | suspected | vManage loss data arrives 30 minutes or more late |
| wan-edge.tunnel-mtu-blackhole | the same, with web checks | the same tunnel flap event | scorer: flap with a failed web check | flap alone | suspected | no check measures packet size |
| internet.dns-impairment | lookup time inside web checks | slow-DNS event above 1 second | scorer: slow lookup and failed check | the same failure with normal lookups | suspected | the check does not record which resolver answered |
| wireless.rf-co-channel-interference | wireless controller channel use | busy-channel event, 80 % on, 70 % off | scorer: one busy radio | the clear event | suspected | opens no case alone |

Congestion, expired certificate and local resolver were corrected afterwards. Their results and the current
coverage are in `w1-and-signature-corrections-results.md`.

## Remaining limits

- **"Block verified" is a demonstration.** No collector delivers a firewall denial with source, target and port.
- **No report can state a confirmed root cause.** It confirms the fault and names a possible cause.
- The measured path needs path discovery and a check that targets an address. The vantage names of both must agree.
- 45 enabled signatures still wait for events that nothing produces (`signature-roadmap-groups-b-e.md`, planning only).
- No engineer outside the project has read the 153 signatures.
