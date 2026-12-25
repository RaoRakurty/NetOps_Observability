<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# RCA quality work: release readiness, 2026-12-24

| Stage | State |
|---|---|
| Implementation | Complete for the approved scope, including the eight points of the owner's review, on a local branch |
| Technical validation | Local checks only. CI has not run |
| Product-owner acceptance | Phase 3 is accepted with conditions. The corrected reports wait for review. The ten-second test has not been run |
| Deployment approval | **Not requested.** Nothing was pushed, merged or deployed |

## What still blocks a release

| Blocker | Who |
|---|---|
| CI on the branch: race detector, Postgres and ClickHouse tests, vulnerability scan, parser test | Needs your approval to push |
| Answers of the reading test confirmed by an independent engineer, then the test with 12 operators | You name the people |
| Your review of the wider confirmations below | You |

Wireless client history stays off. It has its own conditions (`wireless-client-privacy.md`).

## Effects to expect on the first deployment

1. **More cases can be confirmed, and more tickets can be urgent.** A check now joins the path it
   measured: 12 of the 15 stored path scenarios are confirmed, 4 before, each with the expected cause.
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

**Order that avoids unnecessary notes:**

1. In a quiet hour, deploy the API first: `scripts/deploy.sh api frontend`.
2. Wait for two ticket sweeps (two minutes). The log says "ticket kept as it is" for each recent ticket.
3. Deploy the engine: `scripts/deploy.sh correlation`. Open cases are evaluated again. A ticket is updated
   only when its verdict, signature, scope or state really changes.
4. In the ticket delivery page, compare the number of updates with an ordinary hour.

If the engine goes first, recent cases get a new version before the hashes are stored, and
each of their tickets gets one update. A rollback also sends one update to each recent ticket.

## Performance

Time to build one report, in milliseconds. The three versions ran in turn on the same computer, six rounds each; the table
shows the median. The lab was running beside them, so compare the columns, not the absolute values.

| Observations in the case | Before the project | Version you reviewed | Now | Memory before / reviewed / now |
|---|---|---|---|---|
| 5 | 1.8 | 3.3 | 1.7 | 0.1 / 0.2 / 0.2 MB |
| 50 | 5.2 | 11.9 | 6.4 | 0.6 / 1.4 / 1.0 MB |
| 500 | 34 | 105 | 51 | 5.1 / 12.6 / 8.9 MB |
| 2,000 | 172 | 442 | 220 | 21.7 / 55.0 / 39.5 MB |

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

None of these has run on this branch. They were not run against the lab.

| Check | Job | Passes when |
|---|---|---|
| Race detector | `backend-ci`: all packages, and the root package in 4 parts | No race reported |
| Tenant isolation on a real Postgres | `pg-integration` | Passes. This branch adds no table |
| ClickHouse statements | `ch-integration`, a throwaway container | Passes, and no test is skipped |
| Vulnerability scan | `backend-ci` govulncheck, `supply-chain` | No reachable vulnerability. No dependency was added |
| Memory-heavy syslog parser test | `ingest-contract-ci`, on its own 16 GB runner | `test_vector_unit_tests_prove_the_vrl_matches_the_python_screen` passes. It exhausts the memory of this computer beside the lab |
| Engine on Python 3.12 | `correlation-ci` | The whole suite passes |

**Plan, after approval to push:** push the branch and open a draft pull request, so that every job runs and nothing can merge. Fix what
fails on the branch. Ask for approval to merge only with every job green. The deployment is a separate approval.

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
- The AWS poller has a built-in default account id (`deployment/docker/cloud-ingest/poller.py`). It is older than this work and was not changed.

## Rollback

Deploy the previous images. There is no data to migrate back. `CORR_DERIVED_EVENTS=0` turns off the
flap and high-load events, and a very high `CORR_SYNTHETIC_DNS_HIGH_MS` the slow-DNS event, without a rollback.
