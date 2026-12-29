<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Follow-up review of 27 December: answers

> **Updated by [corrections.md](corrections.md) (28 December, evening).** The text below describes `6a2f75a29`; the final candidate is newer.

Words used here. **Measured**: a number taken on this machine or read from the lab. **Tested**: a test in the repository shows it.
**Read**: seen in the code only. **Not tested**: said as such.
This package is my own work and my own checks. It is not an independent approval, it does not show that the product is ready for production, and it verifies no root cause of a real case.

## 1. Baseline

| | |
|---|---|
| Reviewed documents | `docs/rca-results-dec2026` at `c654453ca` |
| In the lab | `e930296c7`. Opening rule on (`CORR_SIGNIFICANCE=1`), Digital Experience checks on (`FEATURE_DEM=true`), ticketing off |
| Pushed candidate (draft PR #661) | `2b5a24139` was reviewed. The PR was at `b4fbcd1ae` when this was written: one more line, in one alert-rule test. All 44 GitHub checks passed. Still a draft |
| **Local candidate** | `6a2f75a29`, branch `fix/report-readable-sources`, on top of the PR. It joins this review, the reasoning-contract work and the corrections of the consolidated lab review. Not pushed. No uncommitted changes. 34 commits. The code is not in this folder |
| Measured on `af482e1b8` | The replays of finished events and the stored examples. The engine files are identical in `dd27afeb4` and the final `6a2f75a29`, which changes one line of the Go report code. Repeated on `dd27afeb4` on 28 Dec: identical for all 284 stored windows (and 400 generated ones), the 119 stored examples at both severities and the 50 captured lab windows. For the first comparison the old version text was put back, because it is part of the digest |
| Engine version | lab 3.18.0, pushed 3.19.0, local 3.21.0 |

**Statements in the reviewed documents that are no longer true**

| Document | Said | Now |
|---|---|---|
| opening-rule.md | Unrelated warnings take 60 to 290 ms | See section 3 |
| opening-rule.md | Two observations two minutes apart show a lasting fault | Three results in a row over 120 seconds, none missing |
| opening-rule.md | Two observers are two sources | Only when machine, exit and measured thing differ |
| scenarios-41.csv | One class "unavailable telemetry" | Four classes, [scenarios-41.csv](scenarios-41.csv) |
| tests-review.csv | Eight path rows rest on events nobody sends | Three do, [tests-93.md](tests-93.md) |
| tunnel-checks.md | "The checking point stopped", "the overlay is at fault" | Revision 2, [tunnel-checks.md](tunnel-checks.md) |
| architecture-tables.* | "Each tenant sees only its own rows" | Not true for the value `*`; revision 2 in `arch/` |

They are corrected in this folder. The folder of 27 December now carries a note that points here.

## 2. What was found, and what became of it

The findings of the assessment (A to L) have their own table in [reasoning-contract.md](reasoning-contract.md).

| # | Finding | Result | Code | Test |
|---|---|---|---|---|
| 2A | Missing evidence for a cause may hide a real fault | **Checked, no such case found** in the 30. Seven open a case from the other evidence, six hold one warning only, seventeen hold no collected event | none needed | `test_collected_shapes.py` (30 rows) |
| 2B | Two observer names are not two sources | **Reproduced, corrected** | `engine._two_sources_agree`, `_one_measurement` | `test_lasting_checks.py`: two names on one machine or one exit are one place |
| 2C | "Two minutes" from two readings | **Reproduced, corrected** | `check_recovery.lasting` | `test_what_does_not_show_a_lasting_fault`: seven rows, among them failure, healthy, failure; missing; late; repeated |
| 2D | A slow path from one place was always an event | **Reproduced, corrected.** Opens when it lasts; one slow answer does not | as 2C | `test_a_much_slower_path_opens_once_it_lasts`, `test_a_lossy_path_seen_from_one_place_opens_once_it_lasts` |
| 2E | Eight "fixture problem" rows without proof | **Done**, table below | none | `test_collected_shapes.py` (8 rows + 1) |
| 2F | No way back once the rule is always on | **Answered**: the earlier build is the way back | none | [rollback.md](rollback.md), measured both ways: both versions take over the same cases, and leave out the same 9 (wireless, or no named device) |
| 2G | What a pattern needs | **Already so, more tests** | `engine._pattern_opens` | `test_significance_pattern.py`: 12 harmless rows, real device messages, no relationship, contradiction, two tenants |
| 3 | 4.8 times slower | **Reproduced. A real cost, not noise. Corrected** | `engine._may_complete_a_pattern`, `ComponentMemo` | section 3 |
| 4 | The tunnel table claimed too much | **Documentation error, and the engine had the same gap. Both corrected** | `check_recovery.all_failing`, signature `checking-side`, `casebrief/together.go` | `test_tunnel_checks.py` (12), engine-to-ticket chain `every-check`, `one-remote-check` |
| 5 | Two ways of check results mixed up | **Documentation error.** They are separate; one has no event at all | `api` no longer runs the checks; a lost delivery is tried again | `collectors/probe_events_test.go`; traces in [tunnel-checks.md](tunnel-checks.md) |
| 6 | Architecture tables | **Revised, still a design** | not implemented | [architecture-tables-test.sql](architecture-tables-test.sql), 35 checks passed |
| 7 | 93 changed tests | **Done**, with three corrections to my earlier list | 5 comparisons now run under both rule sets, 11 memory tests use the current rules | [tests-93.md](tests-93.md) |
| 7 | **Found by me while checking the 93 tests:** many tests about the shape of a case had skipped silently, because the stored examples are warnings and a single warning opens no case | **Corrected.** Each example now runs as stored and at high severity. Tests that get at least one case: 1,121 before, 1,259 now. Skipped: 97 before, 25 now | `stored_windows` in `test_fixtures.py`; a list of the examples that open nothing on purpose | `test_heartbeat_touch_p3.py`, `test_fault_claim_c4.py`, `test_admin_link_change_385.py`, `test_sdwan_controller_fan_in.py` |
| 7 | E11a could pass on empty windows | **Reproduced, corrected** | `assert_real_workload`: 200 cases, 20 causes, 2 parts and 5 events per case at least | a second test shows that it refuses an empty and a trivial workload |

### The 41 scenarios

| Class | Number | A case opens from what is collected |
|---|---|---|
| Observable fault, evidence for the named cause missing | 7 | 7, under a more general cause or "unknown" |
| Observable degradation, one warning only | 5 | 0 |
| No observable operational condition | 1 | 0 |
| Collection gap | 16 | 0. Correlix cannot see these today |
| Unsupported fixture word and collection gap | 1 | 0 |
| Stored with another severity or name than the parser sends | 8 | 7 |
| Expected quiet | 2 | 0 |
| Real missed condition | 1 | 1, since the pushed candidate |

Each row: [scenarios-41.csv](scenarios-41.csv), written from the tests' own tables. **The 17 gaps are the honest limit of this product today**: optical line equipment, firewall sessions, Kubernetes, NAT pools, Wi-Fi noise and others. Four of them would still show as "port lost its light" when the fault takes the light away (tested).

### The eight rows, from a device message to a result

| Scenario (added) | Message given to the parser | Rule and the makers it claims | Event sent | Stored example now | As a device sends it |
|---|---|---|---|---|---|
| mac-flap (23 Jun) | `%SW_MATM-4-MACFLAP_NOTIF … is flapping between port …` | `syslog.mac.flap`: Cisco, Arista | `mac_flap`, high | no case | MAC flap, confirmed |
| mac-flap with spanning tree (23 Jun) | as above, and `%SPANTREE-5-TOPOTRAP …` | and `syslog.stp.topology_change` | high, and warning | spanning tree change, confirmed | the same |
| evpn-l2-loop (24 Jun) | `%EVPN-3-BLACKLISTED_DUPLICATE_MAC …` | `syslog.evpn.mac_move`: Arista, Cisco | `evpn_mac_move`, high | no case | EVPN loop, confirmed |
| dirty multifiber (2 Jul) | `%OPTICS-3-RX_POWER_LOW …`, `%PORT-4-CORRECTED_FEC …` | `syslog.port.dom_rx_power_low`, `…fec_corrected_rate_high`: no maker named | high, and warning | dirty multifiber, suspected | weak optical signal, suspected. Nobody collects the inspection that saw the dirt |
| optical receive degraded (26 Dec) | as above | as above | high, and warning | weak optical signal, suspected | the same |
| error correction hides a fault (2 Jul) | `%PORT-3-FEC … uncorrectable codewords …` | `syslog.port.prefec_ber_rising`: no maker named | high | suspected | the same |
| hot module (2 Jul) | `%OPTICS-3-TEMP_HIGH …` | `syslog.port.dom_temperature_high`: no maker named | high | suspected | the same |
| SD-WAN control lost (2 Jul) | `%Viptela-…: control-connection-state-change new-state:down …` | `syslog.sdwan.control_connection.down`: Cisco, from documentation | `controller_control_connection_loss`, **warning** | no case | no case from the device alone. The controller reports the same loss as **high**, and that opens one |

All eight stored examples were written by hand, and so were the messages above, after the makers' documented formats. The registry says the same: it marks the examples for MAC flap, EVPN and low light as "synthetic". The severity belongs to one rule and one way of collecting. The last row shows why: the same loss is a warning in one source and high in another. The four optical rules name no maker, and the lab has no optical port. **What a real optical device sends is not proven.**

## 3. Speed

The slowdown was real, it is explained, and it is corrected in the candidate. Numbers, cause, absolute cost and limits: [speed.md](speed.md).

## 4 to 6

[tunnel-checks.md](tunnel-checks.md), [delivery.md](delivery.md), [architecture-tables.md](architecture-tables.md), with the draft tables (`.sql`), their checks (`-test.sql`) and the result (`-test.out`).

## 7. The 93 tests

[tests-93.md](tests-93.md): every real difference, its class, and what covers the current rules.

## 8. The seven decisions and their limits

| Decision | Still holds |
|---|---|
| Network Operations is the default queue; a person is assigned only when somebody assigns one | Yes |
| Warning becomes medium; the original is kept; no priority or delivery follows from it | Yes |
| Port alarms are only watched for seven days, delivery off | Yes. The week ends 2 January |
| No optical faults in a lab without optical ports proves nothing about optical collection | Stated above |
| Counting repeated faults is not the automatic document, which stays unfinished | Yes |
| Missing recovery evidence makes no new occurrence | Yes, tested |
| Names of participants come from you | Yes. No names are filled in |
| The ten-second reading target is not proven | Not measured with people. No claim is made |

## 8a. Found late: the correction of slow paths (2D) had a defect, and the lab data shows a weakness

On 28 December the lab opened 66 cases in 13 hours, all for one slow answer of a check. I sent the 6,392 raw results of those hours through both engines.

| **Measured**, same raw results | Lab build | `af482e1b8` | `b1d153189` | **`dd27afeb4`** |
|---|---|---|---|---|
| Records that could open a case | 40 | 25 | 17 | 2 |
| **Cases** (records of one slow period belong to one case) | 40 | not counted | 9 | **2** |
| Records for an answer that was in fact FASTER than usual | 0 | **7** | 0 | 0 |
| First cause named | internet provider, suspected | none | none | none |

(66 in the lab and 40 here, because two programs send each check in the lab. That is corrected in the candidate too.)

- **The defect.** After one slow answer, answers faster than usual kept the slowness open, and three of them counted as "lasting". Corrected in `f11d3d6e8`. Five new tests fail without it.
- **The weakness.** The rest were real but tiny: 0.9 to 2.7 ms above a usual 2 to 4 ms. You approved a minimum with eight conditions. It is built locally: an answer counts from 2 ms or 3 % above the usual one.
  The definition, the examples it would have missed the first way, the comparison of three versions and what it gives up are in [minimum-response-time.md](minimum-response-time.md). An earlier version of this section described the minimum wrongly and is replaced.

**Did my own tests cause these cases?** Partly possible, not shown. They ran on the lab machine. Up to 28 Dec 05:36 the lab opened 2.3 such cases an hour while the machine load was 4 to 8, 4.4 at 8 to 12, and 7.3 above 12 (it has 4 processors).
But in the next full run (28 Dec 07:35 to 11:08, load 9.5 in the middle) it opened only 0.8 an hour, fewer than without any run, and in the repeated run (11:20 to 14:06, load 10.8) 1.8 an hour, about the same as without one. So only the heaviest run stands out, and a daily maintenance job fell into that one.
Correction: an earlier version of this text said that my tests caused part of the cases. Details: [minimum-response-time.md](minimum-response-time.md), section 7.

## 9. Final tests

**Measured** on the lab machine, on the final commit `6a2f75a29`, 28 December 11:20 to 14:06 UTC. Everything ran again after the last change.
**21 of 22 steps pass. One test fails**, the timing limit named below.

| Check | Command (short) | Result |
|---|---|---|
| Engine | `pytest` in `src/correlation`, two halves | 7,376 passed, 25 skipped, 3 expected failures, **1 failed** |
| Engine code rules | `ruff`, `mypy main.py`, `bandit -ll` | 0 findings |
| Backend | `go test -count=1`, root package in 3 parts, then the other 230 packages | root package: 2,761 passed, 98 skipped, 0 failed; all 230 others pass |
| Backend with a throwaway Postgres 16 | `go test -tags=pgintegration`, 4 parts, 4 databases | all 4 parts pass, 0 failed (2,867 root tests listed) |
| Backend build, `vet`, `golangci-lint` | `scripts/ci-backend-guard.sh` | 0 issues |
| Browser code | `tsc --noEmit`, `vitest run` | 0 errors; 6,645 passed in 449 files |
| Browser, whole pages | `npm run e2e` | 302 passed, 3 skipped (they only make pictures) |
| Repository tests | `pytest`, 186 files, each alone | 4,927 passed, 84 skipped, 1 left out, 0 failed |
| Licence headers, licence rules, secrets | `spdx-headers.py`, `licensing-gate.py`, `gitleaks` over the 34 commits | pass, pass, nothing found |

Versions: Go 1.26.12, Python 3.12.14, Node 22.23.1, golangci-lint 2.14.0.

**The one failure.** `test_the_trap_lane_stays_inside_its_stated_budget`: reading device alarms may take 2.0 times as long as the older code; here it took 2.05 (alone 2.07 to 2.11). It fails on this machine with the lab build too, and passed on GitHub.
That code and the test are the same as in the lab build. I did not change the limit. It is a repeatable result on this machine, not a random one.

**The first full run** was on `dd27afeb4` (07:35 to 11:08 UTC). It found one mistake of mine: a line in the report code dropped an error without a reason, which a code rule forbids. `6a2f75a29` corrects it; printed values are the same.
A licence test failed there once because I ran two halves of the tests in one folder: some licence tests write a probe file into the source tree for a few seconds. With separate folders it passes.

**Skipped, and why**
- Engine 25: 10 need a real ClickHouse or are speed checks for the nightly run; 15 are examples that open no case or send no signal.
- Backend 98: most need a database and run in the Postgres step; the rest need a live server that is not allowed here (ClickHouse, sign-in providers).
- Repository 84: no `helm`, no built install bundle, no built page folder, no `.env` in a test folder.
- Left out: the Vector test of the log filter, because it exhausts the memory of this machine. GitHub runs it.

**Not run here, only on GitHub:** `go test -race`, `govulncheck`, the ClickHouse tests, the Vector test, install and Helm checks. The 34 local commits have **not** been on GitHub, so nothing here says that GitHub's checks pass.

## 10. What is still open

The numbers are those of the one decision list in [README.md](README.md). A row without a number needs no decision.

| Open | Who |
|---|---|
| **Decision 2** (accepted 29 December). The rules that suggest a cause changed (3.20.0). Four changes: no cause from a check alone; "checking side" is new; "likely" needs an independent, related source; another port of the same device no longer confirms a link fault. The repository asks for your approval of such changes | you |
| **Decision 6.** A log and a poll of the SAME router counted as two sources. **Corrected later the same day** (engine 3.22.0): one device is one source. My earlier advice to leave it was wrong. [confirmations.md](confirmations.md) | you, to approve the engine version |
| **Decision 7** (accepted 29 December). Seven signatures confirm a fault when the second source is only background, such as more traffic: IS-IS flap, spanning tree, gateway takeover, MAC flap, tunnel endpoint, EVPN loop, disabled port. **Corrected later the same day** (engine 3.22.0): [confirmations.md](confirmations.md). Five signatures can no longer be confirmed | you, to acknowledge the five |
| **Decision 14.** The event from the path trace: I propose none, because it would repeat what the check says | you |
| **Decisions 3 and 4** (3 accepted, 4 stays off, 29 December). The smallest relevant rise of a response time. Built locally after your approval. I recommend to accept it. A path that is slow every other minute has its own rule, off by default: [intermittent.md](intermittent.md) | you |
| **Decision 11.** Architecture tables: 180 and 90 days, and who may approve a source | you |
| **Decision 13.** Two real reviewers, twelve readers, and one real service address for a check of a customer's path | you |
| Response time and error rate from applications and load balancers carry no run of results, so they cannot show "lasting" yet | me, later |
| **Decision 12.** After an engine restart, open wireless cases and cases that name no device were not taken over. **Corrected later the same day** for wireless; a case that names nothing is counted and named. The lab build still has the gap: [rollback.md](rollback.md) | done, not deployed |
| When all remote checks fail and the control is healthy, each check has its own case; the shared part is not named | me, later |
| The first failures of a shared outage open their own cases and join a few minutes later | me, later |

## 11. Proposal for the lab, nothing done yet

**Replaced on 29 December by [lab-deployment.md](lab-deployment.md).** The text below is the first proposal.

**Before:** 1. Dated tags on the three images in the lab now. 2. A note of the open cases. 3. 24 hours of delivery measured on the old build (it runs already and needs no change).

**Change:** 4. Put the new api, frontend and correlation images and the compose file in place, together: the api holds the new sentences. Ticketing and all delivery stay off. `.env` keeps `CORR_SIGNIFICANCE=1` for the way back. 5. Run `deploy-qualify.sh`, which proves that the engines consume.

**Watch for 24 hours:** 6. Results delivered: 480 expected per hour from one program, at least 99 %. 7. Cases opened, compared with the day before: each new or missing one is read by a person, the number is not a goal. 8. Time per engine round and memory, against the day before.

**Go back at once if:** an engine stops consuming for 5 minutes; delivery is below 97 % for 30 minutes; a round takes longer than 5 seconds for 10 minutes; or a real fault has no case.

**Way back:** the dated images and the older compose file, as in [rollback.md](rollback.md). Then one test of that way back on purpose, because it has never been tried with open cases.
