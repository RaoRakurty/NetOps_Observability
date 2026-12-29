<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Corrections of 28 December, evening

The answer to the latest review, point by point. **The code is in draft pull request 661. It ran on one machine and in GitHub's checks, never in the lab. Nothing is deployed or merged.**

## 1. Versions

| | Commit | Engine |
|---|---|---|
| Baseline of the review | `6a2f75a29` | 3.21.0 |
| **Final candidate, and head of draft pull request 661** | **`06cc8b5bc`**: 15 commits on the baseline, 50 on the earlier head. Still a draft, auto-merge off | 3.22.0 |
| Earlier head of the pull request | `b4fbcd1ae` | 3.19.0 |
| Lab | `e930296c7`, not changed for this work | 3.18.0 |

## 2. What became of each point

| Point | State | Code | Test that fails without it |
|---|---|---|---|
| Troubleshooting names a place that the report does not verify | **Reproduced and corrected** | `9e0fd0ffe`, `564303f25` | `location_surfaces_test.go` and `locationSurfaces.test.tsx` compare the report, the document, the troubleshooting page and the side panel on one set of cases |
| P-CASE3: an older BGP condition displaces the failure | **Reproduced and corrected.** It is shown as a separate finding with its own time. The case page also named its router as the affected device, and the path drawing left out the edge that failed | `9e0fd0ffe`, `3aa8b5bc6`, `9c2104bce` | `locationSurfaces.test.tsx`, `topology_context_test.go` |
| P-CASE1, 3, 6, 7: wording | **Corrected** | `9e0fd0ffe` | tests of `internal/casebrief` |
| P-CASE4 and 5: ask for the state, assume nothing | **Corrected** | `9e0fd0ffe` | the same |
| P-CASE6 opens no case | **Already so.** The stored case was replayed: the login with the CPU reading, and the CPU reading alone, open nothing | | `test_stays_an_event` |
| Decisions 6 and 7: unsupported confirmation | **Reproduced and corrected**, engine 3.22.0. 16 of 51 confirmed examples go down, each with its reason: [confirmations.md](confirmations.md) | `84c9efa2d` | `test_what_may_confirm.py` |
| Decision 4: slow again and again | **Built, off.** Measured on new examples; my advice is not to turn it on yet: [intermittent.md](intermittent.md) | `dcc00ba97` | `test_intermittent.py` |
| Decision 11: architecture tables | **Design corrected**, revision 3, 64 checks pass on a throwaway database. Nothing is built: [architecture-tables.md](architecture-tables.md) | design only | [the checks](architecture-tables-test.out) |
| Decision 10: five manual promotions | **List ready, lab not touched**: [promotions.md](promotions.md) | | |
| Decision 12: open cases after a restart | **Corrected** for wireless cases. A case that nobody continues is counted and named | `1b4758a6b` | `test_ownership_seed_155.py` |
| Way back | **Plan and offline checks. Not proven**, no drill was done: [rollback.md](rollback.md) | | |
| Delivery, 24 hours | **Measured on the lab build**: [delivery.md](delivery.md) | | |
| Seven cases, new documents and pictures | **Made again** from the final candidate: [temporary branch](https://github.com/RaoRakurty/NetOps_Observability/tree/review/lab-cases-2026-12-28) | | |

### What the tests must tell apart

| Not the same | Cases of the test | Fails when the rule is taken out |
|---|---|---|
| The object that failed, and the device that reported it, the far ends of its sessions, a device with an older condition, a device with a CPU reading | One edge failed. Four other devices are in the case | Yes, for the older condition. For the others the test compares the names directly |
| The number of failed devices, and the devices the engine lists or the topology knows | "1 device", and the four others counted apart. One more device is known only to the topology | Yes |
| A measured path, known links, a trace that is not this case's, and no trace at all | Four cases with the same failed check | Yes, for the trace that is not this case's |
| A count of low-severity records, and an incident | 48 records on 12 objects, 3 devices listed: "No incident", no device, no place, no action | Yes |

`case_roles_test.go` writes the cases with the server's own code and checks the document. `caseRoles.test.tsx` shows the same cases on the overview, in troubleshooting, on the case page and in the browser print. Commit `2e9464443`.

## 3. Found while making the documents and pictures

The localization sentence was not the only contradiction. With the lab's own cases on the new pages, these were wrong too. All are corrected and compared again in the seven cases. The last ones were found only by looking at the pictures, not by a test, so there may be more.

| Page said | Report said | Correction |
|---|---|---|
| P-CASE1: possible cause "packet loss or link instability", owner "SD-WAN vendor" | "SD-WAN controller unreachable", owner NOC | Every part of the page repeats the report's cause and owner. A lost controller connection is no packet loss |
| P-CASE1: 8 devices. P-CASE3: "7 devices, 1 peer", and "affected device EDGE-G" | Four edges. One edge, EDGE-B | The page counts the devices of the failure the report speaks of; other devices with events are counted apart, `3aa8b5bc6` |
| P-CASE3: "Showing 3 affected devices", and the drawing shows EDGE-E, F and G | EDGE-B failed | "3 devices with evidence, the most serious first". EDGE-B is drawn first, on the page and in the document, `9c2104bce` |
| P-CASE7: "No trace is attached", and below it "A measured path is attached" | No trace. The path was measured after the case, by another check | The page leaves that path out, as the document did, `99a21e8a6` |
| Time panel: "isolated the root domain" | "Location not verified" | The panel says "isolated" only for a confirmed fault |
| P-CASE2: a fault is suspected (time panel and Iris) | No fault: the restart accounts for it | Both read the evidence as the report does, `8fdf277f9` |
| P-CASE2, 4, 5, 6: later sections of the document say "origin of the failure" and "failed component" | "Origin of the change", in the first lines of the same document | One sentence everywhere, `f07aa9e0f`. General passages, such as definitions and ticket rules, still say "the fault" |
| P-CASE4: a step asks for the "flap trigger" after one event | The event does not record the new state | The step asks what changed the session |
| P-CASE7: 9 devices affected | No incident | "No incident", no device |
| The narrow case panel cut off part of its content | | Corrected, measured at three widths |

**The complete run then found four leftovers of these corrections,** all corrected in `ac0ad8daf`: the stored ticket samples still had the old BGP check, Iris still had the old copy of five help pages, one type error, and two lint findings. The tickets now ask for the current state, the last reset reason and the times of recent state changes, as the report does.

**GitHub then found a fifth:** a generated page counted 104 enabled signatures instead of 105. My local list did not hold the tests of the telemetry catalogue. They are in it now. Corrected in `06cc8b5bc`, which changes no code.

**One difference remains.** The case list reads only the stored row, so after a restart it can still say "suspected" where the report says that no fault is established (P-CASE2). The engine must decide that when it writes the case: tracker 567.

**A correction to what I published.** I wrote that the troubleshooting page contradicts the report on a normal case page of the lab. The lab's own reports hold the topology statement that prevents it there. The contradiction showed in the overview panels, and where the report was not loaded. The pictures from this morning also showed the short case number of the real cases under "RCA ID"; the new ones do not.

## 4. Two defects found in the lab build, not corrected

- **The page of the running count shows an old, closed record** (P-CASE7). After a restart the count starts at version 1 again, and the page takes the highest version. Tracker 565.
- **The audit trail answers 503** to a platform administrator who asks without `system=hide`. Tracker 566.

## 5. What supports the detector, and what does not

- **The published list of 51, 10 and 2 cases, and the 15 cases of the lab version that one FASTER answer opened,** support correcting the detector: a check that answers faster is no fault. They come from the lab's own answers.
- **They do not validate the new engine.** The lab had no confirmed fault in those hours, and the engine never ran there. That faults are still found is shown only on generated examples.

## 6. Tests of the final candidate

All of it ran on commit `2e9464443`, 28 December, 22:23 to 23:34 UTC, on the machine that also runs the lab. The head `06cc8b5bc` adds one generated page and two test descriptions; the tests they belong to ran again.

| Check | Command | Passed | Failed | Skipped |
|---|---|---|---|---|
| Engine | `pytest`, all 269 files, in three parts | 7,638, and 3 expected failures | **1** | 25 |
| Engine lint | `ruff`, `mypy`, `bandit` | yes | 0 | |
| Go, main package | the compiled test program, in three parts | 2,763 | 0 | 98 |
| Go, all other packages | `go test ./...` | 230 packages | 0 | |
| Go lint, build and vet | `scripts/ci-backend-guard.sh` | yes | 0 | |
| Postgres, with tenant isolation | `go test -tags=pgintegration`, four parts | 3,980 | 0 | 15 |
| Frontend | `tsc`; `vitest run` | 6,674 | 0 | 0 |
| Browser | `npm run e2e` | 302 | 0 | 3 |
| Repository | `pytest tests`, 185 files | 4,896 | 0 | 84 |
| Repository, the file that runs Vector | `tests/test_syslog_packs.py`, on `c0c5e95b3`; it takes 99 minutes and nothing it reads has changed since | 31 | 0 | 0 |
| Telemetry catalogue, metric contract, production build | `pytest` in `telemetry-catalog`, on `06cc8b5bc`; `audit_metric_contract.py`; `npm run build` | 988 | 0 | 0 |
| Secrets, licences, tracker | `gitleaks` over all 50 commits, `spdx-headers.py`, `licensing-gate.py`, `tracker_staleness.py` | yes | 0 | |

- **The one failure is the known one:** `test_the_trap_lane_stays_inside_its_stated_budget` measured 2.11 against its limit of 2.0. It also fails with the lab build on this machine. The limit is unchanged.
- One general test is left out here, because it needs more memory than this machine has: `test_vector_unit_tests_prove_the_vrl_matches_the_python_screen`. GitHub runs it.
- The run before, on `c0c5e95b3`, found the four leftovers of section 3. One browser test timed out in it and passed alone; it passed in the final run too.
- This machine cannot run the race detector, the vulnerability check, the ClickHouse tests and the installation. GitHub does, and passed.
- **Speed:** in the largest burst (1,800 events) the candidate needs 148 to 351 ms more than the lab build, up to 1.2 % of a 30-second round. See [speed.md](speed.md).

## 7. What stands between this and the lab

1. **GitHub's checks:** **done.** All 44 pass on `06cc8b5bc`, 29 December, 00:56 UTC. They include what this machine cannot run: the race detector, the vulnerability check, ClickHouse and the installation. The [pull request](https://github.com/RaoRakurty/NetOps_Observability/pull/661/checks) lists them. The run before, on `2e9464443`, passed 43 of 44.
2. **The reader of device alarms** fails its time limit on this machine, which also runs the lab, and on the lab build too. It passes on GitHub. The limit is unchanged.
3. **Your acknowledgement** that five signatures can no longer be confirmed ([confirmations.md](confirmations.md)).
4. **Your yes to the lab** (decision 5), with a way back that was tried once in the lab, delivery off ([rollback.md](rollback.md), section 4).

**Proposed rollout, lab only, delivery off:** pin the four images and the compose file; list the open cases; put the candidate in place; prove that the engines consume; watch 24 hours; do the drill; count delivery for 24 hours. Go back at once if an engine stops for 5 minutes, delivery is below 97 % for 30 minutes, a round takes longer than 5 seconds for 10 minutes, or an open case disappears without being named in the log.
