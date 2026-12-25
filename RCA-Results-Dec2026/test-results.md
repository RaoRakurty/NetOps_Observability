<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Test results

Draft pull request 661, commit `f5e6e2976`, 25 December 2026. **All 43 GitHub checks pass.**

| What you asked for | Result on GitHub |
|---|---|
| Race detector | Pass: every package, and the main package in 4 parts |
| Postgres integration, with tenant isolation | Pass |
| ClickHouse integration | Pass, none skipped |
| Correlation engine on Python 3.12 | 6,379 pass, 97 skipped, 4 expected failures |
| Vulnerability scans | Pass: no reachable vulnerability in Go; Python, npm, Trivy, licences and secrets pass |
| Memory-heavy parser test | Pass. It is one of 4,944 repository tests that pass; 63 skipped |
| Frontend | 6,631 unit tests pass; 299 browser tests pass, 3 skipped |
| Installation from zero, with TLS, restart and recovery | Pass |

## Failures on the first commit, and their causes

| Check | Cause | Correction |
|---|---|---|
| Type check of the engine | One value could be empty, and the code did not say so | Guarded |
| Telemetry catalogue | Six cloud events had no plain name | Names added |
| Engine gate | It repeats the type check | None needed |

## Skipped checks

| Skipped | Why |
|---|---|
| Engine: 76 heartbeat, 2 fault-claim, 9 parser-identity cases | The stored scenario or parser line produces no case or signal to test |
| Engine: 7 ClickHouse tests of the engine itself | They need a database address that this job does not have. **No GitHub job runs them.** The backend's ClickHouse job is separate |
| Engine: 2 speed tests | They run every night. Last night they passed, on `main` |
| Engine: 1 carried-edge speed test | It measures wall-clock time and is skipped in this job |
| Repository tests: 63 | Many need a built customer bundle, a storage service or a tool that this job does not have |
| Browser: 3 | Screenshot helpers |
| Iris release gates | Reported here, enforced only at a release |

## Two weak tests

- One engine test failed once in a partial run on this computer and passed in the next four. Its name was not recorded. It did not fail on GitHub.
- `test_health_sidecar_174` fails when the suite takes more than about ten minutes, because an unrelated and correct warning appears. The same test is on `main`.
