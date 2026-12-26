<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Test results of the corrected version

Commit `e930296c7`, engine 3.18.0, 26 December 2026. **All 44 GitHub checks of [draft pull request 661](https://github.com/RaoRakurty/NetOps_Observability/pull/661/checks) passed on this commit.**

## GitHub

| Check | Result |
|---|---|
| Correlation engine | 6,729 passed, 97 skipped, 4 expected failures |
| Engine against ClickHouse | 7 passed |
| Backend, all 228 packages | Passed, also with the race detector |
| Backend against ClickHouse | Passed, 1 skipped |
| Backend against Postgres, with tenant isolation | Passed |
| Lint, security analysis, known vulnerabilities | Passed |
| Frontend type check, unit tests and build | Passed |
| All browser tests | 302 passed, 3 skipped |
| Repository tests | 4,944 passed, 63 skipped |
| New installation, restart and repair | Passed |
| Secret scan over the full history, licences, images | Passed |

## Development computer, before the push

The Postgres, complete frontend and browser runs were made on the commit before (`90813b15e`). The last commit changes engine rules and one report title; the engine, the whole backend and the RCA page tests were run again on it.

| Check | Result |
|---|---|
| Postgres, with tenant isolation, main package and time intelligence | 3,967 passed, 15 skipped |
| Frontend unit tests | 6,633 passed |
| Browser tests for RCA, Iris and cases | 83 passed, 1 skipped, 2 failed while the computer was overloaded; that file was run again alone and passed |
| Eighteen generated examples: page, PDF, ticket, notification and Iris state the same facts | Passed |
| Secret scan of the exact commit | No finding |

## What the tests found

- Three engine tests failed in the first complete run. The causes were corrected and those files pass.
- The summary for managers said "No recovery has been recorded" when the check had passed again. It now matches the rest of the report, and a test covers each state.
- The review of the generated examples found that one low-light reading still suggested a wrong optical frequency. No test had covered it. It is corrected, and a test now ranks every single port reading against the whole catalogue.
- The first browser run could not start a browser on this computer. The complete repeat is the result above.

## What the skipped tests are

- **Engine:** mainly stored inputs that produce no case, so there is nothing to compare, and the ClickHouse tests, which run in their own check.
- **Repository:** mainly tests of a built installer folder, which this change does not build. 13 tests of the engine's input topics are also skipped on GitHub, on the main branch too. Those two files were run alone on the development computer: 60 passed.
