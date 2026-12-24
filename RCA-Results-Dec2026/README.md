<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# RCA results, December 2026

Results of the RCA report quality work, 2026-12-24. All cases, devices and addresses are invented.

**Status:** built and tested locally at commit `6816f13d0`. That code is not in this repository yet: this folder holds the results only. Phase 3 is not signed off, the ten-second reading test has not been run with people, and nothing was deployed.

| Result | File |
|---|---|
| Reports, screens, paths and tickets, before and after | [before-and-after.md](before-and-after.md) |
| Test results, including what failed and what was not run | [test-results.md](test-results.md) |
| Release readiness, Group A results, limits and open decisions | [release-readiness.md](release-readiness.md) |
| Signature coverage | [signature-coverage-matrix.md](signature-coverage-matrix.md) |
| Signature wording: old text, new text and reason | [signature-wording-audit.md](signature-wording-audit.md) |
| Plan for the blocked signatures | [signature-roadmap-groups-b-e.md](signature-roadmap-groups-b-e.md) |
| Ten-second reading test: rules | [rca-comprehension-test.md](rca-comprehension-test.md) |
| Ten-second reading test: the twelve reports | [reading-test-reports.md](reading-test-reports.md) |

## Full PDF reports

| Case | Before | After |
|---|---|---|
| Failed check, firewall logged the denial | [before](pages/1-block-verified-before.pdf) | [after](pages/1-block-verified-after.pdf) |
| Failed check, trace stops getting replies | [before](pages/2-location-unknown-before.pdf) | [after](pages/2-location-unknown-after.pdf) |
| Tunnel down, no trace | [before](pages/3-topology-only-before.pdf) | [after](pages/3-topology-only-after.pdf) |

## Web pages

`pages/` holds the same package as web pages. GitHub shows those files as source code. To use them, including the reading test itself, download the folder and open `pages/index.html`.
