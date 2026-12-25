<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# RCA results, December 2026

Results of the RCA report quality work, 2026-12-24 and 25 and 25 and 25. All cases, devices and addresses are invented.

**Status:** the code is in [draft pull request 661](https://github.com/RaoRakurty/NetOps_Observability/pull/661), commit `f5e6e2976`. All 43 GitHub checks pass. Nothing was merged or deployed, and the ten-second reading test has not been run with people.

| Result | File |
|---|---|
| Confirmed incidents and tickets: all 15 scenarios, before and after | [confirmation-validation.md](confirmation-validation.md) |
| Reports, screens, paths and tickets, before and after | [before-and-after.md](before-and-after.md) |
| Test results, with skipped checks listed separately | [test-results.md](test-results.md) |
| Release readiness, limits and open decisions | [release-readiness.md](release-readiness.md) |
| Weak-link confirmation: every changed verdict | [weak-link-confirmation.md](weak-link-confirmation.md) |
| Four corrected signatures and seven cloud mappings | [signature-corrections.md](signature-corrections.md) |
| Signature coverage | [signature-coverage-matrix.md](signature-coverage-matrix.md) |
| Signature wording: old text, new text and reason | [signature-wording-audit.md](signature-wording-audit.md) |
| Plan for the blocked signatures | [signature-roadmap-groups-b-e.md](signature-roadmap-groups-b-e.md) |
| How the report text is made | [rca-case-brief.md](rca-case-brief.md) |
| Ten-second reading test: rules | [rca-comprehension-test.md](rca-comprehension-test.md) |
| Ten-second reading test: the fifteen reports | [reading-test-reports.md](reading-test-reports.md) |

## Full PDF reports

| Case | Before | After |
|---|---|---|
| Failed check, firewall logged the denial | [before](pages/1-block-verified-before.pdf) | [after](pages/1-block-verified-after.pdf) |
| Failed check, trace stops getting replies | [before](pages/2-location-unknown-before.pdf) | [after](pages/2-location-unknown-after.pdf) |
| Tunnel down, no trace | [before](pages/3-topology-only-before.pdf) | [after](pages/3-topology-only-after.pdf) |

## Web pages

`pages/` holds the same package as web pages. GitHub shows those files as source code. To use them, download the folder and open:

| Page | File |
|---|---|
| Review package | `pages/index.html` |
| Validation sheet for the independent engineer | `pages/validation-sheet.html` |
| Task tracker | `pages/tracker.html` |

Not in this folder: the wireless privacy design, and the answer key of the reading test, which is held back until the engineer has answered. The reading test page needs the answers to give a score, so they are in its source code: do not send the engineer or the operators to this folder.
