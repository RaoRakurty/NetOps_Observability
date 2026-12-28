<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# RCA results, December 2026

Results of the RCA report quality work, 24 to 26 December 2026. All cases, devices and addresses are invented.

**Status:** this folder describes code commit `e930296c7` of [draft pull request 661](https://github.com/RaoRakurty/NetOps_Observability/pull/661). All 44 GitHub checks passed on it, see [test-results.md](test-results.md). The pull request is not merged. Since 26 December that commit runs in one lab; nothing runs in production.

**For review, 28 December:** [lab-review-2026-12-28/](lab-review-2026-12-28/README.md) holds the answers to the follow-up review, the minimum rise of a response time, and the open decisions. It replaces the folder below where they differ.

**Earlier, 27 December:** [lab-review-2026-12-27/](lab-review-2026-12-27/README.md) holds the changed rule for opening a case, the owner decisions, the tunnel checks and the proposed tables.

## Remaining limitations

- No operator has taken the reading test, and no independent engineer has checked the cases. The 95 % goal is not claimed. The test material is kept private.
- Except for the two `lab-review` folders, nothing here was observed on a live network. The other results come from invented events.
- An older collector does not send its check interval. The engine then estimates the interval from the results, which is less exact until several have arrived.
- A page whose case has a path fault is not resolved automatically, because the coverage of path monitoring cannot be verified yet.
- An optic that is only hot is named "transceiver temperature high while errors rise". The missing errors are listed under it.
- A case that holds only a "no light" event or a similar single port error opens no ticket, even when the event is critical.
- 47 of 104 signatures cannot match yet, because their events are not collected. 27 of them are P0. See the coverage matrix and the plan.
- Correlix does not collect firewall connection records from live devices yet, so example 3 cannot occur on a live network today.

| Result | File |
|---|---|
| The two path defects: reproduction, correction, tests | [path-identity-and-time.md](path-identity-and-time.md) |
| Eighteen examples with PDFs, before and after | [examples.md](examples.md) |
| Tickets and notifications, before and after | [tickets-and-notifications.md](tickets-and-notifications.md) |
| Which evidence names a physical cause | [physical-cause-claims.md](physical-cause-claims.md) |
| Paths, before and after | [before-and-after.md](before-and-after.md) |
| Confirmations and tickets: 115 and 15 scenarios, every changed result | [confirmation-validation.md](confirmation-validation.md) |
| Test results, with skipped checks | [test-results.md](test-results.md) |
| Release readiness, rollback, measurement plan | [release-readiness.md](release-readiness.md) |
| Weak-link confirmation | [weak-link-confirmation.md](weak-link-confirmation.md) |
| Four corrected signatures and seven cloud mappings | [signature-corrections.md](signature-corrections.md) |
| Signature coverage | [signature-coverage-matrix.md](signature-coverage-matrix.md) |
| Signature wording | [signature-wording-audit.md](signature-wording-audit.md) |
| Plan for groups B to E | [signature-roadmap-groups-b-e.md](signature-roadmap-groups-b-e.md) |
| How the report text is made | [rca-case-brief.md](rca-case-brief.md) |
| Ten-second reading test: rules | [rca-comprehension-test.md](rca-comprehension-test.md) |

## Web pages

`pages/` holds the same package as web pages. GitHub shows those files as source code. To use them, download the folder and open `pages/index.html`.

The reading test is not in this folder. An earlier version of this folder held an older set of its questions; that set is retired and will not be used.
