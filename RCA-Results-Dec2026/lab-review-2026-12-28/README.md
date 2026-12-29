<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Lab review, 28 December 2026

For the reviewer. Lab names, addresses and case numbers are left out or replaced.

**Status:** the final candidate is commit `06cc8b5bc` (engine 3.22.0). It is the head of [draft pull request 661](https://github.com/RaoRakurty/NetOps_Observability/pull/661), not merged and **not in the lab**. The lab runs `e930296c7` (engine 3.18.0).
This branch holds documents only.

This is the author's own work and checking. It is not an independent approval, it shows no production readiness, and it verifies no root cause of a real case.
In these documents "you" is the owner of the product, and "I" is the author of the work.

## Start here

**[corrections.md](corrections.md)** answers the latest review point by point: what was wrong, what is corrected, what is left.

| New or changed | Question |
|---|---|
| [Seven cases](https://github.com/RaoRakurty/NetOps_Observability/tree/review/lab-cases-2026-12-28), a temporary branch | Do the document, the case page and the troubleshooting page agree now? |
| [confirmations.md](confirmations.md) | Is each of the 16 lowered confirmations right? |
| [intermittent.md](intermittent.md) | Is it right to leave the rule off for now? |
| [architecture-tables.md](architecture-tables.md), [.sql](architecture-tables.sql), [checks](architecture-tables-test.sql), [result](architecture-tables-test.out) | Revision 3 of the tables, before anything is built |
| [delivery.md](delivery.md) | Are the limits of the 24-hour measurement clear? |
| [rollback.md](rollback.md) | Is the way back complete? It is a plan, not proven |
| [promotions.md](promotions.md) | May the five promotions by hand be undone? |

Unchanged, or changed only where a later correction applies: [follow-up-review.md](follow-up-review.md), [reasoning-contract.md](reasoning-contract.md), [minimum-response-time.md](minimum-response-time.md), [findings-22.md](findings-22.md), [stored-cases.md](stored-cases.md), [before-after-text.md](before-after-text.md), [before-after-all.txt](before-after-all.txt), [scenarios-41.csv](scenarios-41.csv), [tests-93.md](tests-93.md), [speed.md](speed.md), [tunnel-checks.md](tunnel-checks.md), [signature-coverage-matrix.md](signature-coverage-matrix.md).
The before and after texts in `stored-cases.md`, `before-after-text.md` and `before-after-all.txt` were made with `6a2f75a29`. The text of the final candidate for the seven cases is on the temporary branch.

**Inside the pull request,** next to the code they describe:

| Document | Holds |
|---|---|
| [correlation-engine.md](https://github.com/RaoRakurty/NetOps_Observability/blob/feat/rca-brief-phase0-1/NetOps_Observability/docs/design/correlation-engine.md) | How the engine groups, ranks and confirms |
| [directed-topology-rca.md](https://github.com/RaoRakurty/NetOps_Observability/blob/feat/rca-brief-phase0-1/NetOps_Observability/docs/design/directed-topology-rca.md) | When an arrow between two events may be drawn |
| [confirmation-validation-2026-12-25.md](https://github.com/RaoRakurty/NetOps_Observability/blob/feat/rca-brief-phase0-1/NetOps_Observability/docs/design/confirmation-validation-2026-12-25.md) | What may confirm a fault, with every changed result |
| [standards-mapping.md](https://github.com/RaoRakurty/NetOps_Observability/blob/feat/rca-brief-phase0-1/NetOps_Observability/docs/design/standards-mapping.md) | Which standards the engine's terms follow (new) |
| [read-an-rca-case.md](https://github.com/RaoRakurty/NetOps_Observability/blob/feat/rca-brief-phase0-1/NetOps_Observability/docs-portal/docs/investigate/read-an-rca-case.md), [rca-explained.md](https://github.com/RaoRakurty/NetOps_Observability/blob/feat/rca-brief-phase0-1/NetOps_Observability/docs-portal/docs/investigate/rca-explained.md) | The help pages for operators |
| [CHANGELOG.md](https://github.com/RaoRakurty/NetOps_Observability/blob/feat/rca-brief-phase0-1/NetOps_Observability/CHANGELOG.md) | Every change, by engine version |

## Decisions

This is the only numbered list, and it is complete. The other documents refer to these numbers. **A recommendation is mine or the reviewer's. Only "approved" is a decision of the owner. So far that is number 1 alone.**

**Needed first: 2, 3 and 7.** GitHub's checks have passed, so 5 can follow.

| # | Decision | State | Recommendation | Details |
|---|---|---|---|---|
| 1 | Push the candidate `06cc8b5bc` to the draft pull request | **Approved and done**, 28 December. The approval covers the push only: no merge, no deployment | | [corrections.md](corrections.md) |
| 2 | The four changed rules that suggest a cause (engine 3.20.0) | Built, waiting | Yes | [follow-up-review.md](follow-up-review.md), section 10 |
| 3 | The minimum rise of a response time (engine 3.21.0) | Built, waiting. The reviewer accepts it for a lab trial that can be configured, not as a default for everybody | Yes, for the lab | [minimum-response-time.md](minimum-response-time.md) |
| 4 | Paths that are slow every other minute | Built, off, measured on new examples | Do not turn it on yet | [intermittent.md](intermittent.md) |
| 5 | Lab deployment | Waiting | Yes, after 2, 3 and 7; delivery off; with the drill of the way back | [corrections.md](corrections.md), section 7 |
| 6 | A log and a poll of one router count as two sources | **Corrected** as the reviewer asked (engine 3.22.0): one device is one source | Approve the engine version | [confirmations.md](confirmations.md) |
| 7 | Background evidence completes a confirmation | **Corrected** as the reviewer asked. Five signatures can no longer be confirmed | Acknowledge the five | [confirmations.md](confirmations.md) |
| 8 | An end for incidents | Not built | "Recovered, waiting for confirmation" 30 minutes after the alarm's own recovery; a person closes it | [findings-22.md](findings-22.md), finding 19 |
| 9 | One case when monitoring loses many devices at once | Written, not connected | Yes, in the lab with delivery off | [findings-22.md](findings-22.md), finding 12 |
| 10 | Undo five lab cases that were promoted by hand | List ready, lab not touched | Yes; the cases and their evidence stay | [promotions.md](promotions.md) |
| 11 | Architecture tables | Revision 3, a design. The reviewer keeps 180 and 90 days and one administrator who approves | Accept the design; building it is a separate yes | [architecture-tables.md](architecture-tables.md) |
| 12 | Wireless cases, and cases that name no device, after an engine restart | **Corrected**, not deployed. The lab build still has the gap | Part of 1 and 5 | [rollback.md](rollback.md) |
| 13 | Two reviewers, 12 readers for the reading test, one real service address for a check of a customer's path, one independent checking place | Open | Only the owner can name these | |
| 14 | An event from the path trace | Not built | None: it would repeat what the check already says | [tunnel-checks.md](tunnel-checks.md) |

## Not done

- The candidate has never run in the lab. GitHub's 44 checks pass.
- The way back was never tried. No drill was done.
- No person has confirmed the true cause of a lab case, and nobody has taken the reading test.
- The private package and its cover page are not on GitHub. This README takes the place of that cover page.
