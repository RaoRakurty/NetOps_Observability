<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Lab review, 27 December 2026

> **Replaced on 28 December by [lab-review-2026-12-28](../lab-review-2026-12-28/README.md).** These statements here are no longer true:
>
> | File | Said | Now |
> |---|---|---|
> | opening-rule.md | Two unrelated warnings cost 60 to 290 ms | Measured again and corrected: [speed.md](../lab-review-2026-12-28/speed.md) |
> | opening-rule.md | Two observations two minutes apart show a lasting fault; two observers are two sources | Three results in a row over 120 seconds; two sources only when machine, exit and measured thing differ |
> | opening-rule.md | A slow path seen from one place opens no case | It does when it lasts |
> | scenarios-41.csv, tests-review.csv | One class "unavailable telemetry"; eight path rows rest on events nobody sends | Four classes; three rows |
> | tunnel-checks.md | "The checking point stopped", "the overlay" | One check cannot show that |
> | architecture-tables.md | "Each tenant sees only its own rows" | Too broad; corrected in revision 2 |

For the reviewer. Names, addresses and case numbers of the lab are left out or replaced.

**Status:** the changes described here are on a local branch. They are not in pull request 661, not pushed, and not
running in the lab. The lab runs commit `e930296c7`, engine 3.18.0, with the earlier opening rule switched on.
Production readiness is open.

| Document | Please check |
|---|---|
| [opening-rule.md](opening-rule.md) | Is the changed rule right about what opens a case, and what does not? |
| [scenarios-41.csv](scenarios-41.csv) | Is each of the 41 lost scenarios classified correctly? |
| [tests-review.csv](tests-review.csv) | Did any test change hide a defect? |
| [decisions.md](decisions.md) | Is each owner condition met by what was built? |
| [tunnel-checks.md](tunnel-checks.md) | Is the reading of a failed check correct? |
| [architecture-tables.md](architecture-tables.md), [architecture-tables.sql](architecture-tables.sql) | The tables themselves, before anything is built |

## Not done
- No person has confirmed the true cause of a lab case, checked an answer key or taken the reading test.
- Database, linter, full backend, interface and script test suites were still running when this was written. Race
  detection, the vulnerability scan and browser tests have not been run on these changes.
- The code itself is not in this folder.
