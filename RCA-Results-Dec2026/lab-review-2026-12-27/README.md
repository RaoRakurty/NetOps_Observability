<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Lab review, 27 December 2026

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
