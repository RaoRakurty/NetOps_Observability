<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Test results

Run on 2026-12-24 on the final code, commit `6816f13d0` (local branch), on this computer.

| Check | Result |
|---|---|
| Backend, main package (2,837 tests) | Pass |
| Backend, all other packages (227) | Pass |
| Backend build, vet and lint | Pass, 0 issues |
| Frontend type check, build and 6,630 unit tests | Pass |
| Full browser suite | 299 pass, 3 skipped |
| Catalogue and signature tests | 988 pass |
| Repository tests (`tests/`) | 4,920 pass, 84 skipped, 3 stopped; 2 of them passed on rerun (see below) |
| Correlation engine tests | 22 fail, and the same tests fail on the unchanged main version |

## The three stopped tests

These run a log parser in containers. The kernel stopped the containers because this computer ran out of memory (one had grown to 9.4 GB). The branch changes nothing in the log parser. Two of them passed when run alone, one at a time. The third, `test_vector_unit_tests_prove_the_vrl_matches_the_python_screen`, needs too much memory for this computer beside the lab, so it was not rerun. The automatic checks on GitHub must confirm it.

## The 22 engine failures

They cover the message-bus consumer (20), one speed limit and one ordering check.
None of them concerns signatures or wording. The same tests fail here on main.

## Cross-channel consistency

Each test builds a case and compares what the different places say:

- `TestTicketsSayWhatTheReportSays`: the ticket, the report and Iris state the same finding, current state, impact, first check and team.
- `TestEveryDestinationPrintsTheBrief`: each ticket system prints those same sentences.
- `TestRCABriefSameInReportAndPathView`: the report and the path view carry the same text.
- `TestSurfacesNameOneFirstStepAndOneTeam`: the sections inside the report name one first step and one team.
- `TestWriterNoSentenceContradictsTheTicketPolicy`: no sentence disagrees with the ticket decision.
- `TestBriefScenarios`: 29 generated cases checked in the report document.

All pass. The PDFs were checked by generating and reading three of them, not by an automatic text comparison.

## Not run

- The race detector, the Postgres and ClickHouse integration tests and the vulnerability check. They run in the automatic checks on GitHub, which need a push.
- The ten-second reading test with people.
