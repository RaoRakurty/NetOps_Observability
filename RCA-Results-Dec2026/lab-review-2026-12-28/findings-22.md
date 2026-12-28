<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# The 22 findings of the lab review

State of 28 December 2026. Case numbers and the evidence of real cases are left out here; they are in the private package.

*Finding*: was the problem real? *Correction*: "local" means written and tested on one machine only. **None of it is deployed**, except the opening rule, which has been on in the lab since 27 December.
Commits marked **P** are in draft pull request 661. Commits marked **R** are newer and not on GitHub. "Real cases" are 49 captured lab cases, rendered again with the corrected code.

| No. | Finding | Status | Correction | Test that fails without it | What stays open |
|---|---|---|---|---|---|
| 1 | Wrong headline for a controller loss | **Verified** | Local. One main failure is chosen first, everything speaks of it. `d84084895` P | `TestTheBroadFailureLeads`, `TestAllLinesSpeakOfThePrimaryFailure` | Which controller or network failed is unknown. Nothing recorded shows it |
| 2 | A configuration change displaced a restart | **Verified** | Local. `8175956de`, `d84084895` P | `TestWhatBrokeLeadsOverAChange`, `TestTwoStartMessagesAreOneRestart`, `TestARestartIsNotCausedByItsOwnTunnels` | The reason of the restart, and how long the device was down |
| 3 | "Where" named another device | **Verified, and wider than reported** | Local. `d84084895` P, `97ed74206` R; the ticket field `1c4120f04` R | `TestSectionsAgreeWithTheFirstPage`, `TestTicketScopeIsTheIncident` | None known in the 49 cases: 0 differ |
| 4 | CPU and login counted as recovered faults; state differs between page and PDF | **Verified, and wider than reported** | Local. `8175956de` P, `e2a8f71ab` R, `97ed74206` R | `TestAContextReadingIsNoPartialRecovery`, `TestContextNeverChangesTheState`, `TestSectionsAgreeWithTheFirstPage` | None known in the 49 cases: 0 differ |
| 5 | Troubleshooting said "High confidence" while the report said "not determined" | **Verified** | Local. `8175956de` P; "Possible owner" `e2a8f71ab` R | `investigationModel.test.ts` | **Found on 28 December, not corrected:** "Case path" on this page still says that the issue "localizes" to a BGP session, also when the report says "Location not verified". [Pictures](https://github.com/RaoRakurty/NetOps_Observability/tree/review/lab-cases-2026-12-28). A link to a case opens it below the list, so the reader must scroll |
| 6 | Headline runs into the facts column | **Verified** | Local. `8175956de` P. New screenshots are in the private package | Seen in screenshots, no automatic test of the layout | At 200 % zoom the four number tiles above the list still overlap while a case is open |
| 7 | One event called "flapping", with advice to dampen the session | **Verified** | Local. `d84084895` P, `65eaa5877` R | `TestStepsThatChangeTheNetwork`, `TestSourcesAndReadingsAreReadable` | The engine's internal name of the pattern still holds the word. Readers do not see it |
| 8 | Internal ids, device and peer in one name, cut appendix | **Verified** | Local. `65eaa5877` R, `97ed74206` and `b1d153189` R (page) | `TestSourcesAndReadingsAreReadable`; width measured on 89 documents: 0 too wide, while the same measurement finds all 5 lab documents | Width is measured by a private script, not in the repository |
| 9 | PDFs fell from 15 to 0 | **Verified and explained** | Local. A separate **Incident Assessment**: 36 of 49 offered, 13 not (4 merged, 9 only readings or logins). It confirms and promotes nothing. `d84084895`, `113b1bec5` P | `TestAssessment`, `TestAssessmentExportIsTenantScopedAndPromotesNothing` | The automatic RCA document still opens for none of the 49. Its repeat rule counts cases, not occurrences (tracker 561) |
| 10 | Totals above the case list fail | **Verified, still so in the lab today** | Local. `d84084895` P | `TestCorrFaultExprReadsTheTierAsText`; `TestCorrFaultExprMatchesTheReaderInClickHouse` runs in CI only | None known |
| 11 | PDF service stuck | **Verified. My first explanation was wrong** | Local. My first fix (three quick tries, about 2 seconds) would **not** have helped. The browser now starts with the service: `b6930b763` R | `tests/test_pdf_service_start.py`; checked by hand at a third of a processor and during the browser's own restart | About 145 MB more memory when idle. Not yet run in the lab |
| 12 | All routers silent, no case | **Verified, by design** | **Proposal only**, not connected: `internal/visibilityloss` | 6 tests, among them planned work, partial loss, two tenants, late data | Decision 9 in [README.md](README.md). Why the routers were silent is unknown |
| 13 | Saved console switch overrides the file | **Verified, works as designed** | None needed. A saved switch wins on purpose | - | Two related switches are on: accepting ticket updates, and reconciliation. Nothing leaves the lab, no destination is set |
| 14 | Replay paused the engine; it does not test recovery | **Verified** for both | Working rule: replays run outside the live engine. The replay address in the engine still exists | - | Replay starts from finished events, so it says nothing about recovery detection. Recovery has its own tests |
| 15 | Closed case "eligible" for a ticket | **Verified** | Local. `8175956de`, `d84084895` P, `e2a8f71ab` R | `TestClosedCaseOffersNoTicket`, `TestEvaluateIsTheActualDecision` | None known: report and ticket decision agree in all 49 |
| 16 | Tunnel loss never reaches the engine | **Verified** | Local. One event and one recovery per tunnel, marked as reported by the controller. `d84084895` P | `TestTunnelLossBecomesOneEventAndOneClear`, `TestTunnelLossIsPerTenantAndController` | **Awaiting telemetry**: not seen with live data. The controller reports about 30 minutes late |
| 17 | CPU and login as a case, with OSPF advice | **Verified** | Local. No case opens for it; if one exists it says CPU and gives no OSPF step. `10a4643b5`, `04bdb0046` P | `TestALoginBesideACPUReading`, `test_significance_adversarial.py` | None known |
| 18 | Checks of different networks counted as one | **Verified** by a test | Local. `8175956de` P | `TestOneCheckNeverRecoversAnother`, `TestAmbiguousRecoveryClearsNothing` | None known |
| 19 | (a) Alarm that began in maintenance never sent. (b) Incidents never end. (c) Port faults in logs raise no alarm | **All verified** | (a) Local, `8175956de` P. (b) Partly: an incident shows the queue Network Operations, `49026f85b` P. (c) Observed in the lab only | `TestAPausedAlertStillFiringIsNotifiedWhenThePauseEnds`, `TestTheEndOfAMaintenanceWindow`, `portalarm_test.go` | (b) **Unresolved**: nothing ends an incident when its alarm recovers. Decision 8 in [README.md](README.md). (c) The week ends 2 January |
| 20 | "Full RCA" link opens the start page | **Verified** | Local. The link opens the case, or is left out. `8175956de` P | `TestTicketLinkOpensTheCase` | The public address has no field in the interface (tracker 558) |
| 21 | 16 noisy cases in 4.4 hours | **Verified** | Local, and the opening rule is **on in the lab** since 27 December | `test_significance_*.py`; the eight captured noise cases and a ninth open nothing | Whether a real fault is held back in the lab is watched until 2 January |
| 22 | One router under two names | **Verified. It also inflated evidence** | Local. Names are joined by inventory record, never by spelling. `d84084895` P; counting `97ed74206` R | `TestEdgesAreCountedByInventoryRecord`, `TestOneDeviceIsOneReporter`, `TestCaseDeviceIDsAreTheOwnersOnly` | This is the report. In the engine the joining (`CORR_IDENTITY_CANON`) stays off: with it on, one real case disappears |

## Which clock do the documents use?

"Generated" is the clock of the Correlix server at the moment of the request. Event times are mixed: a device message has the time of receipt with milliseconds, a controller event has the controller's own time in whole seconds.
Correlix does not measure the difference. So differences below about one second between a controller and a device prove no order.

## Do the pages agree with each other?

| Pair | Why they agree now | Checked on |
|---|---|---|
| First page and section 10 | Both read the same chosen failure, its state and its next step | 49 cases as stored, 40 judged again: 0 contradictions |
| Ticket policy and actual ticket job | One function decides for the report, the preview and the job | 49 of 49 and 40 of 40 |
| Critical alarm and opening of a case | They do **not** always agree, on purpose. An alarm looks at one value; a case needs a fault. Loss of visibility and tunnel loss were real gaps: 12 and 16 | - |
