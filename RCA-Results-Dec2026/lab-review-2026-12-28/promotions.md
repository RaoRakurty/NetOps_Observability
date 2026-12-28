<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# The five lab cases that were promoted by hand

**Decision 10 in [README.md](README.md).** Nothing was changed in the lab for this list. All data was read on 28 December, 17:21 to 17:35 UTC.

On 26 December I promoted five cases in the lab with one purpose: the lab build writes a PDF only for a promoted case. None of them met the product's own rule for a promotion (a confirmed fault, a confirmed effect on users, and a minimum duration).

| Case | Before 26 December | Now | Proposed | Promotion recorded (26 Dec, UTC) |
|---|---|---|---|---|
| P-CASE1, version 7 | not promoted, closed, suspected | promoted by hand, closed, suspected | not promoted | 20:43:30 |
| P-CASE2, version 3 | not promoted, closed, suspected | promoted by hand, closed, suspected | not promoted | 20:43:30 |
| P-CASE3, version 9 | not promoted, closed, suspected | promoted by hand, closed, suspected | not promoted | 20:43:30 |
| P-CASE4, version 3 | not promoted, closed, suspected | promoted by hand, closed, suspected | not promoted | 20:43:29 |
| P-CASE5, version 2 | not promoted, closed, suspected | promoted by hand, closed, suspected | not promoted | 20:43:30 |

**Reason for the undo, the same for all five:** the promotion says "a person judged this a real outage". Nobody did. It was a means to get a document. P-CASE6 and P-CASE7 were never promoted.

**Audit entries.** All five promotions are in the lab's audit trail: action `rca_promote`, by the administrator account, with the note "Lab pilot 2026-12-26: promoted only to generate the PDF for review".

## What the undo would do

One request per case, `DELETE /api/correlations/{case}/rca-promotion`, as the administrator.

- It removes the promotion mark. The case, its versions, its evidence and the exported files stay.
- It writes its own audit entry, `rca_unpromote`, with the case, the account and the time. The five entries of 26 December stay as they are.
- The lab then refuses the PDF of these cases again, as before 26 December. The copies made for this review stay.
- No ticket was made for any of them and none would be made: ticket delivery is off.

Afterwards I would read the five cases and the audit trail again and report both.

**Not done. It waits for a yes to decision 10.**
