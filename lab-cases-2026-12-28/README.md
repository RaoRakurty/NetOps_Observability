<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Seven lab cases for review, 28 December 2026

**Temporary branch.** It exists for this review only and will be deleted afterwards. The other documents are in [lab-review-2026-12-28](https://github.com/RaoRakurty/NetOps_Observability/tree/docs/rca-results-dec2026/RCA-Results-Dec2026/lab-review-2026-12-28).

Start with [cases.md](cases.md): for each case the text for the NOC and for managers, what the lab build says today, and the evidence.

| Case | What happened | Document | Case page | Troubleshooting page |
|---|---|---|---|---|
| P-CASE1 | Several SD-WAN edges lose their controllers | [PDF](pdf/case-1.pdf) | [1440](screens/case-1-rca-1440.jpg), [1920](screens/case-1-rca-1920.jpg) | [1440](screens/case-1-troubleshooting-1440.jpg) |
| P-CASE2 | A router restarts | [PDF](pdf/case-2.pdf) | [1440](screens/case-2-rca-1440.jpg), [1920](screens/case-2-rca-1920.jpg) | [1440](screens/case-2-troubleshooting-1440.jpg) |
| P-CASE3 | One SD-WAN edge loses its controllers and recovers | [PDF](pdf/case-3.pdf) | [1440](screens/case-3-rca-1440.jpg), [1920](screens/case-3-rca-1920.jpg) | [1440](screens/case-3-troubleshooting-1440.jpg) |
| P-CASE4 | A BGP session changes state | [PDF](pdf/case-4.pdf) | [1440](screens/case-4-rca-1440.jpg), [1920](screens/case-4-rca-1920.jpg) | [1440](screens/case-4-troubleshooting-1440.jpg) |
| P-CASE5 | The same BGP session again, two days later | [PDF](pdf/case-5.pdf) | [1440](screens/case-5-rca-1440.jpg), [1920](screens/case-5-rca-1920.jpg) | [1440](screens/case-5-troubleshooting-1440.jpg) |
| P-CASE6 | CPU use rises; the new engine opens no case | [PDF](pdf/case-6.pdf) | [1440](screens/case-6-rca-1440.jpg), [1920](screens/case-6-rca-1920.jpg) | [1440](screens/case-6-troubleshooting-1440.jpg) |
| P-CASE7 | A count of low-severity records | [PDF](pdf/case-7.pdf) | [1440](screens/case-7-rca-1440.jpg), [1920](screens/case-7-rca-1920.jpg) | left out, see below |

## Raw measurements behind the minimum response time

| File | Holds |
|---|---|
| [lab-answers.csv](measurements/lab-answers.csv) | All 10,472 answers of the 8 checks, 27 December 16:18 to 28 December 14:06 UTC, with their loss |
| [cases-per-version.csv](measurements/cases-per-version.csv) | Every case that each of the three engine versions opens from them: 51, 10 and 2 |
| [lab-cases-first-13-hours.csv](measurements/lab-cases-first-13-hours.csv), [lab-cases-later-hours.csv](measurements/lab-cases-later-hours.csv) | Each of the 51 cases of the lab version, and why the new version does not open it |

## What was replaced

- Devices are letters, the same as in the tunnel notes. Edges A to D run one edge software, edges E to H another.
- All addresses are example addresses. The tenant and the case numbers are invented.
- **Times, texts, states and counts are unchanged.** The PDFs were printed again from the same reports after the replacement.

## Please check

1. Does the first page say what happened, what is affected, how sure it is, and what to do next?
2. Does any sentence claim more than the evidence table shows?
3. Do the document, the case page and the troubleshooting page agree?
4. Is "no case" right for P-CASE6, and "no incident" for P-CASE7?

## A gap found while preparing these pictures

**Not corrected yet.** On the troubleshooting page, "Case path" says "the issue localizes to this routing adjacency" when a BGP event is in the case.

- P-CASE3: the headline is the loss on EDGE-B and "Breaking at" says "Unknown", but the case path points at a BGP session on EDGE-G, which was down before the failure.
- P-CASE4 and P-CASE5: the device is the right one, but the report says "Location not verified", so "localizes" claims too much.

The sentence is in the new code as well. The earlier check of 49 cases compared the report, the document and the ticket, not this part of the page.

## Limits

- The documents come from the new code on one machine. The lab does not run it.
- Nobody has established what really happened in these cases. Nothing here is a verified root cause.
- The pictures use the new page and the new report; the other data on the page came from the lab.
- The pictures show the case part of the page only. The list beside it holds other lab cases and was cut off.
- P-CASE7 is a running count. The lab has counted on since, so its troubleshooting page no longer matches the document and is left out.
