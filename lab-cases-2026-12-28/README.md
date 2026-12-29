<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Seven lab cases for review, second version, 28 December 2026

**Temporary branch.** It exists for this review only and will be deleted afterwards. The other documents are in [lab-review-2026-12-28](https://github.com/RaoRakurty/NetOps_Observability/tree/docs/rca-results-dec2026/RCA-Results-Dec2026/lab-review-2026-12-28).

**Documents, pages and texts all come from commit `c0c5e95b3` and from one version of each case**, read on 28 December, 17:31 to 17:32 UTC. The version stands with each case in [cases.md](cases.md), beside what the lab build says and the evidence for each sentence.
The head of [draft pull request 661](https://github.com/RaoRakurty/NetOps_Observability/pull/661) is `06cc8b5bc`, three commits later. They change tests, stored samples, one generated page, Iris's copy of the help pages and one type annotation of the engine; the code that writes documents and pages is the same.

| Case | What happened | Document | Case page | Troubleshooting page |
|---|---|---|---|---|
| P-CASE1 | Several SD-WAN edges lose their controllers | [PDF](pdf/case-1.pdf) | [1440](screens/case-1-rca-1440.jpg), [1920](screens/case-1-rca-1920.jpg), [200 %](screens/case-1-rca-zoom200.jpg) | [1440](screens/case-1-troubleshooting-1440.jpg), [1920](screens/case-1-troubleshooting-1920.jpg), [200 %](screens/case-1-troubleshooting-zoom200.jpg) |
| P-CASE2 | A router restarts | [PDF](pdf/case-2.pdf) | [1440](screens/case-2-rca-1440.jpg), [1920](screens/case-2-rca-1920.jpg), [200 %](screens/case-2-rca-zoom200.jpg) | [1440](screens/case-2-troubleshooting-1440.jpg), [1920](screens/case-2-troubleshooting-1920.jpg), [200 %](screens/case-2-troubleshooting-zoom200.jpg) |
| P-CASE3 | One SD-WAN edge loses its controllers and recovers | [PDF](pdf/case-3.pdf) | [1440](screens/case-3-rca-1440.jpg), [1920](screens/case-3-rca-1920.jpg), [200 %](screens/case-3-rca-zoom200.jpg) | [1440](screens/case-3-troubleshooting-1440.jpg), [1920](screens/case-3-troubleshooting-1920.jpg), [200 %](screens/case-3-troubleshooting-zoom200.jpg) |
| P-CASE4 | A BGP session changes state | [PDF](pdf/case-4.pdf) | [1440](screens/case-4-rca-1440.jpg), [1920](screens/case-4-rca-1920.jpg), [200 %](screens/case-4-rca-zoom200.jpg) | [1440](screens/case-4-troubleshooting-1440.jpg), [1920](screens/case-4-troubleshooting-1920.jpg), [200 %](screens/case-4-troubleshooting-zoom200.jpg) |
| P-CASE5 | The same BGP session again, two days later | [PDF](pdf/case-5.pdf) | [1440](screens/case-5-rca-1440.jpg), [1920](screens/case-5-rca-1920.jpg), [200 %](screens/case-5-rca-zoom200.jpg) | [1440](screens/case-5-troubleshooting-1440.jpg), [1920](screens/case-5-troubleshooting-1920.jpg), [200 %](screens/case-5-troubleshooting-zoom200.jpg) |
| P-CASE6 | CPU use rises; the new engine opens no case | [PDF](pdf/case-6.pdf) | [1440](screens/case-6-rca-1440.jpg), [1920](screens/case-6-rca-1920.jpg), [200 %](screens/case-6-rca-zoom200.jpg) | [1440](screens/case-6-troubleshooting-1440.jpg), [1920](screens/case-6-troubleshooting-1920.jpg), [200 %](screens/case-6-troubleshooting-zoom200.jpg) |
| P-CASE7 | A count of low-severity records | [PDF](pdf/case-7.pdf) | [1440](screens/case-7-rca-1440.jpg), [1920](screens/case-7-rca-1920.jpg), [200 %](screens/case-7-rca-zoom200.jpg) | [1440](screens/case-7-troubleshooting-1440.jpg), [1920](screens/case-7-troubleshooting-1920.jpg), [200 %](screens/case-7-troubleshooting-zoom200.jpg) |

1440 and 1920 are the width of the window. 200 % is a window of 1440 x 900 at double size, so 720 wide for the page.

## What changed since the first version

- "Case path" no longer says that an issue "localizes" to a BGP session. In P-CASE3 the BGP session on another device is a separate finding with its own time.
- Every part of a page names the same possible cause, the same owner and the same number of devices as the document. Before, P-CASE1 had two causes, two owners, and 4 or 8 devices, and P-CASE3 counted seven devices for a failure of one edge.
- P-CASE1 and 3 speak of the sessions that were lost, not of a "site connection". "It may recur" is gone: an unknown cause says nothing about that.
- The path drawing of P-CASE3 shows EDGE-B, the edge that failed. It left it out and called three others "affected".
- P-CASE7 no longer shows a path that was measured after the case.
- P-CASE2 no longer suspects a link fault anywhere on its pages. The restart accounts for the ports that went down.
- P-CASE4 and 5 ask for the current state of the session. No step speaks of flapping, and no section of a failure.
- P-CASE6 is written in the past, and P-CASE7 reads as a sentence.
- The narrow case panel shows all its content.

## How it was checked

- The PDFs went through the product's own PDF path and a separate copy of its PDF service.
- 42 pictures: three sizes, two pages, seven cases. A script looked for text that is cut off or outside the window: none. The page is never wider than the window. Wide tables scroll sideways inside their frame.
- Every PDF was opened: no word outside a page, no empty page.
- A script compared each document and page with the first lines of its report: the place, how far the fault is proven, the cause, the owner and the number of devices agree in all seven cases.

## Raw measurements behind the minimum response time

| File | Holds |
|---|---|
| [lab-answers.csv](measurements/lab-answers.csv) | All 10,472 answers of the 8 checks, 27 December 16:18 to 28 December 14:06 UTC, with their loss |
| [cases-per-version.csv](measurements/cases-per-version.csv) | Every case that each of three engine versions opens from them: 51 (3.18.0), 10 (3.20.0) and 2 (3.21.0) |
| [lab-cases-first-13-hours.csv](measurements/lab-cases-first-13-hours.csv), [lab-cases-later-hours.csv](measurements/lab-cases-later-hours.csv) | Each of the 51 cases of the lab version, and why 3.21.0 does not open it |

## What was replaced

- Devices are letters, the same as in the tunnel notes. Edges A to D run one edge software, edges E to H another.
- All addresses are example addresses. The tenant and the case numbers are invented.
- **Times, texts, states and counts are unchanged.** The PDFs were printed again from the same reports after the replacement.

## Please check

1. Does the first page say what happened, what is affected, how sure it is, and what to do next?
2. Does any sentence claim more than the evidence table shows?
3. Do the document, the case page and the troubleshooting page agree?
4. Is "no case" right for P-CASE6, and "no incident" for P-CASE7?

## Limits

- The documents and pages come from the new code on one machine. The lab does not run it.
- Nobody has established what really happened in these cases. Nothing here is a verified root cause.
- **Not from the new code:** the cases were written by the engines of their day (3.13.0, and 3.18.0 for P-CASE6). The new engine did not judge them again. The times in the time panel, the topology picture, and four parts of the page (path check, feedback, resolution, similar cases) come from the lab build.
- The topology picture still says "around the affected devices", because the lab build wrote that sentence. The new code writes "the devices of this case".
- In the topology pictures a "?" mark or a link covers part of some labels (tracker 568).
- The case list can still say "suspected" for P-CASE2, because it reads less than the page does (tracker 567). It is cut off in the pictures, because it holds other lab cases.
- P-CASE7 is a running count. The document and the pages use one stored version, 1080. The lab has counted on since.
- P-CASE1 to 5 say "promoted". They were promoted by hand to get a document, not because a person judged them an outage.
