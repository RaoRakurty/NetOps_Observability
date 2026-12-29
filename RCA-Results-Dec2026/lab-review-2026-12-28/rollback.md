<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Going back to the build that is in the lab now

Checked on 28 December: candidate `c0c5e95b3` (engine 3.22.0) against the lab build `e930296c7` (engine 3.18.0). The final candidate `06cc8b5bc` differs from it in tests, texts and one type annotation of the engine, not in behaviour.

**Status: tried once in the lab, on 29 December.** The result is in [lab-deployment.md](lab-deployment.md), section 4. The rest of this page is the plan and the offline checks as they stood before it.

**Extended on 29 December by [lab-deployment.md](lab-deployment.md):** the archive of the images, the second compose file, the times, and the checks of each step. Where the two differ, that page holds.

**The way back is the earlier build, not a switch.** The rule for what opens a case cannot be turned off. The rule version is written on every case (`engine_version`, `catalog_version`).

## 1. Pin before the change

These are the images that run in the lab now. `latest` moves with the next build, so each needs its own dated tag first.

| Part | Image in the lab now | Runs since |
|---|---|---|
| api | `sha256:e35737b6d616d0ed17073e4f4d7019c9bdc3a3587c4c82e0650436978a0d678c` | 27 Dec 16:16 UTC |
| frontend | `sha256:f40b3d8e978aee3b729f46c88ed689a078a03acffbd87ab86765b19bb3cc2e61` | 26 Dec 20:32 UTC |
| correlation | `sha256:8082cb92830324303d0f89dc7405caa12f352499dea0fe3aaeba2063953f4566` | 27 Dec 05:21 UTC |
| prober | `sha256:df543086aff310ac40f41b9f44ac78f3f2d98801c1e491ea2beb6d6299ff9d56` | 27 Dec 16:16 UTC |
| docker-compose.yml | commit `e930296c7`, `sha256:ede4434f18b7e1a370151b116876a614dc13c99b4f74144038ed3343ea05a7b2` | |
| compose.tls.yml | commit `e930296c7`, `sha256:082c60f5ae549f8dddc798b68f5be56b6faa7783535c57de8627537dbfdb8e79` | |

**Pinned on 29 December** as an archive with checksums. A dated tag alone would not last: the cleanup job removes unused images 72 hours after they were tagged when the disk is 92 % full. The prober's image is from 23 November and names no commit, so its archive is the only way back to it. The tags themselves are set in the first step of the rollout.

| Setting | On the way back |
|---|---|
| `CORR_SIGNIFICANCE=1` in `.env` | **Keep it.** The candidate ignores it. The older build without it comes back with its older rules, which open a case for a login. The line is there now |
| `CORR_ORIGIN_OBSERVER` | Not set in the lab. The candidate counts one device as one source by default, the older build does not |
| `CORR_INTERMITTENT_RISE` | New, empty. The older build does not know it |
| Database | No migration and no new column between the two builds |
| `latency_profile` of a check | The older engine ignores it. The older api drops it when it next saves. The lab sets none |

## 2. What happens to open cases

**Offline.** Each engine wrote the cases of the stored scenarios (192 rows), then the other engine read them as at its start. A row counts as taken over only when the engine holds it open under the same number.

| Cases written by | Engine that starts | Different numbers | Taken over | Not |
|---|---|---|---|---|
| 3.22.0 | **3.18.0 (the way back)** | 121 | 112 | 9 |
| 3.18.0 | 3.18.0 (a restart today) | 128 | 119 | 9 |
| 3.18.0 | **3.22.0 (the rollout)** | 128 | 125 | **3** |
| 3.22.0 | 3.22.0 (a restart after it) | 121 | 118 | **3** |

- **The 9** are six wireless cases (access point, radio, controller) and three that name nothing. Engine 3.22.0 takes over the six. **On the way back the gap returns.**
- **The 3** are about wireless clients alone. A client is personal data and is not stored, so nothing is left to continue. The engine counts each one and writes its number to the log. New evidence opens a new case.

**In the lab: one restart of the same build was observed**, on 27 December at 05:21 UTC, by the daily certificate job. It was not a drill.

| | |
|---|---|
| Open cases the engine took over | 3 (its own log line) |
| A second case about exactly the same objects in the hours after | 0 |
| What was wrong | Two quiet cases kept the state **open** until 28 December 06:17, when the daily sweep of the api closed them. Their last evidence was from 05:02 the day before |

The engine drops a case that gets no new evidence after a restart, because it has no verdict of its own to close it with. Engine 3.22.0 counts and names such a case; it does **not** close it earlier (tracker 564). The limit is `CORR_ORPHAN_OPEN_CLOSE_HOURS`, 24 by default.

**Inventory, 28 December 17:25 UTC:** 99 cases: 4 open, 89 closed, 6 merged. None is about wireless and none names nothing, so the 9 above do not occur in the lab today. The rollout and the way back each start with a new inventory.

## 3. The rest

| | Result | How known |
|---|---|---|
| A case that the engine now running would not open | No new version. The sweep closes it | Read in the code |
| A confirmed case that 3.22.0 would call suspected | An open one is judged again and changes to suspected, with the reason. The lab has no confirmed case | Tests; the lab inventory |
| Closed cases and their evidence | Not touched. A report is built from what the case stored | Read in the code; report comparisons agree |
| Replaying a case with another version | The replay says that the version differs and claims no exact repeat | Read in the code |
| A cause name the older build does not know (`checking-side`) | The older report says "cause undetermined" | Read in the code, not seen on a screen |
| Tickets | Ticketing is off in the lab. With it on, each recent ticket would get one update after a change in either direction | Measured offline earlier |

## 4. The drill that would prove it

In the lab, with your approval, delivery off. Stop at the first step that fails.

1. Tag the four images above, save the compose file, note `CORR_SIGNIFICANCE=1`.
2. List the open cases: number, version, objects, last evidence. Wait until at least two are open.
3. Put the candidate in place. Within one hour each open case must have the same number and a higher version, or be named in the log. No second case may exist for the same objects.
4. Put the pinned images and the saved compose file back. Check the same again, and that `config` in `engine_version` is `2b138399a4e5`, the value of today.
5. Put the candidate in place again. Compare the list with step 2.

Each change restarts the engine. Results that arrive meanwhile wait in the queue.
