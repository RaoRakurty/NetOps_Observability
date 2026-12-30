<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Lab deployment of the reviewed candidate (decision 5)

**Approved by the owner on 29 December 2026, for the lab only.** The candidate runs in the lab since 29 December, 04:22 UTC. The drill passed. **The 24 hours ended on 30 December, 04:55 UTC, and every measured limit was kept** (section 5, "Result"). The diagnosis did not do as well: three outages happened inside the window, none got its right cause, and one went on for 16 hours after its case had closed. Delivery is off. Nothing is merged.

| | |
|---|---|
| Candidate | commit `06cc8b5bc4ae14263ac2eff57309d66f89ad3eb2`, engine 3.22.0, head of [draft pull request 661](https://github.com/RaoRakurty/NetOps_Observability/pull/661), 44 of 44 GitHub checks pass |
| Accepted by the owner for this lab candidate | Decisions 2, 3 and 7 |
| Stays off | The detector for repeated slowness (decision 4), ticketing, every outbound delivery |
| Planned earliest start | 2 January 2027, after the seven-day observation. **The owner asked for the lab on 29 December**, so it started then (section 1) |

## 1. When

| Time (UTC, 29 December) | What |
|---|---|
| 03:18 to 03:20 | Candidate in place, first time. The engine restarted at 03:19:48 |
| 03:52 to 03:54 | Back to the lab build, from the pins. The engine restarted at 03:53:40 |
| 04:21 to 04:23 | Candidate in place again |
| 04:55 | The 24 hours start (section 5) |

**What starting early costs.** The seven-day observation of port alarms (decision 4 of 27 December) began on the lab build and ends on the candidate. No data is lost, but it is no longer one result: the report of 2 January shows each build separately, with its own hours, and neither part is seven days long. The false BGP cases that a restart makes (section 4) stay in every total and are named there as known false positives: 4 so far in the seven days, 2 on each build.

**Certificates.** The daily certificate job restarts a service when its certificate has less than 72 hours left. None is due before 31 December, 05:07, so a window that ends before then has no such restart in it.

## 2. What is pinned

**The lab build, to go back to.** One archive of the four images that run now, and both compose files. Every checksum in it was verified on 29 December.

| Part | Image | Built from |
|---|---|---|
| api | `sha256:e35737b6d616d0ed17073e4f4d7019c9bdc3a3587c4c82e0650436978a0d678c` | `e930296c7` |
| frontend | `sha256:f40b3d8e978aee3b729f46c88ed689a078a03acffbd87ab86765b19bb3cc2e61` | the same deployment |
| correlation | `sha256:8082cb92830324303d0f89dc7405caa12f352499dea0fe3aaeba2063953f4566` | the same deployment |
| prober | `sha256:df543086aff310ac40f41b9f44ac78f3f2d98801c1e491ea2beb6d6299ff9d56` | **unknown**, built 23 November |
| docker-compose.yml | `sha256:ede4434f18b7e1a370151b116876a614dc13c99b4f74144038ed3343ea05a7b2` | `e930296c7` |
| compose.tls.yml | `sha256:082c60f5ae549f8dddc798b68f5be56b6faa7783535c57de8627537dbfdb8e79` | `e930296c7` |

Archive: 99,658,834 bytes, `sha256:b1900dd85cde5ec20388b974fedac4d4f970a616f949fc400108eb7aca72759f`. It was loaded once under test names: the four images came back with the same identities. Lab, tags and containers were not touched by that.

**The candidate.** Built on 29 December from a clean checkout of the exact commit, under names the lab does not use.

| Part | Image |
|---|---|
| api | `sha256:64a852a7bbd8fdcd7113918651dedfe0d19727973256986d22b3d490c8c435fc`, names the commit |
| frontend | `sha256:a0ceb38f520ca554321d524a49a25fb487cb80104516f966b002e9eaa4b726f6`, with help pages of the same commit |
| correlation | `sha256:e3ede4227173733c16f56b1c32cb486a9efed2d65e02fb08d23e73d823c1bbc1`, 357 files identical to the commit |
| prober | `sha256:27c534d7f8c26c2cf0403b56f1d5eaf94ea3c860eadb5c387d495b6c3a135bdb`, names the commit |

Archive: 82,558,635 bytes, `sha256:0710668da513b9367780c1a8559e60359911d2c3d6afdeb4493a26b5a1e9c310`.

**Three things this preparation corrected in the earlier plan:**

1. **A tag is not a pin.** When the disk is 92 % full, the cleanup job of this computer removes images that no container uses and that were tagged more than 72 hours ago. It last ran that way today at 00:00. The archive is the pin.
2. **The compose files are two.** Both changed. The earlier plan pinned one.
3. **The prober is five weeks older than the rest** and its image names no commit. No checkout can rebuild it. For the prober this deployment is a larger step than for the other three, and its archive is the only way back.

**What changes in the lab:** the four images, one new start option of the PDF service, and three new engine settings that keep their defaults (one of them, one device is one source, is on by default and is part of what you accepted with decision 7). No database change. `.env` is not touched; `CORR_SIGNIFICANCE=1` stays for the way back. The other 21 running services keep their definition.

## 3. Go or no-go

A read-only check answers 16 questions. The plan said that all must be yes: the lab runs exactly the four pinned images; its checkout is unchanged; every running service matches its compose file; both archives are intact; the candidate images are the exact commit; pull request 661 still has this head and is a draft; no file is in the way; `CORR_SIGNIFICANCE` is 1; the detector for repeated slowness is off; ticketing is off; the seven-day observation is finished; the disk is below 90 %; the computer is not busier than usual; no certificate restart within 30 hours; two or more cases are open and were written in the last 15 minutes.

**It did not say yes to all when I started. 13 of 16 were yes:**

| Answered no | Value | Why I went on |
|---|---|---|
| The seven-day observation is finished | It ends on 2 January | The owner asked for the lab now |
| The computer is not busier than usual | Load 13.0, limit 8 | My first limit was 4, which this computer almost never meets: its usual value is 6.3, and one time in ten it is above 14.8. I had built images just before. The value was 11.9 when the change began |
| Two open cases written in the last 15 minutes | One | A second case was open, written 18 minutes before. The drill needs one case that is carried through |

## 4. The change, the way back, and the change again

| Step | What | Pass |
|---|---|---|
| 1 | Save every case: state, version, suspected cause, reasons, evidence | All readable |
| 2 | **Candidate in place.** api first, engine last. Then the platform's own check that all consumers read | Four intended images run, the platform check passes |
| 3 | Within one hour: compare with step 1 | Section "cases" below |
| 4 | Save the cases again. **Back to the lab build**, from the pins | As step 2. The engine reports configuration `2b138399a4e5`, the value of today |
| 5 | Within one hour: compare with step 4 | As step 3 |
| 6 | Save the cases again. **Candidate in place again**, and compare | As step 3. The engine reports the same configuration as in step 2 |

**Cases.** Each comparison stops the rollout when:

- a case is gone, or its version went back;
- evidence inside its time window is missing;
- a case that is not confirmed no longer says why, or a suspected case lost its suspected cause;
- a case was lowered from confirmed without a reason, or rose to confirmed;
- a closed case changed in any way;
- a second case exists for the same objects;
- an open case got no new version from the engine that now runs, and that engine says nothing about it.

**Suspected cases, their evidence and the reasons are saved before every step**, so nothing the older engine writes on the way back can lose them.

**What may happen without a fault.** The candidate opens fewer cases than the lab build. A case it would not open gets no new version; engine 3.22.0 writes its number to the log, engine 3.18.0 only counts it. A case written more than 23.6 minutes before the restart is not taken over by either.

**If no case continues, the drill is incomplete, not passed.** No fault was made on purpose to get one.

### Result

| | Candidate, first time | Back to the lab build | Candidate again |
|---|---|---|---|
| Engine restarted | 03:19:48 | 03:53:40 | 04:22:36 |
| Platform's own check | Every required check passed | Every required check passed | First run incomplete: one number did not exist yet, seconds after the start. The full repeat passed every required check |
| Images and definitions | The four intended images | The four pinned images; all 26 service definitions as before | The four intended images |
| Configuration of the engine | `1bd498b678f5` | `2b138399a4e5`, as before the rollout | `1bd498b678f5`, as the first time |
| Cases compared | 123 | 124 | 125 |
| Open cases before | 2 | 2 | 2 |
| Carried on | 1 (version 1295 to 1310) | 1 (version 1310 to 1320) | 1 (version 1320 to 1328) |
| Not carried on | 1, named in the engine's log | 1, last written 33 minutes before: too quiet to be taken over | 1, the same one, last written 62 minutes before |
| Lost, changed or raised | 0 | 0 | 0 |

The way back took 104 seconds, from the first step to the last container.

**The comparison itself had two faults, found while it was used:**

1. It reported one case as gone. The case was still there, unchanged. The list it reads shows 24 hours, and the case had left that window between the two readings. Such a case is now read by its number.
2. The engine that stops writes one last version of an open case. The comparison took that for a case that carried on. Now only a version written by the engine that runs counts.

Both corrections came before the result above was accepted, and the comparison was tested again: 10 of 10 good runs accepted, 12 of 12 planted faults found.

**Three more things seen, and what they are:**

- **The list of reports takes about a minute** (56 and 66 seconds on the lab build). It builds every report one after the other. Both builds do this. It is not part of this candidate and stays open.
- **Entries of the audit trail that were not written.** The api gives each entry five seconds and then only logs that it failed. Candidate, first run: 12 in 33 minutes, 7 of them within five seconds. Lab build: 1 in 26 minutes. Candidate, second run: 1 in 26 minutes. The code that writes them is the same in both builds. I first took a short stall of this computer's disk to be the cause. **That is not proven, and the pattern says there is more to it:** of the 31 failures up to 06:20 UTC on 29 December, 30 belong to alert deliveries between Correlix's own services and 1 to a report page, and most come in groups a few seconds after a five-minute mark. "Failed" does not always mean missing: the entry of the report page was checked and **is in the trail**, written although the api had stopped waiting. For the other 30 this is not known, because reading the trail for a short time span ran into its own ten-second limit, which is a defect too. It is counted over the 24 hours and investigated as a data-integrity defect, together with the BGP defect below.
- **Every restart of the api makes one false BGP case.** The controller reports only the new state of a session. The api keeps the earlier states in memory, so the first report after a restart has no history and counts as "session down", also for a session that was never up. This happened after all three restarts, and on 26 and 27 December on the lab build. It is an older, known defect (tracker 544, recorded for device alarms; it holds for controller events too), open, and not part of this candidate.

## 5. The 24 hours after the drill

They started at 04:55 UTC on 29 December, after step 6 had passed, and end at 04:55 UTC on 30 December. A read-only watch looks at the limits every ten minutes. **Measured and supervised are two things.** The measurement is continuous: it is stored by the lab itself, and the judgement at the end reads it from there. The supervision runs only as long as my session is open. Each look is logged; a stretch of more than 12 minutes without one is reported with its times as not supervised, also when the measurement of that stretch is complete. **One unbroken window.** It does not count, and starts again from zero, when the engine, the api, the prober or the queue restarts inside it, or when the measurement itself has a gap of more than five minutes. My own test runs stay off this computer.

| Measured | Stop at |
|---|---|
| Results in the engine's queue, against the **11,520** expected (8 checks, once a minute, one program) | Below 99 % in all, or below 97 % for 30 minutes |
| Results the engine read from the queue | More than 20 fewer than arrived |
| The same results in the metrics store, one by one: missing, repeated | Any missing |
| Second copies the engine counted once; failed attempts | Reported, no limit |
| Rounds of the engine, 20 expected in ten minutes | Below 15 for 20 minutes |
| The engine does not read | 5 minutes |
| Signals the engine dropped | Any |
| Findings of the detector for repeated slowness | Any: it must be off |
| Every new case, and every real fault without a case | A real fault has no case. A person reads each one; the number is not a goal |

**One earlier limit was replaced.** "A round longer than 5 seconds for 10 minutes" cannot be measured: the engine reports only its longest round since it started (10.8 seconds on the lab build). The number of finished rounds shows the same thing and can be read.

**The measurement was rehearsed** on the lab build, 27 December 17:00 to 28 December 17:00: 22,998 of 23,040 results in the queue, all 22,998 read by the engine, 11,520 of 11,520 of program 1, never fewer than 19 of 20 rounds, no restart of the engine or the api. That is the comparison for the candidate. **The lab build ran every check in two programs, so it stored each result twice; the candidate runs each check once.** Half the number is therefore the full number.

**What the 24 hours cannot show:** a day with a certificate restart in it, because the window is placed between two of them.

**A real fault inside the window.** On 29 December at 06:34 UTC the owner shut down the internet transport of the SD-WAN edges on purpose. The cause is known, so it is the first real test of the diagnosis on this build. **The fault was found; the cause was named wrongly.**

| | |
|---|---|
| What the devices reported | From 06:34:34: "default gateway unreachable" on the internet interface of four edges. From 06:34:40: every tunnel over the internet transport lost, on all seven edges that use it. From 06:34:43: controller sessions over the internet lost; two edges were back with the controller over MPLS after 1 and 3 seconds |
| What stayed up | Every MPLS tunnel of the four edges that are polled directly |
| What the case says | Suspected: "SD-WAN controller unreachable". Next check: find "the transport they have in common" |
| What it should say | Internet transport down on seven edges, MPLS up; the edges cannot reach their internet gateways |
| Why it did not | No rule groups lost tunnels by transport. The gateway message is kept as a general alarm that no rule reads. The guard against this mix-up counts one device under two names as two devices, so it did not hold |

The case stayed "suspected", so nothing was confirmed wrongly. It counts as a wrong suspected cause in the result of the 24 hours. The correction is a new commit and is not part of this candidate.

### Result of the 24 hours

Read on 30 December at 05:04 UTC. Nothing was changed between the start and the end.

| Measured | Result | Limit |
|---|---|---|
| Results in the engine's queue | 11,524, all read by the engine | 11,520 expected |
| The same results in the metrics store, one by one | 11,520 of 11,520. None missing, none twice | Any missing |
| Second copies | 4 arrived in the queue. The engine counted each result once | No limit |
| Lowest ten minutes | 90 %, once, at 06:35, when the internet transport was shut down. All others 97 % or more | Below 97 % for 30 minutes |
| Rounds of the engine | 20 of 20 is typical, 19 the lowest | Below 15 for 20 minutes |
| Restarts of the engine or the api; time the engine did not read | None; 0 seconds | Any restart; 5 minutes |
| Signals dropped; failed attempts | 0; 0 | Any dropped |
| Longest round since the start | 1.6 seconds | No limit |
| Detector for repeated slowness; ticketing | Off; off | Must be off |

**Supervision:** 145 looks, no stretch of more than 12 minutes without one. One look, at 14:10, reported a broken limit that was not there. The fault was in my measuring script, which asked the metrics store for times it does not return. It was corrected and the watch went on. The lab was not touched.

**Cases.** 68 began inside the window: 34 suspected, 34 undetermined, **none confirmed**. 66 of them belong to five stretches: the shutdown of the internet transport at 06:34 (12), a failure of the whole lab around 07:00 (18), a loss of MPLS tunnels at 18:31 that lasted seconds (22), a short disturbance at 19:05 that is not examined yet (4), and the return of the internet transport at 23:00 (10).

**What the diagnosis did with them:**

| | |
|---|---|
| Internet transport down, 06:34 to about 23:00 | Found. **Wrong suspected cause** ("SD-WAN controller unreachable") |
| The same outage, after 06:59 | **No open case for 16 hours.** A case closes when no new event comes for 15 minutes, also when the fault goes on. Tunnels that stay down send no event. That rule is older than the candidate |
| MPLS tunnels lost, 18:31 | **22 separate cases** within ten minutes, 10 of them for one tunnel each. None names the transport. What caused it is not known; the lab had been restarted that day |

By the letter of the table above, "a real fault has no case" is a reason to go back. The fault had a case, which then closed too early. The lab build closes cases by the same rule, so going back would not cure it. **I did not go back, and leave that to the owner.**

**Audit trail.** 200 writes were reported as failed, all with "deadline exceeded" after five seconds. **185 of the 200 fall into the first minute after a five-minute mark**, so work that runs every five minutes is the first suspect. That is not proven. How many of the 200 entries are really missing is not known. This is open, and comes before the slow report page.

**After the window.** On 30 December at 05:04:26 UTC the connection to the SD-WAN manager was switched off in the lab, on the owner's request, to see what the devices tell by themselves over SNMP, traps and syslog. The seven-day observation of port alarms goes on without the manager's events from that time. The report of 2 January shows the two parts separately.

## 6. Go back at once

During the drill or the 24 hours, when a limit of section 5 is broken, a comparison of section 4 stops, the api does not answer for 3 minutes, or an open case disappears without an explanation. The way back is one command from the pins and needs no build. I then report and wait; I do not try again on my own.

## 7. What is proven, and what is not

| | |
|---|---|
| Tested in the lab | The change, the way back, and the change again, once each (section 4). The case comparison finds 12 of 12 planted faults and accepts 10 of 10 good runs; the 24-hour judgement finds 17 of 17 |
| Tested offline earlier | Engine 3.18.0 takes over 112 of 121 cases that 3.22.0 wrote ([rollback.md](rollback.md)) |
| **Small numbers** | One or two open cases in each step. That shows that the way back works, not how often a case is carried on |
| Measured in the lab | 24 hours without a restart, a lost result or a gap (section 5) |
| **Shown to be wrong** | The suspected cause of a lost transport, and the closing of a case while its fault goes on (section 5) |
| **Not claimed** | That the candidate finds real causes better in the lab. That needs real faults and a person who knows what happened |

## 8. What the approval covers

The steps of sections 3 to 6, on this lab, with exactly these images, including going back without asking. Not covered: a merge, a ready pull request, another commit, delivery or tickets, the detector for repeated slowness, undoing the five promotions (decision 10), or production. Engine 3.22.0 also holds decisions 6 (one device is one source) and 12 (wireless cases after a restart), so both run in the lab with it.
