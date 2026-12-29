<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# The seven lab cases: the lab build beside the corrected code

Written by a script from the stored cases and the two programs. No sentence of a report was typed by hand. Names, addresses and case numbers are replaced; see [README.md](README.md).

- **Lab**: the report that build `e930296c7` gives for the case, read on 28 December, 17:31 to 17:32 UTC.
- **New**: the report of commit `c0c5e95b3` for the same version of the same case, from the same reading. The code that writes it is the same in `06cc8b5bc`, the head of draft pull request 661. It never ran in the lab.
- **Evidence**: the numbers point to the evidence table of the case.
- Nothing here is a verified root cause.

| Case | Version | Lab headline | New headline | State | Location |
|---|---|---|---|---|---|
| P-CASE1 | 7 | Packet discards increased on ge0/0 of EDGE-A | Several SD-WAN edges reported loss of control connections and BFD sessions around 23:10 UTC | Partly recovered: the last session to return did so at 22 Dec 23:11:03 UTC. Some sessions of EDGE-C and EDGE-D have no recorded recovery. | Observed at EDGE-D, EDGE-B, EDGE-A and EDGE-C. The origin of the failure is not verified. |
| P-CASE2 | 3 | Configuration changed on EDGE-E by NETCONF | EDGE-E restarted | Last reported at 22 Dec 22:55 UTC. | Observed at EDGE-E. The origin of the change is not verified. |
| P-CASE3 | 9 | BGP session to 198.51.100.10 on EDGE-G is not reaching Established | SD-WAN edge EDGE-B lost control connections and BFD sessions around 15:32 UTC | Recovered: every lost session reported its own recovery, the last at 20 Dec 15:32:46 UTC. | Observed at EDGE-B. The origin of the failure is not verified. |
| P-CASE4 | 3 | BGP session on EDGE-H:198.51.100.20 changed state | BGP session to 198.51.100.20 on EDGE-H changed state | Unknown. No later state is recorded. | Observed at EDGE-H. The origin of the change is not verified. |
| P-CASE5 | 2 | BGP session on EDGE-H:198.51.100.20 changed state | BGP session to 198.51.100.20 on EDGE-H changed state | Unknown. No later state is recorded. | Observed at EDGE-H. The origin of the change is not verified. |
| P-CASE6 | 2 | An administrator logged in to EDGE-H | CPU use rose on EDGE-H | Recovered at 21:09 UTC, reported by EDGE-H. | Observed at EDGE-H. The origin of the change is not verified. |
| P-CASE7 | 1080 | An administrator logged in to EDGE-E | Low-severity records counted in a busy period: no incident | This count has no state to recover. |  |

## P-CASE1: Several SD-WAN edges lose their controllers

Case version 7, closed, written by engine 3.13.0. [PDF](pdf/case-1.pdf) · case page at [1440](screens/case-1-rca-1440.jpg), [1920](screens/case-1-rca-1920.jpg) and [200 % zoom](screens/case-1-rca-zoom200.jpg) · troubleshooting page at [1440](screens/case-1-troubleshooting-1440.jpg), [1920](screens/case-1-troubleshooting-1920.jpg) and [200 % zoom](screens/case-1-troubleshooting-zoom200.jpg)

| | Lab | New | Evidence |
|---|---|---|---|
| **What happened** | Packet discards increased on ge0/0 of EDGE-A | Several SD-WAN edges reported loss of control connections and BFD sessions around 23:10 UTC | f1 |
| **Finding** | Recorded by EDGE-A at 22 Dec 23:11 UTC. Separate event: CPU use rose on EDGE-C at 23:13 UTC. | The cause and effect on user traffic are unverified. Four edges by inventory record: EDGE-D, EDGE-B, EDGE-A and EDGE-C. Controller sessions lost: vBond, vManage and vSmart. Separate finding: packet discards increased on ge0/0 of EDGE-A at 23:11 UTC. | f1, f3, f4, f5, f6, f7, f8, f9 and 17 more |
| **State** | Last reported at 22 Dec 23:11 UTC. The case closed with no recovery recorded. | Partly recovered: the last session to return did so at 22 Dec 23:11:03 UTC. Some sessions of EDGE-C and EDGE-D have no recorded recovery. | f1 |
| **Impact** | Not measured: no check or user traffic covers this object. | Not measured: no check or user traffic covers this object. | no measurement in the case |
| **Location** | Observed at EDGE-A ge0/0. The origin of the failure is not verified. | Observed at EDGE-D, EDGE-B, EDGE-A and EDGE-C. The origin of the failure is not verified. | f1 |
| **Possible cause** | Possibly because of SD-WAN controller unreachable (many edges lost the same controller) | Possibly because of SD-WAN controller unreachable (many edges lost the same controller) | The evidence points to a fault but has not been confirmed by two independent sources. |
| **How far proven** | Fault suspected, not confirmed. Location not verified. Cause not confirmed. | Fault suspected, not confirmed. Location not verified. Cause not confirmed. | |
| **Owner** | NOC | NOC | |
| **Next check** | NOC: Verify ge0/0 of EDGE-A: utilization, drops per queue, and traffic rate over the period<br>- Drops at high utilization: Identify the top flows and compare with circuit capacity<br>- Drops at low utilization: Check for bursts, shaping and queue limits<br>- No drops: Compare with the previous day | NOC: Verify the SD-WAN control-connection history of EDGE-D, EDGE-B, EDGE-A and EDGE-C: last change reason, controller reachability, and the transport they have in common<br>- Controllers unreachable from every edge: Check the controllers and the network in front of them<br>- Only one transport failed: Test that transport from two edges<br>- Sessions are up: Record the recovery times and the reason of the last change | f1 |
| **Ticket** | Eligible under the ticket policy. No ticket exists yet. | None. The case is closed, so no ticket is opened. It would qualify if it were open. | ticket policy and case state |

**For managers (new):** Several SD-WAN edges reported loss of control connections to the SD-WAN controllers and BFD sessions, which test the tunnels between edges. User-traffic measurements are unavailable, so customer impact remains unverified. Part of it has recovered. Next action: Network Operations should check whether the edges reach their controllers and each other.

| Evidence | Time (UTC) | Event | Reported by | Object | State |
|---|---|---|---|---|---|
| f5 | 2026-12-22 23:10:36 | controller bfd down | EDGE-B | EDGE-B | recovered 23:10:38 |
| f6 | 2026-12-22 23:10:36 | controller bfd down | EDGE-D | EDGE-D | recovered 23:10:37 |
| f7 | 2026-12-22 23:10:36 | controller bfd down | EDGE-A | EDGE-A | recovered 23:10:37 |
| f8 | 2026-12-22 23:10:37 | controller bfd down | EDGE-C | EDGE-C | recovered 23:10:38 |
| f9 | 2026-12-22 23:10:39 | controller control connection loss | EDGE-C | EDGE-C | recovered 23:10:42 |
| f11 | 2026-12-22 23:10:39 | controller control connection loss | EDGE-C | EDGE-C | recovered 23:10:41 |
| f10 | 2026-12-22 23:10:39 | controller control connection loss | EDGE-C | EDGE-C | recovered 23:10:42 |
| f4 | 2026-12-22 23:10:39 | controller control connection loss | EDGE-A | EDGE-A | recovered 23:11:03 |
| f12 | 2026-12-22 23:10:39 | controller control connection loss | EDGE-A | EDGE-A | recovered 23:10:58 |
| f13 | 2026-12-22 23:10:39 | controller control connection loss | EDGE-D | EDGE-D | recovered 23:10:42 |
| f14 | 2026-12-22 23:10:39 | controller control connection loss | EDGE-A | EDGE-A | recovered 23:10:58 |
| f15 | 2026-12-22 23:10:39 | controller control connection loss | EDGE-A | EDGE-A | recovered 23:11:03 |
| f21 | 2026-12-22 23:10:39 | controller control connection loss | EDGE-D | EDGE-D | recovered 23:10:42 |
| f19 | 2026-12-22 23:10:39 | controller control connection loss | EDGE-D | EDGE-D | open |
| f16 | 2026-12-22 23:10:39 | controller control connection loss | EDGE-A | EDGE-A | recovered 23:10:58 |
| f1 | 2026-12-22 23:10:40 | controller control connection loss | EDGE-C | EDGE-C | open |
| f17 | 2026-12-22 23:10:40 | controller control connection loss | EDGE-B | EDGE-B | recovered 23:10:43 |
| f22 | 2026-12-22 23:10:40 | controller control connection loss | EDGE-B | EDGE-B | recovered 23:10:43 |
| f20 | 2026-12-22 23:10:40 | controller control connection loss | EDGE-B | EDGE-B | recovered 23:10:55 |
| f23 | 2026-12-22 23:10:40 | controller control connection loss | EDGE-B | EDGE-B | recovered 23:10:42 |
| f18 | 2026-12-22 23:10:40 | controller control connection loss | EDGE-D | EDGE-D | open |
| f24 | 2026-12-22 23:10:40 | controller control connection loss | EDGE-D | EDGE-D | recovered 23:10:42 |
| f25 | 2026-12-22 23:10:40 | controller control connection loss | EDGE-B | EDGE-B | recovered 23:10:55 |
| f3 | 2026-12-22 23:10:40 | controller control connection loss | EDGE-C | EDGE-C | open |
| f2 | 2026-12-22 23:11:24 | if discards | EDGE-A | ge0/0 | open |
| | | 3 more, not used by these sentences | | | |

## P-CASE2: A router restarts

Case version 3, closed, written by engine 3.13.0. [PDF](pdf/case-2.pdf) · case page at [1440](screens/case-2-rca-1440.jpg), [1920](screens/case-2-rca-1920.jpg) and [200 % zoom](screens/case-2-rca-zoom200.jpg) · troubleshooting page at [1440](screens/case-2-troubleshooting-1440.jpg), [1920](screens/case-2-troubleshooting-1920.jpg) and [200 % zoom](screens/case-2-troubleshooting-zoom200.jpg)

| | Lab | New | Evidence |
|---|---|---|---|
| **What happened** | Configuration changed on EDGE-E by NETCONF | EDGE-E restarted | f1 |
| **Finding** | Recorded by EDGE-E at 22 Dec 22:56 UTC. It is not established whether the change was approved, and whether it affected traffic. | EDGE-E sent 2 start messages within one second. They describe one restart, at 22:55:22 UTC. Why it restarted has not been established. In the same minutes: 2 interfaces of EDGE-E went down, recovered at 22:55:24 UTC. | f1, f2 |
| **State** | Last reported at 22 Dec 22:56 UTC. | Last reported at 22 Dec 22:55 UTC. | f1 |
| **Impact** | Not measured: no check or user traffic covers this object. | Not measured: no check or user traffic covers this object. | no measurement in the case |
| **Location** | Observed at EDGE-E. The origin of the failure is not verified. | Observed at EDGE-E. The origin of the change is not verified. | f1 |
| **Possible cause** | Possibly because of local link fault | Cause not determined | Every ranked explanation was ruled out by contradicting evidence, so no fault verdict stands. |
| **How far proven** | Fault suspected, not confirmed. Location not verified. Cause not confirmed. | Events and checks only, no fault established. Location not verified. Cause not confirmed. | |
| **Owner** | NOC | NOC | |
| **Next check** | NOC: Compare the change on EDGE-E with its change record: author, time, and the lines or objects changed<br>- Approved: Confirm that the expected state was reached<br>- No record: Ask the author what changed | NOC: Verify EDGE-E: restart reason, uptime, crash files, and power supply state<br>- Crash: Collect the crash file for the vendor<br>- Power loss: Check the power source<br>- Requested restart: Match it to a change record | f1 |
| **Ticket** | Held by policy: no fault is confirmed and the severity is below critical. | None. The case is closed, so no ticket is opened. It would not qualify if it were open: no fault is confirmed and the severity is below critical. | ticket policy and case state |

**For managers (new):** EDGE-E restarted. User-traffic measurements are unavailable, so customer impact remains unverified. Next action: Network Operations should check why it restarted and whether it is stable.

| Evidence | Time (UTC) | Event | Reported by | Object | State |
|---|---|---|---|---|---|
| f1 | 2026-12-22 22:55:22 | device restart | EDGE-E | EDGE-E | event |
| f2 | 2026-12-22 22:55:22 | link state change | EDGE-E | Tunnel1 | recovered 22:55:24 |
| | | 2 more, not used by these sentences | | | |

## P-CASE3: One SD-WAN edge loses its controllers and recovers

Case version 9, closed, written by engine 3.13.0. [PDF](pdf/case-3.pdf) · case page at [1440](screens/case-3-rca-1440.jpg), [1920](screens/case-3-rca-1920.jpg) and [200 % zoom](screens/case-3-rca-zoom200.jpg) · troubleshooting page at [1440](screens/case-3-troubleshooting-1440.jpg), [1920](screens/case-3-troubleshooting-1920.jpg) and [200 % zoom](screens/case-3-troubleshooting-zoom200.jpg)

| | Lab | New | Evidence |
|---|---|---|---|
| **What happened** | BGP session to 198.51.100.10 on EDGE-G is not reaching Established | SD-WAN edge EDGE-B lost control connections and BFD sessions around 15:32 UTC | f2 |
| **Finding** | Recorded by EDGE-G at 20 Dec 15:38 UTC. The reason the session does not come up has not been established. | The cause and effect on user traffic are unverified. Controller sessions lost: vBond, vManage and vSmart. Separate finding: BGP session to 198.51.100.10 on EDGE-G is not reaching Established. That condition began at 13:55:13 UTC, before this failure. | f2, f3, f4, f5, f6, f7, f8, f9 and 4 more |
| **State** | Last reported at 20 Dec 15:38 UTC. The case closed with no recovery recorded. | Recovered: every lost session reported its own recovery, the last at 20 Dec 15:32:46 UTC. | f2 |
| **Impact** | Not measured: no check or user traffic covers this object. | Not measured: no check or user traffic covers this object. | no measurement in the case |
| **Location** | Observed at EDGE-G. The origin of the failure is not verified. | Observed at EDGE-B. The origin of the failure is not verified. | f2 |
| **Possible cause** | Cause not determined | Cause not determined | The evidence points to a fault but has not been confirmed by two independent sources. |
| **How far proven** | Fault suspected, not confirmed. Location not verified. Cause not confirmed. | Fault suspected, not confirmed. Location not verified. Cause not confirmed. | |
| **Owner** | NOC | NOC | |
| **Next check** | NOC: Verify the BGP neighbor 198.51.100.10 on EDGE-G: state, last reset reason, and time since the last state change<br>- Idle or Active: Test reachability to the neighbor on TCP port 179<br>- OpenSent or OpenConfirm: Compare AS numbers, authentication and capabilities<br>- Established: Compare received prefixes with the expected set | NOC: Verify the SD-WAN control-connection history of EDGE-B: last change reason, controller reachability, and the state of each transport<br>- Every transport failed: Check the edge itself, its power and its uplinks<br>- Only one transport failed: Test that transport from this edge to its next hop<br>- Sessions are up: Record the recovery times and the reason of the last change | f2 |
| **Ticket** | Eligible under the ticket policy. No ticket exists yet. | None. The case is closed, so no ticket is opened. It would qualify if it were open. | ticket policy and case state |

**For managers (new):** SD-WAN edge EDGE-B lost control connections to the SD-WAN controllers and BFD sessions, which test the tunnels between edges. Every lost session recovered, the last at 15:32 UTC. User-traffic measurements are unavailable, so customer impact remains unverified. The cause has not been determined. Next action: Network Operations should find out whether the edges reach their controllers and each other.

| Evidence | Time (UTC) | Event | Reported by | Object | State |
|---|---|---|---|---|---|
| f4 | 2026-12-20 15:32:20 | controller control connection loss | EDGE-B | EDGE-B | recovered 15:32:46 |
| f5 | 2026-12-20 15:32:20 | controller bfd down | EDGE-B | 192.0.2.18/biz-internet|192.0.2.13/biz-internet@ci-0067892ae8f31576 | recovered 15:32:25 |
| f6 | 2026-12-20 15:32:20 | controller control connection loss | EDGE-B | EDGE-B | recovered 15:32:45 |
| f7 | 2026-12-20 15:32:20 | controller control connection loss | EDGE-B | EDGE-B | recovered 15:32:46 |
| f8 | 2026-12-20 15:32:20 | controller bfd down | EDGE-B | 192.0.2.13/biz-internet|192.0.2.15/biz-internet@ci-0067892ae8f31576 | recovered 15:32:20 |
| f9 | 2026-12-20 15:32:20 | controller bfd down | EDGE-B | 192.0.2.12/biz-internet|192.0.2.13/biz-internet@ci-0067892ae8f31576 | recovered 15:32:21 |
| f2 | 2026-12-20 15:32:20 | controller control connection loss | EDGE-B | EDGE-B | recovered 15:32:45 |
| f10 | 2026-12-20 15:32:20 | controller bfd down | EDGE-B | 192.0.2.11/biz-internet|192.0.2.13/biz-internet@ci-0067892ae8f31576 | recovered 15:32:21 |
| f11 | 2026-12-20 15:32:20 | controller bfd down | EDGE-B | 192.0.2.13/biz-internet|192.0.2.16/biz-internet@ci-0067892ae8f31576 | recovered 15:32:20 |
| f12 | 2026-12-20 15:32:25 | controller bfd down | EDGE-D | 192.0.2.18/biz-internet|192.0.2.13/biz-internet@ci-0067892ae8f31576 | recovered 15:32:25 |
| f3 | 2026-12-20 15:32:27 | controller control connection loss | vmanage:controller-1 | EDGE-B | recovered 15:32:45 |
| f1 | 2026-12-20 15:38:13 | bgp session not established | EDGE-G | EDGE-G | open |
| | | 12 more, not used by these sentences | | | |

## P-CASE4: A BGP session changes state

Case version 3, closed, written by engine 3.13.0. [PDF](pdf/case-4.pdf) · case page at [1440](screens/case-4-rca-1440.jpg), [1920](screens/case-4-rca-1920.jpg) and [200 % zoom](screens/case-4-rca-zoom200.jpg) · troubleshooting page at [1440](screens/case-4-troubleshooting-1440.jpg), [1920](screens/case-4-troubleshooting-1920.jpg) and [200 % zoom](screens/case-4-troubleshooting-zoom200.jpg)

| | Lab | New | Evidence |
|---|---|---|---|
| **What happened** | BGP session on EDGE-H:198.51.100.20 changed state | BGP session to 198.51.100.20 on EDGE-H changed state | f1 |
| **Finding** | Recorded by vmanage:controller-1 at 23 Dec 17:30 UTC. The event does not record the new state. | Recorded by vManage at 23 Dec 17:30 UTC. The event does not record the new state. | f1 |
| **State** | Last reported at 23 Dec 17:30 UTC. The case closed with no recovery recorded. | Unknown. No later state is recorded. | f1 |
| **Impact** | Not measured: no check or user traffic covers this object. | Not measured: no check or user traffic covers this object. | no measurement in the case |
| **Location** | Observed at EDGE-H:198.51.100.20. The origin of the failure is not verified. | Observed at EDGE-H. The origin of the change is not verified. | f1 |
| **Possible cause** | Cause not determined | Cause not determined | The evidence points to a fault but has not been confirmed by two independent sources. |
| **How far proven** | Fault suspected, not confirmed. Location not verified. Cause not confirmed. | Fault suspected, not confirmed. Location not verified. Cause not confirmed. | |
| **Owner** | NOC | NOC | |
| **Next check** | NOC: Verify the BGP neighbor on EDGE-H:198.51.100.20: state, last reset reason, and time since the last state change<br>- Not Established: Test reachability to the neighbor on TCP port 179 and read the last NOTIFICATION sent or received<br>- Established: Compare received and advertised prefixes with the expected set | NOC: Verify the BGP neighbor 198.51.100.20 on EDGE-H: current state, last reset reason, and the times of its recent state changes<br>- Not Established: Test reachability to the neighbor on TCP port 179 and read the last NOTIFICATION sent or received<br>- Established: Compare received and advertised prefixes with the expected set | f1 |
| **Ticket** | Held by policy: no fault is confirmed and the severity is below critical. | None. The case is closed, so no ticket is opened. It would not qualify if it were open: no fault is confirmed and the severity is below critical. | ticket policy and case state |

**For managers (new):** A routing session on EDGE-H changed state. User-traffic measurements are unavailable, so customer impact remains unverified. The event does not record the new state. Next action: Network Operations should check the current state of the BGP session and its recent changes.

| Evidence | Time (UTC) | Event | Reported by | Object | State |
|---|---|---|---|---|---|
| f1 | 2026-12-23 17:30:12 | bgp adjacency change | vmanage:controller-1 | EDGE-H | open |
| | | 2 more, not used by these sentences | | | |

## P-CASE5: The same BGP session again, two days later

Case version 2, closed, written by engine 3.13.0. [PDF](pdf/case-5.pdf) · case page at [1440](screens/case-5-rca-1440.jpg), [1920](screens/case-5-rca-1920.jpg) and [200 % zoom](screens/case-5-rca-zoom200.jpg) · troubleshooting page at [1440](screens/case-5-troubleshooting-1440.jpg), [1920](screens/case-5-troubleshooting-1920.jpg) and [200 % zoom](screens/case-5-troubleshooting-zoom200.jpg)

| | Lab | New | Evidence |
|---|---|---|---|
| **What happened** | BGP session on EDGE-H:198.51.100.20 changed state | BGP session to 198.51.100.20 on EDGE-H changed state | f1 |
| **Finding** | Recorded by vmanage:controller-1 at 25 Dec 20:59 UTC. The event does not record the new state. | Recorded by vManage at 25 Dec 20:59 UTC. The event does not record the new state. | f1 |
| **State** | Last reported at 25 Dec 20:59 UTC. The case closed with no recovery recorded. | Unknown. No later state is recorded. | f1 |
| **Impact** | Not measured: no check or user traffic covers this object. | Not measured: no check or user traffic covers this object. | no measurement in the case |
| **Location** | Observed at EDGE-H:198.51.100.20. The origin of the failure is not verified. | Observed at EDGE-H. The origin of the change is not verified. | f1 |
| **Possible cause** | Cause not determined | Cause not determined | The evidence points to a fault but has not been confirmed by two independent sources. |
| **How far proven** | Fault suspected, not confirmed. Location not verified. Cause not confirmed. | Fault suspected, not confirmed. Location not verified. Cause not confirmed. | |
| **Owner** | NOC | NOC | |
| **Next check** | NOC: Verify the BGP neighbor on EDGE-H:198.51.100.20: state, last reset reason, and time since the last state change<br>- Not Established: Test reachability to the neighbor on TCP port 179 and read the last NOTIFICATION sent or received<br>- Established: Compare received and advertised prefixes with the expected set | NOC: Verify the BGP neighbor 198.51.100.20 on EDGE-H: current state, last reset reason, and the times of its recent state changes<br>- Not Established: Test reachability to the neighbor on TCP port 179 and read the last NOTIFICATION sent or received<br>- Established: Compare received and advertised prefixes with the expected set | f1 |
| **Ticket** | Held by policy: no fault is confirmed and the severity is below critical. | None. The case is closed, so no ticket is opened. It would not qualify if it were open: no fault is confirmed and the severity is below critical. | ticket policy and case state |

**For managers (new):** A routing session on EDGE-H changed state. User-traffic measurements are unavailable, so customer impact remains unverified. The event does not record the new state. Next action: Network Operations should check the current state of the BGP session and its recent changes.

| Evidence | Time (UTC) | Event | Reported by | Object | State |
|---|---|---|---|---|---|
| f1 | 2026-12-25 20:59:44 | bgp adjacency change | vmanage:controller-1 | EDGE-H | open |
| | | 1 more, not used by these sentences | | | |

## P-CASE6: CPU use rises

Case version 2, closed, written by engine 3.18.0. [PDF](pdf/case-6.pdf) · case page at [1440](screens/case-6-rca-1440.jpg), [1920](screens/case-6-rca-1920.jpg) and [200 % zoom](screens/case-6-rca-zoom200.jpg) · troubleshooting page at [1440](screens/case-6-troubleshooting-1440.jpg), [1920](screens/case-6-troubleshooting-1920.jpg) and [200 % zoom](screens/case-6-troubleshooting-zoom200.jpg)

| | Lab | New | Evidence |
|---|---|---|---|
| **What happened** | An administrator logged in to EDGE-H | CPU use rose on EDGE-H | f1 |
| **Finding** | Recorded by vmanage:controller-1 at 26 Dec 21:00 UTC. It is not established whether the change was approved, and whether it affected traffic. | Recorded by EDGE-H at 26 Dec 21:01 UTC. It is not established whether forwarding or protocol sessions were affected. | f1 |
| **State** | Last reported at 26 Dec 21:00 UTC. | Recovered at 21:09 UTC, reported by EDGE-H. | f1 |
| **Impact** | Not measured: no check or user traffic covers this object. | Not measured: no check or user traffic covers this object. | no measurement in the case |
| **Location** | Observed at EDGE-H. The origin of the failure is not verified. | Observed at EDGE-H. The origin of the change is not verified. | f1 |
| **Possible cause** | Cause not determined | Cause not determined | Abnormal behaviour was recorded, but not enough of it to call it a fault. |
| **How far proven** | Events and checks only, no fault established. Location not verified. Cause not confirmed. | Events and checks only, no fault established. Location not verified. Cause not confirmed. | |
| **Owner** | NOC | NOC | |
| **Next check** | NOC: Compare the change on EDGE-H with its change record: author, time, and the lines or objects changed<br>- Approved: Confirm that the expected state was reached<br>- No record: Ask the author what changed | NOC: Verify CPU use of EDGE-H: top processes, five-minute trend, and control-plane drops<br>- Still high: Identify the process and check whether protocol sessions were dropped<br>- Normal: Compare the time of the peak with scheduled jobs and changes | f1 |
| **Ticket** | Held by policy: no cause is supported by the evidence yet. | None. The case is closed, so no ticket is opened. It would not qualify if it were open: no cause is supported by the evidence yet. | ticket policy and case state |

**For managers (new):** A network device (EDGE-H) used more CPU than usual and recovered at 26 Dec 21:09 UTC. User-traffic measurements are unavailable, so customer impact remains unverified. The cause has not been determined. Next action: Network Operations should find out whether the device is working normally.

| Evidence | Time (UTC) | Event | Reported by | Object | State |
|---|---|---|---|---|---|
| f1 | 2026-12-26 21:01:35 | device resource anomaly | EDGE-H | EDGE-H | recovered 21:09:35 |
| | | 1 more, not used by these sentences | | | |

## P-CASE7: A count of low-severity records

Case version 1080, closed, written by engine 3.13.0. [PDF](pdf/case-7.pdf) · case page at [1440](screens/case-7-rca-1440.jpg), [1920](screens/case-7-rca-1920.jpg) and [200 % zoom](screens/case-7-rca-zoom200.jpg) · troubleshooting page at [1440](screens/case-7-troubleshooting-1440.jpg), [1920](screens/case-7-troubleshooting-1920.jpg) and [200 % zoom](screens/case-7-troubleshooting-zoom200.jpg)

| | Lab | New | Evidence |
|---|---|---|---|
| **What happened** | An administrator logged in to EDGE-E | Low-severity records counted in a busy period: no incident | none |
| **Finding** | Recorded by vmanage:controller-1 at 26 Dec 06:25 UTC. It is not established whether the change was approved, and whether it affected traffic. | Correlix counted eight low-severity records on four objects instead of opening a case for each. None of them is a fault by itself. | none |
| **State** | Last reported at 26 Dec 06:25 UTC. | This count has no state to recover. | none |
| **Impact** | Not measured: no check or user traffic covers this object. | Not measured. | no measurement in the case |
| **Location** | Observed at EDGE-E. The origin of the failure is not verified. |  | none |
| **Possible cause** | Cause not determined | Cause not determined | Abnormal behaviour was recorded, but not enough of it to call it a fault. |
| **How far proven** | Events and checks only, no fault established. Location not verified. Cause not confirmed. | Events and checks only, no fault established. Location not verified. Cause not confirmed. | |
| **Owner** | NOC | NOC | |
| **Next check** | NOC: Compare the change on EDGE-E with its change record: author, time, and the lines or objects changed<br>- Approved: Confirm that the expected state was reached<br>- No record: Ask the author what changed | NOC: No action is needed for this count | none |
| **Ticket** | Held by policy: no cause is supported by the evidence yet. | None. The case is closed, so no ticket is opened. It would not qualify if it were open: no cause is supported by the evidence yet. | ticket policy and case state |

**For managers (new):** Low-severity records counted in a busy period: no incident. Correlix counted eight low-severity records on four objects instead of opening a case for each. None of them is a fault by itself. No action is needed for this count.

| Evidence | Time (UTC) | Event | Reported by | Object | State |
|---|---|---|---|---|---|
| | | 1 more, not used by these sentences | | | |
