<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# The seven lab cases: lab build beside the corrected code

Written by a script from the stored evidence and the two programs. No sentence below the headings was typed by hand. Names, addresses and case numbers are replaced; see [README.md](README.md).
**Lab**: `e930296c7`, as captured on 26 December. **New**: `b1d153189`, on this machine only. Nothing here is a verified root cause.

| Case | Lab headline | New headline | State | Ticket now | Ticket if the case were open |
|---|---|---|---|---|---|
| P-CASE1 | Packet discards increased on ge0/0 of EDGE-A | Several SD-WAN edges reported loss of control connections and BFD sessions around 23:10 UTC | Partly recovered | none, the case is closed | yes |
| P-CASE2 | Configuration changed on EDGE-E by NETCONF | EDGE-E restarted | Single event | none, the case is closed | no: not confirmed and below critical |
| P-CASE3 | BGP session to 198.51.100.10 on EDGE-G is not reaching Established | SD-WAN edge EDGE-B lost its control connections and BFD sessions around 15:32 UTC | Recovered | none, the case is closed | yes |
| P-CASE4 | BGP session on EDGE-H:198.51.100.20 changed state | BGP session to 198.51.100.20 on EDGE-H changed state | No recovery recorded | none, the case is closed | no: not confirmed and below critical |
| P-CASE5 | BGP session on EDGE-H:198.51.100.20 changed state | BGP session to 198.51.100.20 on EDGE-H changed state | No recovery recorded | none, the case is closed | no: not confirmed and below critical |
| P-CASE6 | CPU or memory use left its normal range on EDGE-H | CPU use left its normal range on EDGE-H | No recovery recorded | none, no fault established | no: no fault established |
| P-CASE7 | An administrator logged in to EDGE-E | Low-severity records counted in a busy period: no incident | Not applicable | none, the case is closed | no: no fault established |

## P-CASE1

**For the NOC**

- Finding: The cause and effect on user traffic are unverified. Four edges by inventory record: EDGE-D, EDGE-B, EDGE-A and EDGE-C. Controller sessions lost: vBond, vManage and vSmart. Separate finding: packet discards increased on ge0/0 of EDGE-A at 23:11 UTC.
- Established: Fault suspected, not confirmed. Location not verified. Cause not confirmed.
- Current state: Partly recovered: the last session to return did so at 22 Dec 23:11:03 UTC. Some sessions of EDGE-C and EDGE-D have no recorded recovery.
- Impact: Not measured: no check or user traffic covers this object.
- Next check (NOC): Verify the SD-WAN control-connection history of EDGE-D, EDGE-B, EDGE-A and EDGE-C: last change reason, controller reachability, and the transport they have in common
  - Controllers unreachable from every edge: Check the controllers and the network in front of them
  - Only one transport failed: Test that transport from two edges
  - Sessions are up: Record the recovery times and the reason of the last change

**For managers**

Several SD-WAN sites lost their management and site-to-site connections. User-traffic measurements are unavailable, so customer impact remains unverified. Part of it has recovered. Next action: Network Operations should check whether the sites can reach each other and their controllers.

**What the lab build says today**

- Finding: Recorded by EDGE-A at 22 Dec 23:11 UTC. Separate event: CPU use rose on EDGE-C at 23:13 UTC.
- Current state: Last reported at 22 Dec 23:11 UTC. The case closed with no recovery recorded.
- Next check: Verify ge0/0 of EDGE-A: utilization, drops per queue, and traffic rate over the period

**Evidence for the architect**

| Time (UTC) | Event | Reported by | Object | State |
|---|---|---|---|---|
| 12-22 23:10:30.412 | device alarm | EDGE-B | EDGE-B | open |
| 12-22 23:10:36.354 | controller bfd down | EDGE-B | EDGE-B | recovered 23:10:38 |
| 12-22 23:10:36.649 | controller bfd down | EDGE-D | EDGE-D | recovered 23:10:37 |
| 12-22 23:10:36.774 | controller bfd down | EDGE-A | EDGE-A | recovered 23:10:37 |
| 12-22 23:10:37.114 | controller bfd down | EDGE-C | EDGE-C | recovered 23:10:38 |
| 12-22 23:10:39.793 | controller control connection loss | EDGE-C | EDGE-C | recovered 23:10:42 |
| 12-22 23:10:39.834 | controller control connection loss | EDGE-C | EDGE-C | recovered 23:10:41 |
| 12-22 23:10:39.83 | controller control connection loss | EDGE-C | EDGE-C | recovered 23:10:42 |
| 12-22 23:10:39.884 | controller control connection loss | EDGE-A | EDGE-A | recovered 23:11:03 |
| 12-22 23:10:39.888 | controller control connection loss | EDGE-A | EDGE-A | recovered 23:10:58 |
| 12-22 23:10:39.894 | controller control connection loss | EDGE-D | EDGE-D | recovered 23:10:42 |
| 12-22 23:10:39.899 | controller control connection loss | EDGE-A | EDGE-A | recovered 23:10:58 |
| 12-22 23:10:39.914 | controller control connection loss | EDGE-A | EDGE-A | recovered 23:11:03 |
| 12-22 23:10:39.918 | controller control connection loss | EDGE-D | EDGE-D | recovered 23:10:42 |
| | 14 more lines, left out here | | | |

Engine verdict: suspected; leading pattern: sdwan controller unreachable. Judged again by the new engine: suspected.

Ticket text, if one were opened. Lab: "Packet discards increased on ge0/0 of EDGE-A", object EDGE-A:ge0/0. New: "Several SD-WAN edges reported loss of control connections and BFD sessions around 23:10 UTC", object EDGE-D, EDGE-B, EDGE-A, EDGE-C, urgency 2.

## P-CASE2

**For the NOC**

- Finding: EDGE-E sent 2 start messages within one second. They describe one restart, at 22:55:22 UTC. Why it restarted has not been established. In the same minutes: 2 interfaces of EDGE-E went down, recovered at 22:55:24 UTC.
- Established: Events and checks only, no fault established. Location not verified. Cause not confirmed.
- Current state: Last reported at 22 Dec 22:55 UTC.
- Impact: Not measured: no check or user traffic covers this object.
- Next check (NOC): Verify EDGE-E: restart reason, uptime, crash files, and power supply state
  - Crash: Collect the crash file for the vendor
  - Power loss: Check the power source
  - Requested restart: Match it to a change record

**For managers**

EDGE-E restarted. User-traffic measurements are unavailable, so customer impact remains unverified. Next action: Network Operations should check why it restarted and whether it is stable.

**What the lab build says today**

- Finding: Recorded by EDGE-E at 22 Dec 22:56 UTC. It is not established whether the change was approved, and whether it affected traffic.
- Current state: Last reported at 22 Dec 22:56 UTC.
- Next check: Compare the change on EDGE-E with its change record: author, time, and the lines or objects changed

**Evidence for the architect**

| Time (UTC) | Event | Reported by | Object | State |
|---|---|---|---|---|
| 12-22 22:55:22.806 | device restart ×2 | EDGE-E | EDGE-E | event |
| 12-22 22:55:22.807 | link state change ×2 | EDGE-E | Tunnel1, Tunnel2 | recovered 22:55:24 |
| 12-22 22:55:23.565 | device alarm ×2 | EDGE-E | EDGE-E | open |
| 12-22 22:56:08.248 | device config change ×2 | EDGE-E | EDGE-E | event |

Engine verdict: suspected; leading pattern: local link fault. Judged again by the new engine: suspected.

## P-CASE3

**For the NOC**

- Finding: The cause and effect on user traffic are unverified. Controller sessions lost: vBond, vManage and vSmart. Separate finding: BGP session to 198.51.100.10 on EDGE-G is not reaching Established. That condition began at 13:55:13 UTC, before this failure.
- Established: Fault suspected, not confirmed. Location not verified. Cause not confirmed.
- Current state: Recovered: every lost session reported its own recovery, the last at 20 Dec 15:32:46 UTC.
- Impact: Not measured: no check or user traffic covers this object.
- Next check (NOC): Verify the SD-WAN control-connection history of EDGE-B: last change reason, controller reachability, and the state of each transport
  - Every transport failed: Check the edge itself, its power and its uplinks
  - Only one transport failed: Test that transport from this edge to its next hop
  - Sessions are up: Record the recovery times and the reason of the last change

**For managers**

The SD-WAN site connection of EDGE-B failed and recovered at 20 Dec 15:32 UTC. User-traffic measurements are unavailable, so customer impact remains unverified. It may recur, because the reason is not established. Next action: Network Operations should find out whether the sites can reach each other and their controllers.

**What the lab build says today**

- Finding: Recorded by EDGE-G at 20 Dec 15:38 UTC. The reason the session does not come up has not been established.
- Current state: Last reported at 20 Dec 15:38 UTC. The case closed with no recovery recorded.
- Next check: Verify the BGP neighbor 198.51.100.10 on EDGE-G: state, last reset reason, and time since the last state change

**Evidence for the architect**

| Time (UTC) | Event | Reported by | Object | State |
|---|---|---|---|---|
| 12-20 15:32:20.318 | controller control connection loss | EDGE-B | EDGE-B | recovered 15:32:46 |
| 12-20 15:32:20.328 | controller bfd down | EDGE-B | 192.0.2.18/biz-internet to 192.0.2.13/biz-internet | recovered 15:32:25 |
| 12-20 15:32:20.791 | controller control connection loss | EDGE-B | EDGE-B | recovered 15:32:45 |
| 12-20 15:32:20.792 | controller control connection loss | EDGE-B | EDGE-B | recovered 15:32:46 |
| 12-20 15:32:20.792 | controller bfd down | EDGE-B | 192.0.2.13/biz-internet to 192.0.2.15/biz-internet | recovered 15:32:20 |
| 12-20 15:32:20.793 | controller bfd down | EDGE-B | 192.0.2.12/biz-internet to 192.0.2.13/biz-internet | recovered 15:32:21 |
| 12-20 15:32:20.795 | controller control connection loss | EDGE-B | EDGE-B | recovered 15:32:45 |
| 12-20 15:32:20.796 | controller bfd down | EDGE-B | 192.0.2.11/biz-internet to 192.0.2.13/biz-internet | recovered 15:32:21 |
| 12-20 15:32:20.796 | controller bfd down | EDGE-B | 192.0.2.13/biz-internet to 192.0.2.16/biz-internet | recovered 15:32:20 |
| 12-20 15:32:25.905 | controller bfd down ×2 | EDGE-D | 192.0.2.18/biz-internet to 192.0.2.13/biz-internet | recovered 15:32:25 |
| 12-20 15:32:27 | controller control connection loss | vManage | EDGE-B | recovered 15:32:45 |
| 12-20 15:32:31 | login activity | vManage | EDGE-F | event |
| 12-20 15:32:34.367 | device alarm | EDGE-G | EDGE-G | open |
| 12-20 15:32:47.66 | device alarm ×2 | EDGE-B | EDGE-B | open |
| | 10 more lines, left out here | | | |

Engine verdict: suspected; leading pattern: sdwan control connection loss. Judged again by the new engine: suspected.

Ticket text, if one were opened. Lab: "BGP session to 198.51.100.10 on EDGE-G is not reaching Established", object EDGE-E. New: "Recovered: SD-WAN edge EDGE-B lost its control connections and BFD sessions around 15:32 UTC", object EDGE-B, urgency 2.

## P-CASE4

**For the NOC**

- Finding: Recorded by vManage at 23 Dec 17:30 UTC. The event does not record the new state.
- Established: Fault suspected, not confirmed. Location not verified. Cause not confirmed.
- Current state: Last reported at 23 Dec 17:30 UTC. The case closed with no recovery recorded.
- Impact: Not measured: no check or user traffic covers this object.
- Next check (NOC): Verify the BGP neighbor 198.51.100.20 on EDGE-H: state, last reset reason, and time since the last state change
  - Not Established: Test reachability to the neighbor on TCP port 179 and read the last NOTIFICATION sent or received
  - Established: Compare received and advertised prefixes with the expected set

**For managers**

A routing session on EDGE-H changed state. User-traffic measurements are unavailable, so customer impact remains unverified. No recovery has been recorded. Next action: Network Operations should check whether the connection has recovered and whether an alternate path carried the traffic.

**What the lab build says today**

- Finding: Recorded by vmanage:controller-1 at 23 Dec 17:30 UTC. The event does not record the new state.
- Current state: Last reported at 23 Dec 17:30 UTC. The case closed with no recovery recorded.
- Next check: Verify the BGP neighbor on EDGE-H:198.51.100.20: state, last reset reason, and time since the last state change

**Evidence for the architect**

| Time (UTC) | Event | Reported by | Object | State |
|---|---|---|---|---|
| 12-23 17:30:12 | bgp adjacency change | vManage | EDGE-H | open |
| 12-23 17:30:34.354 | device resource anomaly | EDGE-H | EDGE-H | open |
| 12-23 17:31:04 | login activity | vManage | EDGE-H | event |

Engine verdict: suspected; leading pattern: bgp peer flap. Judged again by the new engine: suspected.

## P-CASE5

**For the NOC**

- Finding: Recorded by vManage at 25 Dec 20:59 UTC. The event does not record the new state.
- Established: Fault suspected, not confirmed. Location not verified. Cause not confirmed.
- Current state: Last reported at 25 Dec 20:59 UTC. The case closed with no recovery recorded.
- Impact: Not measured: no check or user traffic covers this object.
- Next check (NOC): Verify the BGP neighbor 198.51.100.20 on EDGE-H: state, last reset reason, and time since the last state change
  - Not Established: Test reachability to the neighbor on TCP port 179 and read the last NOTIFICATION sent or received
  - Established: Compare received and advertised prefixes with the expected set

**For managers**

A routing session on EDGE-H changed state. User-traffic measurements are unavailable, so customer impact remains unverified. No recovery has been recorded. Next action: Network Operations should check whether the connection has recovered and whether an alternate path carried the traffic.

**What the lab build says today**

- Finding: Recorded by vmanage:controller-1 at 25 Dec 20:59 UTC. The event does not record the new state.
- Current state: Last reported at 25 Dec 20:59 UTC. The case closed with no recovery recorded.
- Next check: Verify the BGP neighbor on EDGE-H:198.51.100.20: state, last reset reason, and time since the last state change

**Evidence for the architect**

| Time (UTC) | Event | Reported by | Object | State |
|---|---|---|---|---|
| 12-25 20:59:44 | bgp adjacency change | vManage | EDGE-H | open |
| 12-25 21:01:03 | login activity | vManage | EDGE-H | event |

Engine verdict: suspected; leading pattern: bgp peer flap. Judged again by the new engine: suspected.

## P-CASE6

**For the NOC**

- Finding: Recorded by EDGE-H at 26 Dec 21:01 UTC. It is not established whether forwarding or protocol sessions were affected.
- Established: Events and checks only, no fault established. Location not verified. Cause not confirmed.
- Current state: No later state is recorded.
- Impact: Not measured: no check or user traffic covers this object.
- Next check (NOC): Verify CPU use of EDGE-H: top processes, five-minute trend, and control-plane drops
  - Still high: Identify the process and check whether protocol sessions were dropped
  - Normal: Compare the time of the peak with scheduled jobs and changes

**For managers**

A network device (EDGE-H) is using more resources than usual. User-traffic measurements are unavailable, so customer impact remains unverified. Next action: Network Operations should check whether the device is working normally.

**What the lab build says today**

- Finding: Recorded by EDGE-H at 26 Dec 21:01 UTC. It is not established whether forwarding or protocol sessions were affected.
- Current state: No later state is recorded.
- Next check: Verify CPU and memory of EDGE-H: top processes, five-minute trend, and control-plane drops

**Evidence for the architect**

| Time (UTC) | Event | Reported by | Object | State |
|---|---|---|---|---|
| 12-26 21:00:51 | login activity | vManage | EDGE-H | event |
| 12-26 21:01:35.793 | device resource anomaly | EDGE-H | EDGE-H | open |

Engine verdict: undetermined; leading pattern: none. Judged again by the new engine: **no case opens**.

## P-CASE7

**For the NOC**

- Finding: Correlix counted eight low-severity records on four objects instead of opening a case for each. None of them is a fault by itself.
- Established: Events and checks only, no fault established. Location not verified. Cause not confirmed.
- Current state: This count has no state to recover.
- Impact: Not measured.
- Next check (NOC): No action is needed for this count

**For managers**

Low-severity records counted in a busy period: no incident Correlix counted eight low-severity records on four objects instead of opening a case for each. None of them is a fault by itself.

**What the lab build says today**

- Finding: Recorded by vmanage:controller-1 at 26 Dec 06:25 UTC. It is not established whether the change was approved, and whether it affected traffic.
- Current state: Last reported at 26 Dec 06:25 UTC.
- Next check: Compare the change on EDGE-E with its change record: author, time, and the lines or objects changed

**Evidence for the architect**

| Time (UTC) | Event | Reported by | Object | State |
|---|---|---|---|---|
| 12-26 06:25:50 | login activity | vManage | EDGE-E | event |

Engine verdict: undetermined; leading pattern: none. Judged again by the new engine: undetermined.
