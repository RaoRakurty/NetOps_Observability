<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Which path did the failed check take? Two defects and their correction

Engine 3.17.0. "Before" is commit `f5e6e2976` (engine 3.16.0). Tests: `src/correlation/test_check_identity.py`,
`src/correlation/test_rca_chain.py`, `src/backend/internal/rca/check_identity_test.go`, `src/backend/rca_chain_test.go`,
`src/backend/ticket_objects_test.go`. The tests were written first. Before the correction, 19 of 41 engine tests and
all four report tests that could run on the old code failed.

## 1. One address was treated as one service

**Reproduced.** A check was known by its place, its destination and its protocol, without the port. So a trace of TCP/8443 could confirm a
fault for a failed TCP/443, and the report treated a TCP/8443 success as the recovery of TCP/443. Two services that failed in the same minute became one event.

**Now.** A trace proves the path of a check only when tenant, checking place, destination, protocol, port and direction are the same. Any other trace is
shown as "Related trace" and proves nothing. If the port is missing on either side, or one address answers in two VRFs, nothing matches.
A recovery must name the same check.

| # | Scenario | Before | Now | Proof |
|---|---|---|---|---|
| 1 | TCP/443 fails, TCP/8443 passes | read as recovered | stays failed | `TestOneServiceNeverRecoversAnother`, `TestTheFirstViewKeepsServicesApart` |
| 2 | TCP/443 fails, TCP/8443 recovers | read as recovered | stays failed | the same, and `TestChainRecoveryIsPerService` |
| 3 | Both ports fail together | one event when they failed in the same minute; the report said "failed the check twice" | two events; the report names both ports; one ticket | `test_two_services_that_fail_together_stay_two_records`, `TestTwoServicesOnOneAddressShareOneTicket` |
| 4 | Both arrival orders | both confirmed the wrong router | neither confirms | `test_the_order_of_arrival_changes_nothing` |
| 5 | ICMP passes, TCP/443 fails | read as recovered; the engine did not confirm | stays failed | `TestOneServiceNeverRecoversAnother`, chain case `icmp-traced` |
| 6 | TCP and UDP on one port | UDP read as the recovery of TCP | separate | the same |
| 7 | Port missing | matched, and could confirm | context only | "the check names no port", "the trace names no port", "port 0" |
| 8 | One address in two VRFs | matched, and could confirm | context only, and the report says so | "one address in two VRFs", `TestOneAddressInTwoNetworksIsNotTheCheckedOne` |
| 9 | Another monitoring place | already correct | the same | "another monitoring location" |
| 10 | Return path | already correct | the same | "the return path" |
| 11 | Check names the stored path | already correct | the same | `test_a_check_that_names_the_stored_path_uses_that_path_only` |
| 12 | Named path and inferred path differ | already correct: the named one wins | the same | the same test |
| 13 | IPv6 | a real match was missed | matched, in every spelling | "IPv6" cases, `TestTheSameAddressWrittenTwoWaysIsOneAddress` |
| 14 | The same check recovers | recovered | recovered | `TestTwoFailedServicesNeedTwoRecoveries`, `TestChainRecoveryIsPerService` |
| 15 | Another tenant's trace | already correct | the same | `test_another_tenants_trace_confirms_nothing`, `path_graph_isolation_test.go` |

## 2. An old trace could speak for a path that had changed

**Reproduced** with the reviewer's times. The trace of 10:00:00 crossed R2 and R2 failed at 10:01:00. The trace of 10:01:10 crossed R3, and the check failed
at 10:01:20. The engine confirmed R2, because traces from before the fault were read first and the newer one was ignored.

**Now.** The path that counts is the one the check had when it failed.

| Situation | Result |
|---|---|
| A. The check failed on the original path, then traffic moved | confirmed: the later path is a consequence of the fault |
| B. Traffic had left the router before the check failed | suspected: "had left wan-r2 before the check failed" |
| C. Paths alternate, before or during the failure | suspected: several paths are in use |
| D. No trace close enough to the failure | suspected: the path is not known |

A trace counts for a failure up to 300 seconds before it, or 120 seconds after. Two or more departures from the router mean alternating paths.

This covers a new route from any source (BGP, OSPF, IS-IS, SD-WAN steering, firewall or circuit failover), because the rule reads measured paths, not the
protocol. A fault on the return path is not on the trace and does not confirm.

## 3. From the events to the ticket

`test_rca_chain.py` sends collected events through the real collector code and the engine. `rca_chain_test.go` reads those rows and
builds the report, the drawn path and the ticket.

| Case | Verdict before | Verdict now | What the report shows | Ticket now |
|---|---|---|---|---|
| Trace of the same service | confirmed | confirmed | its own trace, location not verified | opens, urgency 1 |
| Two services fail, each traced | confirmed | confirmed | its own trace | opens, urgency 1 |
| Only another port was traced | confirmed | suspected | "Related trace" and why it proves nothing | held |
| Only ICMP was traced | suspected | suspected | "Related trace" | held |
| Traffic moved after the fault, before the check failed (the reviewer's times) | confirmed | suspected | the new path, and when it changed | opens, urgency 2: critical and suspected |
| Traffic had moved before the fault | suspected | suspected | the same | opens, urgency 2 |
| Paths alternate | confirmed | suspected | "Traces disagree", both paths | opens, urgency 2 |

## Limits

- When every packet is lost, the trace does not reach the target. The check then joins the fault only if an earlier trace of the same service reached it.
- An older monitoring agent that sends no port gives context only, until it is updated.
- After the upgrade, checks get new event numbers once. Open cases are evaluated again.
- Nothing here was observed on a live network.
