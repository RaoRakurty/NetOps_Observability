<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# More confirmed incidents and more tickets: what was checked

Compared: `main` (engine 3.13.0 with its report code) and this branch (engine 3.16.0 with its report code). The input is the 115
stored scenarios, replayed through the real engine, report and ticket code. Nothing here was observed on a live network.

**Repeated on 2026-12-25 with engine 3.17.0**, after two corrections to how a check finds its path
(`path-identity-and-time-2026-12-25.md`). The results below did not change: 18 → 22 tickets in the 115 scenarios, 3 → 9 confirmed in the 15
path scenarios. Every changed scenario is in "Every changed result" at the end. **Repeated on 2026-12-26 with engine 3.18.0**: see the last section. The two groups are separate and must not be added up.

## Correction to the earlier number

The review package said that confirmed path scenarios rise from 4 to **12** of 15. That replay put every object of a
scenario on the measured path, also route tables, a DNS zone, a file service and a cloud connection. A real trace shows routers and
interfaces only. With those alone, the rise is from **3 to 9 of 15**.

| Trace used in the replay | Before | Now |
|---|---|---|
| Crosses the routers and interfaces of the scenario (what production sees) | 3 confirmed | **9 confirmed** |
| Crosses every object, as the review package had it | 4 | 12 |
| Crosses none of them (control) | 3 | 3, none through the path |

All three shapes are a test: `src/correlation/test_path_scenarios.py`.

## The 15 scenarios

"Expected" is the verdict stored with the scenario's signature test, written before this work. Two scenarios have "suspected" in their
file name but expect "confirmed" (gateway split brain, campus MTU). Every link below is a measured path unless stated.
"Not measured" means that no evidence of customer impact exists and the report says so.

| Scenario | Before | Now | Expected | Expected underlying cause | The two observations | Link between them | Independent? | Customer impact | Ticket before → now | Urgency before → now | Why it changed |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Internet exit, BGP and loss | no case | confirmed | confirmed | internet exit fault | packet loss (probe) · BGP session changed (router log) | the trace crosses wan-r2 | yes: other device, other kind | not measured | none → opens | — → 1 | the check now joins its own trace |
| Internet exit, latency | suspected | confirmed | confirmed | provider latency | response time (second probe) · interface counters (SNMP) | the trace crosses wan-r2 | yes | not measured | held → opens | — → 1 | same |
| Cross-connect optics | no case | confirmed | confirmed | failing optics | response time (probe) · low optical power (SNMP) | the trace crosses wan-dx1 | yes | not measured | none → opens | — → 1 | same |
| Gateway split brain | no case | confirmed | confirmed | two active gateways | packet loss (probe) · two active gateways (log) | the trace crosses the gateway pair | yes | not measured | none → opens | — → 1 | same. Needs a trace that names the pair, see below |
| Interconnect, large packets | no case | no case | suspected | MTU mismatch | two checks to two destinations | none | no: both are checks | not measured | none → none | — | nothing joins them |
| Last-mile flap | confirmed as a local link fault | confirmed as a last-mile flap | confirmed | circuit flap | packet loss (probe) · interface errors (SNMP) | the trace crosses br09-edge | yes | not measured | open → open | 1 → 1 | cause corrected; the check now belongs to the case |
| Tunnel MTU | confirmed | confirmed | confirmed | tunnel MTU | tunnel degraded (edge) · web check failed (probe) | same tunnel | yes | not measured | open → open | 1 → 1 | no change |
| Tunnel MTU, one controller | suspected | suspected | suspected | tunnel MTU | tunnel degraded · web check failed | same tunnel | **no**: one controller reports both | not measured | held → held | — | no change |
| Campus MTU | no case | **no case** | confirmed | path MTU | large packets lost · file transfer failed | none: a file service answers no trace | yes | not measured | none → none | — | confirmed only if the service is on a path |
| Private connection down | confirmed, cause "application dependency" | the same | confirmed, cause "private connection" | carrier circuit | provider health event · packet loss | same application | yes | errors on user traffic | open → open | 1 → 1 | no change; see "The private connection scenario" |
| Private name resolution | no case | **no case** | confirmed | DNS zone | zone changed · packet loss | none | yes | not measured | none → none | — | as campus MTU |
| Missing cloud prefix | no case | confirmed | confirmed | prefix not announced | packet loss (probe) · prefix missing (route collector) | the trace crosses wan-dx1 | yes | not measured | none → opens | — → 1 | the check now joins its own trace |
| Route table black hole | no case | **no case** | confirmed | wrong route | route table state · packet loss | none | yes | not measured | none → none | — | as campus MTU |
| Tunnel, controller and probe | suspected | suspected | suspected | tunnel fault | controller state · packet loss | same tunnel | the controller supports, it never confirms | not measured | held → held | — | no change |
| Fabric path | suspected | confirmed | confirmed | failing fabric link | response time (probe) · CRC errors (SNMP) | the trace crosses spine1 | yes | not measured | held → opens | — → 1 | the check now joins its own trace |

**What a confirmation means.** Two independent sources saw related faults at the same time. In all nine the report states the fault as confirmed and
the cause as "possible, not proven", and does not call the location verified. A measured path alone never names a cause
(`test_the_measured_path_never_establishes_a_root_cause`).

**Weak points an independent engineer should judge**

- The confirmed counterpart is sometimes a counter or a state change, not a proven break (interface counters, BGP change).
- The gateway pair is one name in the inventory. A trace answers with one router's address; unless the inventory maps it to the pair, there is no link.
- Four scenarios still lack a relation that production cannot measure today. They were not forced to match. See "Scenarios without a case".

## The private connection scenario

Expected: "private connection down", owned by the carrier. Result: "application dependency down", confirmed.

This is **a missing dependency mapping**. The circuit event (`dxcon-prod-941`), the health event and the failed check (both for Workday) are all
recorded, but nothing says that Workday uses that circuit, so the circuit is not in the case. With the mapping added, the circuit is in the case and "private
connection down" leads, as suspected. A measured path over the circuit then confirms it. Ranking and signature are therefore correct. The expected result is
correct too, but the stored test scores all three events together and never asks how they are related. Pinned by
`test_the_private_circuit_is_missing_its_link_to_the_application`. Nothing was forced.

## Scenarios without a case

The observations of these four have no relation that Correlix can measure. That result stays. What would be needed:

| Scenario | What is recorded | What is missing | Telemetry that would supply it |
|---|---|---|---|
| Interconnect, large packets | two checks to two destinations | proof that size matters, and that both checks use one interconnect | a packet size test to one destination (W7), and its trace |
| Campus MTU | large packets lost; a file transfer failed | which server and address the file service uses | the service's address in the inventory, the packet size test (W7) and a trace to that address |
| Private name resolution | a DNS zone changed; packets lost to a destination | which name the check resolved, and the answer it got | the DNS answer kept by the check (W4), and the zone it came from |
| Route table black hole | the state of a route table; packets lost to a destination | which subnets use that table, and the next hop for the destination | route tables with their subnets, read from the cloud account (W6 extended) |

W numbers are packages of `signature-roadmap-groups-b-e.md`.

## Situations that must not confirm

`src/correlation/test_confirmation_negatives.py`, all through the whole engine.

| Situation | Result |
|---|---|
| Several equal paths (ECMP) | **Defect found, fixed in 3.16.0.** Was confirmed; now suspected when recent traces of the check do not all cross the router |
| Asymmetric routing: the fault is on the return path only | does not confirm |
| Healthy alternate path | does not confirm |
| Successful failover, no failed check | does not confirm; a later failure on the new path is not blamed on the old router |
| Unrelated failed check | does not confirm |
| Two faults at the same time | two cases, each with its own check |
| Old trace | does not confirm |
| Shared device, no fault on it | does not confirm |
| The checking point itself fails | **Defect found, fixed in 3.16.0.** Was confirmed; now suspected when the checking point also fails toward three or more places whose paths cross no fault |

Known limit: a failure toward a place without a measured path does not count against the checking point.

## Tickets

Default policy, 115 scenarios. 79 of them form a case.

| | Before | Now |
|---|---|---|
| Cases that open a ticket | 18 | 22 |
| Held: no affected object could be named | 15 | 1 |
| Held: suspected and not critical | 40 | 50 |
| Held: only checks, no second kind of evidence | 5 | 4 |
| Held: no cause supported | 1 | 2 |
| Urgency 1 among tickets | 18 of 18 | 22 of 22 |
| Impact raised above the policy's default | 0 | 0 |
| Severity changed | — | 0 |
| Tickets no longer opened | — | 0 |

**Four more tickets from naming the affected object (+22 %).** All four were already confirmed and were held only because the object was a
service: unhealthy load balancer, two application checks, expired certificate. **Six more from confirmations**, among the 15 path scenarios (3 → 9).
Every one opens with urgency 1, because the default policy gives urgency 1 to any confirmed fault.

- Naming the object changed no severity and no impact, and it does not say that customers are affected
  (`TestAnIdentifiedObjectIsNotCustomerImpact`).
- Ten suspected cases now have a named object but stay held, because they are not critical. **If they were critical, they would open
  tickets too.** The stored scenarios have no critical events, so the numbers cannot show that part.
- These are scenarios, not traffic. The rate on a real network is unknown until it is measured after a deployment.

**Duplicates and flaps.** One case has one ticket: repeated sweeps, an update and a cleared case open nothing more
(`TestAnIdentifiedObjectOpensOneTicketOnly`). After a person resolves a ticket, `suppress_flapping_seconds` decides how long the same case stays quiet.
Its default is 0, as before: a case that is still active then opens a new ticket.

**Mixed versions.** Every combination was run on the same input.

| Engine | API | Tickets, all scenarios | Tickets, path scenarios |
|---|---|---|---|
| old | old | 18 | 3 |
| old | **new** | 22 | 3 |
| **new** | old | 18 | 9 |
| **new** | **new** | 22 | 9 |

Repeated with engine 3.17.0: the same numbers. No combination failed or lost a ticket. Deploy the API first: it stores the new wording's hash for recent tickets, so the engine's next
version does not send a note for wording alone. With the engine first, each recent ticket gets one update. A rollback also sends one update to each
recent ticket; tickets that were opened stay open, and no data needs to be migrated.

## The report keeps what is useful

Every one of the 90 scenario cases that now form (stored and network traces) has its evidence, its limits, what is not known and a next check with outcomes, whatever its verdict.
A case that loses its confirmation gets no automatic RCA document and is not listed in the RCA library. It stays in the case list as
suspected, with the same finding, possible cause, evidence and next check (`TestADowngradedCaseKeepsItsAssessment`).

Three corrections came out of this comparison:

- When two checks reported the symptom, the report said "Reported by … only" and named one. It now names both.
- When the leading explanation only described the symptom, the report could name a weaker one as the possible cause, for example "IPsec tunnel down" with
  no IPsec event on record. It now names one only when all of its required evidence was seen. The others stay in the list of alternatives.
- When a check is in doubt, the report now says why, instead of saying that nothing connects the two observations.

## Every changed result

`main` compared with this branch, engine 3.17.0. "Possible cause" is never a confirmed cause. No scenario has a verified location, and none changed its severity.
Impact in the ticket stays at the policy's default, 2. Severity "warn" is the default of the stored scenarios.

**115 stored scenarios: 20 changed.** The verdict changed in one of them; the others changed the wording of the cause or the ticket.

| Scenario | Verdict | Possible cause | Observations | Related by | Independent | Customer impact | Ticket | Urgency | Severity | Why |
|---|---|---|---|---|---|---|---|---|---|---|
| bgp-peer-flap-confirmed | confirmed | named → **none named** | `bgp_adjacency_change` (syslog-wan-r2) · `device_resource_anomaly` (snmp-wan-r2) | same object | yes | not measured | opens | 1 | warn | the explanation only repeats what was observed |
| cloud-region-fires | suspected → **undetermined** | named → **none named** | `probe_latency_departure` (probe-agent-dallas) · `probe_latency_departure` (probe-agent-austin) · `cloud_gw_anomaly` (aws-health-api) | same object | not enough to confirm | not measured | held | — | warn | two checks to one place name no region fault; nothing else was linked |
| controller-device-unreachable-d1-suspected | suspected | named → **none named** | `controller_device_unreachable` (catalyst_center:int-cc1) · `link_state_change` (syslog-dist-1) | same object | not enough to confirm | not measured | held | — | warn | the explanation only repeats what was observed |
| dia-egress-latency-confirmed | suspected | named → **none named** | `probe_rtt_anomaly` (probe-agent-prober) · `probe_rtt_anomaly` (probe-agent-api) · `if_metric_anomaly` (snmp-wan-r2) | same object | not enough to confirm | not measured | held | — | warn | checks show the symptom only |
| fhrp-failover-confirmed | confirmed | named → **none named** | `fhrp_state_change` (syslog-dist-sw1) · `if_metric_anomaly` (snmp-dist-sw1) | same object | yes | not measured | opens | 1 | warn | the explanation only repeats what was observed |
| lb-target-health-failure-confirmed | confirmed | named → **none named** | `lb_target_unhealthy` (cloud-api-lb) · `synthetic_http_fail` (probe-agent-1) · `deploy_event` (cicd-platform) | same object | yes | errors or unusual user traffic measured | held → **opens** | — → **1** | warn | its object can now be named; the explanation only repeats what was observed |
| mac-flap-confirmed | confirmed | named → **none named** | `mac_flap` (syslog-acc-sw2) · `if_metric_anomaly` (snmp-acc-sw2) | same object | yes | not measured | opens | 1 | warn | the explanation only repeats what was observed |
| mac-flap-with-stp-prefers-stp | confirmed | named → **none named** | `mac_flap` (syslog-acc-sw2) · `stp_topology_change` (syslog-acc-sw2) · `if_metric_anomaly` (snmp-acc-sw2) | same object | yes | not measured | opens | 1 | warn | the explanation only repeats what was observed |
| saas-experience-salesforce-confirmed | confirmed | none named | `synthetic_http_5xx` (syn-nyc) · `flow_volume_anomaly` (flow-col-2) | same object | yes | errors or unusual user traffic measured | held → **opens** | — → **1** | warn | its object can now be named |
| saas-experience-teams-confirmed | confirmed | none named | `synthetic_tls_fail` (syn-frisco) · `flow_volume_anomaly` (flow-col-1) | same object | yes | errors or unusual user traffic measured | held → **opens** | — → **1** | warn | its object can now be named |
| sdwan-control-connection-loss-suspected | suspected | named → **none named** | `sdwan_control_down` (syslog-br17-edge) · `cert_expiry_warning` (cert-monitor) | same object | not enough to confirm | not measured | held | — | warn | the explanation only repeats what was observed |
| sdwan-controller-unreachable-suspected | suspected | named → **none named** | `controller_control_connection_loss` (vEdge-20) · `controller_control_connection_loss` (vEdge-21) · `controller_control_connection_loss` (vEdge-22) | same object | not enough to confirm | not measured | held | — | warn | the explanation only repeats what was observed |
| sdwan-tunnel-controller-corroborated-d1-suspected | suspected | named → **none named** | `controller_tunnel_state` (vmanage:int-vm1) · `probe_loss` (probe-agent-br17) | same object | not enough to confirm | not measured | held | — | warn | checks show the symptom only |
| sdwan-tunnel-degraded-confirmed | suspected | named → **none named** | `tunnel_degraded` (syslog-br17-edge) · `probe_rtt_anomaly` (probe-agent-br17) · `path_change` (syslog-br17-edge) | same object | not enough to confirm | not measured | held | — | warn | the explanation only repeats what was observed |
| stp-topology-change-confirmed | confirmed | named → **none named** | `stp_topology_change` (syslog-acc-sw1) · `if_metric_anomaly` (snmp-acc-sw1) | same object | yes | not measured | opens | 1 | warn | the explanation only repeats what was observed |
| tls-cert-expired-confirmed | confirmed | named → **none named** | `tls_handshake_fail` (probe-agent-1) · `synthetic_http_fail` (probe-agent-4) · `cert_expiry_warning` (cert-monitor) | same object | yes | not measured | held → **opens** | — → **1** | warn | its object can now be named; the explanation only repeats what was observed |
| vtep-unreachable-confirmed | confirmed | named → **none named** | `vtep_state_change` (syslog-leaf3) · `if_metric_anomaly` (snmp-leaf3) | same object | yes | not measured | opens | 1 | warn | the explanation only repeats what was observed |
| wan-congestion-vs-routing-lookalike | suspected | named → **none named** | `if_util_high` (dallas-edge) · `probe_loss` (probe-agent-dallas) · `bgp_path_change` (bgp-collector) | same object | not enough to confirm | not measured | held | — | warn | the explanation only repeats what was observed |
| wireless-ap-software-fault-suspected | suspected | named → **none named** | `wireless_ap_down` (catalyst_9800:int-1) · `wireless_ap_join_flap` (catalyst_9800:int-1) | same object | not enough to confirm | not measured | held | — | warn | the explanation only repeats what was observed |
| wireless-capwap-instability-d1-suspected | suspected | named → **none named** | `wireless_ap_join_flap` (catalyst_9800:int-1) · `probe_loss` (vantage-1) | same object | not enough to confirm | not measured | held | — | warn | the explanation only repeats what was observed |

**15 path scenarios: 8 changed.**

| Scenario | Verdict | Possible cause | Observations | Related by | Independent | Customer impact | Ticket | Urgency | Severity | Why |
|---|---|---|---|---|---|---|---|---|---|---|
| dia-egress-corroborated-confirmed | no case → **confirmed** | no case → **named** | `probe_loss` (probe-agent-prober) · `bgp_adjacency_change` (syslog-wan-r2) | measured path | yes | not measured | no case → **opens** | no case → **1** | no case → **warn** | the check now joins the path it measured |
| dia-egress-latency-confirmed | suspected → **confirmed** | named | `probe_rtt_anomaly` (probe-agent-prober) · `probe_rtt_anomaly` (probe-agent-api) · `if_metric_anomaly` (snmp-wan-r2) | measured path and same object | yes | not measured | held → **opens** | — → **1** | warn | the check now joins the path it measured |
| dx-optics-degrade-confirmed | no case → **confirmed** | no case → **named** | `optical_power_low` (snmp-wan-dx1) · `probe_rtt_anomaly` (probe-agent-dc) | measured path | yes | not measured | no case → **opens** | no case → **1** | no case → **warn** | the check now joins the path it measured |
| fhrp-split-brain-suspected | no case → **confirmed** | no case → **named** | `fhrp_dual_active` (syslog-gw1) · `probe_loss` (probe-agent-site) | measured path | yes | not measured | no case → **opens** | no case → **1** | no case → **warn** | the check now joins the path it measured |
| lastmile-circuit-flap-confirmed | confirmed | named | `link_state_change` (syslog-br09-edge) · `probe_loss` (probe-agent-hq) · `if_errors` (snmp-br09-edge) | measured path and same object | yes | not measured | opens | 1 | warn | the check now belongs to the case, so the cause was corrected |
| private-interconnect-missing-prefix-confirmed | no case → **confirmed** | no case → **named** | `route_prefix_missing` (route-collector) · `probe_loss` (probe-agent-dc) · `route_advertisement_change` (cloud-api) | measured path | yes | not measured | no case → **opens** | no case → **1** | no case → **warn** | the check now joins the path it measured |
| sdwan-tunnel-controller-corroborated-d1-suspected | suspected | named → **none named** | `controller_tunnel_state` (vmanage:int-vm1) · `probe_loss` (probe-agent-br17) | same object | not enough to confirm | not measured | held | — | warn | checks show the symptom only |
| spine-leaf-path-degradation-confirmed | suspected → **confirmed** | named | `if_crc` (snmp-spine1) · `probe_rtt_anomaly` (probe-agent-dc) · `ecmp_member_loss` (syslog-leaf1) | measured path | yes | not measured | held → **opens** | — → **1** | warn | the check now joins the path it measured |

## Repeated with engine 3.18.0

Two corrections (2026-12-26): a check reports its own recovery, and a signature no longer names a part or mechanism that its events do not show
(`physical-cause-claims-2026-12-26.md`). Engine 3.17.0 and 3.18.0 read **the same inputs**, through the real report and ticket code.

| Same inputs | 3.17.0 | 3.18.0 |
|---|---|---|
| 115 stored scenarios: confirmed / tickets | 22 / 22 | **20 / 20** |
| 15 path scenarios: confirmed / tickets | 9 / 9 | **8 / 8** |

**Every changed result.** Nothing else moved: no verdict, cause, severity, urgency, impact, ticket or headline. The later addition of a defining clue to every port signature (see that document) changed none of these results either: both sets were replayed again.

| Scenario | 3.17.0 | 3.18.0, same input | Why |
|---|---|---|---|
| mtu-blackhole-fires (stored and path) | confirmed "tunnel MTU blackhole", ticket | suspected, no cause named, held | the events were an unstable tunnel and a failed web check; neither shows that the failure depends on packet size |
| dem-b-network-degradation-backend-healthy (stored) | confirmed "tunnel MTU blackhole", ticket | suspected, no cause named, held | the same |
| mtu-blackhole-same-controller-suspected (stored and path) | suspected "tunnel MTU blackhole" | suspected, no cause named | the same |
| fx_dirty_multifiber_v (stored) | suspected "dirty multifiber endface" | suspected "low receive light with rising bit errors", no cause named | nobody had inspected the connector |

The two lost tickets were wrong tickets: they were confirmed for a cause that nothing had measured.

**The scenario files were then corrected** to hold the event their own title names, and two were added. The original inputs are kept
(`src/correlation/fixtures/significance/before_3.18.0/`, and as `tunnel-degraded-web-check-fails`).

| File | Change | Result |
|---|---|---|
| mtu-blackhole-fires, mtu-blackhole-same-controller-suspected | the web failure is a failed LARGE transfer, as their titles say | the verdicts they always expected |
| fx_dirty_multifiber_v | an inspection that found contamination was added | suspected "dirty multifiber endface" |
| dem-b-network-degradation-backend-healthy | the packet loss was added that the product always stores beside a failed web check | confirmed tunnel fault, not MTU |
| tunnel-degraded-web-check-fails (new) | the earlier input of mtu-blackhole-fires | suspected; confirmed only when the measured path crosses the tunnel |
| fx_optical_receive_degraded_v (new) | low light and rising corrected errors | suspected, no cause named |

With the corrected files: 117 stored scenarios, 22 confirmed, 22 tickets; 17 path scenarios, 10 confirmed, 10 tickets. **Do not compare these with the
numbers above: the inputs differ.** The old API with the new engine, and the new API with the old engine, give the engine's numbers in both cases.

**What the new recovery rule changes is not in these scenarios**, because none of them holds a recovery. It is proven from events to ticket in
`rca_chain_test.go` (`TestChainAfterTheCase`): a case whose check passes again while its link or session never reported back is now
"partly recovered", where it was "recovered". Its page is not resolved automatically, and its ticket gets one update.

## Repeated with engine 3.19.0 (local candidate)

Engine 3.18.0 and 3.19.0 read the same inputs on 2026-12-26, each with its own report and ticket code.

| Same inputs | 3.18.0 | 3.19.0 |
|---|---|---|
| 117 stored scenarios: confirmed / tickets | 22 / 22 | 22 / 22 |
| 17 path scenarios: confirmed / tickets | 10 / 10 | 10 / 10 |

No verdict, headline or ticket decision differs. That is expected: 3.19.0 changes how checks of different networks, schedules, resolvers and sites are kept apart
and how a recovery is worded, and no stored scenario holds two such checks or a recovery. Those rules are proven by their own tests.

**All counts in one place.** Compare only within one row.

| Inputs | Before the project | 3.17.0 | 3.18.0 | 3.19.0 |
|---|---|---|---|---|
| 115 scenarios as they were: confirmed | 22 | 22 | 20 | not run |
| the same: tickets | 18 | 22 | 20 | not run |
| 15 path scenarios as they were: confirmed | 3 | 9 | 8 | not run |
| 117 corrected scenarios: confirmed and tickets | not run | not run | 22 | 22 |
| 17 corrected path scenarios: confirmed and tickets | not run | not run | 10 | 10 |

## Repeated with engine 3.22.0 (local candidate, 2026-12-28)

The owner's review asked for a second observation that shows the same fault on the same object, from another origin. The scorer of 3.21.0 and
of 3.22.0 read the same 119 stored scenarios, each scenario as one group: **51 confirmed before, 35 after**. All 16 keep their leading
explanation. Nothing went up, and no scenario lost its case. (These counts are the scorer's alone. The tables above ran the whole engine, the
report and the tickets, so do not compare them.) Tickets were not counted again: under the default policy a suspected, non-critical case is held.

| Scenario (name before) | First observation | Second observation | Why it no longer confirms |
|---|---|---|---|
| bgp-peer-flap-confirmed | a router logs a lost session | its processor is busy | load is background; also the same router |
| dia-egress-latency-confirmed | two checks are slow | traffic on the WAN port changed | load is background; two checks are one kind of evidence |
| evpn-l2-loop-confirmed | a switch logs a moving address | traffic on its port changed | load is background; same switch |
| fhrp-failover-confirmed | a gateway takes over | traffic on its port changed | traffic moves with the gateway; same switch |
| mac-flap-confirmed, mac-flap-with-stp-prefers-stp | a moving address, a spanning tree change | traffic on its port changed | load is background; same switch |
| stp-topology-change-confirmed | a spanning tree change | traffic on that port changed | load is background; same switch |
| vtep-unreachable-confirmed | a switch lost a tunnel endpoint | traffic on its loopback changed | load is background; same switch |
| saas-experience-salesforce-confirmed, -teams-confirmed | a web check fails | traffic to the application changed | traffic volume does not show that users see the failure |
| isis-adjacency-flap-confirmed, ospf-adjacency-flap-confirmed | a router logs a lost neighbor | errors on one of its ports | the event names no port; one router |
| local-link-fault-confirmed, ospf-flap-with-linkdown-…, vtep-unreachable-with-linkdown-… | a router logs a port going down | errors on the same port, polled | right port, but one router speaking twice |
| fw-aa-session-owner-mismatch-suspected | a firewall logs an owner mismatch | uneven flows on the same pair | one origin |

The files were renamed to what they show. For six signatures an example was added that does hold a second witness, and it confirms: both routers
report one BGP session; a check loses its answers through the gateway, the switch or the router that reported the fault; both ends of a link
count errors; an application counts its own failed requests.

**Not confirmable with what is collected today:** slow internet provider, IS-IS neighbor, moving MAC address, local DNS resolver, access point
join. They open cases as before, as suspected. What each needs is in `confirmability.DEMO_CONFIRMABILITY_EXCEPTIONS`.

**Real cases.** 202 stored windows of the lab gave the same 122 results with both engines (91 suspected, 31 undetermined): none was confirmed
to begin with. So this change is proven on stored examples and tests, not by a real case that it corrected.
