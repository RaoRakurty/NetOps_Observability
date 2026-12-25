<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# More confirmed incidents and more tickets: what was checked

Compared: `main` (engine 3.13.0 with its report code) and this branch (engine 3.16.0 with its report code). The input is the 115
stored scenarios, replayed through the real engine, report and ticket code. Nothing here was observed on a live network.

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
| Private connection down | confirmed, cause "application dependency" | the same | confirmed, cause "private connection" | carrier circuit | provider health event · packet loss | same application | yes | errors on user traffic | open → open | 1 → 1 | no change; the expected cause needs the connection on a path |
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
- Four scenarios still lack a relation that production cannot measure today. They were not forced to match.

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

No combination failed or lost a ticket. Deploy the API first: it stores the new wording's hash for recent tickets, so the engine's next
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
