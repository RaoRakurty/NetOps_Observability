<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Signature corrections and W1: what changed

Owner decision, 2026-12-24. Engine 3.15.0. Built and tested locally, not deployed. This page keeps the numbers of that version; the current engine is 3.17.0 (`confirmation-validation-2026-12-25.md`). W2 to W12 are not started.

Every result below comes from the real engine and from events made by the real producers
(`src/correlation/test_signature_corrections.py`). None was observed on a live network.

## Coverage

| Step | Before | After |
|---|---|---|
| Enabled signatures | 103 | 103 |
| Can match | 47 | 58 |
| Led a replay built from events the product can produce | 30 | 41 |
| Can be confirmed | 29 | 33 |
| Blocked: a required event is never produced | 53 | 45 |
| Blocked and P0 | 30 | 26 |
| Every event exists, but the signature still cannot match | 3 | 0 |

The wording audit counts 107 enabled signatures. The difference is four that run only when their own
feature is switched on: `device.resource-saturation`, `wan-edge.bgp-session-stuck`,
`fabric.isis-adjacency-stuck` and `access.ospf-adjacency-stuck`.

The roadmap counts 50 blocked signatures and the matrix counted 53. The other three were
`app.tls-cert-expired`, now corrected, and two wireless sign-in signatures that wait for the wireless
privacy work.

## The four signatures

| Signature | What was wrong | Named when | Best verdict | Must not be named by |
|---|---|---|---|---|
| WAN edge congestion | It asked for loss on a segment; checks report loss on a path | A port is close to full, and a check that loses some packets crosses that router | Confirmed only when the same port also drops packets; else suspected | Path loss alone; loss across another router; no answer at all |
| Cloud region degradation | Same, and errors from one load balancer stood for a region | The provider reports an open incident and the check crosses the affected resource | Suspected: a provider notice supports and does not measure | Planned work; a closed incident; loss alone |
| Local DNS resolver failure | No event named the resolver; the failed check counted against it | Names of two or more domains fail through one declared resolver, and at least half of the names tried | Suspected: one kind of measurement | One name; one domain; "no such name"; a failed web check; loss towards the resolver |
| TLS certificate | No event stated a certificate reason; the failed check counted against it | The check read the certificate and it is expired, not valid yet, for another name, or untrusted | Suspected: one kind of measurement | A failed handshake without a reason; HTTP 500; a timeout; packet loss |

The resolver signature needs DNS checks that declare the resolver to ask. A web check cannot name
one: inside a container the system resolver is Docker's own address, which hides the real server.

## The seven W1 mappings

| Signature | Cloud event now read | Related replay | Without a relationship |
|---|---|---|---|
| ExpressRoute ARP unresolved | Azure ArpAvailability, with a BGP session loss from Azure or your router | Suspected | Two cases |
| NAT/SNAT exhaustion | Port allocation failures | **Confirmed** | Two cases |
| Private interconnect missing prefix | Fewer routes received | Suspected | Two cases |
| Security group or NACL block | Rejected flows | Suspected | Two cases |
| Cloud route table blackhole | Gateway drops: blackhole, no route | Suspected | Two cases |
| WAF blocks legitimate traffic | Blocked requests, with our own check answered 403 | Suspected | Two cases |
| Load balancer health check blocked | Rejected flows at the backend of an unhealthy target | Suspected | Not named |

A count shows that some traffic was rejected, blocked or lost its route. It does not show that the
failing connection was part of it. A required event known only as a count therefore never confirms,
even beside a configuration change. The verdict states this.

**Azure ExpressRoute ARP, fixed first.** A recovery was published as a BGP session coming up, and a loss
as a link error. Both are now ARP events on one object, so the recovery closes the loss. One low
five-minute average is no longer a loss.

**Identity.** AWS, Azure and GCP seam events now carry account and region. Two accounts no longer look like
one observer. Tenant, resource, provider time and, where the provider states it, direction are kept.

**Known limit.** ExpressRoute ARP loss with a failed check and no BGP event names several possible
causes at equal weight. The signature needs the BGP loss that follows.

## A check now joins the path it measured

The path store names a path with a hash. A check names it `vantage->destination`. The engine compared
the two, so no real check ever joined its own measured path; tests missed it because their checks
carried no path name. Both sides now also derive one name from vantage, destination and protocol. An
ICMP check still never joins a TCP path.

This applies to every signature, so it was measured on all 15 stored scenarios that hold a path check.

**Corrected on 2026-12-25.** The table below put every object of a scenario on the trace, also route tables and services. A
real trace shows routers and interfaces: with those alone, confirmed scenarios rise from 3 to 9
(`confirmation-validation-2026-12-25.md`).

| | Before | After |
|---|---|---|
| Confirmed | 4 | 12 |
| Changed leading or confirmed cause | | 9, each to the cause and verdict the scenario expects |

**This is the one change with a wide effect: more cases can be confirmed, and more tickets can be
urgent.** One signature had to be tightened with it. Packets dropped by the site's own port used to
confirm the internet provider; they now count against it.

The vantage names must agree. The path store uses `PATH_GRAPH_VANTAGE_ID` (default `prober`) for paths without
a vantage of their own; the check uses `PROBER_ID` or the host name.

## Changed verdicts in the stored scenarios

115 scenarios, engine 3.14.0 against 3.15.0. Confirmed verdicts: 22 before, 22 after, none changed.

| Replay | Changed |
|---|---|
| As written | 3. A region is no longer named by loss alone; one failed web check no longer names the resolver (two scenarios) |
| Joined only by a label | 6. The W1 signatures no longer lead when nothing observed connects their events |

## Proof that nothing else moved

With the 12 earlier rule sets and the earlier text put back, the catalogue version, the decision hash and
the frozen snapshots of 3.14.0 come back exactly (`old_wording.py`, `test_signature_wording.py`).
