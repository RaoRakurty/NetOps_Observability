<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# RCA quality work: release readiness, 2026-12-24

| Stage | State |
|---|---|
| Implementation | Complete for the approved scope: phases 0-3 and coverage Group A, on a local branch |
| Technical validation | Local checks only. CI has not run: no race detector, no real-Postgres or real-ClickHouse tests, no vulnerability scan |
| Product-owner acceptance | **Pending.** Phase 3 is not signed off. The ten-second test has not been run |
| Deployment approval | **Not requested.** Nothing was pushed, merged or deployed |

## Assessment

| Area | Finding |
|---|---|
| Functional correctness | One writer feeds the report, case page, topology page, tickets, chat, pager and Iris. Tests compare them on the same case. |
| Regression testing | P-3E0400, P-3335CF and P-D96E4C are kept. 29 generated scenarios, 3 path reports and 4 ticket cases were added. Old signature text still gives the old engine bytes, which proves that the rewrite changed words only. |
| Evidence integrity | Removing a fact removes every claim built on it. An unrelated event cannot change the verdict, the recovery or the owner. A provider record that sums several denied flows never verifies a block. |
| Wording quality | 153 signatures rewritten and audited (`signature-wording-audit.md`). No engineer outside the project has read them. |
| Visual presentation | Checked in light and dark, at desktop and phone width, and in the PDF. |
| Performance | Building a report takes about 5.5 ms (4.2 ms before) for 5 observations, and about 125 ms (42 ms before) for 500 separate observations. Measured on the busy lab host. The new flap detector adds about 2.5 microseconds per event it reads. |
| Backward compatibility | No database change, no new dependency, no change to scoring, confirmation, severity or ticket policy. New report fields are additions. Some existing texts changed, so anything that matches old sentences must be updated. The catalogue version changes because the text is part of it. |

## Effects to expect on the first deployment

1. **Each open ticket gets one update**, because the text changed. Plan it for a quiet hour.
2. New supporting events appear: BGP flap, tunnel flap, link at high load, slow DNS, busy
   radio channel. All are warnings. None opens a case alone.
3. Five more signatures can match. They can reach "suspected", not "confirmed".

## Group A results

Tests: `src/correlation/test_group_a_events.py`. "Engine" means the full engine ran on the events.
"Scorer" means that only the scoring of that signature was tested. Neither is a diagnosed production fault.

| Signature | Existing telemetry | What was added | Matches | Does not match | Expected verdict | Remaining limit |
|---|---|---|---|---|---|---|
| wan-edge.routing-instability | BGP syslog and traps | three losses of one session in 10 minutes make a flap event | engine: flapping session | one loss that stays lost | suspected | one router's log cannot confirm |
| wan-edge.sdwan-tunnel-degraded | controller tunnel events | the same rule for tunnels | engine: flap with probe loss | loss alone; flap alone | suspected | vManage loss data arrives 30 minutes or more late |
| wan-edge.tunnel-mtu-blackhole | the same, with web checks | the same tunnel flap event | scorer: flap with a failed web check | flap alone | suspected | no check measures packet size |
| internet.dns-impairment | lookup time inside web checks | slow-DNS event above 1 second | scorer: slow lookup and failed check | the same failure with normal lookups | suspected | the check does not record which resolver answered |
| wireless.rf-co-channel-interference | wireless controller channel use | busy-channel event, 80 % on, 70 % off | scorer: one busy radio | the clear event | suspected | opens no case alone |
| wan-edge.congestion | interface counters | link at 90 % for 5 minutes | **cannot match** | - | - | asks for loss on a segment; checks report loss on a path |
| app.tls-cert-expired | web checks | none | **cannot match** | - | - | excludes packet loss, but a failed web check is also reported as loss; no certificate event is produced under the name it asks for |
| access.dns-local-resolver-failure | web checks | none beyond slow DNS | **cannot match** | - | - | the same exclusion, and it asks for the resolver as a device |

You expected 53 signatures with their events available, 50 blocked and 28 blocked P0. The measured
result is **50, 53 and 30**. Only 47 can match. Two wireless-onboarding signatures stay blocked
because nothing sends the events they read, and the certificate event does not exist. Per signature:
`signature-coverage-matrix.md`. Work still blocked: `signature-roadmap-groups-b-e.md`.

## Remaining risks and limits

- **"Block verified" is a demonstration.** No collector delivers a firewall denial with source, target and port.
- The measured path needs path discovery to be on and a check that targets an address, not a name.
- The recommended team is NOC unless the signature or a verified denial names another one.
- Azure: an ExpressRoute ARP recovery is recorded as "BGP session up" (`azure.py`). Found, not changed.
- The engine tests that need a live message bus or fast disk fail on this host, on untouched `main` too. CI must confirm them.

## Needs the owner's decision

1. **Confirmation can rest on a weak link.** One strong link between two events of a case lets a
   check confirm the fault even when only a shared label ties that check to the case. Proposed:
   both events of the confirming pair must be joined through strong links. The change could only lower
   a verdict. A test marked as a known defect pins it.
2. **Three signatures ask for evidence that cannot exist together:** congestion (also cloud region
   degradation), expired certificate, local resolver. Correcting them changes a signature's conditions.
3. **Seven blocked signatures need no new collection.** The cloud collector already sends the events
   under names that no signature reads (roadmap package W1).

## Rollback

Deploy the previous images. There is no data to migrate back. Open tickets get one more text update.
`CORR_DERIVED_EVENTS=0` turns off the flap and high-load events, and a very high
`CORR_SYNTHETIC_DNS_HIGH_MS` turns off the slow-DNS event, without a rollback.
