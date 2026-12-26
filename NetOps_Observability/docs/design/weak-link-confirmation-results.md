<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Confirmation needs a related pair: what changed

Owner decision, 2026-12-24. Engine 3.14.0. Built and tested locally, not deployed. This page keeps the numbers of that version; the current engine is 3.17.0 (`confirmation-validation-2026-12-25.md`).

## The rule

A fault is confirmed only when the two confirming observations are related to each other: they are
on the same object, or relationships the engine observed (rank 1 to 5) join them, directly or
through other evidence of the same hypothesis. A shared label, an inferred route, closeness in
time, or a strong link between two other events of the case does not count. The rule only lowers
a verdict; it never raises one.

## Defects fixed

| Defect | Fix |
|---|---|
| One strong link anywhere in a case let a check held by a label supply half of the confirming pair | `engine._confirm_by_related_pair` asks the same verdict gate again, over each related group of evidence |
| Cloud ids that start with the same word (`vpn:`, `dxbgp:`, `er:`, `arn:`) counted as one device. Two tunnels in different accounts were joined with an exact match | `engine._owner_part`: a tunnel belongs to its VPN, a peering to its circuit, an ARN to nothing |
| The "cause found on the path" step could confirm from two symptoms that agreed with each other, or from a symptom of another destination | `path_attribution._pair_on_path`: the pair must be a symptom of that path and the fault found on it |
| ServiceNow example 4 said "confirmed" and also that nothing connects the two events | `rca.SettleConfirmation`: a stored case whose pair is not related is read as suspected by the report, the ticket, the impact rules and the ticket policy |
| An access point event beside an event kind with no layer raised an error that ended the engine cycle for every tenant (found by this replay) | `engine._direction` gives no layer vote instead |

## Changed verdicts

Three replays compare the engine before (commit 6816f13d0) and after.

| Replay | Cases | Confirmed before | Confirmed after | Changed |
|---|---|---|---|---|
| Every stored scenario, as written | 115 | 22 | 22 | 0 |
| The same scenarios, where only a shared label joins the events and the strong link is elsewhere | 115 | 50 | 21 | 30 |
| Every engine test that builds a case (full suite) | about 6,300 tests | | | 1: the pinned defect |

No valid confirmation was lost. In the second replay these cases changed:

| Scenario | Confirmed before | Now |
|---|---|---|
| `cloud-ipsec-tunnel-down-confirmed` | `cloud.ipsec-tunnel-down` | suspected |
| `cloud-region-fires` | `cloud.region-degradation` | suspected |
| `dia-egress-corroborated-confirmed` | `middle-mile.dia-egress-corroborated` | suspected |
| `dia-egress-latency-confirmed` | `middle-mile.dia-egress-latency` | suspected |
| `dns-local-resolver-failure-confirmed` | `access.dns-local-resolver-failure` | suspected |
| `dx-optics-degrade-confirmed` | `middle-mile.dx-optics-degrade` | suspected |
| `fhrp-split-brain-suspected` | `access.fhrp-split-brain` | suspected |
| `fw-ha-failover-drift-confirmed` | `security.fw-ha-failover-drift` | suspected |
| `ipsec-underlay-down-confirmed` | `middle-mile.ipsec-underlay-down` | suspected |
| `k8s-service-endpoint-empty-confirmed` | `cloud.k8s-service-endpoint-empty` | suspected |
| `lastmile-circuit-flap-confirmed` | `middle-mile.lastmile-circuit-flap` | confirmed, now led by `access.local-link-fault` |
| `lb-probe-semantics-mismatch-suspected` | `cloud.lb-probe-semantics-mismatch` | suspected |
| `lb-probe-source-blocked-suspected` | `cloud.lb-probe-source-blocked` | suspected |
| `nat-snat-exhaustion-confirmed` | `security.nat-snat-exhaustion` | suspected |
| `physical-degradation-fires` | `middle-mile.physical-degradation` | suspected |
| `pmtud-blackhole-suspected` | `access.pmtud-blackhole` | suspected |
| `private-connectivity-down-confirmed` | `cloud.private-connectivity-down` | suspected |
| `private-dns-ruleset-gap-confirmed` | `cloud.private-dns-ruleset-gap` | suspected |
| `private-endpoint-dns-mismatch-confirmed` | `cloud.private-endpoint-dns-mismatch` | suspected |
| `private-interconnect-bgp-down-confirmed` | `middle-mile.private-interconnect-bgp-down` | suspected |
| `private-interconnect-missing-prefix-confirmed` | `middle-mile.private-interconnect-missing-prefix` | suspected |
| `proxy-pac-wpad-failure-suspected` | `security.proxy-pac-wpad-failure` | suspected |
| `route-table-blackhole-confirmed` | `cloud.route-table-blackhole` | suspected |
| `routing-instability-fires` | `wan-edge.routing-instability` | suspected |
| `sdwan-tunnel-degraded-confirmed` | `wan-edge.sdwan-tunnel-degraded` | suspected |
| `sg-nacl-block-confirmed` | `cloud.sg-nacl-block` | suspected |
| `spine-leaf-path-degradation-confirmed` | `fabric.spine-leaf-path-degradation` | suspected |
| `waf-body-limit-block-suspected` | `security.waf-body-limit-block` | suspected |
| `waf-rule-false-positive-confirmed` | `security.waf-rule-false-positive` | suspected |
| `wan-congestion-fires` | `wan-edge.congestion` | suspected |

## What a changed verdict does downstream

| Surface | Before (confirmed) | After (suspected) |
|---|---|---|
| Incident severity | The severity of the worst event | Unchanged. The report keeps the worst event's severity when two kinds of evidence from two sources are present, and such a case still has them. Whether that is right for two unrelated events is a separate severity decision |
| Ticket eligibility, default policy | A ticket opens at any severity | A ticket opens only when the worst event is critical. Otherwise the case is held: "suspected but severity below critical" |
| Ticket policy that requires a confirmed fault | A ticket opens | Held: below the policy threshold |
| Ticket urgency, critical fault | 1 | The policy default, 2 |
| Existing open ticket | | Stays open. If the case began in the last 30 minutes, it receives one update, because the verdict changed. Correlix does not close a ticket because confidence fell |
| Cloud incident notification | critical | error |
| RCA document made automatically after a real outage | Made, and listed in the report library | Not made. A person can still create it |
| Report and ticket wording | "Confirmed fault" | "Suspected fault", with the reason: the two sources recorded separate events |

## What stays

- A case closed before this version keeps its stored tier in the case list and in exports. Its
  report and ticket are read with the new rule.
- After a service restart moves a tenant to another engine process, an open case can keep its older
  confirmed tier for up to 516 seconds while the evidence is read again. In that time its wording
  is already "suspected", because the wording needs the pair.
- A stored case so old that it does not record what joined its events is left as it was decided.

## Tests

`src/correlation/test_report_example_verdicts.py`, `src/correlation/test_path_attribution.py`,
`src/backend/internal/rca/confirmation_link_test.go`, and example 4 of
`src/backend/ticketing_claims_test.go`.
