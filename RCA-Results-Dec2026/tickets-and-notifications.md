<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Tickets and notifications, before and after

ServiceNow and Slack text from the same invented events. The ticket and severity policies did not change.

## Confirmed fault, unknown cause. Customer impact measured

Before: the main branch, `cbebaa8f8`.

**Ticket, before**

```text
Short description: [P-727CFB] Confirmed fault

Correlix Problem: P-727CFB

Confirmed fault — cause not determined. Possibly because of local DNS resolver failure (unconfirmed).

Fault confirmed by independent sources; the grounded evidence points to app:checkout. Cause not determined.

Fault: Confirmed (independent sources) · Cause: Possibly local DNS resolver failure (unconfirmed)
Priority basis: Urgency high: the fault is confirmed and critical. Customer impact was not measured, so impact stays at this policy's default: Correlix never raises a ticket to P1 on its own.

Evidence used:
- independent confirming pair: lb-1 ⟂ prober-fra across 3 modality classes (both trusted, non-fate-shared)
- confirmed by lb-1 ⟂ prober-fra
- decisive: active_probe, device_telemetry, passive_flow

Recommended action: Act on app:checkout. Owner: app_team.

Full RCA: https://x/correlations/727cfb5c-ed9b-5133-a9b0-5f22d1a7a5ab
```

**Ticket, after**

```text
Short description: [P-727CFB] The load balancer returned server errors (HTTP 5xx) for checkout

Current state: No recovery has been recorded since 12 Jul 19:42 UTC.
Impact: User traffic is affected: these errors were measured on it.
Failure location: Observed at checkout. The origin of the failure is not verified.
Finding: Recorded by lb-1 at 12 Jul 19:42 UTC. Also recorded: the load balancer marked backends of checkout unhealthy at 19:40 UTC.
Confidence: Fault: Confirmed (independent sources) · Cause: Not determined

First action: Verify backends of checkout: probe result, probe source and port, and connections per backend.
Expected results:
- Backends answer directly but fail the probe: Compare the probe path, port and source rules
- Backends do not answer: Escalate to the application team with the failed test

Recommended assignment: NOC
Escalation: Escalate if customer impact is measured or reported, if more objects fail, or if the check result points to another team.

Recorded evidence:
- 2026-07-12 19:42:00 UTC, lb-1: the load balancer returned server errors (HTTP 5xx) for checkout; no recovery recorded.
- 2026-07-12 19:43:00 UTC, prober-fra: web check of checkout failed; no recovery recorded.
- 2026-07-12 19:40:00 UTC, lb-1: the load balancer marked backends of checkout unhealthy; no recovery recorded.

What the evidence establishes:
- The fault is confirmed by two independent, related observations: lb-1 (the load balancer returned server errors (HTTP 5xx) for checkout) and prober-fra (web check of checkout failed).
- The reason the errors were returned has not been established.

Priority basis: Urgency high: the fault is confirmed and critical. Customer impact was not measured, so impact stays at this policy's default: Correlix never raises a ticket to P1 on its own.
Correlix case: P-727CFB
Full RCA: https://x/correlations/727cfb5c-ed9b-5133-a9b0-5f22d1a7a5ab
```

**Notification, before**

```text
Opened: [P-727CFB] Confirmed fault
Fault confirmed by independent sources; the grounded evidence points to app:checkout. Cause not determined.
Fault: Confirmed (independent sources)
Cause: Possibly local DNS resolver failure (unconfirmed)
Scope: —
Recommended action: Act on app:checkout. Owner: app_team.
```

**Notification, after**

```text
Opened: [P-727CFB] The load balancer returned server errors (HTTP 5xx) for checkout
Recorded by lb-1 at 12 Jul 19:42 UTC. Also recorded: the load balancer marked backends of checkout unhealthy at 19:40 UTC.
No recovery has been recorded since 12 Jul 19:42 UTC.
Impact: User traffic is affected: these errors were measured on it.
Fault: Confirmed (independent sources)
Cause: Not determined
First action (NOC): Verify backends of checkout: probe result, probe source and port, and connections per backend
Backends answer directly but fail the probe: Compare the probe path, port and source rules
Backends do not answer: Escalate to the application team with the failed test
```

## Suspected fault

Before: the main branch, `cbebaa8f8`.

**Ticket, before**

```text
Short description: [P-B85543] Where evidence points — not confirmed

Correlix Problem: P-B85543

Possibly because of ISP / DIA egress latency

Possible fault on this path — evidence is grounded but not independently confirmed.

Fault: Suspected · Cause: Possibly ISP / DIA egress latency (unconfirmed)
Priority basis: Suspected fault: this policy's default impact and urgency.
Affected: prober-nyc → 10.70.1.1

Evidence used:
- single modality class (active_probe); need ≥2 — every modality has a blind spot
- decisive: active_probe

Missing evidence:
- sig.ent.middle-mile.dia-egress-latency: single modality class (active_probe); need ≥2 — every modality has a blind spot
- sig.ent.middle-mile.dia-egress-latency: single observer (prober-nyc); need ≥2
- independent observer (confirm from the neighbor side or a separate probe)

Recommended action: Check this path and the adjacent peer/provider handoff. Confirm from the neighbor side or an independent probe before escalating.

Full RCA: https://x/correlations/b855432b-3ea3-5be4-8b54-be3a06c8ac2e
```

**Ticket, after**

```text
Short description: [P-415BDE] Utilization is high (96 %) on Gi0/0/1 of wan-r4

Current state: No recovery has been recorded since 12 Jul 19:38 UTC.
Impact: Response time from prober-nyc to 10.70.1.1 increased from 22 ms to 180 ms at 19:40 UTC. Customer impact has not been measured.
Failure location: Observed at wan-r4 Gi0/0/1. The origin of the failure is not verified.
Finding: Recorded by wan-r4 at 12 Jul 19:38 UTC. It is not established whether congestion, a policy or a burst caused it.
Confidence: Fault: Suspected · Cause: Not determined

First action: Verify Gi0/0/1 of wan-r4: utilization, drops per queue, and traffic rate over the period.
Expected results:
- Drops at high utilization: Identify the top flows and compare with circuit capacity
- Drops at low utilization: Check for bursts, shaping and queue limits
- No drops: Compare with the previous day

Recommended assignment: NOC
Escalation: Escalate if customer impact is measured or reported, if more objects fail, or if the check result points to another team.

Recorded evidence:
- 2026-07-12 19:38:00 UTC, wan-r4: utilization is high (96 %) on Gi0/0/1 of wan-r4; no recovery recorded.
- 2026-07-12 19:40:00 UTC, prober-nyc: response time from prober-nyc to 10.70.1.1 increased from 22 ms to 180 ms; no recovery recorded.

What the evidence establishes:
- The fault is suspected. No second, independent source has confirmed it.
- It is not established whether congestion, a policy or a burst caused it.

Missing evidence:
- Only active path measurement saw this — a second independent source is needed to confirm.
- Only one source (prober-nyc) recorded the fault — a second, independent source is needed to confirm.

Priority basis: Suspected fault: this policy's default impact and urgency.
Correlix case: P-415BDE
Full RCA: https://x/correlations/415bded4-7716-5967-b1e2-b9990733edb5
```

**Notification, before**

```text
Opened: [P-B85543] Where evidence points — not confirmed
Possible fault on this path — evidence is grounded but not independently confirmed.
Fault: Suspected
Cause: Possibly ISP / DIA egress latency (unconfirmed)
Scope: prober-nyc → 10.70.1.1
Recommended action: Check this path and the adjacent peer/provider handoff. Confirm from the neighbor side or an independent probe before escalating.
```

**Notification, after**

```text
Opened: [P-415BDE] Utilization is high (96 %) on Gi0/0/1 of wan-r4
Recorded by wan-r4 at 12 Jul 19:38 UTC. It is not established whether congestion, a policy or a burst caused it.
No recovery has been recorded since 12 Jul 19:38 UTC.
Impact: Response time from prober-nyc to 10.70.1.1 increased from 22 ms to 180 ms at 19:40 UTC. Customer impact has not been measured.
Fault: Suspected
Cause: Not determined
First action (NOC): Verify Gi0/0/1 of wan-r4: utilization, drops per queue, and traffic rate over the period
Drops at high utilization: Identify the top flows and compare with circuit capacity
Drops at low utilization: Check for bursts, shaping and queue limits
No drops: Compare with the previous day
```

## Verified failure location

Before: the main branch, `cbebaa8f8`. It made two cases.

**Ticket, before**

```text
Short description: [P-663091] Observed path relationship

Correlix Problem: P-663091

Cause not determined

Signals relate on this path, but the location is not yet established.

Fault: Observed, not confirmed · Cause: Not determined
Priority basis: Suspected fault: this policy's default impact and urgency.
Affected: fw-dc-02

Evidence used:
- no evidence signals

Missing evidence:
- sig.ent.access.dhcp-scope-exhaustion: needs dhcp_fail|dhcp_scope_util_high
- sig.ent.access.dns-local-resolver-failure: needs dns_failure_rate|dns_latency_high
- sig.ent.access.dns-local-resolver-failure: needs synthetic_http_fail|fqdn_probe_fail

Recommended action: Gather an independent observer before acting.

Full RCA: https://x/correlations/663091ae-ae69-5ea6-a7f9-0d505289baf4
```

**Ticket, before**

```text
Short description: [P-BD308C] Where evidence points — not confirmed

Correlix Problem: P-BD308C

Possibly because of ISP / DIA egress latency

Possible fault on this path — evidence is grounded but not independently confirmed.

Fault: Suspected · Cause: Possibly ISP / DIA egress latency (unconfirmed)
Priority basis: Suspected fault: this policy's default impact and urgency.
Affected: prober-dal → 10.60.10.10

Evidence used:
- single modality class (active_probe); need ≥2 — every modality has a blind spot
- decisive: active_probe

Missing evidence:
- sig.ent.middle-mile.dia-egress-latency: single modality class (active_probe); need ≥2 — every modality has a blind spot
- sig.ent.middle-mile.dia-egress-latency: single observer (prober-dal); need ≥2
- independent observer (confirm from the neighbor side or a separate probe)

Recommended action: Check this path and the adjacent peer/provider handoff. Confirm from the neighbor side or an independent probe before escalating.

Full RCA: https://x/correlations/bd308cf9-6e38-527c-9e33-50893154738a
```

**Ticket, after**

```text
Short description: [P-663091] fw-dc-02 denied TCP/443 traffic to 10.60.10.10

Current state: Last failed check at 12 Jul 19:42 UTC. No subsequent result is available.
Impact: Monitoring failed from one location. Customer impact has not been measured.
Failure location: fw-dc-02, verified by its own denial record.
Finding: Rule block-crm denied the connection from 10.1.1.5 at 12 Jul 19:41:59 UTC. One monitoring check from prober-dal failed.
Confidence: Fault: Suspected · Cause: Not determined

First action: Verify the intended policy for rule block-crm on fw-dc-02 and review the rule's change history.
Expected results:
- The denial is intended: Tell the owner of 10.60.10.10:443 that policy blocks this flow, and change nothing
- The denial is not intended: Request a reviewed rule change, then repeat the failed check

Recommended assignment: Security
Escalation: Escalate if customer impact is measured or reported, if more objects fail, or if the check result points to another team.

Recorded evidence:
- 2026-07-12 19:42:00 UTC, prober-dal: packet loss of 100 % measured from prober-dal to 10.60.10.10; no recovery recorded.
- 2026-07-12 19:41:59 UTC, fw-dc-02: firewall deny on fw-dc-02; recorded rule block-crm.

What the evidence establishes:
- The fault is suspected. No second, independent source has confirmed it.
- fw-dc-02 denied the connection: its record matches the source, target, port and time of the failed check. Whether the policy is intended has not been established.

Missing evidence:
- Only active path measurement saw this — a second independent source is needed to confirm.
- Only one source (prober-dal) recorded the fault — a second, independent source is needed to confirm.

Priority basis: Suspected fault: this policy's default impact and urgency.
Correlix case: P-663091
Full RCA: https://x/correlations/663091ae-ae69-5ea6-a7f9-0d505289baf4
```

**Notification, before**

```text
Opened: [P-663091] Observed path relationship
Signals relate on this path, but the location is not yet established.
Fault: Observed, not confirmed
Cause: Not determined
Scope: fw-dc-02
Recommended action: Gather an independent observer before acting.
```

**Notification, before**

```text
Opened: [P-BD308C] Where evidence points — not confirmed
Possible fault on this path — evidence is grounded but not independently confirmed.
Fault: Suspected
Cause: Possibly ISP / DIA egress latency (unconfirmed)
Scope: prober-dal → 10.60.10.10
Recommended action: Check this path and the adjacent peer/provider handoff. Confirm from the neighbor side or an independent probe before escalating.
```

**Notification, after**

```text
Opened: [P-663091] fw-dc-02 denied TCP/443 traffic to 10.60.10.10
Rule block-crm denied the connection from 10.1.1.5 at 12 Jul 19:41:59 UTC. One monitoring check from prober-dal failed.
Last failed check at 12 Jul 19:42 UTC. No subsequent result is available.
Impact: Monitoring failed from one location. Customer impact has not been measured.
Fault: Suspected
Cause: Not determined
First action (Security): Verify the intended policy for rule block-crm on fw-dc-02 and review the rule's change history
The denial is intended: Tell the owner of 10.60.10.10:443 that policy blocks this flow, and change nothing
The denial is not intended: Request a reviewed rule change, then repeat the failed check
```

## Failure location not verified

Before: the main branch, `cbebaa8f8`. It made two cases.

**Ticket, before**

```text
Short description: [P-05F5BE] Where evidence points — not confirmed

Correlix Problem: P-05F5BE

Possibly because of BGP peer flapping — WAN edge

Possible fault on this path — evidence is grounded but not independently confirmed.

Fault: Suspected · Cause: Possibly BGP peer flapping — WAN edge (unconfirmed)
Priority basis: Suspected fault: this policy's default impact and urgency.
Affected: wan-r2

Evidence used:
- single modality class (control_plane); need ≥2 — every modality has a blind spot
- decisive: control_plane

Missing evidence:
- sig.ent.wan-edge.bgp-peer-flap: single modality class (control_plane); need ≥2 — every modality has a blind spot
- sig.ent.wan-edge.bgp-peer-flap: single observer (wan-r2); need ≥2
- independent observer (confirm from the neighbor side or a separate probe)

Recommended action: Check this path and the adjacent peer/provider handoff. Confirm from the neighbor side or an independent probe before escalating.

Full RCA: https://x/correlations/05f5bedc-3d8d-5db5-afe3-ea4bf3fa03b9
```

**Ticket, before**

```text
Short description: [P-9351AE] Where evidence points — not confirmed

Correlix Problem: P-9351AE

Possibly because of ISP / DIA egress latency

Possible fault on this path — evidence is grounded but not independently confirmed.

Fault: Suspected · Cause: Possibly ISP / DIA egress latency (unconfirmed)
Priority basis: Suspected fault: this policy's default impact and urgency.
Affected: prober-fra → 10.60.7.7

Evidence used:
- single modality class (active_probe); need ≥2 — every modality has a blind spot
- decisive: active_probe

Missing evidence:
- sig.ent.middle-mile.dia-egress-latency: single modality class (active_probe); need ≥2 — every modality has a blind spot
- sig.ent.middle-mile.dia-egress-latency: single observer (prober-fra); need ≥2
- independent observer (confirm from the neighbor side or a separate probe)

Recommended action: Check this path and the adjacent peer/provider handoff. Confirm from the neighbor side or an independent probe before escalating.

Full RCA: https://x/correlations/9351ae9e-cece-5491-abb4-9d38db5d1481
```

**Ticket, after**

```text
Short description: [P-05F5BE] BGP session to 192.0.2.5 on wan-r2 went down

Current state: No recovery has been recorded since 12 Jul 19:40 UTC.
Impact: Packet loss of 38 % measured from prober-fra to 10.60.7.7 at 19:45 UTC. Customer impact has not been measured.
Failure location: Observed at wan-r2. The origin of the failure is not verified.
Finding: Recorded by wan-r2 at 12 Jul 19:40 UTC. The reason the session closed has not been established.
Confidence: Fault: Confirmed (independent sources) · Cause: Possibly ISP / DIA egress fault (unconfirmed)

First action: Verify the BGP neighbor 192.0.2.5 on wan-r2: state, last reset reason, and time since the last state change.
Expected results:
- Not Established: Test reachability to the neighbor on TCP port 179 and read the last NOTIFICATION sent or received
- Established: Compare received and advertised prefixes with the expected set

Recommended assignment: NOC
Escalation: Escalate if customer impact is measured or reported, if more objects fail, or if the check result points to another team.

Recorded evidence:
- 2026-07-12 19:40:00 UTC, wan-r2: BGP session to 192.0.2.5 on wan-r2 went down; recorded neighbor 192.0.2.5, state down; no recovery recorded.
- 2026-07-12 19:45:00 UTC, prober-fra: packet loss of 38 % measured from prober-fra to 10.60.7.7; no recovery recorded.

What the evidence establishes:
- The fault is confirmed by two independent, related observations: prober-fra (packet loss of 38 % measured from prober-fra to 10.60.7.7) and wan-r2 (BGP session to 192.0.2.5 on wan-r2 went down).
- Possible cause: ISP / DIA egress fault. It is not proven.

Priority basis: Urgency high: the fault is confirmed and critical. Customer impact was not measured, so impact stays at this policy's default: Correlix never raises a ticket to P1 on its own.
Correlix case: P-05F5BE
Full RCA: https://x/correlations/05f5bedc-3d8d-5db5-afe3-ea4bf3fa03b9
```

**Notification, before**

```text
Opened: [P-05F5BE] Where evidence points — not confirmed
Possible fault on this path — evidence is grounded but not independently confirmed.
Fault: Suspected
Cause: Possibly BGP peer flapping — WAN edge (unconfirmed)
Scope: wan-r2
Recommended action: Check this path and the adjacent peer/provider handoff. Confirm from the neighbor side or an independent probe before escalating.
```

**Notification, before**

```text
Opened: [P-9351AE] Where evidence points — not confirmed
Possible fault on this path — evidence is grounded but not independently confirmed.
Fault: Suspected
Cause: Possibly ISP / DIA egress latency (unconfirmed)
Scope: prober-fra → 10.60.7.7
Recommended action: Check this path and the adjacent peer/provider handoff. Confirm from the neighbor side or an independent probe before escalating.
```

**Notification, after**

```text
Opened: [P-05F5BE] BGP session to 192.0.2.5 on wan-r2 went down
Recorded by wan-r2 at 12 Jul 19:40 UTC. The reason the session closed has not been established.
No recovery has been recorded since 12 Jul 19:40 UTC.
Impact: Packet loss of 38 % measured from prober-fra to 10.60.7.7 at 19:45 UTC. Customer impact has not been measured.
Fault: Confirmed (independent sources)
Cause: Possibly ISP / DIA egress fault (unconfirmed)
First action (NOC): Verify the BGP neighbor 192.0.2.5 on wan-r2: state, last reset reason, and time since the last state change
Not Established: Test reachability to the neighbor on TCP port 179 and read the last NOTIFICATION sent or received
Established: Compare received and advertised prefixes with the expected set
```

## Partial recovery

Before: the main branch, `cbebaa8f8`. It made two cases.

**Ticket, before**

```text
Short description: [P-16D9A7] Where evidence points — not confirmed

Correlix Problem: P-16D9A7

Possibly because of local link fault

Possible fault on wan-r6 — evidence is grounded but not independently confirmed.

Fault: Suspected · Cause: Possibly local link fault (unconfirmed)
Priority basis: Suspected fault: this policy's default impact and urgency.
Affected: wan-r6:Et1/1

Evidence used:
- single modality class (control_plane); need ≥2 — every modality has a blind spot
- decisive: control_plane

Missing evidence:
- sig.ent.access.local-link-fault: needs if_errors|if_discards|if_crc|if_state_anomaly
- sig.ent.access.local-link-fault: single modality class (control_plane); need ≥2 — every modality has a blind spot
- sig.ent.access.local-link-fault: single observer (wan-r6); need ≥2
- sig.ent.access.local-link-fault: required modality missing (no trusted witness): device_telemetry
- independent observer (confirm from the neighbor side or a separate probe)

Recommended action: Check wan-r6 and the adjacent peer/provider handoff. Confirm from the neighbor side or an independent probe before escalating.

Full RCA: https://x/correlations/16d9a7c7-c544-5d03-ad62-b0c040f6e1da
```

**Ticket, before**

```text
Short description: [P-F3B5DB] Where evidence points — not confirmed

Correlix Problem: P-F3B5DB

Possibly because of ISP / DIA egress latency

Possible fault on this path — evidence is grounded but not independently confirmed.

Fault: Suspected · Cause: Possibly ISP / DIA egress latency (unconfirmed)
Priority basis: Suspected fault: this policy's default impact and urgency.
Affected: prober-lon → 10.8.0.20

Evidence used:
- single modality class (active_probe); need ≥2 — every modality has a blind spot
- decisive: active_probe

Missing evidence:
- sig.ent.middle-mile.dia-egress-latency: single modality class (active_probe); need ≥2 — every modality has a blind spot
- sig.ent.middle-mile.dia-egress-latency: single observer (prober-lon); need ≥2
- independent observer (confirm from the neighbor side or a separate probe)

Recommended action: Check this path and the adjacent peer/provider handoff. Confirm from the neighbor side or an independent probe before escalating.

Full RCA: https://x/correlations/f3b5db52-ea38-580a-8ba0-5d8766fb7782
```

**Ticket, after**

```text
Short description: [P-16D9A7] Interface Et1/2 of wan-r6 went down

Current state: Partly recovered: Et1/1 recovered; Et1/2 last reported the fault at 19:20 UTC and has not recovered since.
Impact: Packet loss of 38 % measured from prober-lon to 10.8.0.20 at 19:21 UTC. Customer impact has not been measured.
Failure location: Observed at wan-r6 Et1/2. The origin of the failure is not verified.
Finding: Recorded by wan-r6 at 12 Jul 19:20 UTC. The reason the link failed has not been established.
Confidence: Fault: Confirmed (independent sources) · Cause: Possibly access circuit link flap (unconfirmed)

First action: Verify Et1/2 of wan-r6: administrative and operational state, last change reason, and light or link level at both ends.
Expected results:
- Administratively down: Read the change record
- Operationally down: Check the far end, then the cable or optic
- Up: Review the flap history

Recommended assignment: NOC
Escalation: Escalate if customer impact is measured or reported, if more objects fail, or if the check result points to another team.

Recorded evidence:
- 2026-07-12 19:20:00 UTC to 19:20:10 UTC, wan-r6: interface Et1/2 of wan-r6 went down (Et1/1 and Et1/2); recorded interface Et1/1, state down; 2 observations; Et1/1 recovered, Et1/2 did not.
- 2026-07-12 19:21:00 UTC, prober-lon: packet loss of 38 % measured from prober-lon to 10.8.0.20; no recovery recorded.

What the evidence establishes:
- The fault is confirmed by two independent, related observations: prober-lon (packet loss of 38 % measured from prober-lon to 10.8.0.20) and wan-r6 (interface Et1/2 of wan-r6 went down).
- Possible cause: access circuit link flap. It is not proven.

Priority basis: Urgency high: the fault is confirmed and critical. Customer impact was not measured, so impact stays at this policy's default: Correlix never raises a ticket to P1 on its own.
Correlix case: P-16D9A7
Full RCA: https://x/correlations/16d9a7c7-c544-5d03-ad62-b0c040f6e1da
```

**Notification, before**

```text
Opened: [P-16D9A7] Where evidence points — not confirmed
Possible fault on wan-r6 — evidence is grounded but not independently confirmed.
Fault: Suspected
Cause: Possibly local link fault (unconfirmed)
Scope: wan-r6:Et1/1
Recommended action: Check wan-r6 and the adjacent peer/provider handoff. Confirm from the neighbor side or an independent probe before escalating.
```

**Notification, before**

```text
Opened: [P-F3B5DB] Where evidence points — not confirmed
Possible fault on this path — evidence is grounded but not independently confirmed.
Fault: Suspected
Cause: Possibly ISP / DIA egress latency (unconfirmed)
Scope: prober-lon → 10.8.0.20
Recommended action: Check this path and the adjacent peer/provider handoff. Confirm from the neighbor side or an independent probe before escalating.
```

**Notification, after**

```text
Opened: [P-16D9A7] Interface Et1/2 of wan-r6 went down
Recorded by wan-r6 at 12 Jul 19:20 UTC. The reason the link failed has not been established.
Partly recovered: Et1/1 recovered; Et1/2 last reported the fault at 19:20 UTC and has not recovered since.
Impact: Packet loss of 38 % measured from prober-lon to 10.8.0.20 at 19:21 UTC. Customer impact has not been measured.
Fault: Confirmed (independent sources)
Cause: Possibly access circuit link flap (unconfirmed)
First action (NOC): Verify Et1/2 of wan-r6: administrative and operational state, last change reason, and light or link level at both ends
Administratively down: Read the change record
Operationally down: Check the far end, then the cable or optic
Up: Review the flap history
```

## Full recovery

Before: the main branch, `cbebaa8f8`.

**Ticket, before**

```text
Short description: [P-447DFE] Where evidence points — not confirmed

Correlix Problem: P-447DFE

Possibly because of dirty multifiber endface

Possible fault on interface:spine-2:Et49 — evidence is grounded but not independently confirmed.

Fault: Suspected · Cause: Possibly dirty multifiber endface (unconfirmed)
Priority basis: Suspected fault: this policy's default impact and urgency.
Affected: spine-2:Et49

Evidence used:
- single modality class (device_telemetry); need ≥2 — every modality has a blind spot
- decisive: device_telemetry

Missing evidence:
- sig.ent.spdc.mpo-dirty-multifiber: single modality class (device_telemetry); need ≥2 — every modality has a blind spot
- sig.ent.spdc.mpo-dirty-multifiber: single observer (spine-2); need ≥2
- independent observer (confirm from the neighbor side or a separate probe)

Recommended action: Check interface:spine-2:Et49 and the adjacent peer/provider handoff. Confirm from the neighbor side or an independent probe before escalating.

Full RCA: https://x/correlations/447dfec4-f0eb-5648-922a-04baf31c626a
```

**Ticket, after**

```text
Short description: [P-447DFE] Recovered: Received optical power is low on Et49 of spine-2

Current state: Recovered at 19:49 UTC, reported by spine-2.
Impact: Not measured: no check or user traffic covers this object.
Failure location: Observed at spine-2 Et49. The origin of the failure is not verified.
Finding: Recorded by spine-2 at 12 Jul 19:41 UTC. It is not established whether the fiber, a transceiver or a port is at fault.
Confidence: Fault: Suspected · Cause: Not determined

First action: Verify Et49 of spine-2 at both ends: receive and transmit power per lane, corrected and uncorrected errors, and transceiver type.
Expected results:
- Receive power is low at one end: Compare the far-end transmit power, then inspect that fiber direction
- Power is normal at both ends: Compare FEC mode and transceiver compatibility

Recommended assignment: NOC
Escalation: Escalate if the fault repeats or a user-impact report matches its time.

Recorded evidence:
- 2026-07-12 19:41:00 UTC, spine-2: received optical power is low on Et49 of spine-2; recovered 19:49:00 UTC.
- 2026-07-12 19:42:00 UTC, spine-2: corrected bit errors are high on Et49 of spine-2; recovered 19:49:00 UTC.

What the evidence establishes:
- The fault is suspected. No second, independent source has confirmed it.
- It is not established whether the fiber, a transceiver or a port is at fault.

Missing evidence:
- Only device telemetry saw this — a second independent source is needed to confirm.
- Only one source (spine-2) recorded the fault — a second, independent source is needed to confirm.

Priority basis: Suspected fault: this policy's default impact and urgency.
Correlix case: P-447DFE
Full RCA: https://x/correlations/447dfec4-f0eb-5648-922a-04baf31c626a
```

**Notification, before**

```text
Opened: [P-447DFE] Where evidence points — not confirmed
Possible fault on interface:spine-2:Et49 — evidence is grounded but not independently confirmed.
Fault: Suspected
Cause: Possibly dirty multifiber endface (unconfirmed)
Scope: spine-2:Et49
Recommended action: Check interface:spine-2:Et49 and the adjacent peer/provider handoff. Confirm from the neighbor side or an independent probe before escalating.
```

**Notification, after**

```text
Opened: [P-447DFE] Recovered: Received optical power is low on Et49 of spine-2
Recorded by spine-2 at 12 Jul 19:41 UTC. It is not established whether the fiber, a transceiver or a port is at fault.
Recovered at 19:49 UTC, reported by spine-2.
Impact: Not measured: no check or user traffic covers this object.
Fault: Suspected
Cause: Not determined
First action (NOC): Verify Et49 of spine-2 at both ends: receive and transmit power per lane, corrected and uncorrected errors, and transceiver type
Receive power is low at one end: Compare the far-end transmit power, then inspect that fiber direction
Power is normal at both ends: Compare FEC mode and transceiver compatibility
```

## Customer impact not measured

Before: the main branch, `cbebaa8f8`.

**Ticket, before**

```text
Short description: [P-3499CB] Where evidence points — not confirmed

Correlix Problem: P-3499CB

Possibly because of high-power module thermal throttle

Possible fault on this path — evidence is grounded but not independently confirmed.

Fault: Suspected · Cause: Possibly high-power module thermal throttle (unconfirmed)
Priority basis: Suspected fault: this policy's default impact and urgency.
Affected: leaf-9:Et12

Evidence used:
- single modality class (device_telemetry); need ≥2 — every modality has a blind spot
- decisive: device_telemetry

Missing evidence:
- sig.ent.spdc.high-power-module-thermal-throttle: needs fec_corrected_rate_high|link_flap
- sig.ent.spdc.high-power-module-thermal-throttle: single modality class (device_telemetry); need ≥2 — every modality has a blind spot
- sig.ent.spdc.high-power-module-thermal-throttle: single observer (leaf-9); need ≥2
- independent observer (confirm from the neighbor side or a separate probe)

Recommended action: Check this path and the adjacent peer/provider handoff. Confirm from the neighbor side or an independent probe before escalating.

Full RCA: https://x/correlations/3499cb62-a2bb-57c5-8572-7614e1ee9a68
```

**Ticket, after**

```text
Short description: [P-3499CB] Transceiver temperature is high on Et12 of leaf-9

Current state: No recovery has been recorded since 12 Jul 19:40 UTC.
Impact: Not measured: no check or user traffic covers this object.
Failure location: Observed at leaf-9 Et12. The origin of the failure is not verified.
Finding: Recorded by leaf-9 at 12 Jul 19:40 UTC. It is not established whether the transceiver or the airflow is at fault.
Confidence: Fault: Suspected · Cause: Possibly transceiver temperature high while errors rise (unconfirmed)

First action: Verify the transceiver in Et12 of leaf-9: temperature against its alarm threshold, neighboring ports, and chassis airflow.
Expected results:
- Only this port: Compare it with the same part in another port, then plan a swap test
- Several ports: Check fans and inlet temperature

Recommended assignment: NOC
Escalation: Escalate if customer impact is measured or reported, if more objects fail, or if the check result points to another team.

Recorded evidence:
- 2026-07-12 19:40:00 UTC, leaf-9: transceiver temperature is high on Et12 of leaf-9; no recovery recorded.

What the evidence establishes:
- The fault is suspected. No second, independent source has confirmed it.
- It is not established whether the transceiver or the airflow is at fault.

Missing evidence:
- Rising corrected errors on a link or Link flap
- Only device telemetry saw this — a second independent source is needed to confirm.
- Only one source (leaf-9) recorded the fault — a second, independent source is needed to confirm.

Priority basis: Suspected fault: this policy's default impact and urgency.
Correlix case: P-3499CB
Full RCA: https://x/correlations/3499cb62-a2bb-57c5-8572-7614e1ee9a68
```

**Notification, before**

```text
Opened: [P-3499CB] Where evidence points — not confirmed
Possible fault on this path — evidence is grounded but not independently confirmed.
Fault: Suspected
Cause: Possibly high-power module thermal throttle (unconfirmed)
Scope: leaf-9:Et12
Recommended action: Check this path and the adjacent peer/provider handoff. Confirm from the neighbor side or an independent probe before escalating.
```

**Notification, after**

```text
Opened: [P-3499CB] Transceiver temperature is high on Et12 of leaf-9
Recorded by leaf-9 at 12 Jul 19:40 UTC. It is not established whether the transceiver or the airflow is at fault.
No recovery has been recorded since 12 Jul 19:40 UTC.
Impact: Not measured: no check or user traffic covers this object.
Fault: Suspected
Cause: Possibly transceiver temperature high while errors rise (unconfirmed)
First action (NOC): Verify the transceiver in Et12 of leaf-9: temperature against its alarm threshold, neighboring ports, and chassis airflow
Only this port: Compare it with the same part in another port, then plan a swap test
Several ports: Check fans and inlet temperature
```

## The check works again, the session has not reported

Before: this pull request before the correction, `08a2e984d`.

**Ticket, before**

```text
Short description: [P-F4ACB8] Packet loss of 100 % measured from prober-dal to 10.60.10.10

Current state: Last failed check at 24 Dec 09:00 UTC. No subsequent result is available.
Impact: Monitoring failed from one location. Customer impact has not been measured.
Failure location: Not verified. The last trace reply came from hop 2, wan-r2.
Finding: prober-dal failed the TCP/443 check at 24 Dec 09:00 UTC. The last trace reply came from hop 2, wan-r2, which does not locate the failure. Also recorded: BGP session to 192.0.2.5 on wan-r2 went down at 09:00 UTC.
Confidence: Fault: Confirmed (independent sources) · Cause: Possibly ISP / DIA egress fault (unconfirmed)

First action: Trace the path to 10.60.10.10:443 from a second location and check the firewall records at the edge of the target's network for this flow.
Expected results:
- The flow is recorded there: Check the target and the return path
- The flow is not recorded there: Examine the path between wan-r2 and that edge

Recommended assignment: NOC
Escalation: Escalate if customer impact is measured or reported, if more objects fail, or if the check result points to another team.

Recorded evidence:
- 2026-12-24 09:00:20 UTC, prober-dal: packet loss of 100 % measured from prober-dal to 10.60.10.10; no recovery recorded.
- 2026-12-24 09:00:00 UTC, wan-r2: BGP session to 192.0.2.5 on wan-r2 went down; recorded neighbor 192.0.2.5, state down; no recovery recorded.

What the evidence establishes:
- The fault is confirmed by two independent, related observations: prober-dal (packet loss of 100 % measured from prober-dal to 10.60.10.10) and wan-r2 (BGP session to 192.0.2.5 on wan-r2 went down).
- Possible cause: ISP / DIA egress fault. It is not proven.

Priority basis: Urgency high: the fault is confirmed and critical. Customer impact was not measured, so impact stays at this policy's default: Correlix never raises a ticket to P1 on its own.
Correlix case: P-F4ACB8
Full RCA: https://x/correlations/f4acb842-50a2-507d-81fd-ef1370571ea0
```

**Ticket, after**

```text
Short description: [P-F4ACB8] BGP session to 192.0.2.5 on wan-r2 went down

Current state: No recovery has been recorded since 24 Dec 09:00 UTC. The service check passed again at 09:01 UTC. The path in use now is not verified.
Impact: Packet loss of 100 % measured from prober-dal to 10.60.10.10 at 09:00 UTC, then the check passed at 09:01 UTC. Customer impact has not been measured.
Failure location: Observed at wan-r2. The origin of the failure is not verified.
Finding: Recorded by wan-r2 at 24 Dec 09:00 UTC. The reason the session closed has not been established.
Confidence: Fault: Confirmed (independent sources) · Cause: Possibly ISP / DIA egress fault (unconfirmed)

First action: Verify the BGP neighbor 192.0.2.5 on wan-r2: state, last reset reason, and time since the last state change.
Expected results:
- Not Established: Test reachability to the neighbor on TCP port 179 and read the last NOTIFICATION sent or received
- Established: Compare received and advertised prefixes with the expected set

Recommended assignment: NOC
Escalation: Escalate if customer impact is measured or reported, if more objects fail, or if the check result points to another team.

Recorded evidence:
- 2026-12-24 09:00:00 UTC, wan-r2: BGP session to 192.0.2.5 on wan-r2 went down; recorded neighbor 192.0.2.5, state down; no recovery recorded.
- 2026-12-24 09:00:20 UTC, prober-dal: packet loss of 100 % measured from prober-dal to 10.60.10.10; recovered 09:01:50 UTC.

What the evidence establishes:
- The fault is confirmed by two independent, related observations: prober-dal (packet loss of 100 % measured from prober-dal to 10.60.10.10) and wan-r2 (BGP session to 192.0.2.5 on wan-r2 went down).
- Possible cause: ISP / DIA egress fault. It is not proven.

Priority basis: Urgency high: the fault is confirmed and critical. Customer impact was not measured, so impact stays at this policy's default: Correlix never raises a ticket to P1 on its own.
Correlix case: P-F4ACB8
Full RCA: https://x/correlations/f4acb842-50a2-507d-81fd-ef1370571ea0
```

**Notification, before**

```text
Opened: [P-F4ACB8] Packet loss of 100 % measured from prober-dal to 10.60.10.10
prober-dal failed the TCP/443 check at 24 Dec 09:00 UTC. The last trace reply came from hop 2, wan-r2, which does not locate the failure. Also recorded: BGP session to 192.0.2.5 on wan-r2 went down at 09:00 UTC.
Last failed check at 24 Dec 09:00 UTC. No subsequent result is available.
Impact: Monitoring failed from one location. Customer impact has not been measured.
Fault: Confirmed (independent sources)
Cause: Possibly ISP / DIA egress fault (unconfirmed)
First action (NOC): Trace the path to 10.60.10.10:443 from a second location and check the firewall records at the edge of the target's network for this flow
The flow is recorded there: Check the target and the return path
The flow is not recorded there: Examine the path between wan-r2 and that edge
```

**Notification, after**

```text
Opened: [P-F4ACB8] BGP session to 192.0.2.5 on wan-r2 went down
Recorded by wan-r2 at 24 Dec 09:00 UTC. The reason the session closed has not been established.
No recovery has been recorded since 24 Dec 09:00 UTC. The service check passed again at 09:01 UTC. The path in use now is not verified.
Impact: Packet loss of 100 % measured from prober-dal to 10.60.10.10 at 09:00 UTC, then the check passed at 09:01 UTC. Customer impact has not been measured.
Fault: Confirmed (independent sources)
Cause: Possibly ISP / DIA egress fault (unconfirmed)
First action (NOC): Verify the BGP neighbor 192.0.2.5 on wan-r2: state, last reset reason, and time since the last state change
Not Established: Test reachability to the neighbor on TCP port 179 and read the last NOTIFICATION sent or received
Established: Compare received and advertised prefixes with the expected set
```

## The check works again over another path

Before: this pull request before the correction, `08a2e984d`.

**Ticket, before**

```text
Short description: [P-F4ACB8] Packet loss of 100 % measured from prober-dal to 10.60.10.10

Current state: Last failed check at 24 Dec 09:00 UTC. No subsequent result is available.
Impact: Monitoring failed from one location. Customer impact has not been measured.
Failure location: Not verified. The checks show the result at the target only.
Finding: prober-dal failed the TCP/443 check at 24 Dec 09:00 UTC. Also recorded: BGP session to 192.0.2.5 on wan-r2 went down at 09:00 UTC.
Confidence: Fault: Confirmed (independent sources) · Cause: Possibly ISP / DIA egress fault (unconfirmed)

First action: Compare the time of the path change with the routing events and the first failed check.
Expected results:
- The check failed before the change: Examine the earlier path
- The check failed after the change: Examine the new path

Recommended assignment: NOC
Escalation: Escalate if customer impact is measured or reported, if more objects fail, or if the check result points to another team.

Recorded evidence:
- 2026-12-24 09:00:20 UTC, prober-dal: packet loss of 100 % measured from prober-dal to 10.60.10.10; no recovery recorded.
- 2026-12-24 09:00:00 UTC, wan-r2: BGP session to 192.0.2.5 on wan-r2 went down; recorded neighbor 192.0.2.5, state down; no recovery recorded.

What the evidence establishes:
- The fault is confirmed by two independent, related observations: prober-dal (packet loss of 100 % measured from prober-dal to 10.60.10.10) and wan-r2 (BGP session to 192.0.2.5 on wan-r2 went down).
- Possible cause: ISP / DIA egress fault. It is not proven.

Priority basis: Urgency high: the fault is confirmed and critical. Customer impact was not measured, so impact stays at this policy's default: Correlix never raises a ticket to P1 on its own.
Correlix case: P-F4ACB8
Full RCA: https://x/correlations/f4acb842-50a2-507d-81fd-ef1370571ea0
```

**Ticket, after**

```text
Short description: [P-F4ACB8] BGP session to 192.0.2.5 on wan-r2 went down

Current state: No recovery has been recorded since 24 Dec 09:00 UTC. The service check passed again at 09:01 UTC. A trace at 09:01 UTC reached the target without crossing wan-r2.
Impact: Packet loss of 100 % measured from prober-dal to 10.60.10.10 at 09:00 UTC, then the check passed at 09:01 UTC. Customer impact has not been measured.
Failure location: Observed at wan-r2. The origin of the failure is not verified.
Finding: Recorded by wan-r2 at 24 Dec 09:00 UTC. The reason the session closed has not been established.
Confidence: Fault: Confirmed (independent sources) · Cause: Possibly ISP / DIA egress fault (unconfirmed)

First action: Verify the BGP neighbor 192.0.2.5 on wan-r2: state, last reset reason, and time since the last state change.
Expected results:
- Not Established: Test reachability to the neighbor on TCP port 179 and read the last NOTIFICATION sent or received
- Established: Compare received and advertised prefixes with the expected set

Recommended assignment: NOC
Escalation: Escalate if customer impact is measured or reported, if more objects fail, or if the check result points to another team.

Recorded evidence:
- 2026-12-24 09:00:00 UTC, wan-r2: BGP session to 192.0.2.5 on wan-r2 went down; recorded neighbor 192.0.2.5, state down; no recovery recorded.
- 2026-12-24 09:00:20 UTC, prober-dal: packet loss of 100 % measured from prober-dal to 10.60.10.10; recovered 09:01:50 UTC.

What the evidence establishes:
- The fault is confirmed by two independent, related observations: prober-dal (packet loss of 100 % measured from prober-dal to 10.60.10.10) and wan-r2 (BGP session to 192.0.2.5 on wan-r2 went down).
- Possible cause: ISP / DIA egress fault. It is not proven.

Priority basis: Urgency high: the fault is confirmed and critical. Customer impact was not measured, so impact stays at this policy's default: Correlix never raises a ticket to P1 on its own.
Correlix case: P-F4ACB8
Full RCA: https://x/correlations/f4acb842-50a2-507d-81fd-ef1370571ea0
```

**Notification, before**

```text
Opened: [P-F4ACB8] Packet loss of 100 % measured from prober-dal to 10.60.10.10
prober-dal failed the TCP/443 check at 24 Dec 09:00 UTC. Also recorded: BGP session to 192.0.2.5 on wan-r2 went down at 09:00 UTC.
Last failed check at 24 Dec 09:00 UTC. No subsequent result is available.
Impact: Monitoring failed from one location. Customer impact has not been measured.
Fault: Confirmed (independent sources)
Cause: Possibly ISP / DIA egress fault (unconfirmed)
First action (NOC): Compare the time of the path change with the routing events and the first failed check
The check failed before the change: Examine the earlier path
The check failed after the change: Examine the new path
```

**Notification, after**

```text
Opened: [P-F4ACB8] BGP session to 192.0.2.5 on wan-r2 went down
Recorded by wan-r2 at 24 Dec 09:00 UTC. The reason the session closed has not been established.
No recovery has been recorded since 24 Dec 09:00 UTC. The service check passed again at 09:01 UTC. A trace at 09:01 UTC reached the target without crossing wan-r2.
Impact: Packet loss of 100 % measured from prober-dal to 10.60.10.10 at 09:00 UTC, then the check passed at 09:01 UTC. Customer impact has not been measured.
Fault: Confirmed (independent sources)
Cause: Possibly ISP / DIA egress fault (unconfirmed)
First action (NOC): Verify the BGP neighbor 192.0.2.5 on wan-r2: state, last reset reason, and time since the last state change
Not Established: Test reachability to the neighbor on TCP port 179 and read the last NOTIFICATION sent or received
Established: Compare received and advertised prefixes with the expected set
```

## Low receive light, nothing else

Before: this pull request before the correction, `08a2e984d`.

**Ticket, before**

```text
Short description: [P-8B1A36] Received optical power is low on Te1/1/1 of spine-2

Current state: No recovery has been recorded since 24 Dec 09:00 UTC.
Impact: Not measured: no check or user traffic covers this object.
Failure location: Observed at spine-2 Te1/1/1. The origin of the failure is not verified.
Finding: Recorded by spine-2 at 24 Dec 09:00 UTC. It is not established whether the fiber, a transceiver or a port is at fault.
Confidence: Fault: Suspected · Cause: Possibly channel frequency / grid misalignment (unconfirmed)

First action: Verify Te1/1/1 of spine-2 at both ends: receive and transmit power per lane, corrected and uncorrected errors, and transceiver type.
Expected results:
- Receive power is low at one end: Compare the far-end transmit power, then inspect that fiber direction
- Power is normal at both ends: Compare FEC mode and transceiver compatibility

Recommended assignment: NOC
Escalation: Escalate if customer impact is measured or reported, if more objects fail, or if the check result points to another team.

Recorded evidence:
- 2026-12-24 09:00:00 UTC, spine-2: received optical power is low on Te1/1/1 of spine-2; recorded interface Te1/1/1; no recovery recorded.

What the evidence establishes:
- The fault is suspected. No second, independent source has confirmed it.
- Possible cause: channel frequency / grid misalignment. It is not proven.

Missing evidence:
- Carrier freq offset high
- Only device telemetry saw this — a second independent source is needed to confirm.
- Only one source (spine-2) recorded the fault — a second, independent source is needed to confirm.

Priority basis: Suspected fault: this policy's default impact and urgency.
Correlix case: P-8B1A36
Full RCA: https://x/correlations/8b1a3604-e5fd-565c-84e0-74e427124be1
```

**Ticket, after**

```text
Short description: [P-8B1A36] Received optical power is low on Te1/1/1 of spine-2 (-31.5 dBm, alarm threshold -20 dBm)

Current state: No recovery has been recorded since 24 Dec 09:00 UTC.
Impact: Not measured: no check or user traffic covers this object.
Failure location: Observed at spine-2 Te1/1/1. The origin of the failure is not verified.
Finding: Recorded by spine-2 at 24 Dec 09:00 UTC. It is not established whether the fiber, a transceiver or a port is at fault.
Confidence: Fault: Suspected · Cause: Not determined

First action: Verify Te1/1/1 of spine-2 at both ends: receive and transmit power per lane, corrected and uncorrected errors, and transceiver type.
Expected results:
- Receive power is low at one end: Compare the far-end transmit power, then inspect that fiber direction
- Power is normal at both ends: Compare FEC mode and transceiver compatibility

Recommended assignment: NOC
Escalation: Escalate if customer impact is measured or reported, if more objects fail, or if the check result points to another team.

Recorded evidence:
- 2026-12-24 09:00:00 UTC, spine-2: received optical power is low on Te1/1/1 of spine-2 (-31.5 dBm, alarm threshold -20 dBm); recorded interface Te1/1/1; no recovery recorded.

What the evidence establishes:
- The fault is suspected. No second, independent source has confirmed it.
- It is not established whether the fiber, a transceiver or a port is at fault.

Missing evidence:
- Rising corrected errors on a link or Rising errors before correction
- Only device telemetry saw this — a second independent source is needed to confirm.
- Only one source (spine-2) recorded the fault — a second, independent source is needed to confirm.

Priority basis: Suspected fault: this policy's default impact and urgency.
Correlix case: P-8B1A36
Full RCA: https://x/correlations/8b1a3604-e5fd-565c-84e0-74e427124be1
```

**Notification, before**

```text
Opened: [P-8B1A36] Received optical power is low on Te1/1/1 of spine-2
Recorded by spine-2 at 24 Dec 09:00 UTC. It is not established whether the fiber, a transceiver or a port is at fault.
No recovery has been recorded since 24 Dec 09:00 UTC.
Impact: Not measured: no check or user traffic covers this object.
Fault: Suspected
Cause: Possibly channel frequency / grid misalignment (unconfirmed)
First action (NOC): Verify Te1/1/1 of spine-2 at both ends: receive and transmit power per lane, corrected and uncorrected errors, and transceiver type
Receive power is low at one end: Compare the far-end transmit power, then inspect that fiber direction
Power is normal at both ends: Compare FEC mode and transceiver compatibility
```

**Notification, after**

```text
Opened: [P-8B1A36] Received optical power is low on Te1/1/1 of spine-2 (-31.5 dBm, alarm threshold -20 dBm)
Recorded by spine-2 at 24 Dec 09:00 UTC. It is not established whether the fiber, a transceiver or a port is at fault.
No recovery has been recorded since 24 Dec 09:00 UTC.
Impact: Not measured: no check or user traffic covers this object.
Fault: Suspected
Cause: Not determined
First action (NOC): Verify Te1/1/1 of spine-2 at both ends: receive and transmit power per lane, corrected and uncorrected errors, and transceiver type
Receive power is low at one end: Compare the far-end transmit power, then inspect that fiber direction
Power is normal at both ends: Compare FEC mode and transceiver compatibility
```

## Low receive light with rising bit errors

Before: the main branch, `cbebaa8f8`.

**Ticket, before**

```text
Short description: [P-447DFE] Where evidence points — not confirmed

Correlix Problem: P-447DFE

Possibly because of dirty multifiber endface

Possible fault on interface:spine-2:Et49 — evidence is grounded but not independently confirmed.

Fault: Suspected · Cause: Possibly dirty multifiber endface (unconfirmed)
Priority basis: Suspected fault: this policy's default impact and urgency.
Affected: spine-2:Et49

Evidence used:
- single modality class (device_telemetry); need ≥2 — every modality has a blind spot
- decisive: device_telemetry

Missing evidence:
- sig.ent.spdc.mpo-dirty-multifiber: single modality class (device_telemetry); need ≥2 — every modality has a blind spot
- sig.ent.spdc.mpo-dirty-multifiber: single observer (spine-2); need ≥2
- independent observer (confirm from the neighbor side or a separate probe)

Recommended action: Check interface:spine-2:Et49 and the adjacent peer/provider handoff. Confirm from the neighbor side or an independent probe before escalating.

Full RCA: https://x/correlations/447dfec4-f0eb-5648-922a-04baf31c626a
```

**Ticket, after**

```text
Short description: [P-447DFE] Received optical power is low on Et49 of spine-2 lane 2 (-14.8 dBm, alarm threshold -11.9 dBm)

Current state: No recovery has been recorded since 12 Jul 19:41 UTC.
Impact: Not measured: no check or user traffic covers this object.
Failure location: Observed at spine-2 Et49. The origin of the failure is not verified.
Finding: Recorded by spine-2 at 12 Jul 19:41 UTC. Also recorded: corrected bit errors are high on Et49 of spine-2 at 19:42 UTC.
Confidence: Fault: Suspected · Cause: Not determined

First action: Verify Et49 of spine-2 at both ends: receive and transmit power per lane, corrected and uncorrected errors, and transceiver type.
Expected results:
- Receive power is low at one end: Compare the far-end transmit power, then inspect that fiber direction
- Power is normal at both ends: Compare FEC mode and transceiver compatibility

Recommended assignment: NOC
Escalation: Escalate if customer impact is measured or reported, if more objects fail, or if the check result points to another team.

Recorded evidence:
- 2026-07-12 19:41:00 UTC, spine-2: received optical power is low on Et49 of spine-2 lane 2 (-14.8 dBm, alarm threshold -11.9 dBm); no recovery recorded.
- 2026-07-12 19:42:00 UTC, spine-2: corrected bit errors are high on Et49 of spine-2; no recovery recorded.

What the evidence establishes:
- The fault is suspected. No second, independent source has confirmed it.
- It is not established whether the fiber, a transceiver or a port is at fault.

Missing evidence:
- Only device telemetry saw this — a second independent source is needed to confirm.
- Only one source (spine-2) recorded the fault — a second, independent source is needed to confirm.

Priority basis: Suspected fault: this policy's default impact and urgency.
Correlix case: P-447DFE
Full RCA: https://x/correlations/447dfec4-f0eb-5648-922a-04baf31c626a
```

**Notification, before**

```text
Opened: [P-447DFE] Where evidence points — not confirmed
Possible fault on interface:spine-2:Et49 — evidence is grounded but not independently confirmed.
Fault: Suspected
Cause: Possibly dirty multifiber endface (unconfirmed)
Scope: spine-2:Et49
Recommended action: Check interface:spine-2:Et49 and the adjacent peer/provider handoff. Confirm from the neighbor side or an independent probe before escalating.
```

**Notification, after**

```text
Opened: [P-447DFE] Received optical power is low on Et49 of spine-2 lane 2 (-14.8 dBm, alarm threshold -11.9 dBm)
Recorded by spine-2 at 12 Jul 19:41 UTC. Also recorded: corrected bit errors are high on Et49 of spine-2 at 19:42 UTC.
No recovery has been recorded since 12 Jul 19:41 UTC.
Impact: Not measured: no check or user traffic covers this object.
Fault: Suspected
Cause: Not determined
First action (NOC): Verify Et49 of spine-2 at both ends: receive and transmit power per lane, corrected and uncorrected errors, and transceiver type
Receive power is low at one end: Compare the far-end transmit power, then inspect that fiber direction
Power is normal at both ends: Compare FEC mode and transceiver compatibility
```
