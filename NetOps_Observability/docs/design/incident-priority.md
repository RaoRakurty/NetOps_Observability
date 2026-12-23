# Incident priority (RCA v3, R4 and R10)

Owner decision 2026-12-14: Correlix decides how urgent a network problem is, the
way a network engineer would, and an administrator can correct it. This page is
the rule set as built. The code is `src/backend/internal/casepriority`; its tests
pin every row below.

## The scale

| Level | Meaning | ServiceNow impact/urgency |
|---|---|---|
| P1 | Service is lost for a site or wider. Work it now. | 1/1 |
| P2 | Part of a site is lost, or a hub, core or data center lost its protection. | 2/1 |
| P3 | Degraded, or an ordinary site lost its protection. Fix today. | 2/2 |
| P4 | Minor, recovered or planned. | 3/2 |
| Not assessed | No rule covers the event. Never a silent P4. | – |

Priority is service state by width:

| | Wide (hub, DC, core, 3+ sites) | Site | Part of a site |
|---|---|---|---|
| Lost | P1 | P1 | P2 |
| Unprotected (last path left) | P2 | P3 | P3 |
| Degraded | P2 | P3 | P4 |
| Recovered | P4 | P4 | P4 |

Some classes set their own level where the matrix would mislead: losing every
controller connection is P2 (the edge forwards on its last routes until they
expire), and losing them at three or more sites is P1.

## What is not an input

- **The RCA verdict.** A site that is cut off is P1 whether its cause is
  confirmed, suspected or unknown. The reason line never mentions the cause.
- **The severity a device reported.** Down events usually arrive as `high`.
- **A link-state graph.** An adjacency rule knows the device's role and whether
  the same box still has another neighbor, nothing more.

## Unknown facts

Each rule asks plain questions (is this a WAN link, is another path carrying the
traffic, is this a hub or core device). The caller answers what it can establish;
an unanswered question is unknown, never "no". The rule is run for every answer
to the open questions:

- If the open questions cannot change the result, they are not shown.
- Otherwise the more urgent result is used, capped at **P2**, and each question is
  named: "branch-12 Gi0/0: a link is down. Not known: whether another path is
  carrying the traffic. If none is, this is P1."

So an unknown can never create a P1 and never hides a fault in P4. A fault that
only a hypothesis infers (no device, controller or probe stated it) is capped at
P2 the same way.

## Several faults

The case takes its most urgent fault. Between equal levels the broader class
wins (site, device, link, tunnel, controller, BGP, routing neighbor, …), then the
name, so the same faults always give the same headline.

- **Recovered** faults are set aside. All recovered: P4.
- **Shut down by an operator** (`link_cause=admin`): set aside. Only those: P4.
  Anything that broke because of it sets the priority.
- **Planned work:** only when a maintenance window covers every open fault, P4
  "Planned work. Without the maintenance window this would be P1." One fault
  outside the window and the window changes nothing.

## Coverage

Every signal kind the correlation engine knows (`src/correlation/significance.py`)
is classified, or listed as context that never sets a priority. `device_alarm`
and `controller_alarm` are unclassified on purpose: the engine itself does not
know what they mean. Every network alert rule in `src/config/rules.yaml` is
classified too. Both are tests, so a new kind or rule without a class fails the
build.

## Where it is kept

`internal/prioritystore`, migration `0090_case_priority.sql` (rollback in
`migrations/rollback/`). One row per case or alert-born incident in
`case_priorities`, with two groups of columns and two writers:

- the evaluator writes only `auto_*` and the policy columns (its `UPDATE` names nothing else), so a
  later evaluation cannot change what a person set;
- a person's level (`set_*`) carries who, when and a short reason, and every
  write names the revision it read: a stale one is refused, so two
  administrators never overwrite each other silently.

`priority_changes` is the append-only history of both, with the learning cell
(class, role, width, what Correlix said). `priority_rules` holds "always" rules
and suggestions from PR 8 on. All three are `tenant_iso` FORCE RLS; the file
and memory backends keep one blob keyed by tenant. Proven by
`internal/prioritystore/pg_integration_test.go` against a real Postgres.

## Technical level and business priority (shadow)

Owner policy 2026-12-20: how bad a fault is and how urgent it is for the
business are two answers, and there is no automatic P1 while customer impact is
unknown. The levels above are the **technical level**.
`internal/prioritypolicy` derives the **business priority** from it and from the
impact the RCA report states for the same case (`rca.CaseImpactOf`, the report's
own computation):

| What is known about impact (`impact_basis`) | Counts as measured | Technical P1 becomes |
|---|---|---|
| `real_user_confirmed`, `real_user_detected` | yes | P1 |
| `customer_path_check_failed` | yes | P1 |
| `customer_path_check_degraded` | no | P2 |
| `traffic_indicator` (a flow-volume change) | no | P2 |
| `none_detected` | no | P2 |
| `not_measured` | no | P2 |

P2, P3 and P4 are never changed, and nothing is ever raised. The technical level
is stored as it was, so an urgent fault is never hidden by missing impact data.
An incident with no case behind it (DeviceUnreachable, SiteCollectionLost) has
no measured impact.

Both are in the same row of `case_priorities` (migration
`0093_priority_policy.sql`: `business_level`, `impact_basis`, `policy_reason`,
`policy_rev`). **No surface, ticket or page reads the business priority yet.**
`netops_case_priority_eval_business_level{level}` and
`netops_case_priority_eval_held{impact_basis}` show what it would change. A
tenant's critical-infrastructure rules, the one way to an automatic P1 without
measured impact, are P3-3.

## How it is evaluated

`internal/priorityeval` runs the rules on a timer. The caller supplies a
lister (the open cases and incidents) and a gatherer (one subject's faults
and measured impact, read with the owning tenant's claims); the package orders, bounds, damps and
records.

- A subject whose facts could not be read is skipped, never written: a failed
  read cannot make a case quieter.
- A level rises at once and falls only after every assessment in the last 10
  minutes was lower, so one quiet poll in an outage changes nothing. "Not
  assessed" never hides a level seen in that window.
- Only the automatic and policy columns are written, and only when the level or the
  reasoning changed or the row is 15 minutes old. On start it reads back what
  is stored, so a restart neither rewrites every row nor forgets a recent level.
- Each tick is bounded: 500 subjects, 100 per tenant, 45 seconds. What is left
  over is counted in `netops_case_priority_eval_skipped_total{reason}`.

### Open cases (wired)

The api runs it every minute over open correlation cases (worker `case-priority`;
not built when ClickHouse is not configured). The rows go to Postgres
(`case_priority`, RLS) or the platform kv file `case_priority.json`, and nothing
shows or sends them yet.

- **Which cases.** `corr_current`: open, not merged, not a chaos fixture, not
  debug-excluded. There is no time window — an outage open for a day is still
  open. At most 2000 are listed; beyond that `list_truncated` is counted.
- **Read as the owner.** The listing names cases across tenants. Each case is
  then read in its own tenant's ClickHouse scope; a platform case (no tenant) is
  read by id at the cross scope, because only that scope can see its rows. A case
  whose stored tenant differs from the listing is refused, and so skipped.
- **Faults and recovery** come from the same grouping the RCA report uses
  (`rca.FaultStates`): one fault per entity and state, recovered only when a
  recovery for that fault was seen after its last anomaly, including recoveries
  read after the case window. A failed recovery read skips the case.
- **Operator shut** only when every observation of the fault says
  `link_cause=admin`. **Planned** only when a maintenance window covers the
  device of every observation at its time (device-scoped and tenant-wide windows;
  the same match the time-intelligence stamp uses).
- **Device role** (read once a minute per tenant, as a read-only principal bound
  to the case's tenant, from the same classifier the RCA spine uses). Asked only
  when every observation of the fault names one device classified with strong or
  medium confidence:

  | Role | hub, core or data center | distribution switch | connects the site to the WAN |
  |---|---|---|---|
  | core router, data-center spine / leaf / WAN edge | yes | no | yes for a data-center WAN edge, else open (spine and leaf: no) |
  | WAN edge | open (a hub's edge looks like a branch's) | no | yes |
  | distribution switch | no | yes | no |
  | access switch | no | no | no |
  | firewall, load balancer, cloud edge, carrier hop | open | no | open |

  A failed read leaves every role question open and is counted in
  `netops_case_priority_eval_fact_read_failures_total{source="roles"}`.
- **WAN link and the other path** (link-down faults on one interface, read once a
  minute per tenant from the WAN page's confirmed interfaces and
  `device_if_oper_status`, in the tenant's own metric scope). A confirmed WAN
  interface is a WAN link; a possible or unlisted one leaves both questions open,
  and an interface listed only because it faces a WAN router is not a WAN link.
  Another path is **up** when another confirmed WAN interface at the same site or
  on the same device reads up. It is **none** only when the site is known, has
  other WAN interfaces, and every one reads down — that is the "last WAN link"
  case, so it needs the whole site. Either read failing leaves both open
  (`fact_read_failures_total{source="wan"}`).
- **Sessions on the same device** (read once a minute per tenant over the last
  15 minutes, in the tenant's own metric scope; asked only when every
  observation of the fault names one device):
  - **BGP session down:** another path is **up** when a peer the fault does not
    name is established (`device_bgp_peer_state` = 6, any VRF); **none** when no
    peer of the device is established. A fault that names no peer answers only
    "none".
  - **SD-WAN tunnel down** (`controller_bfd_down` only; an IPsec or cloud VPN
    tunnel is not a BFD session): another path is up when the device has BFD
    sessions up (`device_sdwan_bfd_peers`), none when all read down; **several
    down** when two or more are down, not when only one is.
  - **Controller connection lost:** another is up when an OMP peer is up
    (`device_omp_peers`), none when all read down.

  A tunnel observation names its device only through `origin_device`; without it
  the questions stay open. Any of the three reads failing leaves them all open
  (`fact_read_failures_total{source="sessions"}`).
- **Not read yet:** whether a port is an uplink, a second device doing the same
  job, a second witness, how many sites … Each stays an open question, so the
  reason names what is not known.
- **Alert-born incidents** (Postgres backend only, where incidents live): every
  active incident that `DeviceUnreachable` or `SiteCollectionLost` opened is
  assessed too (incidents are listed across tenants in pages of 500, at most 500
  per tick; facts are read in the incident's own tenant scope). A device
  incident gets its device's role facts and is **recovered** only when a polling
  collector reads the device answering now (`collector_target_up`, netconf
  excluded) — an alert that stopped firing is not evidence. A site incident has
  no facts yet: whether a second source sees the site, or the collector still
  reaches other sites, stays open. If the case or the incident listing fails,
  the other is still assessed (`netops_case_priority_eval_source_failures_total`).
- `casepriority.RulesRev` is written with every level; a change to the rules
  must bump it (a test pins `rules.go` to the revision).

## Still to build

The core decides, the store keeps and the evaluator runs over open cases;
nothing shows or sends a priority yet. In order: the facts each rule asks and
alert-born incidents, show it on every surface from one stored row,
administrator correction with history and audit, ticket priority for rules that
choose it, "always for" rules, then suggestions learned from corrections.
`lab-state/rca-v3-priority-design-2026-12-14.md` (owner workspace) has the full
plan and the traps in the ticketing code.
