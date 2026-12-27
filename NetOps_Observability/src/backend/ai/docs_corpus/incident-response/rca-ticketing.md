---
title: Open tickets automatically from RCA
sidebar_label: Open tickets automatically from RCA
description: Open one ticket per root cause with an RCA ticketing policy, and read the ticket card on a case.
page_type: task
sidebar_position: 4
---

# Open tickets automatically from RCA

RCA ticketing files one ticket per root cause. It is driven off correlated RCA
cases, never off raw alerts, so a storm of 57 alerts that correlate into one
cause produces one ticket rather than 57.

The lane is opt-in and dormant by default.

## Before you begin

- `FEATURE_RCA_TICKETING=true` in the deployment environment. Without it the
  outbound worker, the sweeper and the inbound state sync never start, and
  ticketing never runs unasked.
- A configured destination. See
  [connect ServiceNow or Jira](/incident-response/integrations), and
  [configure a notification channel](/incident-response/notifications) for the
  PagerDuty and Slack destinations.
- `administration:read` to view a policy and `administration:write` to change
  one, in the tenant whose policy you are editing.

## Steps

### Step 1: enable the lane

1. Set `FEATURE_RCA_TICKETING=true`.
2. Restart the api service.

### Step 2: add a ticket rule

1. Go to **Administration → RCA Tickets → Ticket rules** and choose **New rule**.
2. **Where**: pick the destination and name the rule. Only one rule can be on
   per destination.
3. **When**: choose **Confirmed faults only** or **Suspected or confirmed
   faults**, and the guardrails below (each is a switch with an example).
4. **Priority** (ServiceNow only): assignment group, impact and urgency;
   **Priority for confirmed faults** pins the per-verdict mapping.
5. Choose **Create rule**. **Test a rule** checks it against a described root
   cause without creating anything.

With no ServiceNow rule, the built-in rule below applies and is shown in the
list as **Built-in rule**. Its settings:

| Setting | Default | What it does |
|---|---|---|
| `min_verdict` | `suspected` | The weakest verdict allowed to file. |
| `require_customer_facing` | on | A case with no meaningful affected entity is held. |
| `suspected_requires_critical` | on | A suspected case files only at critical severity. This is the incident severity in the RCA report: a fault that only one device or one kind of evidence reported is not critical, unless server or application errors were returned to real users. |
| `allow_probe_only` | off | A single low-authority active check is not corroborated evidence. |
| `allow_internal_monitoring` | off | Internal and debug-only monitoring never opens a customer ticket. |
| `allow_validation_scenarios` | off | A validation or fault-injection scenario never files a production ticket. |
| `require_persistence_seconds` | 0 | A case must persist this long before it files. |
| `default_impact`, `default_urgency` | 2, 2 | The ServiceNow priority mapping for a suspected case. |

| Route | Permission | What it does |
|---|---|---|
| `GET /api/incident-policies` | `administration:read` | List this tenant's policies. |
| `POST /api/incident-policies` | `administration:write` | Create or replace one. |
| `PUT /api/incident-policies/{id}` | `administration:write` | Update one. |
| `DELETE /api/incident-policies/{id}` | `administration:write` | Remove one. |
| `POST /api/incident-policies/{id}/test` | `administration:read` | Simulate the policy against a case. It makes no external call and enqueues nothing. |

Use the simulator before enabling a policy. It answers the create-or-hold
question with the same code the worker runs, without filing anything.

Correlix keeps two things apart: **urgency** (how serious the fault is
technically) and **impact** (how much it affects the business). Urgency rises
automatically: a confirmed case, critical or not, gets urgency 1. Impact does
not: Correlix does not measure customer impact when it files a ticket, so it
leaves impact at your default and **never files a P1 on its own**. A confirmed
critical case therefore files at impact 2, urgency 1 (P2 High with the
defaults). If your business wants such cases at P1, set the confirmed-critical
impact on the rule; an explicit value wins outright. Every ticket's description
carries a **Priority basis** line saying which of these applied.

After a ticket is created, Correlix never changes its impact again: business
impact belongs to the people working the ticket. Urgency still follows the
evidence when the verdict changes.

**The link to the case.** A ticket, message or page links to the RCA case when the
api service knows its public web address. Set `REPORT_PUBLIC_BASE_URL`, for example
`https://correlix.example.com`, and restart the api service. Without it, the ticket
carries no link; use the case number, such as `P-1A2B3C`, to find the case.

### Step 3: watch the outbox

An action is enqueued, not sent inline. Ticketing never blocks correlation.

| Route | What it shows |
|---|---|
| `GET /api/tickets/outbox` | Queued actions with `status` of `pending`, `sent`, `failed`, `retrying` or `dead_letter`, plus the retry count and last error. |
| `GET /api/tickets/audit` | The action ledger: one row per action with actor, old and new status, and result. |
| `GET /api/tickets/links` | Every ticket link for the caller's tenant, which is what the RCA queue's **Notified via** column joins against. |

### The ticket card on an incident

1. Open an RCA case at **Investigate → RCA**.
2. Find the **External ticket** card. With more than one destination it is
   titled **External tickets & paging**.

With no ticket, the card reads **No external ticket has been opened for this RCA
object yet.**

With one or more, each destination row carries a state pill, the ticket number
as a deep link, the destination system, and the last sync time. Link status
values are `pending`, `open`, `updated`, `cleared` (the "no longer observed" note went
out; the ticket is still open for a person to close), `resolved`, `closed` and
`failed`.

Actions require `infrastructure:write`:

| Control | When it appears | What it does |
|---|---|---|
| **Create ticket** | No ticket exists. | Enqueues a create. |
| **Retry create** | A previous create failed. | Enqueues another create. |
| **Sync ticket** | An open or updated ticket exists. | Pushes the current RCA state onto it. |

The confirmation text is exact. Creating shows
`Ticket creation queued — the worker will open it shortly.` and syncing shows
`Sync queued — the open ticket will update shortly.` The card re-polls on its own
a few seconds later.

Below the actions, **History** lists the most recent actions with their result,
including `dead_letter` when an action exhausted its retries.

## Result

Each destination carries a stable deduplication identity derived from the tenant
and the correlation id, in the form `tenant:correlation-id:system`. PagerDuty
prefixes that with `correlix:` and sends it as the Events v2 `dedup_key`.

That identity is what makes the behaviour idempotent:

- A repeated create is an update at the destination, never a second incident.
- Retries reuse the same key, so a retry after an ambiguous failure cannot
  duplicate.
- One link exists per tenant, correlation object and system.

### When a root cause closes

The correlation engine closes a root cause after its evidence has been quiet
for 15 minutes; a cause that comes back inside that time keeps the same root
cause open. Correlix then waits another 15 minutes (`RCA_TICKETING_CLOSE_SETTLE`,
default `15m`) and checks that the root cause is still closed before it does
anything.

A root cause that went quiet has **not** recovered. Silence, a telemetry gap
or the end of the correlation window says only that Correlix stopped seeing
the problem, so Correlix never treats a closed root cause as resolved:

| Destination | What Correlix does | Who closes the ticket |
|---|---|---|
| ServiceNow | Adds one work note: `No longer observed: Correlix closed this case at <time> because its evidence went quiet. Recovery was not verified, so this is not a resolution; Correlix evidence: <link>`. | A person, with a resolution code. |
| Jira | Adds the same text as one comment. It never moves the issue to Done. | A person. |
| PagerDuty | Nothing, unless recovery was validated (below). A quiet root cause never resolves a page. | Correlix, once recovery is validated; otherwise the on-call engineer, in PagerDuty. |
| Slack, Microsoft Teams | Posts one **No longer observed** follow-up that names the original problem by its Problem ID, says recovery was not verified and links the evidence. A webhook cannot reply in a thread, so it is a follow-up, not a new alert. | Not applicable. |

Correlix resolves a page itself only when recovery was **validated**, which
means all of these hold for the root cause the page was filed for:

1. It is closed and has stayed closed for 15 minutes.
2. Its RCA report says **Recovered**: recovery evidence (an interface back
   up, a session re-established, a probe passing again) was observed at or
   after the last fault observation, for every kind of evidence the case had.
   "No longer observed" is not enough. A passing check does not stand in for a
   link, session or tunnel that has not reported its own recovery.
3. Its monitoring window ended with **completed, no recurrence**: every
   faulted device kept answering its collectors for the whole window, and the
   fault did not come back.

The check reads the same report you see on the RCA page, so a page resolves
exactly when that report says **Recovered** and **completed, no recurrence**.
If any of these cannot be read, the page stays open. The resolve is recorded
under **Deliveries** with the recovery time and the end of the monitoring
window. When no end-to-end check (a probe, synthetic test or application
check) covered the incident, the resolve says that service restoration was
not verified. Any resolve that does not carry a validated basis is refused
and recorded under **Deliveries**.

### Resolve a ticket yourself

A person with **infrastructure** write access may resolve any open ticket or
page Correlix filed, at any time, without waiting for validated recovery.

1. Open the incident and find its **External ticket** card.
2. Select **Resolve…** beside the ServiceNow incident, PagerDuty page or Jira
   issue.
3. Write why you are resolving it, choose what you checked, and select
   **Resolve**.

The reason is required, and what you checked is stated on the ticket:

| What you checked | `verification` | The note on the ticket |
|---|---|---|
| The service works end to end | `service_restored` | The operator reports that service is restored. |
| The failed component is back, service not checked | `component_recovered` | The operator reports that the component recovered; service restoration was not verified. |
| Nothing | `not_verified` | Recovery was not verified. |

The request is `POST /api/tickets/links/resolve` with `corr_object_id`,
`external_system` (`servicenow`, `pagerduty` or `jira`), `reason` (up to 500
characters) and `verification`. Correlix takes your name and the time from
your sign-in, never from the request. The ticket note reads
`Resolved by <you> at <time>. Reason: <reason>. <what you checked> Correlix
did not measure this recovery.`

**Deliveries** records the request and the delivery under your name, with the
basis **operator** and your reason. Asking twice queues one resolve. A ticket
that is already resolved, or belongs to another tenant, cannot be resolved
from your account. Your statement is kept as yours: it never becomes a
Correlix recovery time.

The rules behind it:

- Only a ticket that was actually filed gets a close action. A destination
  with no ticket for the root cause gets nothing.
- A root cause that was merged into another never gets one. The surviving root
  cause carries the problem and gets its own close action when it closes.
- One close action per ticket. It is deduplicated by its delivery key, and a
  close that gave up after its retries is not sent again; it stays under
  **Deliveries** as **Gave up**.
- A closed root cause never opens, reopens or updates a ticket. When a person
  resolves the ServiceNow ticket after the close note, Correlix does not file
  the root cause again.

Correlix to PagerDuty is one-way by design. Telemetry is the resolution
authority, and the ITSM system records the human response phases.

Human display ids lead every destination's text, so one handle follows the
incident across systems. RCA cases carry a Problem ID in the form `P-XXXXXX`,
and the operational incident record carries a display id in the form
`INC-XXXXXX`. ServiceNow also receives the Problem ID in the
`u_correlix_problem_id` field. The raw correlation UUID stays canonical inside
the deduplication key and never appears in operator-facing copy.

### What a ticket says about the fault and its cause

A case makes two separate claims: is there a fault, and why did it happen.
Correlix's **Confirmed** verdict means two independent sources saw the same
fault. It confirms the fault, never its cause. Every ticket and chat card
therefore states the two claims separately, in the same words as the RCA page
and Iris:

| Destination | What a person reads |
|---|---|
| ServiceNow and Jira description | What happened first, for example `BGP session to 192.0.2.5 on wan-r2 dropped`, then the current state, impact and first check, then `Fault: Confirmed (independent sources) · Cause: Possibly WAN circuit flap (unconfirmed)`. |
| ServiceNow update work note | `Correlix RCA updated:` followed by the headline and the same Fault · Cause line. |
| Slack and Microsoft Teams | **Fault** and **Cause** fields. |
| PagerDuty | `headline`, `fault`, `cause` and `claims_version` in the custom details. |
| Jira (on creation) | A `fault-confirmed`, `fault-suspected` or `fault-observed` label beside the existing `verdict-…` label. |

The fault reads **Confirmed (independent sources)**, **Suspected** or
**Observed, not confirmed**. The cause reads **Not determined**, **Possibly X
(unconfirmed)**, or, only when evidence of the cause itself confirms it and
the fault is confirmed, **Likely X** or **Confirmed: X**. A case the engine
marks confirmed without a recorded independent pair reads as a suspected
fault.

No ticket text shows a confidence percentage: the engine's number ranks the
competing explanations, it is not a probability. The machine fields keep their
meaning: `u_correlix_verdict` and PagerDuty's `verdict` are the engine's tier,
which still decides priority and urgency (see Step 2), and
`u_correlix_confidence` is still sent for ServiceNow rules that read it.
PagerDuty no longer receives `confidence`.

The ticket opens with the same first view as the RCA page: what happened and on
which object (this is also the ticket title), **Now**, **Impact**, and **Check
first** with the team and what to do for each result. **What was seen** and **What
it proves** follow. Slack and Teams show the same check in a **Check first**
field. PagerDuty carries `now`, `impact`, `triage_team`, `first_check`,
`outcomes` and `what_was_seen` in the custom details. `u_correlix_owner` keeps
its earlier values, so routing rules that read it still work.

A ticket is updated when what an engineer should do or believe changes: the
fault, its object, its state, the kind of evidence, the owner or the first
check. A repeated reading or a new timestamp alone does not update it.

When the claims of a case change, its ticket gets one update. When only the
wording of the text differs, for example after an upgrade, Correlix sends nothing.

### When a case is held

A case that does not meet policy is held, and the reason is the policy's own
words. These appear verbatim on the case:

- `ticketing policy disabled`
- `undetermined — no grounded cause yet`
- `internal monitoring only — not customer-impacting`
- `validation scenario — production ticket side effects suppressed`
- `active-check-only (low authority) — awaiting independent corroboration`
- `single active-probe plane — awaiting independent corroboration`
- `no meaningful affected entity to scope a ticket to`
- `suspected but severity below critical — held below threshold`
- `ticket already open (…)`

A root cause that is already closed is not listed: it never opens a ticket.

A held case is not a failure. It is Correlix declining to file a ticket it cannot
justify.

### Inbound state sync

Under `FEATURE_RCA_TICKETING`, Correlix also polls ServiceNow for state changes
and appends each action to the audit ledger at most once. The interval is set by
`RCA_TICKETING_INBOUND_INTERVAL` and defaults to 45 seconds. This is a poller,
with no webhook and no shared secret. It is separate from the signed webhook path
described under
[two-way sync and webhook secrets](/incident-response/integrations#two-way-sync-and-webhook-secrets).

### The legacy raw-alert path

Filing tickets directly from raw alerts was removed. The legacy incident-to-ITSM
sync answers that it is deprecated and that tickets file via RCA auto-ticketing
policies. It is re-enablable only with `FEATURE_LEGACY_ALERT_ITSM`, which is off
by default and should stay off. Ticketing off raw alerts is what produced 57
tickets for one cause.

:::tip Behind a proxy or TLS inspection?
If tickets stay in the outbox with *unreachable* or *certificate signed by unknown authority*, Correlix probably cannot reach your ticketing system through your network. Set your
HTTPS proxy, or trust your TLS-inspection gateway's CA, in **Platform →
Configuration → Outbound network** — see
[Outbound network, proxies & TLS inspection](/administration/outbound-network).
:::

## Related

- [Connect ServiceNow or Jira](/incident-response/integrations)
- [Incident timing and recovery](/incident-response/rca-time-intelligence)
- [Work the incident queue](/incidents/working-incidents)
- [Incidents](/incidents/overview)
