---
title: Track a ticket that has not arrived
sidebar_label: Track a ticket that has not arrived
description: Use the Status table and Deliveries on the RCA Tickets page to find out why an RCA ticket did not arrive, and retry it where that works.
page_type: task
sidebar_position: 5
---

# Track a ticket that has not arrived

RCA ticketing does not call the ticketing system from the correlation path. A
rule decides a root cause should be filed, a delivery is queued, and a worker
sends it with bounded retries. **Administration → RCA Tickets** shows both
halves: **Status** says whether tickets can open at all, and **Deliveries**
shows what was sent, what failed and the tickets that exist.

Use this page when an operator says a ticket never appeared. It separates the
causes that look identical from the case: tickets cannot open for that
destination, no rule matched, or something was sent and the destination
refused it.

## Before you begin

- `infrastructure:read` in the workspace whose deliveries you are reading.
  Every read is filtered to your own workspace on the server.
- `administration:write` to change a rule.

## Steps

### Step 1 — Read the Status table

The table at the top of **RCA Tickets** has one row per destination
(ServiceNow, Jira, PagerDuty, Slack, Microsoft Teams): its connection, the rule
that governs it and the result. **Won't open** always says why:

| Reason | What to do |
|---|---|
| Not connected | Connect it under **Administration → Integrations**. |
| Add a rule to use it | Every destination except ServiceNow needs its own rule. |
| Its rule is off | Turn the rule on in **Ticket rules**. |
| Turn one rule off | Two rules are on for this destination, so it is held. |
| Ticketing is off for the platform | A platform administrator has to turn ticketing on. |

### Step 2 — Read Deliveries

**Deliveries** opens on **Failed** when anything failed, and moves above setup
while it does. Each row names the root cause, the destination, the action
(open, update, note, **Add close note**, **Resolve page**) and the state: **Delivered**, **Queued**,
**Retrying**, **Failed** or **Gave up** (every attempt was refused). The
destination's own refusal is under the state. **Details** shows the attempts,
the delivery key and what was sent, with **Copy**.

The list keeps delivered rows, so it is a history, not just what is in flight.
It reads the newest 2,000 deliveries; when there are more, the counts say so.

### Step 3 — Retry where it works

**Retry** appears only where the server can act on it:

- a failed ServiceNow **Open ticket** asks again to open the ticket;
- a failed ServiceNow update asks ServiceNow to sync the open ticket.

Other destinations offer no retry: fix the cause (usually the connection) and
the next sweep sends them again. A close action (**Add close note**,
**Resolve page**) is sent once and never retried: finish that ticket by hand.

### Step 4 — Check Tickets filed and History

**Tickets filed** lists every root cause with its ticket number, a link to the
ticket and its state. **History** records every ticket action; filter it by a
root-cause id (the whole id from the root cause's page address).

## Result

A failed row carries the destination's refusal, so you know whether to fix a
field mapping, a credential or a permission at the ticketing system. A root
cause with no deliveries and a destination that says **Opens tickets** means no
rule matched it: use **Test a rule** to see why.

When a root cause has stayed closed through its quiet window, ServiceNow and
Jira tickets get one **no longer observed** note, Slack and Teams one **No
longer observed** follow-up, and a PagerDuty page is left open: a quiet root
cause is not a recovered one, so Correlix does not resolve the page. It
resolves the page only once recovery was validated: the report says
**Recovered** and the monitoring window ended with no recurrence. Correlix never closes a ServiceNow or Jira
ticket: a person does, with a resolution code. **Tickets filed** shows such a
ticket as **No longer observed**. See
[when a root cause closes](/incident-response/rca-ticketing#when-a-root-cause-closes).

## Vendor case routing

**Vendor cases** on the **RCA Tickets** page holds the paths a TAC escalation can open
a vendor case through: the case connectors (Cisco, Juniper, Jira and the
manual vendor portals) and this tenant's case routing — contacts, contracts
and per-device overrides. **Set up** (or **Settings**) opens a connector's
settings in a pop-up; a manual vendor portal holds your portal address,
support desk and case-number shape. Each vendor's contract folds into one row
that says what is on file. An escalation that is missing a detail names it and
links straight back here.

:::tip Behind a proxy or TLS inspection?
If deliveries fail with *unreachable* or *certificate signed by unknown authority*, Correlix probably cannot reach your ticketing system through your network. Set your
HTTPS proxy, or trust your TLS-inspection gateway's CA, in **Platform →
Configuration → Outbound network** — see
[Outbound network, proxies & TLS inspection](/administration/outbound-network).
:::

## Related

- [Open tickets automatically from RCA](/incident-response/rca-ticketing)
- [Connect ServiceNow or Jira](/incident-response/integrations)
- [Configure a notification channel](/incident-response/notifications)
- [Read the audit log](/administration/audit-log)
