---
title: Security notifications
description: Which security observations reach your team, how loudly and when — and why usernames never appear in them.
page_type: concept
sidebar_position: 14
---

# Security notifications

Correlix decides in one place which security observations are sent to your
team and how. A producer — a hardening rule, the sync check, the advisory
matcher, a change detector — reports what it saw. The notifier chooses the
severity, the destination and the timing from a fixed policy.

## Before you begin

- Connect at least one destination for your workspace in **Incident policy**:
  Slack, Microsoft Teams or PagerDuty. Security notifications use the
  destinations that are switched on there.
- A role with `infrastructure:read` reads the policy and the notification
  list; `infrastructure:write` acknowledges one.

## How loud, and when

Every observation type has a severity and a delivery:

| Severity | Delivery | Where it goes |
|---|---|---|
| Critical | Immediately | Every destination, including PagerDuty |
| Warning | Immediately, or in the daily digest | Slack and Teams |
| Info | Shown in Correlix | The digest only when it lasts three days, or appears on five or more devices |

Immediately means within about a minute: Correlix waits briefly so that
related observations arrive as one message.

Critical includes, for example:

- telnet or HTTP without TLS enabled;
- a default or read-write SNMP community added;
- a logging host or AAA configuration removed;
- an expired certificate;
- a critical advisory that affects a feature the device runs;
- traffic mirroring configured;
- telemetry stopped while the device is up.

## Fewer, better messages

- **One message per problem.** Repeats while it is still open send nothing.
  When it clears, the same message is closed.
- **One message per change.** Every regression a single configuration change
  introduced is listed in one message.
- **One message per advisory.** It lists every affected device.
- **One message for the fleet.** The same problem on five or more devices
  within ten minutes is one message.
- **Flapping.** A problem that comes and goes more than three times in a day is
  reported once as flapping. After that it is only shown in Correlix.
- **Hourly limit.** Each workspace has an hourly limit of immediate messages.
  Messages over the limit go to the daily digest, which says how many there
  were.
- **Daily digest.** Sent at 08:00 UTC, and only when there is something new.

## Maintenance windows

Changes on a device inside one of your maintenance windows are held. When the
window closes, Correlix sends only what is still failing, marked **left behind
after the maintenance window**. What was fixed inside the window is never sent.

## Usernames

Usernames are never sent. A change made by a device account says it was made
**by a device user**. Open Correlix to see who.

Inside Correlix, usernames in log lines and in the change feed are shown only
to administrators and the Auditor role. Other roles see the same lines with the
account masked.

## API

- `GET /api/security/notifications/policy` — every observation type with its
  severity and delivery, and the policy numbers.
- `GET /api/security/notifications/episodes?state=open` — your workspace's
  notifications.
- `POST /api/security/notifications/episodes/{id}/ack` — acknowledge one.

## Metrics

- `netops_security_notify_messages_total{kind,severity}`
- `netops_security_notify_suppressed_total{reason}`
- `netops_security_notify_observations_total{severity}`
- `netops_security_notify_errors_total{stage}`
- `netops_security_notify_last_sweep_timestamp_seconds`

:::tip Behind a proxy or TLS inspection?
If a channel test fails with *TLS inspection detected* or a proxy error, Correlix probably cannot reach the notification services through your network. Set your
HTTPS proxy, or trust your TLS-inspection gateway's CA, in **Platform →
Configuration → Outbound network** — see
[Outbound network, proxies & TLS inspection](/administration/outbound-network).
:::

