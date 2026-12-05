---
title: Read the Security Overview
sidebar_label: Security Overview
description: Read the Security Overview from the top down, the open critical items, advisories, configuration, the ranked fixes, recent security notifications and what Correlix could not check.
page_type: task
sidebar_position: 2
---

# Read the Security Overview

**Security → Security Overview** is the front page of the Security section. It
answers, in order: what needs attention now, what the advisories and the
configuration of your devices say, what to fix first, what was recently sent to
your team, and what Correlix could not check.

The page shows counts. It never says a device or the estate is compliant or
secure, and it never shows a percentage score. Security findings stay in the
Security section: they are not fed into root-cause analysis.

## Before you begin

- `infrastructure:read`. The page is per tenant: every count and row is your own
  tenant's. The platform owner's **All tenants** view shows every tenant, as the
  other security pages do.
- The numbers come from the features behind them: vendor advisory matching,
  configuration backup and Sync, the security lane (hardening) and security
  notifications. A section whose feature is off says so.

## Steps

1. Go to **Security → Security Overview**.
2. Read **Needs attention now**. Each tile is an open critical item with its
   count. Select a tile to open the page it comes from: **Critical advisories**
   opens **Advisories & Exposures**, **Critical controls failing** opens
   **Compliance → Exposures**, **Devices drifted from golden** opens
   **Config Drift**, and **Critical alerts not acknowledged** scrolls to
   **Recent security notifications**.
3. Read **Advisories** and **Configuration** side by side.
4. Work down **Top fixes**: the first row is the one to fix first.
5. Check **Recent security notifications** for alerts nobody has acknowledged.
6. Read **What was not checked** before you read any count as complete.

## What you see

| Section | What it shows |
|---|---|
| **Needs attention now** | Open critical items: **Critical advisories** (a critical advisory matching a device's software version, exposed or not checked yet) with the devices affected, **Critical alerts not acknowledged**, **Critical controls failing** with the devices affected, and **Devices drifted from golden**. Items Correlix does not produce yet are listed underneath as **Coming with** the feature that will produce them: critical configuration regressions (change re-audit), certificates expiring (certificate monitoring) and telemetry stopped (telemetry-stopped detection). |
| **Advisories** | **Critical**, **Known exploited**, **Affected devices** and **Exposed devices**; **Matches** split into exposed, feature not configured and not checked; the top five advisories with CVSS, a **KEV** chip and the devices affected; and when the vendor feeds last synced, naming any that cannot be reached. |
| **Configuration** | **Golden configuration**: devices drifted from golden and since when, in sync, not checked (with the reason), and no golden yet, plus the time of the last Sync check. **Hardening controls**: failing controls, devices affected, critical controls, and how many devices the last assessment reached. |
| **Top fixes** | Up to ten fixes in one ranked list: what, how many devices, the fix in one line, and a link. Critical items confirmed on the device come first, then known-exploited advisories, then critical advisories whose exposure is not checked yet, then high, then drift from golden. The fix line is the vendor's fixed release or workaround, or the hardening rule's configuration for the device's platform. |
| **Recent security notifications** | The ten newest: when, what, severity, how it was delivered (**Sent**, **Waiting for the daily digest**, **Sent in the daily digest**, **Shown in Correlix only**, **Held for a maintenance window**) and who acknowledged it. |
| **What was not checked** | Each gap as a count with its reason: no backup login, no configuration backup, OS version unknown (advisories not assessed), **Not checked: no rules for this platform**, advisory sources unreachable. The **Security lane** panel below it says whether the hardening scanner is running. |
| **Exposure by seam** | Findings per seam. An unassessed seam shows `—`. **Seam groups** lists which seams carry the same traffic as a redundant pair. |
| **Findings over time** | **Fail**, **Warning**, **Pass** and **Total** per day. |

A dash (`—`) in place of a number means the source behind it could not be read,
and the reason is shown next to it: **Not enabled**, **No access**,
**Not in your licence** or **Could not be read**. It never means zero.

## Common questions

**Who acknowledged an alert shows "a user". Why?** Only administrators and the
auditor role see who acknowledged a security notification. Every other role
sees **a user**.

**Top fixes says "Not included, could not be read". What does that mean?** One
of its sources (advisories, hardening controls or configuration drift) could
not be read, so the list may be missing items. The section of that source says
why.

**Why is a critical advisory counted when its exposure is not checked?** A
critical advisory that matches the software version a device runs is treated
as critical until a check proves the vulnerable feature is off. See
[Vendor advisories and exposures](/security/vulnerabilities).

**Where did Assessment coverage, Findings by lane and Standards coverage go?**
Their content moved: how many devices were assessed is in **Configuration**,
the failing controls are in **Configuration** and **Top fixes**, and standards
are scored on **Security → Compliance**.

**Can I confirm a proposed seam group here?** Yes, with
`infrastructure:write`. Without it, the control is not shown.

## Related

- [Vendor advisories and exposures](/security/vulnerabilities)
- [Configuration drift](/security/config-drift)
- [Security notifications](/security/notifications)
- [Review exposures](/security/exposures)
- [Run a security scan](/security/run-a-scan)
