---
title: Read the Security Overview
sidebar_label: Security Overview
description: Read the Security Overview page from the top down, how much of the estate was assessed, the findings by lane, exposure by seam and the verdict trend.
page_type: task
sidebar_position: 2
---

# Read the Security Overview

**Security → Security Overview** is the first page of the Security section. It
answers three questions in order: how much of the estate was actually assessed,
what the assessment found, and where the estate meets untrusted networks. Every
number on it is a current verdict, not history.

Security findings stay in the Security section. They are not fed into
root-cause analysis, and an RCA never shows a failed control as a cause or as
background.

## Before you begin

- `infrastructure:read`. The page is per tenant: every count and row is your own
  tenant's.
- At least one assessment. Until the security lane has run, the page says
  **No assessment has run yet.** To start one, see
  [Run a security scan](/security/run-a-scan).

## Steps

1. Go to **Security → Security Overview**.
2. Read **Assessment coverage** first: the share of the estate that was
   assessed, with the number never assessed beneath it. A device that was never
   assessed is unknown, not clean.
3. Read the line under it for the time and scan id of the last assessment, and
   the **Security lane** panel for whether the scanner is running and whether
   its results were stored.
4. Read **Findings by lane**, then **Exposure by seam**, then **Verdict trend**.

## What you see

| Group | What it shows |
|---|---|
| **Assessment coverage** | The coverage card, the last assessment and the **Security lane** status. |
| **Findings by lane** | Two lanes, **Hardening & posture** and **Seam exposure**, each with its count of current verdicts and the newest findings. **Standards coverage** counts findings tagged to each standard. |
| **Exposure by seam** | Findings per seam. An unassessed seam shows `—`. **Seam groups** lists which seams carry the same traffic as a redundant pair. |
| **Verdict trend** | **Verdicts per day**: **Fail**, **Warning**, **Pass** and **Total**, then the number of current findings across the scored seams. |

A lane that reads **None in the newest findings on this page — open the lane
to see them.** has verdicts, and they are older than the first page of
findings the overview reads. **No verdicts yet.** means the lane has none.

A device whose platform has no hardening rules in this deployment shows
**Not checked: no rules for this platform**. It is not a clean device.

## Common questions

**Coverage is 40%. Are the other 60% of devices safe?** No. They were not
assessed, so nothing is known about them. Close the gap before you read the
verdicts as a picture of the estate.

**Where did the Exposure Stories page go?** It was removed. A failed control
or a known exposure on a device is not evidence that it caused a network
fault, so security findings are no longer correlated with network incidents.
The findings themselves are under **Security → Compliance → Exposures**.

**Can I confirm a proposed seam group here?** Yes, with
`infrastructure:write`. Without it, the control is not shown.

## Related

- [Continuous threat and exposure management](/security/ctem)
- [Review exposures](/security/exposures)
- [Run a security scan](/security/run-a-scan)
