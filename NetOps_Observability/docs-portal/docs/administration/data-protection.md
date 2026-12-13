---
title: Read the Data Protection page
sidebar_label: Data Protection
description: Read whether this Correlix appliance is protected, what each state means, what to do next, and where the restore points and activity are.
page_type: task
sidebar_position: 25
---

# Read the Data Protection page

**Platform → Security → Data Protection** is a status page. It says at the
top whether the appliance is protected, shows three things it protects in one
table, and puts the next step for each one on the same line.

The procedures for configuring backups, testing a restore and restoring are in
[Back up and restore](/deploy/back-up-and-restore) and
[Manage snapshots](/deploy/manage-snapshots). This page tells you how to read
the screen.

## Before you begin

- A platform administrator account. Data Protection is platform-global
  configuration, not per-tenant data, and the page is only on the platform
  menu. A tenant or organization administrator receives `403` from its API.

## Steps

1. Go to **Platform → Security → Data Protection**.
2. Read the headline. It is one of:
   - **Protected** (green): recent copies exist, the appliance backup is kept
     off this host and verified there, and test restores pass.
   - **At risk** (amber): something is not yet true — a copy is old, a test
     restore could not run, the appliance backup is kept only on this host,
     or the daily backup is on but nothing on the host is running it.
   - **Not protected** (red): a copy or a test restore failed, the search
     copies cannot be read, or the appliance has never been backed up.
   - **Off by choice** (grey): the daily appliance backup was turned off
     deliberately; the sentence says who, when and why.

   Below it: *If this host were lost now, you would lose: …* — the age of the
   oldest last good copy, or the stores that have never been copied. The
   button is the one next step.
3. If the appliance has never been backed up, follow the three numbered
   steps: **Set the off-host destination**, **Turn on the daily backup**,
   **Run a test restore**.
4. Read **What is protected**. Three rows:
   - **Appliance backup** — one backup that carries the application
     settings, flows, metrics and secrets, shown as chips under the name. A
     chip reads **Partial** when part of that store was copied as structure
     only, **Failed** or **Skipped** when it was left out of the last backup.
   - **Log & event search copies** — the daily copies of the search tier.
   - **Device configurations** — the configuration versions captured from
     your devices; **5 of 7 devices failing** means some devices' newest
     capture failed (usually a device login).

   Each row has **Last good copy**, **Age against target** (the copy's age
   against the schedule it is held to, usually 24 h), **Last test restore**,
   **Where kept** (**This host only**, **Off-host · not verified**,
   **Off-host · verified**) and **Next step**.
5. Change a setting from **Settings**: the daily appliance backup, the
   off-host destination, and the search copy schedule and retention, each
   with **Edit**. To keep fewer or more search copies, select **Edit** on
   **Search copies** and change **Keep newest**; copies above that number are
   deleted at 03:00 UTC. What you save stays in place through restarts and
   upgrades.
6. Open **Restore…** to restore from a search copy, test one, or delete one.
7. Open **Activity** for what ran and who started it. Repeated attempts of
   the same thing with the same outcome are one entry ("3 attempts").

## What you see

Every state has one fixed word and colour, the same in every column:

| Word | Colour | Meaning |
|---|---|---|
| **Never run** | grey | It has not happened yet. |
| **Passed … ago** / **… ago** | green | Done, and recent enough. |
| **Failed** | red | It ran and failed. Red means only this. |
| **Couldn't run** | amber | A test restore never got as far as comparing; it is retried and is not a failure. |
| **Not comparable** | amber | The restore worked, but nothing in that copy could be compared fairly with live data. |
| **Stale** | amber | The last good copy is older than its target. |
| **Off by choice** | grey | Turned off deliberately, with a recorded reason. |

A value that was not measured reads **not measured — …** with the reason. It
is never shown as `0` or as a green tick.

Two actions carry their consequence on screen in full, and each needs you to
type the restore point name to confirm:

- An in-place restore closes and overwrites the live indices.
- Deleting a restore point cannot be undone.

Bytes on disk moved to **Platform → Tools → Stack Health**.

## Related

- [Back up and restore](/deploy/back-up-and-restore)
- [Manage snapshots](/deploy/manage-snapshots)
- [Check the health of the Correlix stack](/administration/stack-health)
