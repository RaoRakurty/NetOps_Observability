---
title: Choose how command output reads
sidebar_label: Output views
description: Shape how a show command's output reads for your team, on screen and for Iris. Pick out fields, hide extra text, name the columns. What was collected never changes.
page_type: task
sidebar_position: 14
---

# Choose how command output reads

**Administration → Iris → Knowledge**, row **Output views**, sets how the output of a show command reads for your workspace. A view can do three things:

- **Pick out fields.** One pattern, tried on every line of the output. Each value you name in the pattern becomes a column, so `show interfaces` can read as a short table of ports and their state.
- **Hide text.** Patterns for strings your team treats as sensitive, such as serial numbers or internal addresses. Each match shows as `[HIDDEN]`. This runs on top of Correlix's own redaction, never instead of it.
- **Name the columns.** Call each picked-out field what your team calls it.

A view is applied when output is read: on the collection log of a TAC escalation, and in the device output Iris is given when it reads a device's state. It never changes what was collected. The TAC bundle always carries the output exactly as collected.

## Before you begin

- **Permission:** `infrastructure:read` to see views and try one, `infrastructure:write` to create, edit or delete one. These are the permissions the TAC command sets use.
- **Workspace:** views belong to one workspace. From the Global view, choose a workspace first.

## Steps

### 1. Open Add view

On the **Output views** row, select **Add view**. A guided dialog opens with four steps.

### 2. Command

Give the view a **name**. Choose a **platform**, or leave **Every platform**. Type the **command**, for example `show interfaces`. A view for `show interfaces` also applies to `show interfaces Ethernet1`, but not to `show interfaces-status`. Leave the command empty for a view that hides text in every command.

The command must be a read-only `show`, `display`, `get` or `info` command. The command on a view is only matched against commands that already ran. A view never runs a command and never adds one to a capture.

### 3. Fields (optional)

Write one **field pattern**. Name each value you want as a column with `(?P<name>…)`. For example:

```
^(?P<port>\S+) is (?P<state>[a-z ]+), line protocol is (?P<proto>\w+)
```

For each named field the dialog offers a box to **call** it something else, such as `Port` or `Oper state`. A line that matches the pattern becomes a table row. Patterns match within one line.

### 4. Hide (optional)

Select **Add a hide pattern** and write the pattern, for example `SN[0-9A-Z]{8}`. **What it hides** is a note for administrators. It never appears in the output. A view must pick out fields, hide text, or both, before you can continue.

### 5. Try it and save

Paste some real output and select **Try it**. The dialog shows the table and the text exactly as the saved view will show them. Trying a view saves nothing. Select **Create view**.

The **Output views** row lists each view with its platform, its command and what it does. **Edit** opens the same dialog for that view. **Remove** deletes it, and output then shows exactly as collected.

## Result

On a TAC escalation, open **What Correlix is doing**, then a command in the collection log. When one of your views applies, the output opens on **Your view**: the table, then the text with your extra hiding. **Raw** shows the output exactly as collected. Anyone who can download the TAC bundle can read the raw output, so a hide pattern controls what the view and Iris show. It does not restrict access to the output.

## What Correlix checks

Every view passes four checks before it is saved. A refusal names the check and the field:

| Check | Shown as | Refuses |
|---|---|---|
| Shape | Format | A missing name, a field over its size limit, a pattern with characters other than printable ASCII, or a view that does nothing. |
| Pattern | Pattern | A pattern that is not valid. Patterns use the RE2 syntax: no backreferences and no look-ahead. |
| Complexity | Too complex | A pattern that can match an empty string, a repeat count over 64, a pattern too large to run quickly, or a field name the pattern does not declare. |
| Scope | Not allowed | A command that is not a read-only show command, a field pattern with no command, or an unknown platform. |

## Limits

| Limit | Value |
|---|---|
| Views per workspace | 100, one per platform and command |
| Hide patterns per view | 16 |
| Fields per view | 12 |
| Pattern length | 256 characters |
| Output read per command | the first 512 KB |
| Rows shown | 500 |
| Text you can paste to try a view | 64 KB |

When a view cannot be applied in full, for example because the output is too large to finish in time, Correlix **withholds** the view rather than show part of it. The collection log says so and shows the output as collected. Iris is given none of that command's output, and the evidence it reads says the output was withheld.

## Related

- [Runbooks and MOPs](iris-runbooks.md): your team's own troubleshooting methods for Iris.
- [Network context](network-context.md): facts about your network that Iris reads.
