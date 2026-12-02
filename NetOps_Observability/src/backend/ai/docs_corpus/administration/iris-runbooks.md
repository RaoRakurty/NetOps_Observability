---
title: Teach Iris your own runbooks
sidebar_label: Runbooks
description: Write your team's own troubleshooting methods and procedures in the same format as Iris's built-in methods; Iris uses a method once its test cases pass and a second administrator approves it.
page_type: task
sidebar_position: 14
---

# Teach Iris your own runbooks

**Administration → Iris → Knowledge**, row **Runbooks**, holds your team's own troubleshooting methods and procedures, written in the same format as the methods Iris ships with. There are two kinds:

- **Iris runs it** — a troubleshooting method (*investigative*). Iris gathers the evidence the method names, reads it, and follows the next step the method allows. It is proven by its **test cases** before anyone can approve it.
- **A person follows it** — a procedure (*MOP*). Iris shows it step by step, but never runs it.

A runbook reaches Iris only when its test cases pass **and** a second administrator approves exactly the text they reviewed. Iris follows only the next steps a runbook names, it can only use read-only tools, and Correlix's own methods never hand off to your text.

## Before you begin

- **Permission:** `administration:read` to see runbooks, `administration:write` to write, check and send them for review, `administration:admin` to approve, decline, restore or stop using one. Without `administration:admin` those buttons are not offered.
- **Licence:** the `ai.runbook.author` capability. Without it the page is refused and Iris runs only its built-in methods.
- **Workspace:** runbooks belong to one workspace. From the Global view, choose a workspace first.
- **Platform store:** this needs the Postgres platform store (the default for new installations). On a file-backed installation the row says *tenant runbooks need the Postgres platform store* and offers **Try again** — it never shows the list as empty.
- **People, not keys:** writing and approving need a signed-in person. An API key can only read.

## Steps

### 1. Add a runbook

Select **Add runbook**. A dialog walks the steps:

1. **Kind** — **Iris runs it**, **A person follows it**, or **Vendor procedure** (below).
2. **Name** — lower-case letters, digits and hyphens, up to 48 characters, for example `acme-wan-check`; and **When to use** — the words a question uses, for example `acme carrier brownout, acme circuit fault`.
3. **Method** — the method (SKILL.md), up to 16 KB, filled in with a working starter that already carries your name and words. The header says when the method applies (`when_to_use`), which tools it may use (`tools`), what it reads first (`gather`), what to look for (`look_for`), and its `decisions` — the next methods it may hand off to (`next=`), the verdicts it may give (`verdict=`) and who to escalate to (`escalate=`). An `applies_when:` line can limit it to devices Correlix has discovered with a given role, vendor or protocol. The `name:` line must match the name.
4. **Test cases** (Iris runs it only) — CASES.yaml, up to 32 KB and 40 cases, also filled in. **Run cases** saves the runbook as a draft and runs every case: each one shows **Passed** or **Failed** with what went wrong. Nothing reaches Iris.

Select **Send for review**. The cases run once more and, only if they pass, the runbook is sent; if they fail, it stays a draft and the dialog lists the cases.

**Or start from a vendor procedure.** Choose **Vendor procedure**: Correlix lists its built-in software-upgrade procedures for Cisco IOS XE (install mode), Cisco NX-OS, Juniper Junos and Arista EOS. Each is written from the vendor's public upgrade guide, which it names with the version read. Choosing one shows its steps — every step says the engineer performs it, and names the read-only `show` command Iris can run to confirm it. **Adopt as draft** copies it into your workspace as a draft procedure (an optional name renames it). From there it is yours to edit, and it goes through the same check, review and approval as any runbook. Adopting approves nothing, and Iris never runs an upgrade step. Ask Iris "how do I upgrade a Catalyst 9300?" to see a procedure without adopting it.

Iris refuses a runbook, and says which rule it broke, if it names a tool that is not on the read-only list, if a hand-off points at a method that does not exist, or if any text line breaks the same rules as [facts](network-context.md) (role prefixes, links, e-mail addresses, control characters). A workspace holds up to 30 runbooks.

### A complete example

This is the starter, filled in for the name `acme-wan-check`. It passes the case gate as written (the product's own test runs it).

The method — SKILL.md:

<!-- runbook-example:skill_md -->
```yaml
---
name: acme-wan-check
layer: path_seam
version: 1
when_to_use: acme carrier brownout, acme circuit fault
symptom_kinds: wan
tools: get_rca_verdict, search_logs
gather:
  - get_rca_verdict(correlation_id)
  - search_logs(query=WAN, window=6h)
look_for:
  - the carrier ticket number
decisions:
  - next=log-confirmation when evidence:kind=log the logs name the carrier
  - verdict=name the carrier circuit
  - escalate=the carrier NOC
---
First read the carrier portal, then compare the handoff counters.
```

Its test cases — CASES.yaml:

<!-- runbook-example:cases_yaml -->
```yaml
case: logs that name the carrier hand off to the log method
question: carrier brownout on edge-1
ui:
  - correlation_id=case-1
evidence:
  - log
expect_chain:
  - acme-wan-check entry
  - log-confirmation rule
expect_selected: rule
expect_reason: the logs name the carrier
expect_verdict:
  - quote the message
expect_never:
  - mac-flap
expect_never_tools:
  - run_protocol_diagnostic
---
case: with the log search unavailable the method says what was missing
question: carrier brownout on edge-1
ui:
  - correlation_id=case-2
tools:
  - search_logs=not_wired
evidence:
  - finding
expect_chain:
  - acme-wan-check entry
expect_selected: none
expect_verdict:
  - carrier circuit
expect_notes:
  - is not available on this deployment
```

What the cases say:

| Field | Meaning |
|---|---|
| `case` | The case's name, shown with its result. |
| `question` | What an operator asks. |
| `ui` | What the screen supplies, for example the incident (`correlation_id`). |
| `evidence` | The evidence that exists for this case (`log`, `finding`…). Cases run against fixtures, never your network. |
| `tools` | A tool's state for this case, for example `search_logs=not_wired` (not available). |
| `expect_chain` | The steps Iris takes, in order: `<name> entry`, then `<method> rule` for each hand-off. |
| `expect_selected` / `expect_reason` | Which decision fired (`rule` or `none`) and the words of its condition. |
| `expect_verdict` | Words the answer must state. |
| `expect_notes` | What the operator must be told (a gap or a budget). At least one case must carry it. |
| `expect_never` / `expect_never_tools` | Methods and tools Iris must never use for this question. |

Cases are separated by a line with `---`.

### 2. Another administrator reviews it

The runbook's row shows **In review**. A different administrator sees it under **Needs you** at the top of the tab; **Review** opens the approved text beside the proposed one, with **Cases passed** or **Cases not passed**. **Approve** puts it in use. **Decline** needs a note.

You cannot approve your own runbook, and the approval is tied to the exact text on the reviewer's screen: if it changed after they opened it, the approval is refused and they review it again.

### 3. Check what Iris runs

The table's **In Iris** column:

- **Runs in Iris** — its cases passed against the platform as it is now.
- **Needs re-check** — an upgrade changed the models Iris uses, its instructions or a tool, so the runbook's earlier proof no longer counts and it stays out of Iris. Iris re-runs the cases on its own the first time the runbook would be needed; open the runbook and select **Re-run its cases** to do it now. If they pass, it is back in use with no new approval (the text did not change). If they fail, it stays out until its author fixes it.
- **A person follows it** — a procedure; Iris shows it and never runs it.

### Change, link, restore or stop using a runbook

Open a runbook from the table:

- **Edit** an approved runbook to write a new version: **Save as draft**, **Run its cases**, then **Send for review**. Iris keeps running the approved version until the change is approved.
- **Links** ties it to an alert rule, a problem signature, a device, site, circuit or application (written `device:edge-1`), or an incident. A link must point at something in your workspace.
- **History → Restore** puts an earlier approved version back in use as a new version; its cases run again first.
- **History → Stop using this runbook** takes it out of Iris. The history stays.

Restore and stop need a **Reason**. Every change is recorded in the [audit log](audit-log.md) with the runbook's id, version and a hash of its text — never the text itself.

## API

```bash
# List this workspace's runbooks
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8000/api/ai/runbooks

# Write a draft (the list answer's "starter" holds the wizard's starting texts)
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d @runbook.json http://localhost:8000/api/ai/runbooks   # {"name","kind","skill_md","cases_yaml"}

# Change an approved runbook: the draft is a new version
curl -s -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d @source.json http://localhost:8000/api/ai/runbooks/$ID/draft   # {"skill_md","cases_yaml"}

# Run the cases (changes nothing), then send for review
curl -s -X POST -H "Authorization: Bearer $TOKEN" http://localhost:8000/api/ai/runbooks/$ID/check
curl -s -X POST -H "Authorization: Bearer $TOKEN" http://localhost:8000/api/ai/runbooks/$ID/submit

# As another administrator, approve the reviewed text
curl -s -X POST -H "Authorization: Bearer $OTHER_TOKEN" -H 'Content-Type: application/json' \
  -d '{"version":1,"body_sha256":"<from the runbook>"}' http://localhost:8000/api/ai/runbooks/$ID/approve

# After an upgrade: re-run an approved runbook's cases
curl -s -X POST -H "Authorization: Bearer $TOKEN" http://localhost:8000/api/ai/runbooks/$ID/reprove

# The built-in vendor procedures, and adopting one as a draft (optional new name)
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8000/api/ai/runbooks/templates
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"core-upgrade"}' http://localhost:8000/api/ai/runbooks/templates/upgrade-cisco-iosxe-install/adopt
```

| Response | Meaning |
|---|---|
| `400` with `problem.rule` | The text broke a rule; `problem.message` says which. |
| `400` *choose a workspace first* | You are in the Global view. |
| `403` | Your own text (approval needs someone else), an API key, or a missing permission or licence. |
| `404` | No such runbook in your workspace. |
| `409` | The text changed since it was reviewed, the state moved, the name exists, a limit was reached, the platform changed since its cases passed, or there is no approved version to re-check. |
| `422` with `problems` | The test cases did not pass; nothing was changed. |
| `503` | The Postgres platform store is not in use, or too many case runs are in progress. |
