---
title: Investigate an incident with Iris
sidebar_label: Ask Iris
description: The kinds of question Iris answers, where to ask them, the slash commands, and how to read an answer, its citations and what is missing.
page_type: task
sidebar_position: 3
---

# Investigate an incident with Iris

Iris answers about the incident in front of you, from your own tenant's
evidence. Use the kinds of question below, the three places you can ask, the
slash commands, and the anatomy of an answer to know what a claim rests on.

## Before you begin

- Iris enabled for your workspace. See [Set up Iris](/iris-ai/setup).
- Your own permissions still apply. Iris reads only the modules your role can
  read, and never another tenant's rows.
- Expect to be told what is missing. An answer that cannot confirm a cause says
  so and lists the evidence it still needs.
- A confirmed fault is not a confirmed cause. When two independent sources
  confirmed the fault but nothing has established why it happened, Iris says
  the fault is confirmed and names any cause only as unconfirmed. If an answer
  stated a cause anyway, Iris removes that sentence and tells you it did.
- How sure Correlix is reads the same everywhere. Iris repeats the case's own
  status line, the one the RCA page shows, for example "Confirmed fault — cause
  not determined. Possibly because of a WAN circuit flap (unconfirmed)." Iris
  never shows a percentage, and every other explanation it lists is a
  candidate cause, unconfirmed.
- Incident lists and counts use the dashboards' words: **Confirmed fault** (two
  independent sources saw it), **Suspected**, or **Not confirmed**.

## What you can ask

An empty Iris panel offers two questions to start with:

- **What's going on right now?** — the current picture: active incidents, what
  to work first, impact and next actions. Answered from your own data, with or
  without an AI model.
- **Which BGP sessions are down right now?** — every BGP session that is not
  Established. When your licence does not include natural-language data
  questions, this second starter is **Explain the top incident** instead.

Under them, **See what you can ask** opens the list of question types below,
with examples. Select a complete example to ask it. An example with a
*device* slot goes into the question box with the slot selected: type the
device's name and press Enter. The **?** (Help) button in the panel header
opens the same list.

The examples are a guide, not exact commands: ask in your own words. If Iris
cannot answer a question, it says so and suggests what it can answer.

| Question type | Examples |
|---|---|
| **Problems & cases** | What's going on right now? · Explain the top incident · What happened overnight? · Which incidents are still undetermined? · What's abnormal right now for this time of week? |
| **Devices & interfaces** | Is *device* healthy? · Which devices are offline? · Top 5 devices by CPU in the last hour. · Which 5 interfaces are busiest? · Show interface errors on *device* today. |
| **Routing (BGP, OSPF)** | Which BGP sessions are down right now? · Show BGP flaps in the last 24 hours. · Why is BGP down on *device*? · Why is OSPF down on *device*? |
| **Traffic & flows** | Show me the top talkers · Top talkers on *device* in the last hour. |
| **Changes & config** | What changed in the last hour? · Show config changes on *device* today. · Review this change plan: *paste the plan* |
| **Correlix setup & integrations** | How do I set up SNMP discovery? · Where do I configure ServiceNow? · Are my integrations healthy? |

Questions about device metrics, interfaces, BGP state, flows on a named device
and changes are answered by Iris's natural-language data questions, which your
licence must include. Without it, those examples are not listed, and the
others still work. The flows answers need NetFlow, sFlow or IPFIX from your
devices; the change answers need configuration sync. See
[Set up Iris](/iris-ai/setup).

A **why** question about a device ("Why is BGP down on edge-1?") runs a
troubleshooting method rather than listing data: see
[Iris skills and chaining](/iris-ai/skills). A change-plan review is read-only:
see [Change assistance](/iris-ai/change-assistance).

## Steps

### Step 1 - Ask from where you already are

| Where | How | What it asks |
|---|---|---|
| The RCA case | The **Iris AI** card, **Explain this problem** | A grounded explanation of that correlation: cause, supporting evidence, what is missing, recommended owner, next actions. |
| The investigation workspace | The **Iris co-pilot** lane, **Ask Iris** | The same read of the open case, or of the symptom you selected, with the missing evidence named. |
| Anywhere | The **Iris AI** button at the foot of the sidebar, or **Open Copilot** from the command palette | A free conversation carrying the same grounding. |

The drawer opens docked beside the page by default. The control in its header
switches it to a floating overlay and back, and the choice is remembered.

Iris already knows the incident or device on your screen: a question asked from
an RCA case or a device page is bound to that case or device, re-checked against
what you are allowed to see.

### Step 2 - Use a slash command for a fixed question

Type `/` as the first character in the composer to open the quick-questions
menu. A command runs the same grounded engine as the equivalent sentence, with
or without a provider key. Trailing text is appended to the question, for
example `/playbook bgp flap`.

| Command | Aliases | Needs an incident | What it returns |
|---|---|---|---|
| `/status` | `/now`, `/current` | no | Current NOC status: active incidents, priority focus, impact, next actions. |
| `/top` | `/top-incident`, `/top-incidents` | no | Resolves the highest-priority incident from the queue and explains it. |
| `/focus` | `/prioritize` | no | Which incident to work first, and why. |
| `/breakdown` | `/suspected` | no | Suspected incidents separated from undetermined watch items. |
| `/explain` | `/rca`, `/problem`, `/explain-problem` | yes | Full RCA: timeline, evidence, missing evidence, owner, next actions. |
| `/missing` | `/missing-evidence`, `/gaps` | yes | What evidence the engine still needs to confirm this problem. |
| `/owner` | `/who` | yes | The recommended owning domain. |
| `/handoff` | `/shift`, `/pass-down` | no | A drafted shift pass-down. |
| `/history` | `/overnight`, `/recap` | no | What happened in a past window. |
| `/itsm` | `/itsm-update`, `/ticket` | yes | A drafted ITSM update. Draft only, never sent. |
| `/flows` | `/talkers`, `/traffic` | no | Top talkers and busiest services in the recent window. |
| `/telemetry` | `/anomalies`, `/metrics` | no | Recent metric anomalies and device health. |
| `/apps` | `/app-id`, `/applications` | no | Identified applications and low-confidence matches. |
| `/integrations` | `/connectors` | no | Connector configuration health. |
| `/cloud` | `/saas` | no | Cloud and SaaS application health, when that module is enabled. |
| `/topology` | `/topo`, `/path` | no | Opens the topology or path view for an incident. |
| `/playbook` | `/runbook`, `/kb` | no | Curated network-engineering guidance for a symptom or protocol. |
| `/help` | `/commands`, `/?` | no | Lists the available commands. |

A command that needs an incident and is run without one resolves the current
top-priority incident and answers about that. With nothing active, it says so.

### Step 3 - Read the answer

An answer card carries, in order and only where the backend supplied it:

1. **The skill chip.** The method that answered, with its version and layer, for
   example `bgp-session-down v1 · bgp`. Absent means no chip is drawn, never a
   placeholder.
2. **The chain breadcrumb.** When more than one method ran, each hop in authored
   order with how it was chosen: `entry` for the deterministic entry selection,
   `rule` when an authored condition fired, `proposed` when the model picked
   from that skill's own declared hand-offs. See
   [Iris skills and chaining](/iris-ai/skills).
3. **The narrative**, as escaped text.
4. **Recommended owner** and **Recommended next actions**, when the evidence
   supports them.
5. **Missing evidence**, lifted from the collection notes rather than left to
   the narrative. Every budget stop is disclosed here too, so a truncated
   investigation never reads like a complete one.
6. **Citations**, one chip per evidence item, with the read-only tool that
   produced it and how many ids it returned. Select a chip to open the source.
   A citation that is not a same-origin relative path renders as inert text.
7. **Disclaimers**, including the note that the answer came from the grounded
   engine when no provider is configured.

While a longer answer is being prepared, a live progress list shows each step as
it runs (resolving the subject, reading evidence, checking the engine's verdict)
so you are never left with a spinner and no explanation.

### Step 4 - Go deeper, or correct the question

- **Investigate this fully.** Under a troubleshooting answer, this runs the
  read-only Investigator on the same subject: it starts from the correlation
  engine's verdict, runs your workspace's approved runbooks for that incident or
  device, then bounded method passes, and shows each step it took. It needs the
  AI investigations entitlement. See [Investigations](/iris-ai/investigations).
- **That's not what I meant.** If Iris answered about the wrong device, time or
  metric, say what was wrong from a short list, add a note, and optionally
  re-phrase the question. Corrections are kept for review; they do not change
  how Iris answers the next question on their own.
- **Proposed actions.** A concluded investigation may propose one of two
  actions: adding a note to the case's already-linked ITSM ticket, or saving
  its finding to investigation memory. A proposal does nothing until a
  **different person** approves it on the Iris actions page. See
  [Approve Iris actions](/administration/iris-actions).

### Step 5 - Rate the answer

Select the thumb under the card at **Was this helpful?**. The rating records the
thumb and the question category, never your text or the retrieved data. A rating
on a concluded investigation is also what writes it to investigation memory. See
[Investigation memory](/iris-ai/memory).

## What you see

A grounded answer names its method, cites its evidence, and states its gaps.
Iris never changes a device's configuration, and draft commands such as `/itsm`
produce text only. Two things go beyond reading, and both are off until an
administrator turns them on: active probes (tests sent from Correlix's own
collector, as authored method steps) and approved actions (written only after a
second person approves).

## Related

- [Iris skills and chaining](/iris-ai/skills)
- [Investigation memory](/iris-ai/memory)
- [Read an RCA case](/investigate/read-an-rca-case)
- [Investigate a symptom](/investigate/investigate-a-symptom)
