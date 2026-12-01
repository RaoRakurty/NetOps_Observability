---
title: Facts, names or runbooks?
sidebar_label: Facts, names, runbooks
description: Which part of Administration → Iris → Knowledge to use for what you want Iris to know — a fact, a name or a runbook — with examples, how to add a name, and the tools on Learning & review.
page_type: task
sidebar_position: 9
---

# Facts, names or runbooks?

**Administration → Iris → Knowledge** holds what Iris knows about your workspace,
in three rows. Pick the one that matches what you want to tell Iris:

| You want Iris to… | Use | Example |
|---|---|---|
| Read one thing by your team's word for it | **Names** — what your team calls things | "HQ firewall" means device `fw-hq-01`; "the ring" means circuit `CCT-88213`. |
| Know a rule, a pattern or context about your network | **Facts** | "core-02 is the DR site", "-fw- in a name is a firewall", "Sunday 02:00–04:00 UTC is our change window". |
| Follow your team's way of troubleshooting something | **Runbooks** — *Iris runs it* | "For a carrier brownout, read the carrier portal, then compare the handoff counters." |
| Show a procedure step by step, without running it | **Runbooks** — *A person follows it* | Your core-router upgrade procedure. |

The quick test: if the word stands for **one** device, site, circuit, provider,
application or probe target, it is a **Name**. If it is a rule that covers many
things, or a sentence of background, it is a **Fact**. "The ring" is a Name when
it is one circuit; "anything with -ring- in its name is on the metro ring" is a
Fact (type **Naming convention**).

Names, facts and runbooks follow one rule: each reaches Iris only after a
second administrator approves it — see [Tell Iris about your network](/administration/network-context)
and [Teach Iris your own runbooks](/administration/iris-runbooks).

## Add a name

Names show for a workspace administrator whose workspace has Iris turned on;
otherwise the row says why.

1. On the **Names** row, select **Add name**.
2. **Name** — what people type, for example `HQ firewall`. When you leave the
   field, **Today's reading** shows how Iris reads that name now and how sure it
   is. If Iris does not recognize it, **Ask the AI model what it means** asks the
   model for a suggestion; it is labelled as the model's, and **Use this** only
   fills in the form.
3. **Kind** — device, site, interface, circuit, BGP peer, provider, application
   or probe target.
4. **Means** — the thing's name as Correlix shows it (`fw-hq-01`) or its id
   (`device:fw-hq-01`).
5. Select **Add**. An id is saved as typed (the server checks you can see it).
   A name that matches more than one thing, or only partly, is offered as a
   choice under **Which one?** — Iris never guesses.
6. The name now waits under **Waiting for approval**. You see **Waiting for a
   second administrator** beside it and can **Withdraw** it. Iris does not use
   it yet.

### Approve or decline a name

A different administrator (`administration:admin`) opens **Names**, finds the
name under **Waiting for approval**, and selects **Approve** or **Decline**.
Approving checks again that the name is valid and that the approver can see
what it points at; from then on Iris uses it. Nobody can approve a name they
added, and an API key cannot approve.

In a workspace with one administrator, the platform owner can be the second
person: they open the workspace from the tenant switcher and approve there,
recorded under their own name.

Names added before this rule stay in use. The table lists each name, what it
means and its kind; **Remove** deletes one. A workspace holds up to 2,000 names
and up to 200 waiting for approval.

| Route | Permission | What it does |
|---|---|---|
| `PUT /api/ai/aliases` | `infrastructure:write` | Add a name. It waits for approval (`202`); a name that already means exactly this answers `200`. |
| `POST /api/ai/aliases/approve` | `administration:admin` | Approve a waiting name. Refused for the person who added it. |
| `POST /api/ai/aliases/decline` | `administration:admin`, or the person who added it | Decline or withdraw a waiting name. |

## On the Learning & review tab

1. **Iris learning** — suggestions drawn from how your team fixed incidents and
   corrected Iris: facts, names and runbook drafts. See
   [Decide what Iris learns from your team](/administration/iris-learning).
2. **Try a question** — type a question and preview how Iris reads it — the
   devices, metrics and time range it understood — before anyone asks it for
   real. Follow-ups ("that device") stay in one conversation.
3. **Recent questions** — your workspace's recent questions, with **That's not
   what I meant** to record a correction.
4. **How Iris decided** — for each question, which answer path it took and why.
5. **What Iris could not answer** — questions Iris could not answer, grouped by
   reason, so you can add a name or a runbook.

[Iris in Slack and Teams](/administration/iris-chat) is the last row of the
**AI models** tab. [Investigations that start on their own](/iris-ai/investigations)
and [actions Iris proposes](/administration/iris-actions) are on the
**Investigations** tab.

## Related

- [Set up Iris](/iris-ai/setup)
- [Tell Iris about your network](/administration/network-context)
- [Teach Iris your own runbooks](/administration/iris-runbooks)
