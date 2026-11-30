---
title: Tell Iris about your network
sidebar_label: Facts
description: Write short facts about your own network — the DR site, carrier circuit ids, maintenance windows — that Iris reads before every answer once a second administrator approves them.
page_type: task
sidebar_position: 13
---

# Tell Iris about your network

**Administration → Iris → Knowledge**, row **Facts**, holds short facts about your own network that Iris reads before every answer: which site is the DR site, how your carriers name circuits, when your change windows are, which alert is a known harmless one. A fact reaches Iris only after a **second administrator** approves it.

Facts are background, not evidence. When live data disagrees with a fact, Iris goes with the live data and says so, and it never cites a fact as the cause of a problem.

Not sure whether you need a fact, a name or a runbook? See [Facts, names or runbooks?](/iris-ai/iris-settings).

## Before you begin

- **Permission:** `administration:read` to see facts, `administration:write` to write and send them for review, `administration:admin` to approve, decline, restore or stop using one. Without `administration:admin` those buttons are not offered.
- **Licence:** the `ai.context.author` capability. Without it the page is refused and Iris reads no facts.
- **Workspace:** facts belong to one workspace. From the Global view, choose a workspace first.
- **Platform store:** this needs the Postgres platform store (the default for new installations). On a file-backed installation the row says *network context needs the Postgres platform store* and offers **Try again** — it never shows the list as empty.
- **People, not keys:** writing and approving need a signed-in person. An API key can only read.

## Steps

### 1. Add a fact

Select **Add fact**. A dialog walks three steps.

**Type.** Each tile shows an example:

| Type | Example |
|---|---|
| Network layout note | core-02 is the DR site; dfw-hq has two uplinks. |
| What matters most | The payments VLAN matters most; page on any loss. |
| Maintenance window | Sunday 02:00–04:00 UTC is our change window. |
| Known harmless alert | fan-speed warnings on edge-* are harmless. |
| Carrier or provider | Circuit ids starting CCT- are Comcast. |
| Who to escalate to | Carrier faults go to the network on-call team. (Teams or roles only — no e-mail addresses or phone numbers.) |
| Naming convention | -fw- in a name is a firewall; -rtr- a router. |
| Addressing convention | 10.20.0.0/16 is the Dallas office. |
| Our terminology | "Brownout" means loss above 2% for 5 minutes. |

Choosing **Our terminology** or **Naming convention** reminds you that one thing's other name — "HQ firewall" for `fw-hq-01` — is a **Name**, with a button to add it there instead.

**Place.** **Whole network**, or **One site** and the site's id (for example `dfw-hq`; the field suggests your sites). An id the server would refuse — capital letters, spaces — is flagged before you can go on, and you can only choose a site you can see.

**Name and text.** A **short name** (one line, up to 80 bytes) and **the fact** in plain text, up to **2,000 bytes** (the counter counts bytes, so `é` counts as two). **Send it for review now** is ticked; untick it to **Save draft** instead. Select **Send for review**.

Iris refuses a fact, and says which rule it broke, if the text:

- starts a line with a role such as `system:` or `assistant:`, or contains a chat-template token;
- repeats one of Iris's own section headers, or contains a bracketed reference such as `[problem:...]`;
- contains a link, an e-mail address, or the name of an Iris tool;
- in **Who to escalate to**, contains a phone number;
- contains a tab, a control character, or an invisible character.

The dialog shows the first four as you type, in the same words. A workspace holds up to 50 facts.

#### Worked examples

| You want Iris to know | Type | Place | Short name | The fact |
|---|---|---|---|---|
| core-02 is the disaster-recovery site | Network layout note | Whole network | DR site | core-02 is the DR site; its alerts are lower urgency outside business hours. |
| Comcast circuits are named CCT- | Carrier or provider | Whole network | Comcast circuits | Circuit ids starting CCT- are Comcast; open carrier tickets with Comcast enterprise support. |
| Sunday nights are change windows | Maintenance window | Whole network | Sunday window | Every Sunday 02:00–04:00 UTC is our change window; expect planned flaps. |
| Fan alarms on edge boxes are noise | Known harmless alert | Whole network | Edge fan alarms | Fan-speed warnings on edge-* devices are harmless; the chassis runs warm by design. |
| Dallas core outages page the NOC lead | Who to escalate to | One site: `dfw-hq` | Dallas escalation | Core outages at dfw-hq go to the NOC shift lead, then the network architect on call. |
| Payments traffic matters most | What matters most | Whole network | Payments | The payments VLAN 210 matters most; any loss there is a priority-1 incident. |

### 2. Another administrator reviews it

The fact's row shows **In review**. A different administrator sees it under **Needs you** at the top of the tab; **Review** opens the text Iris reads now beside the proposed text. **Approve** puts the new text in use. **Decline** needs a note.

You cannot approve your own text — the author is not offered **Approve**, and the server refuses it. The approval is tied to the exact text on the reviewer's screen: if it changed after they opened it, the approval is refused and they review it again. A workspace with one administrator can ask its platform administrator, inside the workspace, to review.

### 3. Change an approved fact

Open the fact from the table and select **Edit**. Change the text, then **Send for review** (or **Save as draft**). This is a new version: Iris keeps reading the approved text until a second administrator approves the change, and the row shows **In use** and **Change in review** meanwhile.

Your own draft opens ready to edit: **Save changes**, then **Send for review**, or **Discard draft**. A version waiting for review can be taken back with **Take back to edit**.

### 4. Check what Iris reads

Open **Details** under the rows. **What Iris reads** shows the exact block Iris receives, in order. Iris reads at most about 4,000 characters of facts; if yours are longer, the block says how many were left out.

### Restore or stop using a fact

Open a fact and expand **History** to see every version, who wrote it, who approved it and when.

- **Restore** puts an earlier *approved* version back in use, as a new version that keeps its original author and approver. One administrator can do this — useful in an incident.
- **Stop using this fact** takes it out of what Iris reads. The history stays.

Both need a **Reason**. Every change is recorded in the [audit log](audit-log.md) with the fact's id, version and a hash of its text — never the text itself.

## API

```bash
# List this workspace's facts and the types you can write
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8000/api/ai/context

# Write a draft
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"kind":"topology_note","key":"DR site","body":"core-02 is the DR site."}' \
  http://localhost:8000/api/ai/context

# Change an approved fact: the draft is a new version, sent for review like the first
curl -s -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"body":"core-02 and core-03 are the DR site."}' http://localhost:8000/api/ai/context/$ID/draft

# Send it for review, then (as another administrator) approve the reviewed text
curl -s -X POST -H "Authorization: Bearer $TOKEN" http://localhost:8000/api/ai/context/$ID/submit
curl -s -X POST -H "Authorization: Bearer $OTHER_TOKEN" -H 'Content-Type: application/json' \
  -d '{"version":1,"body_sha256":"<from the fact>"}' http://localhost:8000/api/ai/context/$ID/approve

# What Iris reads now
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8000/api/ai/context/preview
```

| Response | Meaning |
|---|---|
| `400` with `problem.rule` | The text broke a rule; `problem.message` says which. |
| `400` *choose a workspace first* | You are in the Global view. |
| `403` | Your own text (approval needs someone else), an API key, or a missing permission or licence. |
| `404` | No such fact in your workspace. |
| `409` | The text changed since it was reviewed, the state moved, the name exists, or a limit was reached. |
| `503` | The Postgres platform store is not in use. |

## When sources disagree

The same device can be reported by a controller integration, by discovery and by hand, and the values
can differ. Iris does not pick silently: it states each fact with the source it came from, and when
sources disagree it says which one it used and what the others reported.

The default order, highest first:

1. **The controller** — an NMS or controller integration.
2. **The device itself** — SNMP discovery and direct reads from the device.
3. **The imported source of truth** — NetBox.
4. **A manual entry** — the devices API or the inventory file.

To change the order for your workspace, open **Administration → Iris → Knowledge → Details**, go to
**Source order**, move the sources up or down and choose **Save order**. **Use the platform
default** undoes it. Your order applies only to your workspace.

The order decides vendor, model, software version and serial number — in Iris answers, on the
**Devices** page and in the devices API alike, so they always show the same value. On the Devices page a
small grey **i** beside a value marks a disagreement; hover it for the sources. It does not decide a
device's name or address, and a site assigned by hand still wins over a site the device reports.

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8000/api/ai/source-authority
curl -s -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"order":["discovered","controller","declared","manual"]}' http://localhost:8000/api/ai/source-authority
curl -s -X DELETE -H "Authorization: Bearer $TOKEN" http://localhost:8000/api/ai/source-authority
```

Reading needs `administration:read`, changing needs `administration:admin`. In the Global view choose a
workspace first. Without the Postgres platform store Iris uses the default and a change answers `503`.
