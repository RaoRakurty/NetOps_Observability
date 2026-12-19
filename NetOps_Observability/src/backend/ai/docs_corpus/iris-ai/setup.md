---
title: Set up Iris
description: The AI models checklist — licence and switch, connect a model in four steps, each workspace's access and limits — and how to check what the panel header reports.
page_type: task
sidebar_position: 2
---

# Set up Iris

Iris answers without any external provider, so setup is mostly about who may use
it and how much they may spend. A provider key is optional and adds
model-written answers on top of the same governed evidence.

Open **Administration → Iris**, tab **AI models**. It is a checklist: one row per
thing to set up, each with a state, one line of fact and one action. The
**AI models** button in the Iris panel header opens the same tab.

## Before you begin

- **Platform administrator** for the licence row, the platform model and the
  workspace table. A workspace administrator sees **This workspace's model**
  (and **Active probes**) for their own workspace only.
- A decision on data egress. Without a key nothing leaves the host. With a key,
  questions and a redacted evidence summary go to that provider.

## Steps

### Step 1 - Licence and switch

The first row shows **On**, **Off** or **Not licensed**. Iris answers from your
own network data on every install, with no provider and no add-on. Written AI
answers, model chat and AI investigations are **model-backed Iris**: the
**Iris AI add-on** on your license (Enterprise includes it; Team and Community
add it as a separate line).

On a licensed install, a platform administrator selects **Features** on the row
(or opens **Platform → Configuration → Features**, section **Iris AI**):

1. Turn on **Iris AI models**. Confirm that questions, and the evidence Iris
   gathers, may go to your configured AI provider.
2. To let the model run read-only lookups, also turn on **AI investigations**,
   then turn it on per workspace in Step 3.

Both switches start **off** and are set on that page only; no `.env` line sets
them. An installation that already used a model before this release keeps
them on after the upgrade, once. When the row reads **Not licensed**, its
**Licence** button opens the licence page.

`FEATURE_AI` still turns Iris off entirely (`FEATURE_AI=false` in the install
settings, then restart the API); it is unset by default, which leaves Iris on.

### Step 2 - Connect a model

The **Model connection** row (titled **Platform model** when you are inside a
workspace) shows **Connected**, **Test failed** or **Not connected**, the
provider, where the key came from and when it was last tested. Select
**Connect** (or **Change**). A dialog walks four steps:

1. **Provider** — **Google** (Gemini, pre-selected), **Anthropic** (Claude) or
   **OpenAI** (GPT). Choosing one fills in its recommended models. Gemini shows
   a warning: free-tier Gemini keys let Google use what is sent; use a billed key
   for production network data.
2. **Key** — paste the API key. It is encrypted at rest and never shown again.
   When a key is already saved for this provider, leave the field blank to keep
   it. This dialog is the only place a model key belongs; never put one in the
   installation's `.env` file. A key saved here always wins. A key that support
   set on the server while troubleshooting is only a fallback, used when no key
   is saved here; the row shows where the key in use came from.
3. **Test** — select **Test all three models**. Iris calls the **Default
   model**, the model for **Quick answers** and the model for **Deep
   investigations**, and shows each one's result and time. **Advanced: model
   names** lets you change any of the three; a blank one uses the recommended
   model.
4. **Save** — check the summary and select **Save**. If a model failed its test,
   the step says which one, and **Save** is available only after you tick
   **Save anyway** (Iris answers from your data whenever that model fails).

The line after saving says what Iris will actually do. It reads **Saved. Iris
now answers with this model.** only when the add-on is licensed and **Iris AI
models** is on; otherwise it says what is still missing. A saved key is not used
until then.

Cancelling the dialog on a first login stops the AI models tab from opening on
its own at the next login.

**This workspace's model.** A workspace administrator (or the platform owner
inside a workspace) sees this row: **Own key**, **Platform model** or **Not
connected**. **Connect** opens the same four steps for the workspace's own key;
the **Save** step offers **Use the platform model when this workspace has no
key**. A workspace key is write-only, sealed at rest under that workspace's own
key, used only for that workspace, and always wins over the platform key.
**Remove key** removes only the key — the provider and the three model names
stay.

:::caution
Once a key is configured and model-backed Iris is on, questions and the
redacted evidence summary are sent to that external provider. In a restricted
environment, leave Iris key-free: grounded answers, slash commands and skills
all work without a provider.
:::

### Step 3 - Set each workspace's access and limits

The **Workspaces** row (platform administrator) is a table: **Assistant**,
**Investigations**, **MCP**, **Probes**, which **Model** the workspace uses, and
its **Limits**. Select **Edit** on a workspace. Nothing is written until you
select **Save**:

- **Assistant** — the workspace may use Iris at all (on by default).
- **AI investigations** — Iris may run governed, read-only lookups before
  answering (needs **AI investigations** on the Features page).
- **MCP** — an outside AI assistant may use Iris's read-only lookups with an API
  key that has the `iris:mcp` scope (needs **Iris over MCP** on the Features
  page).
- **Active probes** — Iris's methods may send a short test from Correlix to the
  workspace's own targets (needs AI investigations and **Iris active probes** on
  the Features page). Turning it on shows what is sent and asks you to tick
  **I understand Correlix will send these tests**.
- **Limits** — **Lookups per question** (0 to 8; blank is the platform default,
  4) and **AI tokens per day** (blank is the platform default).

A workspace administrator turns the workspace's own probes on or off from the
**Active probes** row, with the same acknowledgement. Answers are always scoped
to the workspace's own data.

### Step 4 - Verify

1. Open Iris. Read the line under the title in the panel header:
   - The model family that answers — **Gemini**, **GPT** or **Claude** — when a
     usable key (the platform's or the workspace's own) is configured and
     model-backed Iris is on.
   - **Built-in** otherwise. Answers from your network data still work. If you
     saved a key and still see **Built-in**, look at the **Licence and switch**
     row: the add-on or the **Iris AI models** switch is missing.
2. Ask a grounded question, for example `/status`, and confirm the card returns
   counts and citations.

## Result

Iris answers for the workspaces you enabled, within the lookup and token limits
you set, and the panel header states which path it is on. An answer produced
without a provider carries a footer note saying so, so the answer path is never
ambiguous.

### Environment reference

| Variable | Effect | Default |
|---|---|---|
| `FEATURE_AI` | Turns Iris off entirely when `false`. Wins over `FEATURE_COPILOT`. | unset, which leaves Iris on |
| `FEATURE_COPILOT` | Legacy form of `FEATURE_AI`, honoured when `FEATURE_AI` is unset. It no longer gates model chat. | `true` in compose |
| `FEATURE_AI_TOOLS` | No longer a switch. Read once on upgrade to keep an install that ran AI investigations running them; then **Platform → Configuration → Features → AI investigations** decides. | `false` |
| `COPILOT_PROVIDER` / `COPILOT_MODEL` | Provider and model when nothing is stored in the console. | `gemini` / the provider's recommended model |
| `COPILOT_PROVIDER_CHAIN` | Fallback order for provider-backed answers. | `openai,gemini,anthropic` |
| `COPILOT_RATE_PER_MIN` | Requests per minute per principal. | `20` |
| `AI_TOOLS_MAX_CALLS` | Platform default for lookups per question. | `4` |

Model API keys are not in this table on purpose: connect a model in Step 2
(**Administration → Iris → AI models → Connect**), never in `.env`.

:::tip Behind a proxy or TLS inspection?
If **Test connection** fails with *TLS inspection detected* or a proxy error, Correlix probably cannot reach the model provider through your network. Set your
HTTPS proxy, or trust your TLS-inspection gateway's CA, in **Platform →
Configuration → Outbound network** — see
[Outbound network, proxies & TLS inspection](/administration/outbound-network).
:::

## Related

- [Facts, names or runbooks?](/iris-ai/iris-settings)
- [Iris overview](/iris-ai/overview)
- [Investigate an incident with Iris](/iris-ai/ask-iris)
- [Feature flags](/reference/feature-flags)
- [Administration](/administration/overview)
