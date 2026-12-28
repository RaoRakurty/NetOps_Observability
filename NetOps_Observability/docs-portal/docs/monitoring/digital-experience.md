---
title: Monitor digital experience
sidebar_label: Monitor digital experience
description: Track whether users are completing the workflows that matter, read the published experience score and its bands, and tell an absent measurement from a failure.
page_type: task
sidebar_position: 7
---

# Monitor digital experience

Digital Experience answers one question about every application your users
depend on. Are people succeeding, and if not, which part of the path owns the
fix.

The board sits at **Operations → Digital Experience** and has seven views:
**Experience**, **Incidents**, **Journeys**, **Service Paths**, **Synthetics**,
**Changes** and **Data Health**.

Use it when a user reports that an application is slow and you need to separate
the network, the provider and the application before you escalate to anyone.

## Before you begin

- `infrastructure:read` to view the board, `infrastructure:write` to declare a
  workflow or record a change. Digital Experience is per-tenant data, scoped to
  the tenant you are acting as. A cross-tenant account has to select one tenant
  first.
- `FEATURE_DEM=true` in the deployment. With the flag off, every view states
  that collection is off rather than showing an empty table.
- At least one experience target in the catalogue, measured by the prober. See
  [create a monitor](/monitoring/create-a-monitor) for the alerting side and
  [verify monitoring](/onboard-devices/verify-monitoring) for the collection
  side.
- The name of the workflow you want to measure, and the steps a user takes
  through it.

## Steps

To declare a workflow and bind its steps:

1. Go to **Operations → Digital Experience** and select **Journeys**.
2. Select **Declare**. Enter the name, the application it belongs to, and the
   business importance. Importance drives triage order, so a checkout workflow
   is `critical` and an internal report is `normal`.
3. Add one step per user action, in the order a person takes them. Give each
   step an id and a label.
4. Connect the steps. Each step names the steps that may follow it. A step may
   name more than one, and a step may name an earlier step, which is how a retry
   is recorded. At least one step has to be marked as a success terminal, or the
   workflow has no way to succeed and no success rate.
5. Bind each step to a synthetic target from the catalogue. The target is what
   measures the step. A step with no target is declared but not measured, and it
   is reported as a coverage gap.
6. Set the objective. `success_pct` is the share of attempts that has to
   succeed, and `latency_ms` is the p95 objective. A step may override either
   value; a step that sets neither inherits the workflow's.
7. Optionally set a value per success and its currency. Correlix reports
   business impact only when you declare a value. It never invents one. If the
   window contains values in more than one currency, no combined total is shown
   and the panel states why. The per-incident figures stay correct.
8. Save. The definition takes version 1, and every later edit increments the
   version.

To read the result, open **Experience**.

## When a slower check becomes a case

Correlix compares each answer with the usual answer of the same check. A slower
answer opens a case by itself only when all of this is true:

1. **It is unusual** for this check: at its peak at least five standard deviations
   above the usual answer.
2. **The rise is large enough.** The minimum depends on the path the check crosses:

   | `latency_profile` | Minimum rise |
   |---|---|
   | not set, or `wan` | 2 ms or 3 % of the usual answer, whichever is larger |
   | `lan` | 1 ms or 10 % |
   | `internet` | 5 ms or 5 % |

3. **It lasts** for three results in a row, over at least two minutes. A result that
   is normal, smaller or missing starts the count again.

A smaller rise is not lost. It stays an event with the measured time, the usual time
and the minimum, and it can still support a case that another fault opens. A path
that is slow every other minute mostly stays an event too.

Set the profile with `PUT /api/dem/targets/{id}`, for example
`{"latency_profile": "lan"}`. Correlix does not guess it: a private address can be
next door or behind a WAN.

Failed checks, loss and answers above the check's own latency budget do not need
this minimum.

:::tip
When many checks become slower in the same minutes, look at the machine that runs
them first. A busy machine answers late and makes every path look slow.
:::

## What you see

### The experience score

The score is a single number from 0 to 100 for the tenant, over a 1-hour or
24-hour window, built from six dimensions.

| Dimension | What it measures |
|---|---|
| `journey_success` | Whether the declared workflows complete |
| `availability` | Whether the targets could be reached at all |
| `responsiveness` | p95 latency against the declared budget |
| `error_free_interaction` | Whether interactions worked once reached |
| `network_quality` | Loss, jitter and path stability underneath |
| `user_friction` | Retries, re-authentication, roaming and abandonment |

Each dimension carries a weight, and the weights depend on the application
class. A voice class weights `network_quality` at 0.35, because for a call the
network quality is the experience. An infrastructure class such as DNS or
authentication does not score `journey_success` at all, because there is no
workflow to complete.

Each dimension is measured across many subjects, one figure per declared
workflow or one per target. Correlix folds them so that the worst subject
carries 40 percent of the weight. Nine healthy targets and one dead one scores
54, not the plain average of 90. The panel names the fold as `worst_weighted`,
because a plain average is how one dead target disappears into a green tile.

Three bands, fixed, and they never move.

| Band | Score |
|---|---|
| Good | 70 and above |
| Fair | 31 to 69 |
| Poor | 30 and below |

The score always shows the version of the weight set that produced it, and the
contribution of each dimension. When the score falls, the panel names the
dimension responsible and by how many points. A weight change increments the
version, so a number from last week is still reconstructible.

`error_free_interaction` and `user_friction` are measured from first-party
real-user telemetry, which arrives once your apps carry the real-user tag (see
[Setting up real-user monitoring](#setting-up-real-user-monitoring)). Until
then both report as not measured, their weight is redistributed across the
dimensions that were measured, and the panel says so.

### What "not measured" means

Not measured is a third answer, alongside good and bad, and it is never
rendered as either.

- A dimension nothing produced contributes nothing to the score. Its weight is
  shared out among the dimensions that were measured, and the dimension is
  listed with the reason it is absent.
- Below two measured dimensions, no score is published at all. The panel reads
  `below_evidence_minimum` and explains that one dimension is a metric rather
  than an experience. It does not read 0, and it does not read 100.
- A step with no bound target reads `step_not_bound`. Nothing observes it, so it
  is neither passing nor failing.
- A workflow with no measured required step reads `journey_not_measured`. That
  is an absent result, not a healthy one.
- Path stability is absent unless a forward path was observed in the window. An
  absent path never reads as a stable path.
- Affected user and session counts are absent on every incident, because they
  can only be counted from real-user telemetry. A zero there would claim that
  nobody is affected, which is a different statement.

Not measured is not a failure of the product. It is the product refusing to
report a number nothing produced. The full table of blank results across
Correlix is in
[what an empty result means](/reference/honest-states).

### Confidence on an incident

An experience incident carries ranked explanations, and each one carries a
confidence between 0 and 1. The number is always decomposed into six factors,
each with a sentence.

| Factor | What raises it |
|---|---|
| Support | More fresh, reliable observation, up to the point where more stops counting |
| Independence | More kinds of instrument, from more vantages, agreeing |
| Alignment | Evidence falling inside the incident window, and a change preceding the first impact |
| Specificity | Naming a concrete cause and the seam that owns it |
| Contradiction | Fewer observations pointing the other way |
| Completeness | Fewer sources that were expected and reported nothing |

Confidence is a claim about evidence, not a feeling about a conclusion. Five
copies of one check are one opinion, so repeating a source raises support and
never raises independence.

An explanation reaches **Confirmed** only when two different kinds of instrument
from two different vantages agree, nothing required is missing, and nothing
contradicts it. Anything short of that reads **Supported** or **Suspected**, and
the panel lists the exact reasons the gate stayed shut. An explanation that a
measurement refutes outright reads **Rejected**, and it stays on the page with
the observation that refuted it. Ruling a deployment out is a result worth
keeping.

### The telemetry-confidence panel

The panel on the **Experience** view lists every source of experience evidence
and its real state. States are read from the running system and are never
hard-coded.

| State | Meaning |
|---|---|
| `flowing` | The source is reporting. This is the only healthy state. |
| `stale` | It reported, but not recently enough to count. |
| `no_data` | It is configured and produced nothing in the window. |
| `off` | No producer is deployed. |
| `permission_denied` | Correlix has no access to it. |
| `misconfigured` | It is wired incorrectly. |
| `not_supported` | The platform cannot read it here. |

Each row shows when the source was last seen, how many events it produced, its
coverage, and whether it can anchor a confirmed conclusion. Sources with no
producer are listed rather than hidden, because a source missing from the list
is a source nobody notices is absent.

Above the list, one sentence states whether a cause can be confirmed at all. On
a deployment where only one kind of instrument is reporting, it reads that
Correlix can suspect a cause but cannot confirm one, because confirmation
requires two independent observations. That is a property of the evidence
available, not a limit on the analysis.

#### Flow records as a second kind of instrument

Two kinds of instrument have producers today: the **synthetic prober**, which
performs the check itself, and **flow records**, which are what the network
already emits. The flow source reads the traffic your exporters report about the
applications you declared, and it is the observation that lets a conclusion be
confirmed rather than only suspected — the prober and the exporter are different
instruments at different vantages, which is exactly what confirmation requires.

Two limits are stated on the source's own row, because they change what the
reading means:

- **Flow measures whether conversations completed, not how fast they were.**
  Flow records carry no timing field, so the flow source contributes an
  availability-shaped observation — the share of TCP conversations the network
  saw aborted — and never a response time. Responsiveness still comes from the
  prober's own measurements.
- **It needs an exporter that reports TCP flags.** Many exporters do not. When
  none of the flows for an application carry TCP control bits, the row reads
  `not_supported` and names the field the exporter would have to send. It never
  reads as a healthy zero, because "no resets reported" and "resets are not
  reported" are opposite facts.

An application is measured from flow only when a declared target names it and
points at an IP address; a target declared by hostname contributes no flow
reading, and the coverage figure on the row says how many of your subjects are
covered.

### The Incidents view

**Incidents** lists the experience incidents in the window. To narrow and
open one:

1. Select **Incidents**.
2. Narrow the list by severity, application or workflow name. The filters
   are kept in the page address, so a link you share opens the same list.
   **Clear filters** removes all three.
3. Read the **Results** count, for example `12 of 40`. When the list is longer
   than one page, a line under the table says so.
4. Select an incident's title to open it. **Back to incidents** returns to the
   list.

Each row gives the severity, the incident, the workflow or application it
hit, **Impact**, **Business impact**, **Likely layer**, **Leading cause**,
**Confidence**, **Owner** and **Duration**. A blank cell always says why, for example **Owner
not determined** or **No cause has enough evidence yet**. **No incident open in
this window.** means the read worked and found none.

An opened incident shows its header, **Impact**, **Experience path**,
**Timeline**, **Hypotheses**, **Changes**, **Evidence**, **Action** and
**Verify**. An experience incident is derived from the window's evidence and
has no durable record until it is promoted. **Promote** raises it as a platform
incident on **Operations → Incidents**. It needs `infrastructure:write`, and it
is offered only on the Postgres store, because that is where the incident
record lives.

### The synthetic coverage view

**Synthetics** reports protection rather than a list of tests. Each declared
step is `protected`, `thin`, `untested`, `stale` or `broken`. A step protected
from a single vantage is thin, because one vantage cannot be its own second
opinion. Zero declared steps is not 100 percent coverage, and the view says so.

Per-check reliability reads `unknown` until the prober records per-run results.
A check nobody has graded is not a check that passed.

### The Journeys view

**Journeys** lists the workflows declared for your tenant, with the count
against the tenant limit. Each card shows the application, the business
importance, the version and the objective. When the workflow is measured, the
card shows its success rate and whether it meets or misses its objective. Use
**Edit** and **Remove** on the card, and **Declare** to add one, as in the
steps above.

### The Service Paths view

**Service Paths** shows observed paths only. Choose an open incident from the
**Incident** list. The view shows the seam ribbon for it, meaning the likely
layer, the seam, the owner and the leading cause, and the reference to the path
observation the incident rode.

The view never draws a path of its own. The ordered hops belong to the path
graph. When no forward path was observed, the view prints the reason the server
gives. "No forward path was observed" is a different finding from "the path was
clean", and only the first one is claimed. With no incident open in the window,
it reads **No incident open in this window**.

### The Changes view

**Changes** is one feed of everything done to the estate: deployments, device
and cloud configuration, feature flags, security policy, DNS and routing. Filter
it by **Kind of change** and **Application**. Each row gives **When**, **Kind**,
**Object**, **Summary**, **Before → after**, **Actor**, **Where**, and a last
column that names how the change is known. A field the producer did not send reads **not recorded**.

An empty feed shows the server's note. Only the change producers that are wired
report at all, so an empty feed is not proof that nothing changed.

### The Data Health view

**Data Health** says whether the other six views are worth reading. It opens
with **Can a cause be confirmed?**. A tenant with fewer than two independent
kinds of instrument can never reach a confirmed verdict, and this panel says so
before you need it.

**Sources** lists every source of experience evidence with its state, its
**Coverage**, its **Freshness** and its **Effect on confidence**, meaning how
much confidence its current state costs. The states are the ones in the
telemetry-confidence table above.

### Setting up real-user monitoring

Real-user data comes from a small tag on your web apps. Your proxy or web team
adds it once, in front of all your apps; Correlix never changes your systems.
**Data Health › Real-user setup** walks through four steps:

1. **Get a key.** An administrator generates a send-only key. It cannot read
   anything, so it is safe inside a web page. It is shown once.
2. **The tag.** The exact tag, with your appliance address and key filled in.
   It names no app: each page is named by its web address, so one tag covers
   every app.
3. **Add it once.** A copy-paste rule for the layer in front of your apps:
   NGINX, F5 BIG-IP, Citrix NetScaler, Envoy or Istio, Cloudflare, Akamai, or
   Google Tag Manager. Apps with a strict content security policy need the two
   extra lines shown. There is nothing else to allow: Correlix accepts the tag
   from any of your sites. The key can only send data, never read it, and the
   browser sends no cookies or sign-in details with it. Test the rule in
   staging first.
4. **Is it working?** Which apps sent real-user data in the last 24 hours, and
   which went quiet after sending some in the last week.

Single-page apps are covered too: each change of screen is recorded with its own
timing, and identifiers in the address are masked before anything is sent.

## Related

- [What an empty result means](/reference/honest-states)
- [Reading an incident](/incidents/reading-an-incident)
- [Track link quality](/monitoring/link-quality)
- [Paths and tunnels](/infrastructure/paths-and-tunnels)
