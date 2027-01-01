---
title: Read an RCA case
description: Open a case and answer the six operator questions from the header, then read the panels that support them.
page_type: task
sidebar_position: 3
---

# Read an RCA case

The RCA case header answers six questions above the fold: what broke, why
Correlix believes that, what is affected, when it started, which evidence backs
it, and which RCA id to quote. Read the header question by question, then the
panels underneath it.

## Before you begin

- Read access to the **Investigate** section (`infrastructure:read`).
- One open or recent correlation case. The queue is empty on a deployment where
  nothing has correlated yet, which is not the same as a healthy network.
- The vocabulary in [How root-cause analysis works](/investigate/rca-explained):
  the verdict ladder and the evidence fidelity ladder are used throughout.

## Steps

### Step 1 - Open the candidate queue

1. Go to **Investigate → RCA**. The page is titled **RCA Candidates**.
2. Read the chips above the **Candidate queue**: **Confirmed faults**,
   **Suspected**, **Not confirmed**, and **Promoted** for the cases whose report
   is in the RCA Reports library. The chips and the status badge show each
   case's Fault claim. A confirmed fault means two independent sources measured
   the fault; it is not a confirmed cause. A case whose verdict tier is
   confirmed but whose fault has no independent pair shows as **Suspected**.
3. Select a row. Each row carries the short problem handle (for example
   `P-7B32F8`), the status badge, the grounding, and the raw observation count.

The list behind the queue is the same one the API serves:

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  "http://localhost:8000/api/correlations?limit=1"
```

```json
{"data":[{"correlation_id":"7b32f8ef-496a-5ccd-82d5-bb3cfae66b27",
  "affected":"{\"devices\":[\"leak-probe\"]}","grounding":"topo",
  "owner":"netops","plane_count":1,"signal_count":64,"state":"open",
  "top_hypothesis":"sig.ent.security.exposure-story","verdict_tier":"suspected",
  "version":2,"window_start":"2026-09-03T03:27:29.248Z",
  "window_end":"2026-09-03T03:27:29.316Z"}],"next_cursor":"MTc4ODQwODk4OTU2MHw3YjMyZjhlZi00OTZhLTVjY2QtODJkNS1iYjNjZmFlNjZiMjc"}
```

The case opens in the workspace, titled **Root cause analysis** with the problem
handle beside it. The view switch at the top right offers **Operator View** and
**Evidence detail**; **Export PDF** downloads the report as rendered.

### Step 2 - What broke

The first card is the short version of the report. It answers what an engineer
needs in the first ten seconds:

| Row | What it says |
|---|---|
| **Title** | What happened, and on which device, port, session or check. |
| **Finding** | What was reported or measured, by whom, and what has not been established. |
| **Established** | How far it is proven: events and checks only, fault suspected or confirmed; failure location verified or not; cause confirmed or not. |
| **Impact** | Only what was measured. If nothing measured users, it says so. |
| **Current state** | The last state recorded, when, and whether a recovery was recorded. |
| **Next action** | One first step, the team that does it, and what to do for each result. |
| **Ticket** | Whether a ticket was opened or held, and why. |
| **Case** | Only for a closed or merged case: when and why it closed. A case that closed because nothing new was reported does not show that the fault ended. A case from before this row existed says that the reason was not recorded. |

The PDF, the ticket, chat and pager messages and Iris use the same sentences. If
the page says **The incident report is not loaded**, nothing on it is confirmed:
reload before you act on it.

The title is only as strong as the measurement behind it:

| What was measured | Title |
|---|---|
| CPU above the usual value, nothing more | CPU utilization increased on edge-12 |
| CPU at or above its limit during the whole window of the check | Sustained high CPU utilization on edge-12 |
| Packet loss, and a CPU at 90 % or more on the same device at that time | Packet loss on edge-12; CPU saturation suspected |
| An unstable tunnel, without a count or a time | Suspected MPLS tunnel instability |
| At least two losses of one tunnel and the time between them | MPLS tunnel flapped 3 times in 8 minutes |

Under a CPU title stand the value with the usual one, the measured duration and
the impact on service, or **Not established**. A CPU increase alone opens no
case. It joins a case that has a fault. For a tunnel, **Current state** says
whether it was up or down when last reported, or that this is unknown.

The case title states what was observed, in NOC language rather than in engine
identifiers. It names the kind of evidence, for example `Device config change`
or `BGP neighbor change`. It never names only the channel the evidence arrived
on. A configuration change, an admin login or a generic device alarm is never
called a routing change. A cause whose required evidence was not seen never
names the case. The page and the PDF report carry the same title, in the same
words. When two kinds of evidence were seen equally often, the one the device
reported itself names the case before one a controller relayed.

The status line under the title carries four independent facts, so a lifecycle
state can never be mistaken for an analysis state:

- The **verdict** pill: `CONFIRMED`, `NOT CONFIRMED`, `RULED OUT` for a
  contradicted case, or `RECOVERED`.
- **Confidence**, the engine's own grade of its leading hypothesis.
- **Incident**, the lifecycle: Active, Recovering, Recovered or No longer
  observed. `Recovering` means the RCA report found recovery evidence on the
  case's own devices or interfaces. A clear from another device in the same
  minutes does not count, and the event timeline does not list it. A closed case
  reads `Recovered` only when the RCA report saw recovery evidence. A case that
  closed because its observations stopped reads `No longer observed`: recovery
  is not confirmed. A closed case whose report has not loaded reads `Closed`.
  Each fault needs its own recovery. One port coming back does not recover the
  case while another port is still down, and an error counter clearing does not
  bring back a link that is down. Until every fault is seen to recover, the
  report reads **Recovery: Partial** and names the devices and ports still open.
  A failing check has recovered after three healthy results in a row from the
  same place, for the same target and port. A missing result does not count as
  healthy. When a check stops reporting while it fails, the report says that the
  present state is unknown.
  A check that passes again shows that the service works. It does not show that
  the failed link or session is back, because traffic may use another path. The
  report then says both: the service check passed, and no recovery was recorded
  for the component.
  When a fault and a recovery carry the same time, their order is not known and
  no recovery is claimed. The report looks for recoveries up to 24 hours after
  the last fault observation. If they cannot be read, it says so.
  Those recoveries are kept for a limited time. Once they are gone, the report
  cannot read them again. If Correlix checked the case's recovery while they
  were still kept, the report shows that earlier answer with its date: "While
  they were kept, Correlix reconciled this case on …", followed by what that
  check found and whether the time was measured from telemetry. The report's
  own **Recovery** and **Incident** values do not change because of it. If no
  earlier answer is stored, the report says that whether the case recovered
  later is not known.
- **Analysis**, the engine tier: Confirmed, Suspected, Inconclusive or Detected.

The evidence lanes follow the same rule. The routing lane reads **Routing /
link** only when a routing or link event took part. When the lane carries only
other device alarms, such as a configuration trap, it reads **Device alarms**.

The **Decision** callout below the pills states the recommended action in one
line.

### Step 3 - Why Correlix believes it

Section 4 of the report, **Cause and how sure we are**, gives one phrase. The
RCA page shows the same phrase as the PDF report, in the first header pill:

| Phrase | Meaning |
|---|---|
| **Confirmed fault — cause not determined.** | Two independent sources measured the same fault. Why it happened is not yet known; a possible explanation is shown under it, marked *(unconfirmed)*. |
| **Possibly because of X** | The evidence points to X, but has not been confirmed by two independent sources. |
| **Cause not determined** | No explanation has supporting evidence yet. |

"Confirmed cause" and "Likely cause" appear only when evidence of the cause
itself was collected; Correlix does not collect it yet, so you will not see
them today.

Under a confirmed fault, the same section names the two sources and says what
they have in common: *Both describe the same device* means that nothing outside
that device confirms the fault, so check it from a neighbour too. *No shared
dependency between them is recorded* means that Correlix knows of none, not
that there is none. A case the engine marked confirmed without recording its two
independent sources is worded as suspected, and the report's Analysis row
says so.

Before a report is shown, Correlix checks that no sentence in it says more than
its claims, for example "localized to" on a case that is not localized. A
report that fails the check is titled **Draft Incident Assessment —
Consistency Review**, and its subtitle counts the errors. The report's quality
record lists each one.

The evidence summary under the header states the verdict reason in words. A
confirmed case names the number of independent sources that cross-checked it. A
single-source case names that source and states that a second independent source
is needed. A case with no supported cause states that no cause has enough
supporting evidence yet. No reason is expressed as a percentage.

Four short lists separate what is known from what is not: **What was seen**,
**What it proves**, **What is missing**, and the **Test that
would decide it**.

**What would confirm it** names the second source to look for. It names a
protocol only when this case carries it: the leading cause, when some of its
required evidence was seen, or the evidence itself. A cause none of whose
required evidence was seen never names it, so a configuration-change case is not
asked for OSPF neighbor state.

Each row below the reason is one symptom, with a density bar showing when it was
observed and a fidelity badge showing the weakest parser tier behind it. A row
with no badge declared no fidelity, which is not the same as a low one.

### Read the measured path

When a trace ran from the same place, to the same address, protocol and port, as the failing check,
section 6 shows it hop by hop. Correlix never draws a path it did not measure.

| Heading | Meaning |
|---|---|
| **Block verified** | A device's own record says it denied this connection: same source, target, port, protocol and time. This needs a firewall record that Correlix does not collect yet, so you will not see it today. |
| **Location unknown** | The trace stopped getting replies. The last hop that replied is named, but it is not blamed: a later hop, a device that ignores traces, or the return path can cause the same picture. |
| **Path complete** | The trace reached the target during the failure. |
| **Other time** | Only an earlier or later trace exists. It is shown as background. |
| **Related trace** | The trace tested another port or protocol, or one address exists in two networks. It is shown as background: that traffic can take another path or meet another firewall rule. |
| **Traces disagree** | Traces taken during the failure took different paths. No stopping point is named. |
| **Topology only** | No trace matched. The known topology is shown and marked as not measured. |

Select a hop to read its address, round-trip time and lost replies. A hop that
sends no reply is not proof of packet loss at that router.

The path needs **path discovery** to be on and a check whose target is an IP
address. A check that targets a name is not matched to a trace yet.

### Step 4 - What is affected

The **Affected** row in the aside states the blast radius in the units the
engine actually measured: affected devices, an adjacency peer, and named
applications. Where nothing measured impact, it reads `Not yet determined`
rather than `0`. The devices are those of the failure the report describes.
Another device that only had an event in the same case is counted apart, as
**Other devices with events**. A count of small events reads `No incident`.

### Step 5 - When, which evidence, which id

- **Detected at** is the start of the correlation window, in UTC.
- **RCA ID** is the case handle to quote in a ticket or a hand-off.
- **Evidence** counts distinct symptoms, independent sources and the duration.
  The raw observation total trails it as **Observations**, deliberately
  de-emphasised: volume is not evidence.
- **Root cause** names the object only when the case is confirmed. Otherwise it
  reads `Not confirmed - possibly because of X`, or states that no cause
  hypothesis has supporting evidence yet.
- **Owner** appears on a confirmed case; **Possible owner** on an unconfirmed
  one, marked unconfirmed. Where the seam has not been narrowed, the row says
  the owner is not yet narrowed.

### Step 6 - Read the panels

**Operator View** renders these panels, in this order, and only where the case
has the data for them.

**Network path and causality**. **Executive RCA summary**. **Impact and blast
radius**. **Event timeline**. **Time impact**. **External ticket**. **Cloud
application and resources**. **Application impact**. **Evidence matrix**.
**Confidence ladder**. **Evidence timeline**. **How the failure propagated**.
**Possible causes, ranked**. **Ticket and escalation decision**. **Next actions**.

**Next actions** is the plan from the RCA report, the same list as **What to do
now** in the PDF. A playbook step appears only when evidence of the kind it
checks took part in this case. For example, an OSPF step does not appear on a
case whose only evidence is a configuration change. A step that names no kind of
evidence appears only when some of the leading cause's required evidence was
seen. Each playbook step names what to read and what each result means, and the
first one never changes the network. When no step applies, the panel shows a general device check.

**Evidence detail** adds **Evidence accounting** (which observation was used and
why), **Promotion logic** and the **Correlation data model**.

## Result

You can state, from the top of the case alone: what broke, how strongly it is
believed and on what basis, what is affected, when it started, which evidence
supports it, and the id to quote. Panels below the fold explain each of those
claims, and any claim the evidence does not support is stated as unconfirmed
rather than omitted.

## Related

- [How root-cause analysis works](/investigate/rca-explained)
- [Review and rate an RCA verdict](/investigate/rate-an-rca-case)
- [Investigate a symptom](/investigate/investigate-a-symptom)
- [Ask Iris about an incident](/iris-ai/ask-iris)
