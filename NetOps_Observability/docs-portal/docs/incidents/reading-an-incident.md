---
title: Read an incident
sidebar_label: Read an incident
description: "Read one RCA case end to end: the verdict header, the evidence summary, the blast radius, the time impact card and the ticket."
page_type: task
sidebar_position: 2
---

# Read an incident

An RCA case answers six questions above the fold: what happened, how certain
Correlix is, what is affected, when it started, which evidence supports it, and
which case this is. Read them in that order and the rest of the workspace is
supporting detail.

Use this page the first time you open a case, and any time a verdict does not
match what you expected.

## Before you begin

- `alerts:read`, and a case to open. The RCA candidate list is at
  **Investigate → RCA**.
- The Problem ID if you were handed one. It has the form `P-XXXXXX` and is the
  first column of the candidate list.

## Steps

### Step 1: open the case

1. Go to **Investigate → RCA**.
2. Select a row. The Problem ID opens the same case from the Command Center
   queue and from a notification.

In the Command Center, the problem panel's **Technical Details** tab has two
cards:

| Card | Row | What it means |
|---|---|---|
| **Reference** | **Problem ID** | The `P-XXXXXX` handle. Quote it in tickets, chats and Iris; search finds the problem by it. The copy button copies it. |
| | **Matched fault pattern** | The known fault pattern the leading explanation follows, in plain words, or "None" when no pattern matches yet. |
| | **Analysis revision** | The engine re-checks the problem as evidence arrives and saves each result as a new revision. The panel shows the latest. |
| **For Correlix support** | **Full problem reference** | The full internal ID. |
| | **Correlation engine version**, **Fault-pattern catalogue**, **Topology snapshot** | The build and data the analysis used. Quote them when you open a support case. |

### Step 2: read the header pills

Four pills sit under the title, and they are four independent dimensions. The
verdict pill carries the analysis. The incident pill carries the lifecycle.

| Pill | Values |
|---|---|
| Verdict | **CONFIRMED**, **RECOVERED**, **RULED OUT**, or **NOT CONFIRMED**. Each carries a glyph in the console. |
| Confidence | The confidence label in words. |
| Incident | **Active**, **Recovering** or **Recovered**. |
| Analysis | **Confirmed**, **Suspected**, **Inconclusive** or **Detected**. |

"Recovered" is an incident state and never an analysis state. A case can be
recovered and still not have a confirmed cause, and the header says both.

"Recovered" means every fault in the case was seen to recover on its own
equipment: the port came back, the session re-established. It does not by itself
mean the service works. Correlix says **service** recovery only when an
end-to-end check that took part in the case was itself seen to recover: a probe
or synthetic test on the customer's path, or an application or load-balancer
check. Otherwise the report reads
**Recovery confirmed — service not verified**, the milestone reads **Recovery
observed (service not verified)**, and the NOC summary's **Service recovery** row
reads **not verified (no end-to-end check)**. To have service recovery checked,
run a probe or synthetic test across the path the case affects.

Two kinds of evidence take part in recovery but never verify the service:

- **Traffic volume.** When flow records showed traffic leaving its usual level,
  the case recovers only once the traffic is back at its pre-incident level,
  and the report says so (a **Traffic** row marked *indicator*). Traffic coming
  back is not the service working: the volume can be normal while requests
  fail, and the interface may carry other services. If the traffic stays away
  after the equipment recovered — for example because it moved to a backup
  path — the case stays in residual degradation and the report says the
  traffic did not return, never that "end-to-end checks" kept failing. A link
  coming back on the same interface does not count as the traffic returning.
- **Probes that do not test the customer's path.** A device's self-probe, a lab
  probe or a probe marked for debugging speaks only for its own target; its
  recovery counts as that component's recovery.

After a recovery, Correlix watches the case for a **monitoring window** (the
incident policy's flap-suppression time, 30 minutes by default). When the window
ends, Correlix checks two things before it says the case stayed clear:

1. Every faulted device kept answering its collectors for the whole window.
2. None of the recovered faults came back after its own recovery.

The **Monitoring** row then reads one of:

| Monitoring | What it means |
|---|---|
| **Active** | The window is still running, or ended less than 5 minutes ago and late evidence is still arriving. |
| **Completed, no recurrence** | Both checks passed. Only this state lets the case close clean. |
| **Recurred** | A recovered fault came back inside the window. The row names it and when. |
| **Not verified** | Correlix could not establish one of the two, and says which: for example *no telemetry from core-rtr-1 after 10:01*, *core-rtr-1 stopped answering its collectors at 10:12*, or *no device telemetry covers* a probe path. |

A device the case names by hostname is checked only when exactly one device of
your organization carries that name; otherwise the row says so rather than
guessing.

Below the pills, the line **Detected at** carries the window start in UTC, and
**RCA ID** carries the case identity.

### Step 3: read the aside

The right-hand column answers "what is affected" without you scrolling.

| Row | What it says |
|---|---|
| **Root cause** | The object, when the verdict is confirmed. Otherwise `Possibly because of X`, or `Cause not determined`. |
| **Evidence state** | Only while the report has not loaded: what the raw evidence currently amounts to. With the report, its own sentence stands above the evidence rows. |
| **Observed at** | Only while the report has not loaded: the device or adjacency an event was recorded on. With the report, **Established** says whether the location is verified. |
| **Owner** or **Possible owner** | The team the report names. Unconfirmed cases append `unconfirmed`, and a case with no attribution reads `Not yet narrowed — NOC triage`. |
| **Affected** | The blast radius, or **Not yet determined**. When no device is affected, the interface, application or path the case names. A routing session (a BGP or IGP neighbour) is listed as a session, and the router it was seen on as the affected device. Access points, wireless controllers, radios, WLANs and BSSIDs are listed; wireless clients never are, because a client's MAC address or user name is personal data. |
| **Evidence** | Distinct symptoms, independent sources and duration. |
| **Suggested ticket** | `Open P2`, or `Hold — policy threshold not met`. |
| **Observations** | The raw observation total, de-emphasised on purpose. |

**Affected** is never `0 devices`. Unknown is not zero, and the panel refuses to
say "no impact" when no impact telemetry existed.

Synthetic checks report what each result measured. A check that timed out,
could not connect, or returned a DNS, TLS or HTTP error **failed**. A check that
measured more latency or some loss than usual is **degraded**, and the case says
"none failed outright". Loss counts as a failure only when it is total. The
report counts failed and degraded results apart (**Check results**) and never
shows a failure rate: the platform records check anomalies, not every run, so
there is no total to divide by. Peak loss, response time against its baseline
and HTTP errors appear as measured values when the checks reported them, and as
**Not measured** when they did not.

The **Observations** row is the count of raw rows collected. Repetition shows
persistence, not additional evidence, which is why the evidence row above it
counts symptoms and independent sources instead.

### Step 4: read the time impact card {#step-4--read-the-time-impact-card}

The Time Impact card breaks the incident clock into two zones.

The RCA evidence zone is what Correlix proved or inferred on its own:

| Phase | What it marks |
|---|---|
| **Detected** | Correlix first ingested the onset. |
| **Correlated** | Related observations were grouped into one case. |
| **Root / seam isolated** | The likely root domain or seam was isolated with evidence. This is the phase the card treats as the hero. While the fault is only suspected, the row reads **Suspected fault named** and no owner is shown: its place is not verified yet. |
| **Owner assigned** | The responsible owner domain was assigned. |
| **Evidence bundle ready** | The evidence package is ready for escalation. |

The workflow and recovery zone needs evidence Correlix does not produce alone:

| Phase | What it marks |
|---|---|
| **Ticket created** | An ITSM or provider ticket exists. |
| **Acknowledged** | The owner acknowledged it. |
| **Mitigated** | A mitigation action was recorded. |
| **Service recovered** | Service recovery was observed or inferred. |
| **Ticket closed** | The workflow closed. |

Each phase reads as observed, inferred, completed, pending, current or **Not
measured**. A phase with no timestamp is reported incomplete, naming the event
that is missing, rather than as a duration of zero.

A missing workflow is a measurement gap, not a bottleneck. When no ITSM workflow
is connected, the downstream phases read **Not measured**, never "workflow
required", because Correlix finished the RCA and the failure is not the
operator's.

[Incident timing and recovery](/incident-response/rca-time-intelligence) explains
how each stamp is derived and what confidence it carries.

### Step 5: read the evidence summary

Under the header, one row per distinct symptom shows a time-density bar across
the case window, the evidence class that saw it, the parser fidelity behind it,
and the time it was first seen.

The verdict reason sits above those rows, in words. For example, a case with a
single evidence class reads that only that source saw it and a second
independent source is needed to confirm. A ruled-out case reads that the leading
cause was ruled out by the evidence.

Density is rendered as ink rather than as a number, so a symptom that repeated
200 times does not read as 200 pieces of evidence.

### Step 6: read the panels below

| Panel | What it holds |
|---|---|
| **Executive RCA summary** | The case in plain language. |
| **Impact & blast radius** | Affected device, peer, scope type, service and path impact. Unconfirmed rows read `Not confirmed` rather than a number. |
| **Possible causes, ranked** | Each candidate cause with its confidence label and the reason for it. |
| **Ticket & escalation decision** | Whether the case meets the ticketing policy, and why not when it does not. |
| **Next actions** | The specific checks to run next. |
| **Evidence accounting** | Which observations were used, and why. |
| **Promotion logic** | Whether this case qualifies as a promoted real outage. |
| **Correlation data model** | The raw object behind the case. |

## Result

You can state, without opening anything else, what happened, how certain
Correlix is, who owns the seam, what is affected, and which clock phase the
incident is currently sitting in.

If the case is confirmed and customer-impacting, continue to
[open a ticket from it](/incidents/working-incidents#from-incident-to-ticket).
If it is not confirmed, the aside already names what is missing, and the
[symptom workspace](/investigate/investigate-a-symptom) is where you go looking
for the source that would confirm it.

## Related

- [Work the incident queue](/incidents/working-incidents)
- [How RCA works](/investigate/rca-explained)
- [Rate an RCA case](/investigate/rate-an-rca-case)
- [Incident timing and recovery](/incident-response/rca-time-intelligence)
