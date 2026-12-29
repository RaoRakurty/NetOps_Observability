---
title: How root-cause analysis works
description: What an RCA case is, the verdict ladder, how evidence is graded, and why a verdict names a seam instead of a team.
page_type: concept
sidebar_position: 2
---

# How root-cause analysis works

An **RCA case** is the object the correlation engine produces when observations
from the same window and the same scope appear to share a cause. It carries a
verdict, the evidence behind it, the party that owns the fault, and what is
still missing. Correlix does not open an RCA case for every observation, and it
does not raise a verdict beyond what the evidence supports.

## How it works

The engine groups observations, ranks hypotheses against its signature catalog,
and then grades the leading hypothesis by **how many independent sources saw
it**. Independence is the whole test. Ten repetitions of one source are one
source, and the case header says so: repetition is drawn as density, never
counted as a second opinion. The console calls each piece of evidence an
**observation**, and a vocabulary check in the product's own test suite keeps
the older word off the screen.

A second observation confirms a fault only when it shows the same problem on the
same object, or on an object that the inventory or a measured path ties to it:

- **One device is one source.** Its log, its traps, what Correlix polls from it
  and what its controller relays are the same device speaking about itself.
- **Load is background.** Traffic volume, processor load and memory use support
  an explanation and never confirm it, unless the fault is the load itself.
- **A port speaks for itself.** Errors on another port confirm nothing. Errors on
  the port at the other end of the link do, when the inventory knows both ports.
- **A BGP session has two ends.** Reports from both routers confirm it when each
  names the other. Two different sessions that fail together are two events.

### The verdict ladder

| Verdict | What it means |
|---|---|
| `confirmed` | Two independent, related sources show the fault. This confirms the fault, not its cause: the case names a possible cause, if the evidence supports one, and the team to check it. |
| `suspected` | The evidence points to a fault, but no two independent, related sources confirm it yet. The report gives the reason, for example that recent traces of a failed check took different ways, or that the checking point also fails toward places no fault explains. |
| `undetermined` | No cause has enough supporting evidence yet. |
| `contradicted` | The leading cause was ruled out by discriminating evidence. |
| `recovered` | The incident has cleared. |

The header states the reason for the verdict in words and never as a
percentage. A confirmed case reads `Confirmed`, followed by the count of
independent sources that cross-checked it. A single-source case names the one
source that saw the fault and states that a second independent source is needed
to confirm. A case with no supported cause reads `Not confirmed`, followed by
the reason that no cause has enough supporting evidence yet.

`contradicted` is a result, not a failure. Ruling a cause out with evidence is
worth more to the next operator than leaving it open.

### What a failed check can and cannot tell you

A check is one measurement from one place. When it fails, no answer came back.
It does not show which part of the path failed, and it does not show that users
are affected.

- **One failed check, nothing else recorded:** the case reads "cause not
  determined" and asks you to repeat the check from a second place. A cause such
  as "IPsec tunnel down" appears only when the tunnel, or another device,
  reports an event of its own.
- **Every check from one place failed at about the same time:** the case reads
  "Shared failure on the checking side". Test the gateway of that place first.
- **No result at all** is not a failure. The present state is unknown.

Give every checking place at least one **control target**: an address close to
it that does not use the path you want to watch. When the control answers and
the others fail, the checking place itself is not the cause.

### How evidence is graded

Every classified observation carries the fidelity of the parser rule behind it.
The ladder, strongest first:

| Tier | Badge | What it means |
|---|---|---|
| `live_validated` | live validated | Confirmed against live device output. |
| `lab_validated` | lab validated | Confirmed against a lab capture. |
| `doc_claimed` | doc claimed | Vendor documentation only, unconfirmed on the wire. |
| `code` | unverified | Defined in the product, not yet confirmed against a device. |

A row that fuses several rules is graded at the **weakest** tier it contains, so
one unproven rule cannot ride on a proven one. A `doc_claimed` rule can support
a verdict but never confirm it. A row whose rules declared no fidelity renders
**no badge at all**: an absent grade is not a bad grade, and inventing one would
be a claim about the parser that nobody made.

### Who owns the fault

A verdict names the **seam** where ownership changes hands and the party
responsible for it, such as an ISP, a carrier, a cloud provider or an
application team. Correlix never names a generic "NOC" as the owner of a fault.
Where the evidence has not narrowed the seam at all, the case says the owner is
not yet narrowed and routes the case to triage, which is an honest statement
about the evidence rather than an assignment.

## The honest limits

- **A verdict may be a possibility.** An unconfirmed case with a leading
  hypothesis reads `Not confirmed - possibly because of X`. That phrasing is
  correct product behaviour: it hands the operator the best hypothesis and the
  fact that it is unproven, instead of a dead end.
- **Blast radius is not counted when it is not measured.** Where no impact
  telemetry attached, the **Affected** row reads `Not yet determined`. It is
  never a bare `0`, because zero affected devices is a claim nothing measured.
- **Wireless clients are counted only from their own failure.** The impact
  table's **Wireless clients affected** row counts a client only when the case
  holds that client's own failed or degraded onboarding, as the wireless
  controller reported it. A client that was merely associated to an access
  point that failed is not counted. A session from a client with no stable
  identity (a randomized MAC address) is never counted as a client: the row
  says how many such sessions failed and that no client count can be stated.
  With no client failure in the case the row reads **Not measured**, never `0`.
  A client is not a user: no user count is derived from it.
- **An empty list means not evaluated, not clean.** A case with no evidence in a
  panel says which source was quiet and which source was never wired.
- **Confidence is the engine's opinion of itself.** The only external measure of
  RCA quality is the operator verdict recorded on the case. See
  [Review and rate an RCA verdict](/investigate/rate-an-rca-case).

## Related

- [Read an RCA case](/investigate/read-an-rca-case)
- [Investigate a symptom](/investigate/investigate-a-symptom)
- [Events and incidents](/incidents/overview)
- [Glossary](/reference/glossary)
