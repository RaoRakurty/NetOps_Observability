<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# How our terms relate to RFC 8632, RFC 8345 and RFC 9940

Written on 2026-12-27 from the published texts. It explains our terms and names the differences.
Correlix does not implement these data models and does not claim compliance with them. RFC 9940 is
an informational list of terms; nothing can comply with it.

## Terms: RFC 9940, Some Key Terms for Network Fault and Problem Management (April 2026)

| RFC 9940 | Correlix | Difference |
|---|---|---|
| Event, Change | a signal (`signals.py`) | We also call a measured departure from a baseline an event. It has a start and an end. |
| Relevance | the event registry (`significance.py`) | Activity such as a login is kept, can be searched and can join a case. It never opens one. |
| Fault | the *fault* claim of a report: observed, suspected, confirmed | The RFC does not grade it. "Confirmed" means that two independent sources agree. It says nothing about the cause. |
| Problem | an open case | The RFC says a problem may need action. A case also holds the evidence and the possible causes. |
| Incident | a case with measured service impact | A case without measured impact is a fault, not a service incident. |
| Symptom | an event that supports a possible cause | The same. |
| Cause | the *root cause* claim: not determined, possible | "Likely" and "confirmed" exist as levels. No case reaches them today, because no evidence of a cause itself is collected. |
| Transient, intermittent | one fault period, or several of the same fault | We count periods of a fault, not messages. "Repeated fault — cause unknown" is what several periods show. |

## Lifecycle: RFC 8632, A YANG Data Model for Alarm Management (September 2019)

| RFC 8632 | Correlix | Difference |
|---|---|---|
| The system clears an alarm; an operator cannot | recovery comes from evidence only | The same. An event without a clear message ends when its measurement is normal again. Some events have no end at all; the coverage matrix names them. |
| An operator closes an alarm, cleared or not | a case is closed by a person or by its lifecycle | The same separation. Closing a case does not say that the service is back. |
| Cleared is a flag, not a severity | recovery is a claim of its own | The same. |
| A list of status changes per alarm | versions of a case, and its fault periods | We keep every version. |
| Alarm = resource, type and qualifier | event = object, kind and time | A case groups many of them. The RFC has no such object. |
| Root-cause resources are a hint | possible causes, ranked | The rank is a strength, not a probability. |
| Impacted resources | affected services and devices | We list only what a measurement or a stored relationship shows. |

Missing data is not a recovery. The RFC does not treat monitoring that stops; we report it as
"no longer observed", which is a different claim from "recovered".

## Topology: RFC 8345, A YANG Data Model for Network Topologies (March 2018)

RFC 8345 has networks, nodes, links and termination points. A link is point-to-point and has one
direction. A supporting network, node or link is the underlay of another. Our relationships
(`path_graph.py`) carry the owner, the source, the time and the strength of the evidence, which
RFC 8345 leaves out. It says nothing about validity in time or about faults.

| Relationship | Today | What is open |
|---|---|---|
| contains | a port belongs to its device, from the identity of both | a bundle and its members are not joined |
| connected_to | link reports (LLDP, CDP) and BGP-LS, `topology_link`. No direction | the engine gets the pair of devices, without the ports and the time of the report. Old topology data is marked as a whole |
| forwards_to | hops of a measured path, in order, `PATH_HAS_HOP` | the direction answer does not name the destination, the VRF or the time of the trace |
| depends_on | a service and its endpoint, `SERVICE_EXPOSED_BY_ENDPOINT`, valid from and to | a dependency between two services is evidence, not a relationship |
| runs_over | a tunnel mark on a hop of a measured path (`tunnel_ingress`, `tunnel_egress`); a wireless tunnel to its controller | an overlay tunnel endpoint is not joined to its underlay links |
| protected_by | none | a standby path or device is not a relationship. A redundancy group is only read from events |

- An address is never enough for a relationship. An endpoint names its network context, so the
  same address in two VRFs or with two owners stays two endpoints.
- A shared name or address is only a candidate (rank 7). It never confirms a fault.
- A handoff between two owners (a seam) is suggested, then accepted or rejected by a person. An
  accepted seam states who owns what. It does not prove that this handoff caused a fault.
- A case stores the relationships it used, so it can be replayed as the network was then.
