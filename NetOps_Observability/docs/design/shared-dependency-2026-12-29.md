# Finding the shared cause of many failures

Status: design for review, 2026-12-29. Nothing of it is built.

## Problem

When one thing breaks, everything that needs it fails too. A dead provider network shows up as
lost tunnels, BFD sessions and control connections. A dead spine shows up as lost BGP sessions
and overlay tunnels. A dead RADIUS server shows up as users who cannot join.

The engine has 153 signatures. Each describes one pattern. No step takes many failures and asks
what they all need. Writing one more rule per outage does not end, and each new rule only knows
the outage it was written after.

## Principle

Work top-down, the way the technology works:

1. Every object needs other objects. An application needs a name, a server and a path. A path needs
   links or tunnels. A tunnel needs a transport at both ends. A transport needs a provider.
2. When several objects fail, look at everything they need, directly or through others.
3. The best explanation is the smallest set of needed objects that explains the failures **and** is
   not contradicted by something healthy that needs the same object.

Point 3 is what separates "the provider is down" from "one site lost its circuit": in the second
case other sites still use the provider without trouble.

## What is new and what stays

| Part | Today | Change |
|---|---|---|
| Signatures (153) | Match a pattern of events | Stay. They say **why** an object failed: optics, configuration, certificate, overload |
| Layer of an event (`layers.py`) | Orders two events | Stays as the fallback where no dependency is known |
| Topology and grounding, stage 4 | Says that two objects are related | Also says **which one needs the other** |
| Cause and effect of a signature (`direction_expect`, 80 signatures) | Text that nothing reads | Becomes rows of the dependency table |
| Shared cause, stage 6 | One hand-written case (a lost SD-WAN controller) | One general step. The hand-written case becomes a row and is removed |
| Confirmation rules, stage 7 | Two independent measurements | **Unchanged.** A shared cause is "suspected" until they are met |
| Report | Chain from the leading signature | Chain from the dependencies: cause first, effects below |

It is one step inside the existing engine. It is no second engine and no second report.

## The dependency table

Data, not code. One row says what one type of object needs, taken from the standard that defines it.

| Object | Needs | Any or all | Source |
|---|---|---|---|
| BFD session | the path it tests, both ends | all | RFC 5880 |
| BGP session | a route to the peer, both ends | all | RFC 4271 |
| VXLAN tunnel endpoint | a route to the other endpoint | all | RFC 7348 |
| IPsec tunnel | a path between the outer addresses, valid keys | all | RFC 4301, 7296 |
| SD-WAN tunnel | the transport at both ends | all | vendor documentation |
| Port channel | its member links | any | IEEE 802.1AX |
| Link | both ports, the medium, power at both ends | all | IEEE 802.3 |
| Access point | its switch port, power over that port, its controller | all | RFC 5415 |
| Wireless client | an access point, authentication, an address | all | IEEE 802.1X, RFC 2865, 2131 |
| Application check | name resolution, certificate, server, path | all | RFC 1034, 8446 |
| Cloud attachment | its circuit or tunnel, its BGP session | all | provider documentation |

"Any" is redundancy: a port channel fails when its last member fails, so one lost member explains nothing
above it.

**Where the instances come from.** From what is collected already: inventory, neighbor tables,
routing tables, controllers, traces, declared services, and the event itself. A lost tunnel names its two
ends and its transport. A lost BGP session names its peer.

**Objects nobody manages.** A provider network or a cloud region can be named as an object because others
need it. Its inside is never described, and no device in it is ever claimed.

## The step

For each case:

1. Collect the failed objects and everything they need, up to a fixed depth and count.
2. For each needed object, count three things: failures it explains, healthy objects that need it too
   (evidence against it), and objects that need it but whose state is unknown.
3. Take the smallest set that explains the failures. Between two equal answers take the more specific one:
   a site's circuit before the whole provider.
4. If two answers stay equal, say so and name the test that separates them.
5. Try the signatures on the object that was found, to learn why it failed.

Failing at the same time supports an answer. It is never enough alone: two objects that share
nothing known are two faults.

While the shared object stays down, its state holds the case open, even when no new event arrives.

## How we know it is generic

- **No names in the code.** The step may not contain a vendor, a protocol, an event kind or a transport
  name. A test fails the build if it does.
- **A new technology is new rows.** If one needs a code change, the design has failed for it.
- **Blind test.** The step is built with half of the scenarios. The other half is written first, put
  aside, and run once at the end without changes to the step.
- **Invented networks** of different sizes and vendors. The recorded lab outage is one scenario of many
  and decides nothing.

| Must find | Must not be fooled by |
|---|---|
| Provider transport down | One site's circuit down, seen by every other site |
| Spine or route reflector down | Two unrelated faults in the same minute |
| Access switch down, with its access points | A lost member of a redundant pair |
| RADIUS, DHCP or DNS server down | One wrong client or one wrong record |
| Private circuit to a cloud down | An application fault behind a healthy circuit |
| Firewall or load balancer down | Missing telemetry that looks like a failure |

Measured for each: right object, wrong object, "not known", and the time it takes.

## Order of work

1. Dependency table and its loader, with checks that every row has a source.
2. The step, **in shadow**: it writes its answer beside today's result and changes nothing.
3. Compare both on the scenarios and on stored cases. Report where it is better, equal and worse.
4. Only after approval of that comparison: it leads the report, and the hand-written controller case goes.

## Limits

- It can only use dependencies that are known. Of the 265 event kinds the signatures read, 45 have a layer
  today, some on purpose. The gaps must be listed, not guessed.
- Where all objects need the same two things, it cannot choose between them.
- Few objects give weak answers. Two sites that lose their tunnel do not tell which end failed.
- Cost on a large network is not known. The shadow phase measures it before the step may lead.

## Related

`SDWAN_OVERLAY_TOPOLOGY_2026-10-10.md` (provider transports as objects) and the design for network state over
time (which dependency was in force when the fault began). This step uses both and replaces neither.
