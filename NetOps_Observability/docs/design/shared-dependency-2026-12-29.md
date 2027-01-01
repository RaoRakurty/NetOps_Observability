# Finding the shared cause of many failures

Status: 2026-12-30. Reviewed by the owner in two rounds. On 30 December the owner approved that a shared cause may form
the case. Built on a local branch, off by default (`CORR_SHARED_CAUSE`). Not deployed.

## Problem

When one thing breaks, everything that needs it fails too. A dead WAN transport shows up as
lost tunnels, BFD sessions and control connections. A dead spine shows up as lost BGP sessions
and overlay tunnels. A dead RADIUS server shows up as users who cannot join.

The engine has 152 signatures. Each describes one pattern. No step takes many failures and asks
what they all need. Writing one more rule per outage does not end, and each new rule only knows
the outage it was written after.

## Principle

Work top-down, the way the technology works:

1. Every object needs other objects. An application needs a name, a server and a path. A path needs
   links or tunnels. A tunnel needs a transport at both ends.
2. When several objects fail, look at everything they need, directly or through others.
3. The best explanation is the smallest set of needed objects that explains the failures **and** is
   not contradicted by something healthy that needs the same object.

Point 3 is what separates "the transport is down" from "one site lost it": in the second
case other sites still use the transport without trouble.

## What is new and what stays

| Part | Today | Change |
|---|---|---|
| Signatures (152) | Match a pattern of events | Stay. They say **why** an object failed: optics, configuration, certificate, overload |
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
| SD-WAN BFD session | its tunnel | all | RFC 5880, vendor documentation |
| SD-WAN tunnel | the underlay at each of its two ends, valid keys | all | vendor documentation |
| SD-WAN control connection | the underlay it runs over, the controller | all | vendor documentation |
| SD-WAN edge's reach to the other sites | its underlays | any | vendor documentation |
| Underlay of a site | the edge's port, the transport at this site | all | the edge's own transport table |
| Transport at a site | the transport as a whole | all | the edge's own transport table |
| Port channel | its member links | any | IEEE 802.1AX |
| Link | both ports, the medium, power at both ends | all | IEEE 802.3 |
| Access point | its switch port, power over that port, its controller | all | RFC 5415 |
| Wireless client | an access point, authentication, an address | all | IEEE 802.1X, RFC 2865, 2131 |
| Application check | name resolution, certificate, server, path | all | RFC 1034, 8446 |
| Cloud attachment | its circuit or tunnel, its BGP session | all | provider documentation |

"Any" is redundancy: a port channel fails when its last member fails, so one lost member explains nothing
above it.

### Underlay and overlay

Any overlay is built on an underlay: SD-WAN, VXLAN, IPsec, GRE. For SD-WAN:

```
transport -> transport at the site -> port of the edge     (underlay, one per transport)
    -> tunnels to other sites       -> BFD inside each tunnel (up or down; loss, delay, jitter)
    -> connections to controllers   -> routes and policy
        -> applications, over whichever transports are left
```

- **Tunnels or BFD down leads to the underlay first.** BFD tests the tunnel, and the tunnel is only as good as
  what it runs over. The other causes (keys, a policy, the far edge) are considered when the underlay is shown
  to work.
- **BFD also measures.** Loss, delay or jitter that rises on all tunnels of one underlay means that this
  underlay is degraded, although nothing is down.
- **Any number of transports.** Internet, MPLS, a second internet, LTE, satellite: each is one object, and each
  is judged alone. The ones that still work are the evidence against a fault of the edge or the controller.
- **All transports of one site lost** leads to what they share there: the edge, its power, the building's entry.
- **Several transports lost at many sites** means several faults, or one thing below them, such as a carrier that
  delivers both. The report states which of the two is known.
- **The cause is named by the transport, as the devices call it** ("biz-internet is down"), with the sites that
  lost it. No provider name is used or asked for (owner, 2026-12-29). When some sites on the same transport
  still work, the cause is that transport **at the sites that lost it**, not the transport everywhere.
- **A tunnel can join two different transports.** It then needs the underlay of both ends.

**Where the instances come from.** From what is collected already: inventory, neighbor tables,
routing tables, controllers, traces, declared services, and the event itself. A lost tunnel names its two
ends and its transport. A lost BGP session names its peer.

**Objects nobody manages.** A provider network or a cloud region can be named as an object because others
need it. Its inside is never described, and no device in it is ever claimed.

### SD-WAN: what is read and what is missing

Checked on 2026-12-29 against Cisco's design guide, command reference and MIB files, and against this code.
"Built" means written on this branch. The Go part of 2026-12-30 is not compiled or tested yet.

| Fact | Without it | State |
|---|---|---|
| State of each tunnel now, and the last state of a tunnel that nobody lists any more | A transport that stays down is forgotten: of 20 lost tunnels the manager still listed 9 after 7 hours and 5 after 16. An edge forgets them too | Built, one memory of 24 hours for both routes |
| Tunnels down on purpose: shut, or built on demand and idle | They count as failures | Built, except idle tunnels that are shown as plainly down |
| Transport of a lost controller connection in the manager's events | The controller is blamed for a lost transport | Built. The events had it and it was dropped |
| Which end reported a lost connection | A controller's own "default" is taken for a transport | Built |
| Port, transport, state and last-resort role at each edge | A dead port or gateway is not tied to its transport; a resting backup circuit counts as a failure | Built, from the edge over SNMP and from the manager. The manager's answer is read as Cisco documents it for 26.2 and has not been checked against a live one |
| Site of each edge | Two edges lost together are two faults | Built |
| Controller connections that stand now, per transport | Connections that still work cannot clear a controller | Built, over SNMP and from the manager. A connection stands only when no end contradicts it: an edge out of reach keeps an old list in which everything works |
| Why a connection to a controller was lost | A certificate that ran out looks like a dead controller or a lost transport | Built for a refusal (certificate, identity), from the edge's own history over SNMP. Not checked against a real refusal. Open over the manager |
| An edge that uses its neighbour's circuit (TLOC extension) | The dead neighbour looks like a transport fault | Open |
| Delay and jitter per tunnel as events | A slow transport without loss is missed | Open |
| Which tunnels should exist | A tunnel that never came up is not missed | Open |

#### Two routes, each complete by itself

A customer collects SD-WAN telemetry over SNMP **or** from the manager, seldom over both (owner, 2026-12-30).
So neither route may need the other, and both end in the same rows. Nothing behind
`internal/depfacts/routes.go` knows which route a row came from.

**One device, one route.** While a manager lists the sessions of a device, everything about that device comes
from the manager. Otherwise everything comes from the device over SNMP. The two are never mixed for one
device: they can be minutes apart, and a mix shows a state the network was never in.

| Fact | SNMP, traps and syslog | Manager |
|---|---|---|
| Tunnels that stand now | The edge's BFD table | Its list of BFD sessions |
| A tunnel lost | Trap, syslog, or the edge's own history of its tunnels. Each names both ends | Its event |
| Ports and transports | The edge's WAN interface table | Its WAN interface list |
| Connections to the controllers | The edge's control connection table; trap or syslog when one is lost | Its connection list and events |
| Routing sessions with the controllers | The edge's OMP peer table; trap when one is lost | Events only. The standing state is open |
| Site of an edge | The edge's own site number | The same number |

What the SNMP route cannot tell:

- **IOS XE edges answer these tables from 17.6.1a on.** An older one is known only through the edges at the
  other end of its tunnels and through its own messages. A tunnel between two such edges is not listed anywhere.
- **The BFD trap of IOS XE edges (17.8.1a on) is read by the order of its fields.** Their numbers differ between
  releases (17.9 to 17.18 against 26.1); their order does not. No real trap has been captured to check it.
- **An edge that is cut off cannot answer.** Its last reading, in which everything may still work, counts for
  10 minutes. After that only its ports and transports are kept, and the other ends of its tunnels speak for them.
- **With polling alone, a loss is told up to two and a half minutes late** (next section), and only with
  `CORR_POLLED_TUNNELS`, which is off by default.

Not readable from outside: the inside of a transport, whether two transports share a carrier, power at a site,
and the state of an edge that nothing can reach.

The two routes are held together by a test (`src/correlation/test_two_routes_sdwan.py`): the manager's connector writes
the events of invented outages to a file, and the engine must find in them the cause that it finds in the logs of the
devices. Until 2026-12-31 it did not. The manager's event of a lost tunnel names both ends and both circuits, but the
connector kept only the reporting edge, so each edge got a case of its own.

vManage also raises summary alarms, such as "All BFD sessions for the tloc are down". They join the case of the lost
transport and add no loss to it. On their own they find no common cause, and each edge gets a case: the alarm means that
every tunnel of one circuit at one edge is down, which a dead hub causes as well as a dead circuit. The connector reads
events, alarms and tunnel states together, so alarms alone are not expected.

### A lost tunnel, when the edges are only polled

An edge that sends no trap and no log still keeps a history of its tunnels: `bfdHistoryListTable`, the same table
in vEdge (20.9, 20.12) and IOS XE (17.9 to 26.1). Built on 2026-12-31, off by default.

- **A missing tunnel is not a lost tunnel.** An edge takes a lost session off its list within seconds, and a poll
  comes every minute and a half. So nothing is concluded from a row that is gone. The history says "down", with
  the edge's own time.
- **Checked against the log of two edges** (Viptela 20.6.1): 32 of 34 outages in the log were in the history. The
  other two were the oldest of a session whose rows had been reused. The history had 7 outages that the log had
  not: a log message travels over the network that failed.
- **What is no loss.** A session that starts (every one starts in "down"), one an operator shut, one that went to
  sleep, and one that was removed while it worked.
- **It is the trap in another form.** Same kind, same tunnel, same severity, the edge's own time. Trap, log and
  history of one loss are one device's word and never confirm each other.
- **When it is read.** Only after a counter of the edge moved, and only the sessions in which something happened.
  An edge that does not answer is asked three times.
- **Limits.** One row of the table has one colour, and the MIB does not say whose. Both are taken from the list of
  sessions read before; a tunnel that was never listed is counted and not named. In a fast flap two losses can
  carry one time. A hub with thousands of tunnels can take longer to read than the time it is given (60 s); the
  far ends still tell their side. No IOS XE edge has been read yet.

**A reading that is older than the loss.** The state of the network is written every minute from edges read every
minute and a half. A tunnel, or a connection to a controller, that was read as working before the loss could clear
the lost transport until the next reading. Each such row now says when it was read, and one from before the loss
only says that the tunnel exists. A session that left its table while it was read no longer counts as shut on purpose.

### A port and the circuit behind it

An edge reads the state of its WAN ports. A port that is down is itself the cause. A port that is up clears only
itself, and only from the time of the reading on: the transport behind it can still be dead. Until 2026-12-31 the
state "up" was not told, and one lost circuit of one site ended in "the circuit or the port".

### A refused connection

An edge and a controller check each other's certificate, organization and serial number before a connection
stands. When one side does not accept the other, the edge's history of connections says so with a code.

- **A refusal is an answer.** Both sides were heard, so the circuit and the controller work. The table row is
  marked `answered`, and the engine takes everything that the connection needs by its type as working.
- What is left is the certificate or identity of one of the two (`sign-in`). The usual step finds which: all
  edges refused at one controller lead to the controller, one edge refused by all of them leads to the edge.
- **It counts only from its own time on.** An edge whose certificate ran out last week was answered last week.
  That says nothing about a circuit that fails today, so a refusal older than the losses is only a loss.
- Twelve of the codes are read as a refusal. The others (no answer, timeout, changed address, port down) leave the
  connection as lost, for a reason that is not known. "The other side ended it" is read with that side's code.
- A refused connection often leaves the list of current ones. It is then told from the history while the edge
  still tries it: its last attempt is less than an hour old.
- The history is walked only after a connection was lost, and for an hour from then.

The time is the edge's own. A clock that is wrong can itself be why a certificate is refused, and then the
refusal may be told too late or not at all.

### Old readings

A fact that puts an object down, or at rest, while something that needs that object works is an old reading and
is dropped. An event is kept, because it is what the case is about.

### A fault that lasts

A tunnel that stays down sends nothing more. The engine closes a case after 15 minutes without an event,
so on 2026-12-29 the case of a lost transport closed after 25 minutes and the outage went on for 16 hours.

Before a quiet case closes, the engine now asks the rows: is anything that **this case lost** still down?
Then the case stays open for one more quiet period, and the question comes again (`CORR_HOLD_WHILE_DOWN`,
default off; with the shadow on, such closings are only counted: `corr_quiet_case_still_down_total`).

- Only the case's own objects count. Another tunnel, a tunnel at rest or another tenant's holds nothing.
- A reading older than 15 minutes holds nothing: then nobody knows, and the case closes as before.
- Nothing in the case changes. No new evidence, no higher confidence, no other cause.
- A tunnel that every edge dropped from its list counts as down for 24 hours (see "Old readings"). A tunnel
  removed on purpose while it was down therefore holds its case for up to a day.
- It covers what the rows cover: SD-WAN tunnels, controller connections and routing sessions with the
  controllers. A polled BGP or OSPF session that stays down is repeated every 5 minutes where that check is
  switched on (`proactive.py`, `CORR_PROACTIVE_LIVE`, default none). A port that stays down has neither yet.
- After a restart of the engine a held case is read back without its evidence. It is then neither held nor
  closed by the engine, and the daily sweep closes it after 24 hours, as today.

### Layers in the answer

The answer is the lowest object that explains the rest, with the chain above it: how many objects of each type
failed, how many must have failed unreported, and how many still work. The last number is what clears the
layers further down.

## The step

For each case:

1. Collect the failed objects and everything they need, up to a fixed depth and count.
2. For each needed object, count three things: failures it explains, healthy objects that need it too
   (evidence against it), and objects that need it but whose state is unknown.
3. Take the smallest set that explains the failures. Between two equal answers take the more specific one:
   the transport at one site before the transport as a whole.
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
| One transport down, with two, three and five transports in use | One site's circuit down, seen by every other site |
| One transport down at some sites only | A tunnel between two different transports |
| One transport degraded, none down | A busy application on a healthy transport |
| Every transport of one site down | A controller down while all tunnels work |
| Spine or route reflector down | Two unrelated faults in the same minute |
| Access switch down, with its access points | A lost member of a redundant pair |
| RADIUS, DHCP or DNS server down | One wrong client or one wrong record |
| Private circuit to a cloud down | An application fault behind a healthy circuit |
| Firewall or load balancer down | Missing telemetry that looks like a failure |

Measured for each: right object, wrong object, "not known", and the time it takes.

## Order of work

1. Dependency table and its loader, with checks that every row has a source.
2. The step, **in shadow**: it writes its answer beside today's result and changes nothing
   (`CORR_SHARED_CAUSE_SHADOW`, default off). It also answers once per reading of the network without any case.
3. Compare both on the scenarios and on stored cases. Report where it is better, equal and worse.
4. The shared cause forms the case (`CORR_SHARED_CAUSE`, off by default). Built, see
   [The shared cause forms the case](#the-shared-cause-forms-the-case).
5. The set-aside scenarios: done, see [Set-aside scenarios](#set-aside-scenarios). Next, the owner decides whether to
   switch it on. The hand-written controller case goes after that.

## Comparison on stored cases (2026-12-30)

All 481 lab cases of seven days, asked again offline. Events only: that lab build writes no reading of the
network, so no answer was cross-checked. 24 cases lost an object the step knows. The others are about delay,
loss, load and other things without a row, and the step says nothing about them.

Two outages of one transport are in that week, and the cause of both is known:

| Outage | Events used | Engine today | Shared cause |
|---|---|---|---|
| Internet transport, 06:34 | SNMP and syslog alone | **No case.** 17 lost tunnels, each a single warning | The transport, 17 losses explained |
| Internet transport, 06:34 | Manager alone | 2 cases, both name the controller connection | The transport, 20 losses explained |
| MPLS transport, 18:31 | SNMP and syslog alone | 15 cases, none names the transport | The transport, 14 losses explained |
| MPLS transport, 18:31 | Manager alone | 4 cases, none names the transport | No answer: these events name no tunnel |

Better in three rows, equal in one, worse in none. Two outages are few, and both were known while the step was
built. Invented networks are in [Set-aside scenarios](#set-aside-scenarios). Three more cases come from the failure of the whole lab at 07:00.
The step names single edges there; nobody has checked that answer.
Nine cases are one lost BGP session each, where the step can only say "the session, or one of its two ends".

What the comparison changed in the step:

- **An outage is cut into many cases**, most with one tunnel, and one tunnel does not show what failed. A case is
  now judged with everything its tenant lost within 5 minutes of it, and is told only the causes that explain its
  own objects.
- **A recovery cleared the transport.** After two minutes the tunnels were back, and "works again" was read as
  "worked all along". What comes back after the fault began had failed itself.
- **Losses without a case are asked about too.** `corr_shared_cause_shadow_no_case_total` counts shared causes
  of which no case holds a single loss.

What it means for step 4: leading the report is not enough. **The shared cause has to form the case**: one case
for the outage, with all its losses, opened when several objects fail together although each alone is only a
warning. That changes what opens a case. The owner approved it on 30 December, off by default.

## The shared cause forms the case

`common_cause.py` judges one tenant's window, `common_causes.py` runs it in the engine, once for each epoch.

| Rule | Value |
|---|---|
| Lost objects that one cause must explain | 3 or more, within 5 minutes |
| Devices that reported a loss | 2 or more |
| Objects that need the cause and stayed silent | fewer than those that were lost |

What it does:

- **Joins.** The losses get links of rank 6 (inferred). Such links group events and never confirm anything.
- **Opens.** Losses with a common cause open one case, although each alone is only a warning.
- **Names.** "WAN transport biz-internet is down". Signatures stay below it. A signature with better support keeps
  the first place.

What it never does:

- It never says "confirmed". It says "suspected", or "likely" when something that was being watched could have
  spoken against the answer and did not.
- When two causes explain the losses equally well, the title only counts the losses and the text names both. A hub with
  its spokes is the usual example: the hub's circuit, or the transport.
- When two transports fail together, it names both and says that it sees nothing they share.
- The case is recovered only when every lost session is back.

The answer is stored in the case, because a replay has no state of the network to judge from. The name of the cause is
part of the hypothesis id (`sig.shared-cause.transport|WAN transport mpls is down`): lists of cases read the id only.

**The real outages again, SNMP and syslog alone, no reading of the network:**

| Event | Without | With |
|---|---|---|
| Internet transport, 29 December 06:34 | 1 case, "SD-WAN controller unreachable" | 1 case, "WAN transport biz-internet is down", 17 tunnels |
| MPLS transport, 29 December 18:31 | 3 cases, none names the transport | 2 cases, one is "WAN transport mpls is down", 14 tunnels |
| Whole lab, 30 December 06:57 | 3 cases, none names a transport | 2 cases, one names both transports |

These numbers come from one run over each event, not from the lab engine at work, so the column "Without" differs from
the comparison above. The cause of the third event is not known. All answers are "suspected": the lab build writes no
reading of the network. All three events were known while this was built, so they prove no accuracy.

**Cost.** One transport lost in a full mesh: 190 tunnels 0.1 s, 1,770 tunnels 0.5 s, 4,950 tunnels 1.5 s,
11,175 tunnels 3.5 s. Above 20,000 failed objects there is no answer; that is logged and counted
(`corr_shared_cause_errors_total`).

### Set-aside scenarios

22 invented networks, kept as `src/correlation/test_common_cause_networks.py`. The expected answer of each was written before the first run and has not been changed, and the
step was not changed to fit them. They cover SD-WAN with two and three transports, hub and spoke, a data centre fabric,
a routed core, maintenance, and faults that have no common cause. The step and the scenarios have the same author, so
this is no independent review.

- **First run: 21 of 22.** The miss was two unrelated faults in one case. The fault was in the scenarios: every event
  carried the address of the template it was copied from, so everything looked related and some passes were too easy.
- **Second run, each event with only its own names: 22 of 22.** Each named case held all the losses of its cause, and
  the two unrelated faults were two cases.

One weakness they show: when nothing tells which tunnels still work, a transport that failed at three of eight sites is
reported as "WAN transport silver is down". The answer is "suspected", but the title says too much. With a reading of the
working tunnels it names the three sites.

**Before it is switched on:** the user documentation, and the owner's word on the responsible team
of a lost transport (today "carrier").

## Limits

- It can only use dependencies that are known. Of the 265 event kinds the signatures read, 45 have a layer
  today, some on purpose. The gaps must be listed, not guessed.
- Where all objects need the same two things, it cannot choose between them.
- Few objects give weak answers. Two sites that lose their tunnel do not tell which end failed.
- Cost was measured on invented full meshes only, not on a large real network.
- Three or more losses on two or more devices are needed. A network with two sites gets no such case.

## Related

`SDWAN_OVERLAY_TOPOLOGY_2026-10-10.md` (transports as objects) and the design for network state over
time (which dependency was in force when the fault began). This step uses both and replaces neither.
