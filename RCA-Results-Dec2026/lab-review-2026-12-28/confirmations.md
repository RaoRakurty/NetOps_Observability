<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# What may confirm a fault (decisions 6 and 7)

Engine 3.22.0, in draft pull request 661 since 28 December, evening. Not in the lab. It only lowers verdicts: every case, every event and the leading explanation stay, and the report gives the reason.

## The rule

The second observation must show the **same condition** on the **same object**, or on one that the inventory or a measured path ties to it, and must come from **another origin**.

| Before (3.21.0) | Now |
|---|---|
| A log and a poll of one router were two sources | One device is one source, whether a log, a trap, a poll or its controller reported it |
| Traffic volume, port load, processor or memory could complete a confirmation | They support an explanation and never confirm, unless the signature is about that load |
| Errors on any port of the router confirmed a link fault or a lost neighbor | Only the same port, or the port that the inventory names at the other end of the link |
| Any two BGP events of a case confirmed each other | Only two events about one session, where each router names the other |

**How decision 6 was handled.** `CORR_ORIGIN_OBSERVER` was not simply switched on. Its code was read, and 321 inputs were replayed four ways: old and new engine, each with the setting off and on. It is on by default now. `0` brings the old counting back.

## Every changed verdict

119 stored examples, the scorer of 3.21.0 against 3.22.0 on the same input: **51 confirmed before, 35 after**. All 16 go from confirmed to suspected with the same leading explanation. Nothing went up.

| Signature (example) | First observation | Second observation | Reason |
|---|---|---|---|
| BGP session lost | a router logs a lost session | its processor is busy | load; same router |
| Slow internet path | two checks are slow | traffic on the WAN port changed | load; two checks are one kind of evidence |
| EVPN loop | a switch logs a moving address | traffic on its port changed | load; same switch |
| Gateway takeover | the gateway moves | traffic on its port changed | load; same switch |
| Moving address, two examples | the address moves, or spanning tree changes | traffic on its port changed | load; same switch |
| Spanning tree change | the tree changes | traffic on that port changed | load; same switch |
| VTEP unreachable | a switch lost a tunnel endpoint | traffic on its loopback changed | load; same switch |
| Web application, two examples | a web check fails | traffic to the application changed | traffic does not show that users see the failure |
| IS-IS neighbor, OSPF neighbor | a router logs a lost neighbor | errors on one of its ports | the event names no port; same router |
| Link fault, three examples | a router logs a port going down | errors on the same port, polled | right port, but one router speaking twice |
| Firewall session owner | a firewall logs a mismatch | uneven flows on the same pair | one origin |

Outside these 119, two more test examples went down: a drop of Teams traffic beside a failed check (load), and a last-mile circuit that only its own edge router reports (one device).

**Labels.** The files were renamed to what they show, and their expected verdict was corrected. For six signatures an example was added that does hold a second witness, and it confirms: both routers report one BGP session; a check loses its answers through the device that reported the fault; both ends of a link count errors; an application counts its own failed requests.

**With the new rules taken away, the engine gives the stored results of 3.12.0 byte for byte.** So nothing else moved.

## Five signatures that can no longer be confirmed

**Accepted by the owner on 29 December, for the lab candidate** (decision 7).

The product keeps a list of signatures that can reach "confirmed" with what it collects. It went from **35 to 30**. Its floor says that lowering needs a decision of the owner; I lowered it from 32 to 30 on the strength of your point 4.

| Signature | What a confirmation would need |
|---|---|
| Slow internet provider | A second kind of measurement of the same path, for example from the provider's side |
| IS-IS neighbor lost | The event from the router at the other end |
| Moving MAC address | A second switch that sees the same address move |
| Local DNS resolver | Failed or slow answers counted by the resolver itself |
| Access point cannot join its controller | The controller and the access point's switch port both reporting it |

They open cases as before, as suspected.

## What this does not show

- **No real case was corrected by it.** 202 stored windows of the lab give the same 122 results with both engines, 91 suspected and 31 undetermined. None was confirmed. The lab has no confirmed case today either (99 cases).
- **BGP from both ends works only where a router knows its peer as a device.** A peer known by its address alone does not count (tracker 563).
- **Traffic to exactly the failing application is treated as load too.** A rule for the direction of the change would need its own examples.
- "Confirmed" says that two independent witnesses saw the same fault. It never says that the root cause is known.
