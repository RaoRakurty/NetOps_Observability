<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Checks over the SD-WAN tunnels, revision 2

A result of these checks is a **measurement of one tested path at one time**. It does not locate a fault.

## What is known about the tested paths
Device names are letters. Looked up on edge A on 27 December, for ICMP from the checking point's network to each destination.
This is the device's **computed choice at that time**. It is not proof that a packet took that tunnel, and it says nothing
about another time, another protocol or another class of traffic. The policy in force was not recorded.

| Check | Tunnel the lookup named | Other tunnel available |
|---|---|---|
| Edges B, C, D, E | private WAN | internet |
| Edge F | internet | private WAN |
| Edge G | internet | none |
| Edge H | private WAN | none |
| Control: edge A itself | none, local | - |

"None" names the tunnel that the tested path uses. It does not say where a failure is.

## How a result is read
| Control | Remote checks | What may be said | What stays open |
|---|---|---|---|
| fails | all fail | A shared failure on the checking side is **suspected** | Its exact place and its cause |
| no results | no results | **Unknown.** The check did not run, or its result was not collected or not delivered | Which of the three. Never "the checking point stopped" |
| passes | one fails | The end-to-end check to that destination failed | The tunnel, the far site, a filter and the destination itself |
| passes | one fails, tunnel sessions up | The check failed **although** the sessions are up. A session that is up does not prove that this traffic is forwarded | Forwarding in the tunnel, the way behind it, a filter, the destination |
| passes | all fail | Something these paths share is worth checking first | Which shared part. No transport or overlay is named without its own evidence |

Customer impact: none of these shows it. ICMP to a loopback is not a customer's application.

## An earlier period, read again
In one week the path trace had no reply from all eight checks, control included, in three periods of about 13 to 18 hours. Reading: a shared failure on the checking
side is suspected. Place and cause were not established. In the last period some restarts were logged shortly before the replies returned: a coincidence in time, not a proven cause.

## The two ways a check result travels
| Step | Path trace | Digital Experience check |
|---|---|---|
| Runs in | `prober`, every 60 s | `prober`, every 60 s per target |
| Setting | "Path discovery" on the Features page (`FEATURE_TRACEROUTE`) | `FEATURE_DEM`. Lab: `true` since 27 December. Installed default: `false` |
| Result is stored | Numbers `probe_path_reached`, `probe_path_length`, `probe_hop_rtt_ms`; the path itself in the path store | Numbers `dem_probe_*` |
| Event | **None.** The code never creates one | One event for each result, good or bad |
| Transport | None | HTTP to the Vector input `probe_in`, then `probe_normalized`, then the queue `netops.probes` |
| Correlation | Uses the path as context: which devices lie on the way. A trace that does not arrive starts nothing | Reads each result: loss, delay, recovery, "no longer reports" |

Turning on one setting does not affect the other. The two watch the same eight destinations from the same place, so an
event from the trace would repeat what the check already says and would not be a second witness. I propose **not** to add one.

## Defects found in the second way, corrected locally
| Defect | Effect | Correction |
|---|---|---|
| Both `api` and `prober` ran the checks | Every check ran twice, and both wrote into one series | Only the prober runs them |
| One failed delivery lost the result | The check that failed in a bad moment was the one that got lost | Up to 3 tries. In a long outage 1 try, so the next round is not held up |
| A repeated delivery would count twice in the delay baseline | A small error in the baseline | The engine drops a second copy of the same result |
| Every check said it ran on a machine named "synthetic" | Two checking points could never count as two | The checking point's own name is used |

Delivery measured in the lab with the **old** build: see [delivery.md](delivery.md). The corrected build is not on the lab.
