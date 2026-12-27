<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Lab checks over the SD-WAN tunnels

Device names are letters. Checked read-only on 27 December.

## What was found
Eight checks exist since November. The checking point is in the service network of edge A. Seven checks go to an address in
the same service network at another site, and edge A routes them only through IPsec tunnels. The edge's own path lookup
names the tunnel that each check uses. The eighth stays on edge A and serves as the control.

| Check | Tunnel used now | Other tunnel to that site |
|---|---|---|
| Edges B, C, D, E | private WAN | internet |
| Edge F | internet | private WAN |
| Edge G | internet | none: this check tests one tunnel |
| Edge H | private WAN | none: this check tests one tunnel |
| **Control:** edge A itself | none, local | - |

## Definition
| Item | Value |
|---|---|
| Source | One checking point, in the service network of edge A |
| Service | ICMP echo and an ICMP trace. They show that the path carries ICMP, not that an application works |
| Interval | 60 seconds for each destination, as today |
| Limit | The same eight destinations. No load test, no change on a device |
| Proof of the tunnel | The edge's path lookup, once a day and at each failure |

## How a result is read
| Control | Checks to other sites | Meaning |
|---|---|---|
| Fails | All fail | The checking point or its local edge failed. **Nothing is said about the tunnels** |
| No results | No results | The checking point stopped: unknown, never "failed" |
| Passes | One fails | The path to that site failed. Only for edges G and H does this name one tunnel |
| Passes | One fails, its tunnel sessions are up | The far site or its service network, not the tunnel |
| Passes | All fail | A common part: the transport of edge A, or the overlay |

None of these shows customer impact. That needs a check of a real service at a site. None is defined yet.

## A gap that this showed
In one week all eight checks, the control included, had no reply for three periods of about 13 to 18 hours. By the table this is
the local side, not a tunnel. Correlix raised no event from these checks: a trace that does not arrive is stored as a number
only. The Digital Experience checks do send failures to the engine, but they are off in the lab.

Correlix does not apply the control rule itself. If the local side fails while those checks are on, the engine could blame a
path. This must be added before production.
