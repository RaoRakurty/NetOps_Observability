# SD-WAN of other vendors, read as deep as Cisco's

Status: design of 2026-12-31. The owner asked for Fortinet, Versa and Palo Alto at the level of Cisco Catalyst
SD-WAN. This builds on `shared-dependency-2026-12-29.md` and changes nothing in its step.

## Problem

Until today no message of these vendors was typed. A lost tunnel, a dead port and a lost BGP session of a
FortiGate or a Palo Alto firewall all became "device alarm", and so did "tunnel up". So no case could form
around a lost transport, and a port was sometimes read under a wrong name.

## What "as deep as Cisco" means

1. A lost tunnel is read from syslog and from a trap, with both ends and the circuit.
2. A lost routing session, a lost WAN port and a lost controller are each read as their own layer.
3. Many losses on one circuit make one case that names the circuit.
4. A recovery, a planned shutdown and poor quality are told apart from a fault.
5. The vendor's manager is a second route that is complete by itself.
6. Each of these is tested on invented networks in that vendor's own wording.

## What differs between the vendors

| | Cisco Catalyst | Fortinet | Palo Alto PAN-OS | Prisma SD-WAN | Versa |
|---|---|---|---|---|---|
| Name of a transport | The colour, the same at both ends | None. A number in ADVPN 2.0 (`transport-group`), in no message | None. The link tag is a policy group | The WAN network | The transport domain. A circuit name is local |
| A lost tunnel names | Both ends and both colours | Its own port, both addresses, a local tunnel name | A tunnel name that holds the local port, the serial number of the other firewall and its port | Both devices, sites, circuits and WAN networks | Both devices and both circuits |
| Controller | Holds routes and keys | None. FortiManager only configures | None. Panorama only configures | Holds the keys, for about three days | Holds routes |
| Routing over the tunnels | OMP, to the controllers | BGP inside the tunnels | BGP inside the tunnels | BGP at the site | BGP to the controllers |
| Quality | Loss, delay, jitter over the manager | Syslog, off by default | No message found | Trap and manager | Alarm |

Two conclusions:

- **The order of the layers is not the same everywhere.** At Fortinet and Palo Alto the routing needs the
  tunnels; at Cisco the tunnels need the routing. So the cause is found by what needs what, never by the number
  of a layer.
- **Losing the manager of Fortinet or Palo Alto is no fault of the network.** Nothing in the table may need it.

## The objects

Three objects are new. None of them names a vendor.

| Object | What it is | Needs |
|---|---|---|
| `circuit` | The WAN line behind one port of one device | the port; its transport, when a row names it |
| `far end` | An address that tunnels are built to | the circuit it belongs to, when a row names it |
| `tunnel end` | A tunnel as one of its two devices tells it | the circuit at this end and the far end |

- **A tunnel told by one end is enough.** The far end is then only an address. Forty branches that lose their
  tunnels to one address lead to that address, and to the port behind it when the address is a known one.
- **The names join themselves.** The addresses of the ports are known to the inventory. A row
  `address` says "203.0.113.1 is port wan1 of hub-1", and then both ends of a tunnel meet in the same two circuits.
- **A transport is named only by a row that names it**: the vendor's own name for it (WAN network, transport
  domain, transport group), or the operator's. Equal circuit names at two sites do not make a transport.
- Without such a row the case names what it can: the circuits that failed, or the far ends that do not answer.

### Versa, as built on 2026-12-31

| Object | What it is | Needs |
|---|---|---|
| `named circuit` | A circuit as one site names it | its device; its port, when a trap names it; its transport, when a row names it |
| `overlay path` | A tunnel between one circuit of each of two sites | both circuits |

- **One path is one object**, whichever end tells it and for however many traffic classes. A clear keeps the name of
  its alarm ("down"), so up or down is read from the class and the text, and on a trap from its number.
- **The line belongs to the device it names.** Versa Analytics sends the alarms of all devices on. The tenant comes from
  the sender's channel, never from `tenantName`.
- **A network that is lost everywhere is told by its far ends**, because no message names the network. It gets one name
  once Director's transport domains are read.
- **Two devices must tell the loss.** By default only the controllers send the alarm of a lost path. A circuit of one
  controller is then told by that controller alone and makes no shared cause. The branches must send it too.
- **Versa Director is a route of its own** (`src/backend/nms/versa_director.go`). Its alarms carry the same texts, so a path has the
  same name on every route and counts once when a customer has more than one. A branch that a controller lost is told from
  the branch's side, as for Cisco. An alarm that is gone from the list is not a recovery: only a text or a mark that says so is.
- **The name of a person who signs in from outside** is part of the key of an IKE alarm. Such a line makes no event.

### Palo Alto PAN-OS, as built on 2026-12-31

| Object | What it is | Needs |
|---|---|---|
| `port path` | An SD-WAN tunnel between one port of each of two firewalls | the circuits behind both ports |
| `overlay interface` | The virtual interface `sdwan.N` over several tunnels or links | all tunnels of its device that are known |

- **The name of a tunnel holds both of its ends.** Panorama names it by the own port, the serial number of the peer and the
  port of the peer. The sender's own serial number is in every line and trap, so the two mirrored names are one tunnel.
- **A serial number is a name of its device.** The inventory says whose it is, and so does every line that a firewall sends.
  A device that nobody knows is told by its number.
- **A pair of redundant firewalls is one device.** Its peers can know it by the serial number of the unit that does not send.
  The two ends of one tunnel then name three devices. They are joined only when exactly one device fits. Two hubs that are
  both such pairs and use the same ports cannot be told apart this way: the inventory must hold the other serial number.
- **BGP and the virtual interface fall with the tunnels** and are never the cause. BGP is joined by the address of the
  neighbor, which the inventory must know.
- **No message names a circuit or a provider.** A provider that is lost everywhere is told by the ports of the hubs. The link
  tag is a policy group and is not used.
- A port that goes down does not say whether a person shut it.

### Prisma SD-WAN, as built on 2026-12-31

| Object | What it is | Needs |
|---|---|---|
| `network link` | A VPN link between one WAN network at each of two devices | the network at both devices (`underlay`), and through it the network itself (`transport`) |

- **A WAN network is a transport.** It is the network of one provider and has one name at all sites, as a colour does at Cisco.
  The name of a circuit belongs to one site and is only kept with the event.
- **An internet circuit that fails its test is evidence**, because the test does not depend on another site. A private circuit is
  not: the vendor says that all data centers are out of reach over it, and with one data center the fault can be there.
- **A lost controller is no cause of a loss now.** The keys last for about three days. The loss that comes then is not known to
  the table.
- **Nothing is read from syslog.** The one published line shows no event of a link.
- **The cloud controller is the second route, complete by itself** (`src/backend/nms/prisma_sdwan.go`). A lost link is a change of
  the state of the links, not an event: the state has the names of both ends, tells a link that was switched off from one that
  failed, and always shows the return. The time of a loss is the time of the poll.
- **The controller speaks for both ends**, so its word does not show that an end is alive. The event says so (`end_works`) only
  where the same answer has another link of that end that is up. Without this a dead hub was read as its circuits failing.
- **One link has one name on both routes**: `end/network|end/network@tunnel`. The end is the device where a site has one device.

## Limits known before the start

- Everything here is `doc_claimed`: it follows vendor documentation and no device of these vendors was read.
- Behind address translation the address in a message is not the address of the port. Then the far end stays an
  address.
- The FortiOS message of version 8.0 can leave out the port (`outintf="N/A"`). Then the tunnel counts for its
  device and its far end only.
- Palo Alto sends no message for poor quality, and FortiOS sends it only when `sla-fail-log-period` is set.

## Order of work

1. Fortinet: syslog, traps, addresses, the FortiGate's own API.
2. Versa: the alarms of the devices and of Director. The present Director connector was written against an assumed
   format and is replaced.
3. Palo Alto PAN-OS SD-WAN: syslog and traps.
4. Prisma SD-WAN: traps and its cloud API.

A vendor is done when all six points above hold for it.

## Sources

Fortinet: FortiOS Log Message Reference 7.0 to 8.0, Administration Guide "Understanding VPN related logs",
FORTINET-FORTIGATE-MIB. Palo Alto: System Log Reference, SD-WAN Administrator's Guide, PAN-TRAPS; Prisma SD-WAN
"Incident and Alert Event Codes", CGX-EVENTS-MIB. Versa: Versa Analytics log and alarm references. The page of each
message stands beside its row in `telemetry-catalog/vendor-packs/`.
