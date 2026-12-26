<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Roadmap for the 47 blocked signatures (groups B to E)

Status, 2026-12-25: plan only. Each package needs its own approval.

`signature-coverage-matrix.md` is the one authority for the numbers. It is generated, and a test fails when it differs from the
code. It counts 104 enabled signatures: 57 can match, 41 came first in a replay, 33 can be confirmed, and 47 wait for an event
that nothing produces, 27 of them P0. This plan lists those 47: 45 in work packages, and 2 that wait for the wireless privacy work.

Older counts that you may still meet, and why they differ:

| Count | From | Difference |
|---|---|---|
| 65 | Report of December 2026 | Read from an event list that was out of date |
| 58 | Recount of the same code | The same code, with the events that really exist |
| 53 | First generated matrix, 2026-12-24 | After group A, the events that existing telemetry already carried |
| 50 | First version of this plan | The 53, without the certificate and the two wireless sign-in signatures |
| 45 | 2026-12-25 | The 53, less 7 unlocked by W1 and less the certificate |
| **47** | **Now** | The 45, plus the tunnel MTU and the dirty connector: they no longer match on a tunnel state or a light level alone (`physical-cause-claims-2026-12-26.md`) |

"Can match" and "replayed" are proofs in tests. No signature has a recorded diagnosis on a live network.

## Main finding

W1 needed no new collection and is built (`w1-and-signature-corrections-results.md`). The next best package is **W2**: the devices already
send these log messages, no new access is needed, and it unlocks 7 signatures, all P0. Everything after it needs a new reader or a new test.

## Size

Sizes describe the work, not days. No team speed is on record, so this plan gives no dates.

- **S**: one mapping or one parser rule, with recorded samples.
- **M**: one new reading from a source Correlix already reaches, or one read-only account.
- **L**: a new integration, or a comparison of two devices that Correlix does not make today.

## Work packages

| Package | What it is | Signatures | P0 | Size |
|---|---|---|---|---|
| **W2. Device log rules** | Parser rules for messages the devices already send | 7 | 7 | S per message and vendor |
| **W3. Firewall log and state reader** | One reader per vendor: denials, high availability, NAT, sessions | 3 | 3 | M per vendor |
| **W4. DNS answer check** | The prober keeps the answer and compares it with the expected one | 4 | 4 | M |
| **W5. Kubernetes reader** | A read-only account in the cluster | 3 | 2 | M |
| **W6. Cloud settings reader** | Load balancer, SNAT and attachment settings | 3 | 3 | M |
| **W7. Packet size test** | The prober sends two sizes that may not be fragmented | 3 | 3 | M |
| **W8. VLAN, ARP and MAC tables** | Polled by gNMI or standard MIBs | 1 | 1 | M |
| **W9. Radio measurements** | Noise, interference and signal totals, with no client identity | 2 | 2 | M |
| **W10. Readings per optical lane** | gNMI transceiver data, with a lane map per platform | 8 | 0 | M |
| **W11. Coherent optics and line systems** | First the router side, then one controller per vendor | 5 | 0 | M, then L |
| **W12. Cable records and inspection** | NetBox comparison; a person inspects the rest | 6 | 0 | S to M |

## Recommended order

1. **W2**, device logs already received. Start with errdisable.
2. **W7 and W3**: the packet size test, then the firewall reader. Start with firewall high availability.
3. **W4, W5 and W9**: DNS answers, Kubernetes and radio readings.
4. **W6 and W8**: cloud settings, and VLAN and ARP tables.
5. **W10, then W11**, only where customers run these optics.
6. **W12 last.** Six of the optical signatures (polarity, gender, cassette, row flip, label, dirty connector) can only be proven by a person who inspects the cable. Consider switching them off, or showing them as a checklist.

## Rules for every signature

- **Testing.** Recorded samples from each named platform; one replay where the signature must match; one replay of the false-positive case below, where it must not match; a test with a source missing; a tenant isolation test. Made-up samples do not count as proof for a vendor.
- **Confirmation.** One source gives "suspected" at most. "Confirmed" needs the second source below, and a recorded relation between the two objects.
- **Dependencies.** Every package needs the corrected event list from group A. W4, W6 and W12 need the intended state from the customer (expected addresses, settings or cables).

## Verified firewall denials

The report can already show "Block verified": it accepts a denial only when source, destination, port, protocol and time all match the failed check. Today only cloud records can supply that. AWS sends one record per flow. Azure and Google Cloud send one record per rule, with the addresses of its first flow and the time of its last one, so the report uses such a record only when it holds a single flow. No parser rule reads a firewall's deny log, so the firewall example stays a demonstration.

What production needs:

1. **Deny logs from the firewall** with source, destination, port, protocol, rule name and time. Palo Alto, Fortinet, Cisco, Juniper and Check Point each need a rule and real samples (W3).
2. **Addresses before and after NAT.** Without both, a denied flow cannot be matched to the check behind NAT.
3. **Device clocks in sync.** The match allows 30 seconds of difference.
4. **A filter at the collector.** Deny logs are high volume. Keep only records of flows that a check tests, and count the rest.
5. **One record per tested flow from Azure and Google Cloud**, instead of one per rule.
6. **Proof that the denied flow is the tested one**, and not a scan to the same address.

## Where on the path the traffic stops

The trace uses ICMP or TCP and keeps one flow, so its hops belong to one path. It still cannot name a failed hop: many routers do not answer, and silence proves nothing.

What production needs:

1. **Traces at the time of failure**, started by the failed check, with the same protocol and port.
2. **A trace of the same path from before the failure**, to show the last known good path.
3. **Hop address to device mapping** from interface inventory, so a hop has a device name.
4. **A trace back from the target side** where a second probe exists. Return traffic can take another path.
5. **Counters from the devices on both sides of the last reply**: drops, errors and interface state. Only a device record names the failure point; a trace alone never does.

## Signatures

Order 1 is first. "Event missing" lists what the signature needs and does not receive today.

### Group B: Device and firewall logs (10 signatures, 10 P0)

#### Duplicate IP / ARP ownership flip

`access.dupip-arp-flux` · P0 · order 2 · size M · package W2

| | |
|---|---|
| Network domain | LAN and campus |
| Failure | Two devices use one IP address |
| Telemetry today | Syslog is received; ARP tables are not read |
| Event missing | `arp_ownership_flip` or `duplicate_ip_detected` |
| Change needed | Rule for the duplicate address message; later poll ARP tables |
| Platforms | Cisco, Arista, Juniper; ARP polling uses a standard MIB |
| Must be related | Address, both MAC addresses and VLAN |
| Better diagnosis | Names both MAC addresses |
| False-positive risk | Failover pairs move one address on purpose: exclude known virtual addresses |
| Second source to confirm | ARP table of a second router |
| Depends on | Corrected event list from group A; recorded samples per vendor and version |
| Privacy and security | Device logs only. Keep parsed fields; drop free text that can hold user names |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### HSRP/VRRP active-active split-brain

`access.fhrp-split-brain` · P0 · order 2 · size M · package W2

| | |
|---|---|
| Network domain | LAN and campus |
| Failure | Two gateways are active for one group |
| Telemetry today | HSRP and VRRP state changes from syslog and traps |
| Event missing | `fhrp_dual_active` |
| Change needed | Compare members: two active routers in one group at the same time |
| Platforms | Cisco, Arista, Juniper, Nokia |
| Must be related | Group number, virtual address and VLAN of both routers |
| Better diagnosis | Names both routers and the group |
| False-positive risk | Both are active for a moment in a normal failover: require a hold time |
| Second source to confirm | Each router's own report, or duplicate virtual address |
| Depends on | Corrected event list from group A; recorded samples per vendor and version |
| Privacy and security | Device logs only. Keep parsed fields; drop free text that can hold user names |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### Port-security / BPDU-guard / UDLD shutdown

`access.portsecurity-errdisable` · P0 · order 2 · size S · package W2

| | |
|---|---|
| Network domain | LAN and campus |
| Failure | A switch shuts a port to protect the network |
| Telemetry today | Syslog is received; no rule reads this message |
| Event missing | `errdisable_event` |
| Change needed | Rule for the shutdown message, with its cause |
| Platforms | Cisco IOS-XE and NX-OS, Arista, Juniper; others with samples |
| Must be related | Port, its switch and the connected device |
| Better diagnosis | Names the port and the protection that shut it |
| False-positive risk | A user moving a cable triggers port security: severity follows what the port serves |
| Second source to confirm | Interface state from SNMP or gNMI |
| Depends on | Corrected event list from group A; recorded samples per vendor and version |
| Privacy and security | Device logs only. Keep parsed fields; drop free text that can hold user names |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### STP loop / broadcast storm

`access.stp-loop-broadcast-storm` · P0 · order 2 · size M · package W2

| | |
|---|---|
| Network domain | LAN and campus |
| Failure | A layer 2 loop floods the network |
| Telemetry today | Spanning tree changes, MAC moves, interface counters |
| Event missing | `broadcast_storm` or `mac_move_spike` |
| Change needed | Storm-control rule; count MAC moves per VLAN |
| Platforms | Cisco, Arista, Juniper |
| Must be related | VLAN, bridge and the two ports of the moving MAC |
| Better diagnosis | Names the port pair to open |
| False-positive risk | Virtual machine moves also move MACs: require many addresses at once |
| Second source to confirm | Broadcast rate on the ports |
| Depends on | Corrected event list from group A; recorded samples per vendor and version |
| Privacy and security | Device logs only. Keep parsed fields; drop free text that can hold user names |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### IPsec/IKE rekey or crypto proposal mismatch

`wan-edge.ipsec-rekey-mismatch` · P0 · order 2 · size M · package W2

| | |
|---|---|
| Network domain | WAN edge and SD-WAN |
| Failure | An IPsec rekey fails after a policy change |
| Telemetry today | Tunnel state from strongSwan and cloud gateways; device syslog |
| Event missing | `ipsec_negotiation_fail` or `ipsec_sa_rekey_fail` |
| Change needed | Rule for the negotiation failure and its reason |
| Platforms | Cisco, Palo Alto, Fortinet, Juniper, strongSwan |
| Must be related | Both tunnel ends and the policy change |
| Better diagnosis | Separates a policy mismatch from lost reachability |
| False-positive risk | A peer that is off also fails to negotiate: read the reason code |
| Second source to confirm | The other end's log or the cloud gateway state |
| Depends on | Corrected event list from group A; recorded samples per vendor and version |
| Privacy and security | Device logs only. Keep parsed fields; drop free text that can hold user names |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### Firewall HA failover or policy/session drift

`security.fw-ha-failover-drift` · P0 · order 2 · size M · package W3

| | |
|---|---|
| Network domain | Firewall and address translation |
| Failure | A firewall pair fails over and loses its sessions |
| Telemetry today | Session count from SNMP |
| Event missing | `fw_ha_state_change` or `fw_sync_fail` |
| Change needed | Rules for high-availability state and sync messages |
| Platforms | Palo Alto, Fortinet, Cisco, Check Point, Juniper |
| Must be related | Both members, their cluster and the path |
| Better diagnosis | Names the member that took over and the reason |
| False-positive risk | Planned failovers look the same: compare with the change record |
| Second source to confirm | The failing check, or the session count drop |
| Depends on | A log feed or read-only account per firewall; device clocks in sync |
| Privacy and security | Deny logs hold user addresses: keep only flows that a check tests; store the login as a sealed credential |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### DHCP pool exhausted or DHCP path failure

`access.dhcp-scope-exhaustion` · P0 · order 3 · size M · package W2

| | |
|---|---|
| Network domain | LAN and campus |
| Failure | Clients receive no address: the pool is full or the server is not reached |
| Telemetry today | No DHCP server data |
| Event missing | `dhcp_fail` or `dhcp_scope_util_high` |
| Change needed | Rules for DHCP server logs; later read pool use |
| Platforms | Cisco IOS-XE, Infoblox, Windows DHCP, ISC Kea |
| Must be related | Pool, VLAN and relay |
| Better diagnosis | Separates "pool full" from "server not reached" |
| False-positive risk | One client can fail alone: require several clients |
| Second source to confirm | Pool use, or a DHCP test from the VLAN |
| Depends on | Corrected event list from group A; recorded samples per vendor and version |
| Privacy and security | Device logs only. Keep parsed fields; drop free text that can hold user names |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### WAF body-inspection-limit block

`security.waf-body-limit-block` · P0 · order 3 · size S · package W3

| | |
|---|---|
| Network domain | Firewall and address translation |
| Failure | The WAF refuses large requests |
| Telemetry today | WAF blocks per rule (cloud_waf_log), with no refused size |
| Event missing | `waf_body_limit_hit` or `waf_oversize_block` |
| Change needed | Recognize the size-limit rule and the refused size |
| Platforms | AWS WAF, Azure Application Gateway, F5 |
| Must be related | WAF, rule and application |
| Better diagnosis | Tells the application owner the exact limit |
| False-positive risk | Attackers also send large bodies: a valid upload must fail too |
| Second source to confirm | An upload test of known size |
| Depends on | A log feed or read-only account per firewall; device clocks in sync |
| Privacy and security | Deny logs hold user addresses: keep only flows that a check tests; store the login as a sealed credential |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### EVPN/VXLAN route missing (control-plane gap)

`fabric.evpn-route-missing` · P0 · order 4 · size L · package W2

| | |
|---|---|
| Network domain | Data center fabric |
| Failure | An EVPN route is absent, so two hosts in one VNI cannot talk |
| Telemetry today | MAC moves and VTEP state; no EVPN route table |
| Event missing | `evpn_route_missing` or `vni_reachability_fail` |
| Change needed | Read the EVPN route table by gNMI, or receive it by BMP |
| Platforms | Arista, Cisco NX-OS, Juniper, Nokia, SONiC |
| Must be related | VNI, VTEP pair and route distinguisher |
| Better diagnosis | Names the missing route and the VTEP that should send it |
| False-positive risk | A silent host has no route: require a host known to be active |
| Second source to confirm | A reachability test inside the VNI |
| Depends on | Corrected event list from group A; recorded samples per vendor and version |
| Privacy and security | Device logs only. Keep parsed fields; drop free text that can hold user names |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### Firewall active/active session-owner mismatch

`security.fw-aa-session-owner-mismatch` · P0 · order 4 · size L · package W3

| | |
|---|---|
| Network domain | Firewall and address translation |
| Failure | Return traffic reaches the wrong member of an active-active pair |
| Telemetry today | None that shows session ownership |
| Event missing | `fw_ha_sync_fail` or `fw_session_owner_mismatch`; `flow_asymmetry` or `fw_session_drop` |
| Change needed | Firewall session and sync logs; path of both directions |
| Platforms | Palo Alto, Cisco, Juniper |
| Must be related | Flow, both members and both path directions |
| Better diagnosis | Names asymmetric routing, not packet loss |
| False-positive risk | Normal asymmetry is common: require dropped sessions |
| Second source to confirm | Trace in both directions |
| Depends on | A log feed or read-only account per firewall; device clocks in sync |
| Privacy and security | Deny logs hold user addresses: keep only flows that a check tests; store the login as a sealed credential |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

### Group C: Cloud, Kubernetes and DNS (10 signatures, 9 P0)

#### DNS failover wrong target or stale record

`app.dns-failover-wrong-target` · P0 · order 3 · size M · package W4

| | |
|---|---|
| Network domain | Application and DNS |
| Failure | DNS still answers with the failed site |
| Telemetry today | DNS response time and failures; the answer itself is not kept |
| Event missing | `dns_answer_mismatch` or `dns_failover_event` |
| Change needed | Record the answer and compare it with the expected addresses |
| Platforms | Any resolver |
| Must be related | Name, answer and the site that serves it |
| Better diagnosis | Names the wrong address and the resolver that gave it |
| False-positive risk | Content networks change answers often: needs an expected list per name |
| Second source to confirm | The service check on the answered address |
| Depends on | The prober keeps the answer; the customer states the expected one |
| Privacy and security | Internal host names appear in answers: same tenant scope as the check |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### Private DNS forwarding ruleset gap

`cloud.private-dns-ruleset-gap` · P0 · order 3 · size M · package W4

| | |
|---|---|
| Network domain | Cloud |
| Failure | One DNS zone is not forwarded to the private resolver |
| Telemetry today | DNS query failures from cloud logs |
| Event missing | `dns_forward_ruleset_gap` |
| Change needed | Compare answers from two networks for one name |
| Platforms | AWS Route 53 Resolver, Azure DNS Private Resolver, GCP |
| Must be related | Zone, resolver and network |
| Better diagnosis | Names the zone with no forwarding rule |
| False-positive risk | A deleted record gives the same answer: test a second name in the zone |
| Second source to confirm | The resolver's own query log |
| Depends on | The prober keeps the answer; the customer states the expected one |
| Privacy and security | Internal host names appear in answers: same tenant scope as the check |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### Private endpoint DNS not overriding public name

`cloud.private-endpoint-dns-mismatch` · P0 · order 3 · size M · package W4

| | |
|---|---|
| Network domain | Cloud |
| Failure | A private service resolves to its public address |
| Telemetry today | DNS query failures; no answers |
| Event missing | `dns_answer_mismatch` or `private_dns_missing` |
| Change needed | Answer check from inside the network against the private range |
| Platforms | AWS, Azure, GCP |
| Must be related | Name, endpoint and the network that asked |
| Better diagnosis | Names the resolver path to correct |
| False-positive risk | Some clients should use the public address: needs intent per network |
| Second source to confirm | The connection check to the private address |
| Depends on | The prober keeps the answer; the customer states the expected one |
| Privacy and security | Internal host names appear in answers: same tenant scope as the check |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### Kubernetes pod/subnet IP exhaustion

`cloud.k8s-pod-ip-exhaustion` · P0 · order 3 · size M · package W5

| | |
|---|---|
| Network domain | Cloud |
| Failure | New pods cannot get an address |
| Telemetry today | None from the cluster |
| Event missing | `k8s_ip_alloc_fail` or `subnet_capacity_exhausted`; `k8s_event` or `k8s_pod_pending` |
| Change needed | Read pod events and subnet free addresses |
| Platforms | EKS, AKS, GKE |
| Must be related | Subnet, node and pending pods |
| Better diagnosis | Names the full subnet |
| False-positive risk | Pods wait for other reasons: use the event reason, not the state |
| Second source to confirm | Free addresses from the cloud API |
| Depends on | A read-only cluster account; collector network access to the cluster API |
| Privacy and security | No secrets, no pod environment, no logs: events and object status only |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### Kubernetes Service has no healthy endpoints

`cloud.k8s-service-endpoint-empty` · P1 · order 3 · size M · package W5

| | |
|---|---|
| Network domain | Cloud |
| Failure | A Kubernetes service has no ready pods |
| Telemetry today | None from the cluster |
| Event missing | `k8s_endpoints_empty` or `k8s_pod_not_ready` |
| Change needed | Read endpoint slices and pod readiness |
| Platforms | Any conformant cluster |
| Must be related | Service, load balancer target and application |
| Better diagnosis | Separates "no ready pods" from a network fault |
| False-positive risk | A service scaled to zero on purpose: read the desired count |
| Second source to confirm | Load balancer 5xx or the application check |
| Depends on | A read-only cluster account; collector network access to the cluster API |
| Privacy and security | No secrets, no pod environment, no logs: events and object status only |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### Proxy PAC/WPAD distribution failure

`security.proxy-pac-wpad-failure` · P0 · order 4 · size M · package W4

| | |
|---|---|
| Network domain | Firewall and address translation |
| Failure | Clients cannot get their proxy settings |
| Telemetry today | None |
| Event missing | `pac_fetch_fail` or `wpad_lookup_fail` |
| Change needed | Check that the PAC file is served and valid; look up the WPAD name |
| Platforms | Any proxy |
| Must be related | PAC address, site and failing web checks |
| Better diagnosis | Separates a proxy settings fault from a web outage |
| False-positive risk | Sites without a proxy need no PAC: run only where configured |
| Second source to confirm | The web check through and around the proxy |
| Depends on | The prober keeps the answer; the customer states the expected one |
| Privacy and security | Internal host names appear in answers: same tenant scope as the check |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### Service-mesh mTLS certificate rotation failure

`cloud.mesh-mtls-cert-rotation-failure` · P0 · order 4 · size L · package W5

| | |
|---|---|
| Network domain | Cloud |
| Failure | Service mesh certificates were not renewed |
| Telemetry today | Application error rate |
| Event missing | `mesh_cert_rotation_fail` or `mtls_handshake_fail` |
| Change needed | Read mesh proxy metrics and certificate end dates |
| Platforms | Istio, Linkerd |
| Must be related | Workload, issuer and failing service pair |
| Better diagnosis | Separates a certificate fault from a policy block |
| False-positive risk | Restarts cause short handshake errors: require an expired certificate |
| Second source to confirm | Application errors between the same pair |
| Depends on | A read-only cluster account; collector network access to the cluster API |
| Privacy and security | No secrets, no pod environment, no logs: events and object status only |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### LB health-check protocol / host-header mismatch

`cloud.lb-probe-semantics-mismatch` · P0 · order 4 · size M · package W6

| | |
|---|---|
| Network domain | Cloud |
| Failure | The health check asks for the wrong protocol, port or host name |
| Telemetry today | Unhealthy targets |
| Event missing | `lb_probe_semantics_mismatch` |
| Change needed | Read the health-check settings and the target's answer code |
| Platforms | AWS, Azure, GCP |
| Must be related | Load balancer, listener and target |
| Better diagnosis | Names the wrong setting |
| False-positive risk | A broken service gives the same code: a direct check must pass |
| Second source to confirm | A direct check of the target |
| Depends on | Read-only cloud role; the intended settings from the customer |
| Privacy and security | Settings only, no traffic content; the role must not allow changes |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### LB SNAT hot-spot imbalance

`cloud.lb-snat-hotspot-imbalance` · P0 · order 4 · size M · package W6

| | |
|---|---|
| Network domain | Cloud |
| Failure | One backend uses all its outbound ports |
| Telemetry today | AWS NAT port errors; no per-backend figures |
| Event missing | `snat_member_hotspot`; `app_conn_fail` or `flow_timeout` |
| Change needed | Read SNAT port use per backend |
| Platforms | Azure Load Balancer first |
| Must be related | Load balancer, backend and failed connections |
| Better diagnosis | Names the one backend that is full |
| False-positive risk | Uneven load can be normal: require failed connections |
| Second source to confirm | Failed connections from that backend |
| Depends on | Read-only cloud role; the intended settings from the customer |
| Privacy and security | Settings only, no traffic content; the role must not allow changes |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### VIF / subinterface VLAN tag mismatch

`middle-mile.interconnect-vlan-tag-mismatch` · P0 · order 4 · size M · package W6

| | |
|---|---|
| Network domain | WAN, internet edge and private cloud connection |
| Failure | The VLAN tag differs at the two ends of a private circuit |
| Telemetry today | Azure ARP availability; cloud change records |
| Event missing | `arp_fail` or `interconnect_peer_unreachable` |
| Change needed | Read the tag on both ends and compare them |
| Platforms | AWS Direct Connect, Azure ExpressRoute, Google Cloud Interconnect |
| Must be related | Circuit, attachment and the router's subinterface |
| Better diagnosis | Shows both tags |
| False-positive risk | The provider can rewrite tags: read the hand-off type first |
| Second source to confirm | ARP state on the router |
| Depends on | Read-only cloud role; the intended settings from the customer |
| Privacy and security | Settings only, no traffic content; the role must not allow changes |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

### Group D: Targeted tests and radio readings (6 signatures, 6 P0)

#### Campus PMTUD / MTU blackhole

`access.pmtud-blackhole` · P0 · order 2 · size M · package W7

| | |
|---|---|
| Network domain | LAN and campus |
| Failure | Large packets are lost and the sender is not told |
| Telemetry today | Loss and delay with small packets only |
| Event missing | `size_dependent_loss`; `app_large_transfer_fail` or `tcp_retransmit_high` |
| Change needed | Send small and large packets that may not be fragmented |
| Platforms | Any path; prober change only |
| Must be related | The same path at both sizes |
| Better diagnosis | Gives the largest size that passes |
| False-positive risk | Some devices limit large ICMP packets: repeat the test with TCP |
| Second source to confirm | A large transfer that fails |
| Depends on | Prober change; probes that may not be fragmented must be allowed on the path |
| Privacy and security | None: the packets hold no customer data |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### Private interconnect jumbo/MTU mismatch

`middle-mile.interconnect-jumbo-mtu-mismatch` · P0 · order 2 · size S · package W7

| | |
|---|---|
| Network domain | WAN, internet edge and private cloud connection |
| Failure | Jumbo packets fail on a private circuit |
| Telemetry today | Loss with small packets only |
| Event missing | `size_dependent_loss` |
| Change needed | The same size test at 9000 bytes |
| Platforms | Any circuit |
| Must be related | Circuit ends and their interface MTU |
| Better diagnosis | Shows which end is set lower |
| False-positive risk | Many circuits do not support jumbo: needs the intended MTU |
| Second source to confirm | Interface MTU from both routers |
| Depends on | Prober change; probes that may not be fragmented must be allowed on the path |
| Privacy and security | None: the packets hold no customer data |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### Tunnel MTU blackhole

`wan-edge.tunnel-mtu-blackhole` · P0 · order 2 · size S · package W7

| | |
|---|---|
| Network domain | WAN and SD-WAN overlay |
| Failure | Large packets are lost inside a tunnel |
| Telemetry today | Tunnel state, and loss with small packets only |
| Event missing | `size_dependent_loss` or `app_large_transfer_fail` |
| Change needed | The same size test through the tunnel |
| Platforms | Any tunnel; prober change only |
| Must be related | The tested path and the tunnel it uses |
| Better diagnosis | Gives the largest size that passes the tunnel |
| False-positive risk | A tunnel that is down loses every size: small packets must pass |
| Second source to confirm | Tunnel interface MTU from both ends |
| Depends on | Prober change; probes that may not be fragmented must be allowed on the path |
| Privacy and security | None: the packets hold no customer data |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### RF coverage hole (weak signal area)

`wireless.rf-coverage-hole` · P0 · order 3 · size M · package W9

| | |
|---|---|
| Network domain | Wireless |
| Failure | Clients in an area have a weak signal |
| Telemetry today | Channel use from Cisco 9800 |
| Event missing | `wireless_coverage_low_rssi` |
| Change needed | Read client signal totals per access point; no client identity |
| Platforms | Cisco 9800, Meraki, UniFi |
| Must be related | Access point, floor and channel |
| Better diagnosis | Names the access points with weak coverage |
| False-positive risk | People walking away also show weak signal: use a share of clients over time |
| Second source to confirm | Rise in failed joins or retries |
| Depends on | Controller or access point radio counters |
| Privacy and security | Totals per radio only, no client identity |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### Non-Wi-Fi interference on the channel

`wireless.rf-non-wifi-interference` · P0 · order 3 · size M · package W9

| | |
|---|---|
| Network domain | Wireless |
| Failure | Another device disturbs the Wi-Fi channel |
| Telemetry today | Channel use from Cisco 9800, which includes interference |
| Event missing | `wireless_interference` or `wireless_noise_high` |
| Change needed | Read noise and interference as their own figures |
| Platforms | Cisco 9800, Meraki |
| Must be related | Radio, channel and nearby radios |
| Better diagnosis | Separates interference from many clients |
| False-positive risk | A neighbor's Wi-Fi is not interference: read the source type |
| Second source to confirm | A second access point on the same channel |
| Depends on | Controller or access point radio counters |
| Privacy and security | Totals per radio only, no client identity |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### VLAN missing/pruned on trunk

`access.vlan-trunk-mismatch` · P0 · order 4 · size M · package W8

| | |
|---|---|
| Network domain | LAN and campus |
| Failure | A VLAN is not carried on a trunk |
| Telemetry today | Interface state; no VLAN membership |
| Event missing | `arp_fail` or `vlan_reachability_fail` |
| Change needed | Read allowed VLANs per trunk, and ARP and MAC tables |
| Platforms | Cisco, Arista, Juniper, by gNMI or standard MIB |
| Must be related | Both trunk ends and the VLAN |
| Better diagnosis | Names the trunk and the missing VLAN |
| False-positive risk | VLANs are pruned on purpose: a host behind it must be unreachable |
| Second source to confirm | A reachability test in the VLAN |
| Depends on | gNMI or SNMP read access to VLAN, ARP and MAC tables |
| Privacy and security | MAC addresses identify people on user ports: apply the wireless identity rules before storing them |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

### Group E: Optical lanes and cabling (19 signatures, 0 P0)

#### Broken / high-loss individual strand

`spdc.mpo-broken-strand` · P1 · order 5 · size M · package W10

| | |
|---|---|
| Network domain | Optics and cabling |
| Failure | One fiber in a parallel cable is broken |
| Telemetry today | Received light per port; lane bias |
| Event missing | `single_lane_rx_absent`; `lane_divergence_high` |
| Change needed | Read received light per lane |
| Platforms | Arista, Cisco NX-OS, Juniper, Nokia, SONiC by gNMI |
| Must be related | Port, lane and far-end port |
| Better diagnosis | Names the lane |
| False-positive risk | An optic can fail on one lane: compare both ends |
| Second source to confirm | The far end's lane reading |
| Depends on | gNMI transceiver data; a lane map per platform |
| Privacy and security | None: device readings only |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### MPO missing / unpopulated fibers

`spdc.mpo-missing-fibers` · P1 · order 5 · size M · package W10

| | |
|---|---|
| Network domain | Optics and cabling |
| Failure | A cable has fewer fibers than the optic needs |
| Telemetry today | Received light per port |
| Event missing | `mpo_missing_fibers`; `lane_rx_absent_subset` |
| Change needed | Received light per lane |
| Platforms | As above |
| Must be related | Port and the set of dark lanes |
| Better diagnosis | Shows that a fixed set of lanes never had light |
| False-positive risk | A breakout port uses only some lanes: read its mode |
| Second source to confirm | The far end sends on all lanes |
| Depends on | gNMI transceiver data; a lane map per platform |
| Privacy and security | None: device readings only |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### PAM4 per-lane BER divergence

`spdc.pam4-lane-ber-divergence` · P1 · order 5 · size M · package W10

| | |
|---|---|
| Network domain | Optics and cabling |
| Failure | One lane has many more bit errors |
| Telemetry today | FEC corrected rate per port |
| Event missing | `pam4_lane_ber_divergence` |
| Change needed | Error rate per lane |
| Platforms | Platforms that report per-lane FEC |
| Must be related | Port and lane |
| Better diagnosis | Finds a weak lane before the link fails |
| False-positive risk | Few errors give noisy rates: require a minimum count |
| Second source to confirm | Rise in FEC corrections at the port |
| Depends on | gNMI transceiver data; a lane map per platform |
| Privacy and security | None: device readings only |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### QSFP-DD single-lane failure

`spdc.qsfpdd-single-lane-failure` · P1 · order 5 · size M · package W10

| | |
|---|---|
| Network domain | Optics and cabling |
| Failure | One lane of an optic fails |
| Telemetry today | Lane bias current |
| Event missing | `single_lane_rx_absent` or `single_lane_tx_fail`; `lane_group_others_normal` |
| Change needed | Received and sent light per lane |
| Platforms | As above |
| Must be related | Port, lane and optic serial number |
| Better diagnosis | Says which end to replace |
| False-positive risk | Lane numbers differ by vendor: needs a map per platform |
| Second source to confirm | The far end's lane reading |
| Depends on | gNMI transceiver data; a lane map per platform |
| Privacy and security | None: device readings only |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### Coherent OSNR degradation

`spdc.coherent-osnr-degradation` · P1 · order 5 · size M · package W11

| | |
|---|---|
| Network domain | Optics and cabling |
| Failure | Optical signal quality falls on a long link |
| Telemetry today | Bit errors before correction |
| Event missing | `coherent_osnr_low` |
| Change needed | Signal-to-noise ratio from coherent optics |
| Platforms | OpenConfig terminal devices; Cisco, Juniper, Nokia, Ciena |
| Must be related | Optical channel and router port |
| Better diagnosis | Separates a line fault from a router fault |
| False-positive risk | A new channel lowers the ratio a little: use a baseline |
| Second source to confirm | Errors before correction |
| Depends on | Router coherent readings first; then one integration per line system vendor |
| Privacy and security | Controller login as a sealed credential; read-only |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### CFP/OSFP vendor interoperability risk

`spdc.cfp-osfp-vendor-interoperability-risk` · P1 · order 6 · size M · package W10

| | |
|---|---|
| Network domain | Optics and cabling |
| Failure | Two optics use different modes |
| Telemetry today | Optic type, bit errors |
| Event missing | `interop_mode_mismatch` |
| Change needed | Mode of both optics, compared |
| Platforms | gNMI transceiver data |
| Must be related | Both ends of the link |
| Better diagnosis | Shows both modes |
| False-positive risk | Different vendors usually work: require a different mode |
| Second source to confirm | Errors on that link |
| Depends on | gNMI transceiver data; a lane map per platform |
| Privacy and security | None: device readings only |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### MPO row flip (2-row MPO16/32 mis-seat)

`spdc.mpo-row-flip` · P1 · order 6 · size M · package W10

| | |
|---|---|
| Network domain | Optics and cabling |
| Failure | The two fiber rows are swapped |
| Telemetry today | Received light per port |
| Event missing | `mpo_row_flip`; `lane_group_dark` |
| Change needed | Light per lane, plus a pattern rule |
| Platforms | As above |
| Must be related | Port and lane group |
| Better diagnosis | Suggests a row swap, as possible only |
| False-positive risk | Other cable faults look the same |
| Second source to confirm | A person inspects the cable |
| Depends on | gNMI transceiver data; a lane map per platform |
| Privacy and security | None: device readings only |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### PAM4 excessive lane skew

`spdc.pam4-lane-skew-excessive` · P1 · order 6 · size M · package W10

| | |
|---|---|
| Network domain | Optics and cabling |
| Failure | Lanes arrive too far apart in time |
| Telemetry today | PCS lane alignment faults |
| Event missing | `pam4_lane_skew_high` |
| Change needed | Skew per lane |
| Platforms | Few platforms report it |
| Must be related | Port and lane |
| Better diagnosis | Explains why alignment fails |
| False-positive risk | Skew changes when the port restarts |
| Second source to confirm | A PCS fault on the same port |
| Depends on | gNMI transceiver data; a lane map per platform |
| Privacy and security | None: device readings only |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### Parallel-optic lane swap

`spdc.parallel-optic-lane-swap` · P1 · order 6 · size M · package W10

| | |
|---|---|
| Network domain | Optics and cabling |
| Failure | Lanes are connected in the wrong order |
| Telemetry today | PCS lane alignment faults |
| Event missing | `lane_map_swapped` |
| Change needed | Lane order as the port sees it |
| Platforms | Platforms that report lane markers |
| Must be related | Port and lane map |
| Better diagnosis | Names the swapped lanes |
| False-positive risk | Many ports correct lane order: a swap can be harmless |
| Second source to confirm | A PCS fault on the same port |
| Depends on | gNMI transceiver data; a lane map per platform |
| Privacy and security | None: device readings only |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### Channel frequency / grid misalignment

`spdc.channel-frequency-misalignment` · P1 · order 6 · size S · package W11

| | |
|---|---|
| Network domain | Optics and cabling |
| Failure | A laser is off its channel frequency |
| Telemetry today | Received light |
| Event missing | `carrier_freq_offset_high` |
| Change needed | Carrier frequency offset from the same reading |
| Platforms | As above |
| Must be related | Optical channel and filter port |
| Better diagnosis | Names the end to retune |
| False-positive risk | Small drift is normal: use the optic's limit |
| Second source to confirm | Signal quality or received light |
| Depends on | Router coherent readings first; then one integration per line system vendor |
| Privacy and security | Controller login as a sealed credential; read-only |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### DWDM mux/demux attenuation

`spdc.dwdm-mux-demux-attenuation` · P1 · order 7 · size L · package W11

| | |
|---|---|
| Network domain | Optics and cabling |
| Failure | A multiplexer loses too much light |
| Telemetry today | Received light at the router |
| Event missing | `mux_demux_insertion_loss_high` |
| Change needed | Power at each port of the line system |
| Platforms | One controller per vendor |
| Must be related | Multiplexer port and channel |
| Better diagnosis | Names the passive part |
| False-positive risk | Dirty connectors look the same |
| Second source to confirm | Power on both sides of the part |
| Depends on | Router coherent readings first; then one integration per line system vendor |
| Privacy and security | Controller login as a sealed credential; read-only |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### EDFA saturation or gain tilt

`spdc.edfa-saturation-or-gain-tilt` · P1 · order 7 · size L · package W11

| | |
|---|---|
| Network domain | Optics and cabling |
| Failure | An optical amplifier is overloaded or uneven |
| Telemetry today | None from the line system |
| Event missing | `edfa_gain_tilt` or `edfa_saturation`; `coherent_osnr_low` or `dom_rx_power_abnormal` |
| Change needed | Connector to the optical line controller |
| Platforms | One controller per vendor |
| Must be related | Amplifier, span and the channels in it |
| Better diagnosis | Names the span |
| False-positive risk | Gain changes when channels are added |
| Second source to confirm | Several channels on one span degrade together |
| Depends on | Router coherent readings first; then one integration per line system vendor |
| Privacy and security | Controller login as a sealed credential; read-only |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### ROADM filter-edge impairment

`spdc.roadm-filter-edge-impairment` · P1 · order 7 · size L · package W11

| | |
|---|---|
| Network domain | Optics and cabling |
| Failure | Filters cut the edge of the channel |
| Telemetry today | Bit errors before correction |
| Event missing | `roadm_filter_edge_penalty` |
| Change needed | Channel width and filter settings from the line controller |
| Platforms | One controller per vendor |
| Must be related | Channel and each filter on its route |
| Better diagnosis | Names the filter chain |
| False-positive risk | Similar to low signal quality: exclude it first |
| Second source to confirm | Signal quality that is normal while errors rise |
| Depends on | Router coherent readings first; then one integration per line system vendor |
| Privacy and security | Controller login as a sealed credential; read-only |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### Patch-panel cross-connect error

`spdc.patchpanel-crossconnect-error` · P1 · order 7 · size M · package W12

| | |
|---|---|
| Network domain | Optics and cabling |
| Failure | A patch goes to the wrong port |
| Telemetry today | Port state; LLDP neighbor |
| Event missing | `crossconnect_endpoint_mismatch` |
| Change needed | Compare the neighbor with the intended one from NetBox |
| Platforms | Any device with LLDP |
| Must be related | Both ports and the cable record |
| Better diagnosis | Shows expected and found neighbor |
| False-positive risk | The record can be wrong: say "differs", not "wrong port" |
| Second source to confirm | The neighbor seen from the other end |
| Depends on | NetBox cable records; a person for what no device reports |
| Privacy and security | None |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### MPO cassette type mismatch

`spdc.mpo-cassette-type-mismatch` · P1 · order 8 · size S · package W12

| | |
|---|---|
| Network domain | Optics and cabling |
| Failure | Two patch cassettes are of different types |
| Telemetry today | Port down with no light |
| Event missing | `cassette_type_mismatch` |
| Change needed | A cable record that holds the type |
| Platforms | Not visible in device data |
| Must be related | Cassettes on the cable route |
| Better diagnosis | Shows both types |
| False-positive risk | The record can be old |
| Second source to confirm | A person inspects the cassette |
| Depends on | NetBox cable records; a person for what no device reports |
| Privacy and security | None |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### MPO pinout / connector gender mismatch

`spdc.mpo-pinout-gender-mismatch` · P1 · order 8 · size S · package W12

| | |
|---|---|
| Network domain | Optics and cabling |
| Failure | Two connectors cannot mate |
| Telemetry today | Port down with no light |
| Event missing | `mpo_gender_mismatch` |
| Change needed | A cable record or an inspection result |
| Platforms | Not visible in device data |
| Must be related | Both ports and the cable |
| Better diagnosis | Possible cause only |
| False-positive risk | As above |
| Second source to confirm | A person inspects the connector |
| Depends on | NetBox cable records; a person for what no device reports |
| Privacy and security | None |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### MPO polarity (Type A/B/C) mismatch

`spdc.mpo-polarity-mismatch` · P1 · order 8 · size S · package W12

| | |
|---|---|
| Network domain | Optics and cabling |
| Failure | Send and receive fibers are crossed |
| Telemetry today | Port down with no light |
| Event missing | `mpo_polarity_mismatch` |
| Change needed | A cable record or an inspection result |
| Platforms | Not visible in device data |
| Must be related | Both ports and the cable |
| Better diagnosis | Possible cause only |
| False-positive risk | A cut cable looks the same |
| Second source to confirm | A person inspects the cable |
| Depends on | NetBox cable records; a person for what no device reports |
| Privacy and security | None |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### Patch-panel label / documentation drift

`spdc.patchpanel-label-drift` · P1 · order 8 · size M · package W12

| | |
|---|---|
| Network domain | Optics and cabling |
| Failure | The label differs from the record |
| Telemetry today | None |
| Event missing | `label_record_conflict` |
| Change needed | Two records that disagree |
| Platforms | NetBox and the panel's own record |
| Must be related | Panel port |
| Better diagnosis | A data-quality note, not a network fault |
| False-positive risk | Old records are common |
| Second source to confirm | A person reads the label |
| Depends on | NetBox cable records; a person for what no device reports |
| Privacy and security | None |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

#### Dirty multifiber endface

`spdc.mpo-dirty-multifiber` · P1 · order 6 · size S · package W12

| | |
|---|---|
| Network domain | Optical and data center cabling |
| Failure | Dirt on a connector weakens the light on some fibers |
| Telemetry today | Light level per port, which cannot tell dirt from damage or a weak transmitter |
| Event missing | `endface_contamination_suspected` |
| Change needed | A place to record the result of an inspection |
| Platforms | Any multifiber connector |
| Must be related | The inspected connector and the port |
| Better diagnosis | Names the connector to clean |
| False-positive risk | Low light has many causes: only an inspection proves dirt |
| Second source to confirm | Light returns to normal after cleaning |
| Depends on | A person with an inspection microscope |
| Privacy and security | None |
| Acceptance test | A recorded sample of each platform matches. A replay of the false-positive case above does not. One source gives "suspected"; the second source with a recorded relation confirms it. Another tenant sees nothing |

### Waiting for the wireless privacy work (2 signatures, 2 P0)

Both need to follow single clients through sign-in. They stay blocked until the wireless privacy design has passed its own acceptance tests.

#### Client onboarding fails at authentication

`wireless.onboarding-auth-radius` · P0 · size M

| | |
|---|---|
| Network domain | Wireless |
| Telemetry today | Access point, radio and controller state |
| Event missing | `wireless_onboarding_auth_failure` |
| Change needed | Sign-in results from the controller, counted per WLAN and site |
| Must be related | The clients' WLAN, the RADIUS server and the access point |
| Second source to confirm | RADIUS server state or rejects |
| Depends on | The wireless privacy design |
| Privacy and security | Client identities: nothing is stored before the design is approved |
| Acceptance test | The privacy tests pass first. Then a recorded sample matches, one client with a wrong password does not, and small counts are not shown |

#### Client onboarding fails at addressing

`wireless.onboarding-dhcp-exhaustion` · P0 · size M

| | |
|---|---|
| Network domain | Wireless |
| Telemetry today | Access point, radio and controller state |
| Event missing | `wireless_onboarding_dhcp_failure` |
| Change needed | Sign-in results from the controller, counted per WLAN and site |
| Must be related | The clients' WLAN, the DHCP scope and the WLAN |
| Second source to confirm | Free leases of the scope |
| Depends on | The wireless privacy design |
| Privacy and security | Client identities: nothing is stored before the design is approved |
| Acceptance test | The privacy tests pass first. Then a recorded sample matches, one client with a wrong password does not, and small counts are not shown |
