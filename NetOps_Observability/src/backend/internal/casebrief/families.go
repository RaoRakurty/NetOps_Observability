// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package casebrief

import "strings"

// families.go — what an engineer verifies, per technology. One row per protocol
// or component type, never per event or per case. A known event takes its
// diagnostics from its row; an event the product has never seen finds its row
// by the protocol word in its own name, so "pim_neighbor_down" gets PIM checks
// without anyone writing a sentence for it.
//
//	Noun    the object, as an engineer names it
//	Verify  what to read: the object, then the exact states or counters
//	Results "result: what to do next", one per meaningful outcome
//	Open    what the event does NOT establish
//	Plain   the object for a business reader
//	Ask     what the next check decides, for a business reader
//
// Rules for a row: name the state to read, not "the current state"; never turn
// a symptom into a cause; when two technologies are possible, make the first
// result tell them apart; no remediation before its precondition is verified.
type Family struct {
	Noun, Verify, Results, Open, Plain, Ask string
}

const (
	askPath    = "whether the connection has recovered and whether an alternate path carried the traffic"
	askLink    = "whether the link has recovered and whether another link carried the traffic"
	askDevice  = "whether the device is working normally"
	askService = "whether the failure continues and where it occurs"
	askErrors  = "whether errors are still increasing"
	askReading = "whether the reading is back within its limits"
	askWifi    = "whether wireless service has recovered in that area"
	askCloud   = "whether the resource has recovered and whether the workloads behind it are reachable"
	askHosts   = "whether the hosts behind it are reachable"
)

// families in match order: the more specific protocol word comes first.
var families = []struct {
	keys []string
	row  Family
}{
	// Session liveness and routing.
	{[]string{"bfd"}, Family{"BFD session",
		"the BFD session[ to {peer}][ on {at}]: state, last transition reason, local and remote discriminators, and negotiated timers",
		"down: verify reachability across the link or tunnel, then the underlay; up: review the transition history for repeated flaps",
		"the underlying transport failure", "a network connectivity monitoring session[ on {dev}]", askPath}},
	{[]string{"evpn"}, Family{"EVPN route",
		"the EVPN route[ for {prefix}][ on {where}]: advertised by the source VTEP, received and imported at the remote leaf",
		"not advertised: check the route in the source VRF or MAC table; received but not imported: compare import and export route targets; imported: verify the VXLAN next hop",
		"why the route changed", "a route in the data center network[ on {dev}]", askHosts}},
	{[]string{"vxlan", "vtep", "nve", "vni"}, Family{"VXLAN tunnel endpoint",
		"reachability of {vtep|name}[ from {dev}] with the loopback source, then the NVE peer state and its VNIs",
		"no reply: verify the underlay route to that loopback; replies: compare the VNI, the VRF and the route targets on both endpoints",
		"whether the underlay or the overlay control plane failed", "a data center network connection[ on {dev}]", askHosts}},
	{[]string{"bgp"}, Family{"BGP session",
		"the BGP neighbor[ {peer}][ on {at}]: current state, last reset reason, and the times of its recent state changes",
		"not Established: test reachability to the neighbor on TCP port 179 and read the last NOTIFICATION sent or received; Established: compare received and advertised prefixes with the expected set",
		"why the session closed", "a routing session[ on {dev}]", askPath}},
	{[]string{"ospf"}, Family{"OSPF adjacency",
		"the OSPF neighbor[ {peer}][ on {at}]: state, dead timer, and last state change",
		"below Full: compare area, MTU, timers, network type and authentication at both ends; Full: confirm that the expected routes are installed",
		"why the adjacency was lost", "a routing session[ on {dev}]", askPath}},
	{[]string{"isis"}, Family{"IS-IS adjacency",
		"the IS-IS adjacency[ to {peer}][ on {at}]: state, level, hold time, and last change reason",
		"not Up: compare level, area address, MTU and authentication at both ends; Up: confirm that the expected LSPs and routes are present",
		"why the adjacency was lost", "a routing session[ on {dev}]", askPath}},
	{[]string{"eigrp"}, Family{"EIGRP neighbor",
		"the EIGRP neighbor[ {peer}][ on {at}]: hold time, queue count, and the reason for the last change",
		"missing: compare AS number, K values, subnet and authentication at both ends; present: check for routes stuck in active",
		"why the neighbor was lost", "a routing session[ on {dev}]", askPath}},
	{[]string{"rip"}, Family{"RIP peer",
		"the RIP peer[ {peer}][ on {at}]: time since the last update, version, and routes received",
		"no updates: verify UDP port 520 and multicast between the peers; updates arrive: compare the learned routes with the expected set",
		"why updates stopped", "a routing session[ on {dev}]", askPath}},
	{[]string{"pim", "mroute", "multicast", "msdp", "rpf"}, Family{"Multicast state",
		"multicast forwarding[ on {at}]: PIM neighbor state, rendezvous point, RPF interface, and the (S,G) entry of the affected group",
		"RPF interface is wrong: correct the unicast route to the source or rendezvous point; no (S,G) entry: verify the join from the receiver side; entry present: check the outgoing interface list",
		"which receivers lost the stream", "a multicast distribution service[ on {dev}]", "whether receivers still get the stream"}},
	{[]string{"igmp", "mld"}, Family{"Multicast group membership",
		"group membership[ on {at}]: the active querier, the snooping table, and the last report from the receiver port",
		"no querier: verify the querier for that VLAN; membership missing: check that the receiver's report reaches the switch; both present: check PIM upstream",
		"which receivers lost the stream", "a multicast distribution service[ on {dev}]", "whether receivers still get the stream"}},
	{[]string{"anycast_gateway"}, Family{"Anycast gateway",
		"the anycast gateway on {where} and on another leaf: virtual MAC address, gateway address, VLAN, and VNI",
		"the values differ: correct the leaf that differs from the design; the values match: test the gateway from a host behind this leaf",
		"which hosts lost their gateway", "the default gateway of a network segment", askHosts}},
	{[]string{"anycast"}, Family{"Anycast service",
		"the anycast address of {where}: which nodes advertise it, and which node the affected site reaches",
		"a node advertises but does not answer: withdraw its route until the service is healthy; all nodes answer: compare the path from the affected site",
		"which users were served by the affected node", "a shared network service address", askService}},
	{[]string{"rpki", "roa"}, Family{"Route origin validation",
		"the origin AS and maximum length of {name} against its ROA",
		"the ROA is outdated: update it with the address owner; the origin is not authorized: handle it as a possible route hijack",
		"who originated the route", "internet routing", "whether the route is legitimate"}},
	{[]string{"fhrp", "hsrp", "vrrp", "glbp"}, Family{"Gateway role",
		"the gateway role[ of group {group}] on both routers: active or standby state, priority, tracking, and hello reception",
		"one active and one standby: confirm that the virtual address answers from the access network; two active: check the VLAN path that carries hellos between them",
		"why the role moved", "the local network gateway", "whether the gateway has a working backup"}},

	// Layer 2.
	{[]string{"mlag", "vpc"}, Family{"Multichassis link",
		"the vPC or MLAG pair[ of {at}] on both switches: peer link, keepalive, role, and consistency parameters",
		"keepalive up and peer link down: keep one side forwarding and repair the peer link; both down: check for two active peers; both up: compare the inconsistent parameters",
		"whether attached hosts lost a path", "a redundant switch pair", "whether attached systems kept a working link"}},
	{[]string{"lacp", "lag", "etherchannel", "port_channel"}, Family{"Link bundle",
		"every member of the bundle[ on {at}]: actor and partner state, system ID, key, and error counters",
		"a member is not bundled: compare LACP mode, speed and allowed VLANs at both ends; all members bundled: confirm that the remaining capacity covers the load",
		"why the member left the bundle", "a group of network links[ on {dev}]", askLink}},
	{[]string{"stp", "rstp", "mstp", "spanning"}, Family{"Spanning tree",
		"spanning tree[ for {instance}][ on {dev}]: root bridge, port roles, topology-change count, and the port that received the last change",
		"roles match the design: treat it as normal convergence; unexpected root or role: trace the change to its source port",
		"whether forwarding was interrupted", "the local network[ at {dev}]", "whether the local network layout is as designed"}},
	{[]string{"mac"}, Family{"MAC address",
		"the MAC table and spanning tree[ on {dev}]: both ports and the move rate",
		"moves continue: isolate the port that should not learn this address; the host is dual-homed or migrated: confirm that its bonding mode matches the switch",
		"whether a loop, a duplicate address or a host move caused it", "the local network[ at {dev}]", "whether traffic in that network segment is stable"}},
	{[]string{"arp", "nd", "nat64"}, Family{"Address resolution",
		"the ARP or neighbor entry[ for {peer}][ on {at}]: MAC address, age, VLAN, and suppression state",
		"incomplete: verify that the host is in the correct VLAN and answers requests; more than one MAC address: look for a duplicate address; complete: test forwarding to the host",
		"whether the host, the VLAN or the gateway failed", "a local network address", askHosts}},
	{[]string{"vlan", "trunk"}, Family{"VLAN",
		"the VLAN[ {vlan}][ on {at}]: state, allowed list, and native VLAN at both ends of the trunk",
		"missing at one end: compare the change history of both ends; present at both ends: verify spanning-tree forwarding for that VLAN",
		"which hosts are affected", "a local network segment", askHosts}},

	// Provider and overlay transport.
	{[]string{"mpls", "ldp", "rsvp", "lsp", "srv6", "l3vpn", "l2vpn", "pw"}, Family{"Label-switched path",
		"the label path[ on {dev}]: LDP, RSVP or segment-routing state, then the transport and VPN labels at both edge routers",
		"no transport label: verify the IGP route and label session hop by hop; transport works: compare VPN route targets at both edge routers",
		"where on the label path forwarding stops", "a carrier network path", askPath}},
	{[]string{"ipsec", "ike", "rekey"}, Family{"IPsec tunnel",
		"IKE and IPsec security associations of {name}: state, lifetime, last rekey, and dead-peer detection",
		"no IKE association: test UDP ports 500 and 4500 to the peer and compare proposals; associations up: send test traffic and compare encrypt and decrypt counters",
		"whether negotiation, the peer or the internet path failed", "an encrypted site connection", askPath}},
	{[]string{"steering", "sla", "transport"}, Family{"SD-WAN transport",
		"each SD-WAN transport of {where}: loss, latency and jitter against the SLA class, and the transport that the policy uses now",
		"one transport is outside its target: test that circuit and open a case with its carrier; all are outside: check the load of the edge device; all are within: compare the policy match with the affected application",
		"which transport carries the affected traffic", "the wide-area connections of a site", "whether one carrier or the whole site is affected"}},
	{[]string{"omp", "tloc", "sdwan", "vmanage", "vsmart"}, Family{"SD-WAN control session",
		"control connections and TLOC state on {dev|name}: peer type, last disconnect reason, and time in state",
		"down: test DTLS or TLS reachability from this edge to the controller on each transport; up: confirm that OMP routes are received",
		"whether data tunnels are affected", "the management link of an SD-WAN site", "whether site traffic still flows"}},
	{[]string{"directconnect", "dx", "dxvif", "expressroute", "er", "interconnect"}, Family{"Private cloud connection",
		"{name} at both ends: physical link state, VLAN, ARP, then BGP state",
		"link down: compare light levels and open a facility or provider case; link up and BGP down: compare VLAN, peer addresses, AS number and authentication; both up: compare advertised prefixes",
		"which end or segment failed", "a private cloud connection", askCloud}},
	{[]string{"tunnel", "gre"}, Family{"Tunnel",
		"the tunnel {tunnel|name}[ on {dev}] at both ends: state, source and destination address, and packet counters",
		"endpoints unreachable: trace the underlay between them; reachable: compare tunnel settings, MTU and keepalives at both ends",
		"the underlying transport failure", "a site connection", askPath}},

	// Security and services.
	{[]string{"ha", "failover", "cluster"}, Family{"High-availability state",
		"both members[ of {where}]: role, last failover reason, state synchronization, and heartbeat links",
		"one active and synchronized: confirm that sessions passed to the active member; not synchronized: repair synchronization before another failover; two active: isolate one member",
		"whether existing sessions were interrupted", "a redundant network service[ at {dev}]", "whether the backup unit took over cleanly"}},
	{[]string{"nat", "snat", "pat"}, Family{"Address translation",
		"address translation on {where}: port use per address, translations per source, and allocation failures",
		"near the limit: identify the top sources, then review pool size and timeouts; well below the limit: check for missing translation rules or routes",
		"which connections were refused", "an internet gateway service", "whether new connections succeed"}},
	{[]string{"fw", "firewall", "acl", "policy", "deny", "denied"}, Family{"Firewall policy",
		"the matching policy on {dev|name}: rule, hit count, zones, and change history",
		"the denial is intended: tell the application owner which rule applies; not intended: review the rule's change history before any remediation; no matching hit: check the route and the zone of the traffic",
		"whether the policy is intended", "a security control[ at {dev}]", "whether the policy is intended"}},
	{[]string{"dhcp"}, Family{"DHCP",
		"the DHCP exchange[ on {at}]: which of discover, offer, request and acknowledge is missing, the relay address, and free leases in that scope",
		"no offer: test the relay path and the server; offer without acknowledge: look for a conflict or a second server; no free leases: identify which clients hold them",
		"whether the client, the relay, the server or the address pool failed", "network address assignment", "whether devices can get an address"}},
	{[]string{"service_insertion", "service_chain", "pbr", "redirect"}, Family{"Traffic redirection",
		"the redirect policy on {where}: match counters, next hop, and the health check of the inserted device",
		"the next hop is down: check the inserted firewall or load balancer; the next hop is up and counters do not rise: compare the match rule with the affected flow; counters rise: check the return path",
		"whether traffic bypasses the inserted device or is dropped", "traffic redirection to a security or service device", "whether traffic still passes through that device"}},
	{[]string{"lb", "vip", "pool", "loadbalancer"}, Family{"Load balancer",
		"backends of {name}: probe result, probe source and port, and connections per backend",
		"backends answer directly but fail the probe: compare the probe path, port and source rules; backends do not answer: escalate to the application team with the failed test",
		"whether the backends or the probe failed", "the service behind {name}", askService}},
	{[]string{"radius", "tacacs", "aaa", "dot1x", "auth"}, Family{"Authentication",
		"the rejected step and its reason code[ on {at}], and the authentication method in use",
		"802.1X: compare the server's reject reason with the client's identity and certificate, then test the RADIUS path; pre-shared key: compare the key and security mode, RADIUS is not involved; no response: test reachability to the authentication server",
		"whether the client, the policy or the authentication server rejected it", "network sign-in", "whether users can sign in"}},
	{[]string{"dns", "fqdn"}, Family{"DNS",
		"the lookup of {target|name} against each configured resolver: response code, answer, and response time",
		"one resolver fails: check that resolver and its path; all resolvers fail: check the authoritative zone; answers differ: compare the zone data with the intended target",
		"whether the resolver, the path or the zone failed", "name resolution of {target|name}", "whether the service name resolves correctly"}},
	{[]string{"cert", "tls", "certificate"}, Family{"TLS certificate",
		"the certificate that {target|name} presents: expiry date, name, chain, and serving node",
		"expired or wrong: renew or replace it with the service owner; valid on some nodes only: update the nodes that serve the old one",
		"how many clients were refused", "the security certificate of {target|name}", "whether clients can connect"}},
	{[]string{"ntp", "clock"}, Family{"Clock synchronization",
		"time synchronization on {dev|name}: selected source, stratum, offset, and reachability",
		"no source reachable: test UDP port 123 to each server; synchronized: compare the offset with a second device",
		"how far recorded event times are wrong", "the clock of a network device", "whether event times can be trusted"}},
	{[]string{"ptp"}, Family{"Precision time",
		"precision time on {dev|name}: port state, grandmaster identity, offset, and path delay",
		"wrong grandmaster: compare priorities in the domain; offset is high: check for a congested or non-PTP hop",
		"which systems lost accurate time", "precision time distribution", "whether dependent systems have accurate time"}},
	{[]string{"snmp", "gnmi", "collector"}, Family{"Monitoring access",
		"management access to {dev|name}: reachability from the collector, then credentials and the last successful read",
		"unreachable: check the management path; reachable: compare credentials and access rules",
		"the state of the device itself", "monitoring of a network device", "whether the device itself is working"}},

	// Physical and platform.
	{[]string{"dom", "optical", "optic", "transceiver", "osnr", "fec", "ber", "pcs", "dwdm", "laser"}, Family{"Optical link",
		"{ifs} at both ends: receive and transmit power per lane, corrected and uncorrected errors, and transceiver type",
		"receive power is low at one end: compare the far-end transmit power, then inspect that fiber direction; power is normal at both ends: compare FEC mode and transceiver compatibility",
		"whether the fiber, a transceiver or a port is at fault", "an optical network link[ on {dev}]", askErrors}},
	{[]string{"poe"}, Family{"Power over Ethernet",
		"PoE on {ifs}: delivered power, class, fault reason, and remaining budget[ on {dev}]",
		"budget exhausted: identify lower-priority ports; port fault: test the powered device on another port",
		"whether the port, cable or powered device failed", "power to a connected device", "whether the connected device is running"}},
	{[]string{"psu", "power", "fan", "temperature", "environment", "thermal"}, Family{"Hardware environment",
		"power, fan and temperature sensors of {dev|name}: present reading, threshold, and redundancy",
		"redundancy lost: schedule replacement of the failed part; above threshold: check airflow and inlet temperature; normal: confirm that the alarm cleared",
		"whether the device lost protection or capacity", "the hardware of a network device[ ({dev})]", askDevice}},
	{[]string{"cpu", "memory", "resource"}, Family{"Device resources",
		"{resource|CPU and memory} use of {dev|name}: top processes, five-minute trend, and control-plane drops",
		"still high: identify the process and check whether protocol sessions were dropped; normal: compare the time of the peak with scheduled jobs and changes",
		"whether forwarding or protocol sessions were affected", "a network device[ ({dev})]", askDevice}},
	{[]string{"qos", "queue", "discards", "util", "utilization", "congestion"}, Family{"Interface load",
		"{ifs}: utilization, drops per queue, and traffic rate over the period",
		"drops at high utilization: identify the top flows and compare with circuit capacity; drops at low utilization: check for bursts, shaping and queue limits; no drops: compare with the previous day",
		"whether congestion, a policy or a burst caused it", "a network link[ on {dev}]", "whether the link has enough capacity"}},
	{[]string{"crc", "errors"}, Family{"Interface errors",
		"{ifs}: which error counters are rising, at both ends, with speed, duplex and optical levels",
		"errors rise at one end only: test the cable or optic in that direction; errors rise at both ends: compare speed, duplex and FEC settings; counters are stable: record the values and compare later",
		"whether cabling, an optic, a port or a settings mismatch caused them", "a network link[ on {dev}]", askErrors}},
	{[]string{"mtu"}, Family{"MTU",
		"the MTU of {where} and of its far end, then the largest packet that passes without fragmentation",
		"the MTU differs: correct the end that differs from the design; the MTU matches: test the next link on the path; only large packets are lost: look for a tunnel that adds a header",
		"which packets are lost", "a network connection[ on {dev}]", "whether large transfers fail"}},
	{[]string{"stack", "stackwise"}, Family{"Switch stack",
		"the stack of {where}: members, roles, stack-port state, and the reason the last member left",
		"a member is missing: check its power and stack cables; all members are present: compare software versions and review the log for the last change of role",
		"which ports lost service", "a group of switches that work as one", "whether every switch in the group works"}},
	{[]string{"link", "interface", "if", "port", "lldp", "cable"}, Family{"Interface",
		"{ifs}: administrative and operational state, last change reason, and light or link level at both ends",
		"administratively down: read the change record; operationally down: check the far end, then the cable or optic; up: review the flap history",
		"why the link failed", "a network link[ on {dev}]", askLink}},
	{[]string{"wireless", "ap", "radio", "ssid", "wlan", "client", "roam"}, Family{"Wireless service",
		"{name} on the wireless controller: state, last join or failure reason, channel, and client count",
		"offline: check power, link and VLAN on its switch port; online: compare channel use, noise and retries with neighboring access points",
		"which clients were affected", "wireless service[ at {name}]", askWifi}},
	{[]string{"route", "routes", "prefix", "vrf", "blackhole", "nexthop"}, Family{"Route",
		"the route[ to {prefix}] on {where}: next hop, protocol, and the time it last changed",
		"missing: check the protocol session that should supply it; present: verify that the next hop resolves and forwards; points to an unexpected next hop: compare it with the last routing change",
		"why the route changed", "a network route[ on {dev}]", askPath}},
	{[]string{"cloud", "vnet", "vpcgw", "tgw", "aws", "azure", "gcp", "k8s", "pod"}, Family{"Cloud resource",
		"{name} in the provider console: health status, last configuration change, and drop or error counters",
		"unhealthy: open a provider case with the resource and event ID; healthy: check its route table and security rules for the affected addresses",
		"whether the provider, the configuration or the workload caused it", "a cloud resource ({name})", askCloud}},
	{[]string{"app", "http", "service", "api"}, Family{"Application",
		"{name}: error rate and response time by backend and by dependency",
		"one backend or dependency stands out: escalate it to its owner with the measurements; all are affected: check the shared network path and the last release",
		"whether the network or the application caused it", "{name}", askService}},
}

// unknownFamily is used when no word of the event names a technology.
var unknownFamily = Family{"Event",
	"{where}: operational state, last change reason, and related entries in the log of {dev|name}",
	"state is abnormal: escalate the recorded details to the team that operates {dev|name}; state is normal: review the log for earlier occurrences",
	"the reason for the event and its effect on traffic", "a component of {dev|name}", askDevice}

// familyOf finds the technology an event's own name speaks of.
func familyOf(kind string) Family {
	words := map[string]bool{}
	for _, w := range strings.FieldsFunc(strings.ToLower(kind), func(r rune) bool { return r == '_' || r == '.' || r == '-' || r == ' ' }) {
		words[w] = true
	}
	for _, f := range families {
		for _, k := range f.keys {
			if words[k] || strings.Contains(k, "_") && strings.Contains(strings.ToLower(kind), k) { // "port_channel": the words together
				return f.row
			}
		}
	}
	return unknownFamily
}

// states say what an event's last word proves, as the verb of a sentence.
var states = map[string]string{"down": "went down", "fail": "failed", "failed": "failed", "failure": "failed", "lost": "was lost",
	"flap": "was reported unstable", "flapping": "was reported unstable", "mismatch": "has a settings mismatch", "missing": "is missing", "withdrawn": "was withdrawn",
	"change": "changed", "changed": "changed", "expired": "expired", "exhausted": "is exhausted", "unreachable": "is unreachable", "degraded": "is degraded",
	"high": "is above its normal level", "low": "is below its normal level", "restart": "restarted", "stuck": "is stuck", "timeout": "timed out", "blocked": "is blocked"}
