// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package casebrief

import "strings"

// vocabulary.go — how an engineer says each kind of evidence. One row per kind
// (never per signature or per case), written as sentence parts:
//
//	Fault  what happened. {name} the object, {dev} its device, {at} both, {peer}
//	       {if} … a recorded detail; [..] is dropped when a detail inside it is
//	       missing. {v:went down} is that verb only when the recorded state
//	       proves it, otherwise "changed state".
//	Many   the same, for {n} sibling objects.
//	Does   the same event as the predicate of a business sentence.
//	Check  the first check in full, when "verify " + Verify does not fit.
//
// What to verify, what each result means and what stays open come from the
// technology (families.go); a row overrides only what is special to its kind.
// A row uses the verb the evidence proves and names no impact, cause or vendor.
type Term struct {
	Fault, Many, Does, Check string
	Family
}

const went = "{v:went down}"

// say builds a row on a technology.
func say(tech, fault, many, does string) Term {
	return Term{Fault: fault, Many: many, Does: does, Family: familyOf(tech)}
}

// with replaces the parts of a row that are special to one kind.
func (t Term) with(verify, results, open, ask string) Term {
	for _, p := range []struct {
		dst *string
		v   string
	}{{&t.Verify, verify}, {&t.Results, results}, {&t.Open, open}, {&t.Ask, ask}} {
		if p.v != "" {
			*p.dst = p.v
		}
	}
	return t
}

func (t Term) plain(s string) Term { t.Plain = s; return t }

// check is a failed or slow active check of a target.
func check(fault, does string) Term {
	return Term{Fault: fault, Does: does, Check: "repeat the check of {target} from {observer} and from a second location at the same time",
		Family: Family{Noun: "Check", Results: "both fail: ask the service owner to test the service locally; only {observer} fails: trace its path to the target; both pass: review the check history for repeats",
			Open: "where or why the failure occurs", Plain: "monitoring checks of {target}", Ask: askService}}
}

func (t Term) first(s string) Term { t.Check = s; return t }

// answered is a check whose target replied: the network path carried it.
func answered(fault, does string) Term {
	t := check(fault, does).first("open {target} from {observer} and record the URL, status code, response headers and time")
	t.Results = "same status: escalate to the application team, because the network path delivered the request; no response: trace the path to the target; normal status: review the check history for repeats"
	t.Open = "why the application answered this way"
	return t
}

func change(fault, does string) Term {
	return Term{Fault: fault, Does: does, Check: "compare the change on {dev|name} with its change record: author, time, and the lines or objects changed",
		Family: Family{Noun: "Change", Results: "approved: confirm that the expected state was reached; no record: ask the author what changed; then test whether that setting explains the failure, because the time alone does not",
			Open: "whether the change was approved, and whether it affected traffic", Plain: "{dev|name}", Ask: "whether the change was approved and completed cleanly"}}
}

// activity words something that was done or that runs by itself, and that is no change and no
// fault: a login is not a change to approve, and it breaks nothing.
func activity(fault, does string) Term {
	return Term{Fault: fault, Does: does, Check: "read the access log of {dev|name}: account, source address and time",
		Family: Family{Noun: "Activity", Results: "expected account and source: no action is needed for this record; not expected: tell the security team",
			Open: "whether it has anything to do with a fault", Plain: "{dev|name}", Ask: "whether the activity was expected"}}
}

func security(fault, does string) Term {
	return Term{Fault: fault, Does: does, Check: "open the finding on {dev|name} and confirm that the affected software or setting is in use",
		Family: Family{Noun: "Finding", Results: "in use: assign it to the security team with the exposure details; not in use: record why it does not apply",
			Open: "whether it was exploited", Plain: "a security finding on {dev|name}", Ask: "whether the finding applies"}}
}

// vocabulary is the table. A kind that is not here is worded by generic().
var vocabulary = map[string]Term{
	// Routing.
	"bgp_adjacency_change": say("bgp", "BGP session[ to {peer}][ on {at}] "+went, "BGP sessions went down on {n} devices", went),
	"bgp_state_anomaly":    say("bgp", "BGP session[ to {peer}][ on {at}] "+went, "BGP sessions changed state on {n} devices", went),
	"bgp_peer_down":        say("bgp", "BGP session[ to {peer}][ on {at}] went down", "BGP sessions went down on {n} devices", "went down"),
	"bgp_session_not_established": say("bgp", "BGP session[ to {peer}][ on {at}] is not reaching Established", "", "did not come up").
		with("", "Idle or Active: test reachability to the neighbor on TCP port 179; OpenSent or OpenConfirm: compare AS numbers, authentication and capabilities; Established: compare received prefixes with the expected set", "why the session does not come up", ""),
	"bgp_peer_flap": say("bgp", "BGP session[ to {peer}][ on {at}] was reported unstable", "", "was unstable").
		with("", "hold timer expired: test the path to the neighbor for loss; NOTIFICATION received: act on its error code; stable now: monitor the session for one hold-time interval", "", ""),
	"bgp_route_churn": say("bgp", "BGP routes[ from {peer}] are changing repeatedly[ on {dev}]", "", "changed repeatedly").plain("internet or partner routing").
		with("prefixes received[ from {peer}][ on {at}]: count, most frequently updated prefixes, and origin AS", "one prefix: contact its origin; many prefixes: check the stability of the session that supplies them; stable: record the prefixes and monitor", "which network originates the changes", "whether routes have stabilized"),
	"bgp_path_change": say("route", "The BGP path to {name} changed", "", "changed").plain("the internet path to {name}").
		with("the current AS path and next hop for {name} against the last known path", "planned or policy change: no action; unexpected: ask the upstream provider for the reason", "why the path changed", "whether the new path performs normally"),
	"bgp_origin_change": say("rpki", "The origin AS of {name} changed", "", "was announced by a different network").plain("the address range {name}"),
	"bgp_transit_change": say("route", "The upstream provider for {name} changed", "", "moved to a different provider").plain("the internet path to {name}").
		with("the current AS path and upstream provider for {name}", "planned: no action; unexpected: ask the previous provider for its session and policy status", "why the provider changed", "whether the new path performs normally"),
	"bgp_visibility_loss": say("route", "{name} is no longer seen by some internet route collectors", "", "was not visible in parts of the internet").plain("the address range {name}").
		with("the advertisement of {name} to each upstream provider", "advertised to all: ask the providers about filtering; not advertised: restore the source route or the export policy", "which networks lost the route", "whether the internet can reach these addresses"),
	"bgp_rpki_invalid": say("rpki", "The route for {name} fails origin validation (RPKI invalid)", "", "failed a routing security check").plain("the address range {name}"),
	"bgp_bogon_seen": say("rpki", "A reserved address range, {name}, was advertised", "", "was advertised, although it is reserved").plain("the address range {name}").
		with("which BGP neighbor advertises {name} and whether it entered the routing table", "still advertised: filter it at the edge and contact the neighbor; withdrawn: record the neighbor and monitor", "who originated it", "whether the route was used"),
	"ospf_adjacency_change": say("ospf", "OSPF adjacency[ to {peer}][ on {at}] "+went, "OSPF adjacencies changed on {n} devices", went),
	"ospf_adjacency_not_full": say("ospf", "OSPF adjacency[ to {peer}][ on {at}] is not reaching Full", "", "did not come up fully").
		with("the OSPF neighbor[ {peer}][ on {at}]: state, router roles on the segment, and MTU", "2-Way between two non-designated routers: normal; ExStart or Exchange: compare the MTU at both ends; Init: check for one-way hello packets", "why the adjacency does not reach Full", ""),
	"isis_adjacency_change":    say("isis", "IS-IS adjacency[ to {peer}][ on {at}] "+went, "IS-IS adjacencies changed on {n} devices", went),
	"routing_adjacency_change": say("bgp", "Routing adjacency[ to {peer}][ on {at}] "+went, "", went).with("the routing neighbor[ {peer}][ on {at}]: protocol, state, and last change reason", "down: test reachability to the neighbor, then compare protocol settings at both ends; up: confirm that the expected routes are installed", "why the adjacency was lost", ""),
	"igp_state_anomaly":        say("ospf", "Interior routing adjacency[ to {peer}][ on {at}] "+went, "", went).with("the interior routing neighbor[ {peer}][ on {at}]: protocol, state, and last change reason", "down: compare area or level, MTU, timers and authentication at both ends; up: confirm that the expected routes are installed", "", ""),
	"bfd_session_flap":         say("bfd", "BFD session[ to {peer}][ on {at}] "+went, "BFD sessions went down on {n} objects of {dev}", went),
	"bfd_admin_down": say("bfd", "BFD session[ to {peer}][ on {at}] was administratively shut down", "", "was switched off by an administrator").
		with("the change record of this BFD session[ on {at}], and which routing protocol relied on it", "planned: confirm that the protocol's own timers are acceptable; no record: ask the author before restoring it", "whether the shutdown was planned", "whether the change was planned"),

	// Links and layer 2.
	"link_state_change": say("link", "Interface {ifs} "+went, "{n} interfaces of {dev} "+went, went),
	"interface_down":    say("link", "Interface {ifs} went down", "{n} interfaces of {dev} went down", "went down"),
	"if_state_anomaly":  say("link", "Interface {ifs} "+went, "{n} interfaces of {dev} "+went, went),
	"if_errors":         say("errors", "Errors increased on {ifs}", "Errors increased on {n} interfaces of {dev}", "reported transmission errors"),
	"if_crc":            say("crc", "CRC errors increased on {ifs}", "CRC errors increased on {n} interfaces of {dev}", "reported transmission errors"),
	"if_discards":       say("discards", "Packet discards increased on {ifs}", "Packet discards increased on {n} interfaces of {dev}", "discarded traffic"),
	"if_util_high":      say("util", "Utilization is {now:high} on {ifs}", "Utilization is high on {n} interfaces of {dev}", "was close to its full rate"),
	"if_metric_anomaly": say("link", "Interface counters of {ifs} left their normal range", "Interface counters of {n} interfaces of {dev} left their normal range", "left its normal range").
		with("{ifs}: traffic rate, errors, drops and link state over the period", "the interface went up or down: check the far end; errors or drops rise: compare both ends of the link; traffic rate only: compare with demand on the previous day", "which counter indicates a fault, if any", ""),
	"qos_drops": say("qos", "Queue drops increased on {ifs}", "Queue drops increased on {n} interfaces of {dev}", "discarded traffic").
		with("{ifs}: drops per queue, queue rate against its shaped rate, and DSCP marking", "one queue drops: compare its allocation with the traffic marked for it; all queues drop: compare the offered rate with circuit capacity; no drops now: record the queue and time", "", ""),
	"lldp_neighbor_change": say("lldp", "The LLDP neighbor {v:disappeared} on {ifs}", "LLDP neighbors changed on {n} interfaces of {dev}", "reported a different or missing neighbor").
		with("the LLDP neighbor on {ifs}: system name and port against the cabling record", "missing: check link state and whether LLDP is enabled at the far end; different: compare with recent cabling work", "whether cabling or the neighbor changed", ""),
	"stp_topology_change": say("stp", "Spanning tree changed[ in {instance}][ on {dev}]", "", "recalculated its forwarding paths"),
	"topology_change": say("lldp", "The topology around {dev|name} changed", "", "changed").plain("the network layout around {dev|name}").
		with("the neighbors and links of {dev|name} against the design", "as designed: no action; a link is missing: check both ends of that link; an unexpected link: identify who added it", "whether a redundant path is missing", "whether redundancy is intact"),
	"mac_flap":          say("mac", "MAC address flapping was reported between ports[ {port_a} and {port_b}][ in VLAN {vlan}][ on {dev}]", "", "showed an address moving between ports"),
	"evpn_mac_move":     say("mac", "A MAC address moved between fabric endpoints[ in VLAN {vlan}][ on {dev}]", "", "showed an address that moved").with("where the address is attached now[ in VLAN {vlan}], its mobility sequence number, and the move count", "one location: a normal host move; two locations: look for a duplicate address or a loop", "", ""),
	"fhrp_state_change": say("fhrp", "The gateway role[ of group {group}] changed[ on {dev}][ to {state}]", "", "moved to another router"),
	"vtep_state_change": say("vtep", "VXLAN tunnel endpoint {vtep|name} {v:became unreachable}[ from {dev}]", "", "{v:stopped responding}"),

	// Optics.
	"dom_rx_power_low": say("dom", "Received optical power is low on {ifs}[ lane {lane}][ ({reading})]", "Received optical power is low on {n} interfaces of {dev}", "had a weak signal").with("", "", "", askReading),
	"dom_temperature_high": say("dom", "Transceiver temperature is high on {ifs}[ ({reading})]", "Transceiver temperature is high on {n} interfaces of {dev}", "had a transceiver running hot").
		with("the transceiver in {ifs}: temperature against its alarm threshold, neighboring ports, and chassis airflow", "only this port: compare it with the same part in another port, then plan a swap test; several ports: check fans and inlet temperature", "whether the transceiver or the airflow is at fault", askReading),
	"dom_lane_bias_anomaly": say("dom", "Laser bias current is out of range on {ifs}[ lane {lane}][ ({reading})]", "", "had a transceiver outside its normal range").
		with("the transceiver in {ifs}: bias current and transmit power per lane against their thresholds", "one lane differs: compare that lane at the far end; all lanes differ: compare temperature and transceiver type", "whether the laser is failing", askReading),
	"fec_corrected_rate_high": say("fec", "Corrected bit errors are high on {ifs}", "", "corrected more errors than usual"),
	"prefec_ber_rising":       say("ber", "Bit errors before correction are rising on {ifs}", "", "corrected more errors than usual"),
	"hi_ber_indication":       say("ber", "The bit error rate is high on {ifs}", "", "reported transmission errors"),
	"pcs_local_fault": say("pcs", "{ifs} reported a local fault", "", "reported a fault").
		with("{ifs}: received light, lane lock, and FEC mode at this end", "no light: check the far-end transmitter and the fiber; light but no lock: compare speed and FEC mode at both ends", "", ""),
	"pcs_remote_fault": say("pcs", "{ifs} reported a fault at the far end", "", "reported a fault at its far end").
		with("the far end of {ifs}: received light, lane lock, and transceiver state", "far end receives no light: check this end's transmitter and that fiber direction; far end receives light: compare speed and FEC mode", "", ""),
	"pcs_deskew_fault":        say("pcs", "{ifs} lost lane alignment", "", "lost synchronization"),
	"transceiver_unsupported": say("transceiver", "The transceiver in {ifs} is not supported", "", "had a transceiver that the device rejected").with("the transceiver in {ifs}: part number, speed, and the device's supported list", "not listed: replace it with a supported part; listed: check the minimum software version", "whether the port can carry traffic with it", ""),
	"link_down_no_light":      say("dom", "{ifs} receives no light", "", "receives no signal").with("the far end of {ifs}: transmit power, port state, and fiber pair", "far end transmits: inspect and test the fiber between the ends; far end does not transmit: check its port state and transceiver", "", ""),
	"link_flap_on_insert":     say("transceiver", "{ifs} flapped after a transceiver was inserted", "", "was unstable after new hardware was inserted"),

	// Devices.
	"device_alarm": say("", "{dev|name} raised an alarm[ ({mnemonic})]", "", "raised an alarm").plain("{dev|name}").
		with("the alarm on {dev|name}: text, component, severity, and whether it is still active", "active: act on the named component; cleared: review the log for earlier occurrences", "what the alarm affects", askDevice),
	"device_resource_anomaly": say("cpu", "{resource|CPU or memory} utilization {went:left its normal range} on {dev|name}", "", "{used:had resource use outside its normal range}"),
	"device_cpu_context":      say("cpu", "CPU utilization increased on {dev|name}", "", "used more CPU than usual"),
	sustainedLoad:             say("cpu", "Sustained high {resource|CPU or memory} utilization on {dev|name}", "", "was close to its limit for several minutes"),
	"device_restart": say("", "{dev|name} restarted", "", "restarted").plain("{dev|name}").
		with("{dev|name}: restart reason, uptime, crash files, and power supply state", "crash: collect the crash file for the vendor; power loss: check the power source; requested restart: match it to a change record", "why it restarted", "why it restarted and whether it is stable"),
	"clock_skew":           say("ntp", "The clock on {dev|name} is out of sync", "", "was not accurate"),
	"device_config_change": change("Configuration changed on {dev|name}[ by {user}]", "had a configuration change"),
	"login_activity":       activity("An administrator logged in to {dev|name}", "had an administrator login"),
	"sot_drift": say("", "{dev|name} differs from the inventory", "", "did not match its inventory record").plain("{dev|name}").
		with("the differing fields of {dev|name} against its inventory record", "the device is correct: update the record; the record is correct: plan a change to restore the device", "which of the two is correct", "which record is correct"),
	"metric_anomaly": say("", "A reading of {dev|name} left its normal range", "", "had a reading outside its normal range").plain("{dev|name}").
		with("the history of that reading on {dev|name} for the same hour on earlier days", "a one-time peak: record it and monitor; a lasting change: compare its start with recent changes", "whether the reading indicates a fault", askDevice),

	// SD-WAN and tunnels.
	"controller_bfd_down": say("bfd", "SD-WAN tunnel[ {tunnel}][ on {dev}] lost BFD", "", went).plain("a BFD session, which tests a tunnel between two SD-WAN edges,").
		with("the BFD session of that tunnel at both edges: state, transport color, last transition, loss, and latency", "down on one color: test that transport between the edges; down on all colors: check the edge device and its uplinks; up: review the transition history for flaps", "whether the transport or an edge device failed", askPath),
	"controller_tunnel_state": say("tunnel", "SD-WAN tunnel[ {tunnel}][ on {dev}] "+went, "", went).plain("a tunnel between two SD-WAN edges").
		with("that tunnel at both edges: state, transport color, and last transition reason", "down on one color: test that transport between the edges; down on all colors: check the edge device and its uplinks; up: review the transition history for flaps", "whether the transport or an edge device failed", askPath),
	"tunnel_down": say("tunnel", "Tunnel {name} went down", "", "went down"),
	"tunnel_flap": say("tunnel", "Tunnel {name} was reported unstable", "", "was unstable").
		first("review the timestamped state changes of tunnel {tunnel|name} at both ends. Identify the interface and address each end uses, then compare tunnel health, loss and error counters, and configuration changes during the incident").
		with("", "the evidence points to the transport: investigate the underlay; the transport measurements are healthy: investigate tunnel establishment, MTU and keepalives", "", ""),
	"tunnel_closed": activity("Tunnel {name} was closed because nothing used it", "was closed after no use"),
	"path_check_failed": say("", "A WAN health check over {name} fails", "", "failed").plain("a health check over WAN member {name}").
		with("the same check over the other WAN members of {dev|name}, and the server that it probes", "it fails over all members: check the server; it fails over this one only: check the port and its circuit", "whether the circuit or the probed server failed", askPath),
	"path_check_degraded": say("", "A WAN health check over {name} misses its target", "", "missed its target").plain("a health check over WAN member {name}").
		with("latency, jitter and loss of {name} against the target of the check", "worse on this member only: open a case with its provider; worse on all: check the server that is probed", "whether the circuit or the probed server is slow", askPath),
	"tunnel_degraded":                    say("tunnel", "Tunnel {name} is degraded", "", "was degraded").with("loss, latency and jitter of {name} at both ends against its service level", "worse on this transport only: open a case with that carrier; worse on all transports: check the edge device's load; within target: record the readings", "which segment adds the loss or delay", ""),
	"tloc_change":                        say("tloc", "An SD-WAN transport changed[ on {dev}]", "", "changed"),
	"controller_control_connection_loss": say("omp", "{dev|name} lost a control connection to an SD-WAN controller", "", "went down").plain("a control connection of SD-WAN edge {dev|name}"),
	"controller_device_unreachable": say("", "The controller cannot reach {dev|name}", "", "could not be reached by its controller").plain("{dev|name}").
		with("{dev|name} by direct login or out-of-band access: uptime, uplink state, and controller connection", "login works: check its path to the controller; login fails: check power and uplinks at the site", "whether the device is down", askDevice),
	"controller_alarm": say("", "The controller raised an alarm for {dev|name}", "", "raised an alarm").plain("{dev|name}").
		with("the alarm for {dev|name} on the controller: text, component, and whether it is still active", "active: act on the named component; cleared: review earlier occurrences", "what the alarm affects", askDevice),
	"controller_activity":      activity("The controller recorded activity on {dev|name}", "had recorded activity"),
	"controller_policy_change": change("A controller policy changed[ on {dev}]", "had a policy change"),
	"ipsec_tunnel_status":      say("ipsec", "IPsec tunnel {name} "+went, "", went),
	"ipsec_underlay_status":    say("ipsec", "The peer of IPsec tunnel {name} {v:stopped responding} outside the tunnel", "", "{v:lost contact with its far end}").with("reachability of the tunnel peer's public address from {observer}, by ping and by path trace", "no reply: send the trace to the provider; replies: verify IKE state, because the internet path works", "where on the internet path it stops", ""),
	"ipsec_rekey":              say("ipsec", "IPsec tunnel {name} had a rekey event", "", "renewed its encryption keys"),

	// Traffic and active checks.
	"flow_volume_anomaly": say("util", "Traffic volume left its normal range[ on {dev|name}]", "", "left its normal range").plain("traffic volume").
		with("the top flows[ on {dev|name}] against the same hour last week", "demand changed: no action; known flows are missing: trace where they are routed now", "whether traffic was lost, moved or not offered", "whether traffic was lost or demand changed"),
	"probe_loss":                  check("Packet loss {v2:measured} from {from|observer} to {target}", "failed"),
	"probe_rtt_anomaly":           slow("Response time from {from|observer} to {target} {rise:left its normal range}"),
	"probe_latency_departure":     slow("Response time from {from|observer} to {target} {rise:left its normal range}"),
	"dns_latency_high":            say("dns", "DNS lookups of {target} are slow", "", "was slow"),
	"dns_failure_rate":            say("dns", "Name lookups through DNS server {name} are failing", "", "failed"),
	"synthetic_icmp_loss":         check("Pings to {target} were lost", "failed"),
	"synthetic_dns_fail":          say("dns", "DNS lookup of {target} failed", "", "failed"),
	"synthetic_tcp_connect_fail":  tcp("TCP connection to {target} failed"),
	"synthetic_tcp_probe_fail":    tcp("TCP connection to {target} failed"),
	"synthetic_tls_fail":          say("tls", "TLS handshake with {target} failed", "", "was not accepted").with("the TLS handshake with {target}: alert or error code, certificate dates and name, protocol version, and cipher", "certificate error: correct the certificate with the service owner; protocol or cipher mismatch: compare the client and server settings; no reply: test the TCP connection", "which side ended the handshake", ""),
	"synthetic_http_fail":         check("Web check of {target} failed", "failed"),
	"synthetic_http_4xx":          answered("{target} rejected the web check with a client error (HTTP 4xx)", "were rejected by the application"),
	"synthetic_http_5xx":          answered("{target} answered the web check with a server error (HTTP 5xx)", "received an application error"),
	"synthetic_http_latency_high": slow("{target} answered the web check slowly"),
	"synthetic_timeout":           tcp("The check of {target} timed out"),
	"fqdn_probe_fail":             say("dns", "The check of {target} by name failed", "", "failed"),
	"synthetic_cert_expired":      say("cert", "The certificate of {target} expired", "", "expired"),
	"synthetic_cert_expiring":     say("cert", "The certificate of {target} expires soon", "", "expires soon").with("", "not renewed: ask the service owner to renew it before it expires; renewed: confirm that every node serves the new one", "whether a renewal is planned", "whether the renewal is planned"),
	"active_verification_healthy": check("The check of {target} passed", "passed"),
	"active_verification_result":  check("A verification check of {target} reported a problem", "reported a problem"),

	// Applications and load balancers.
	"app_error_rate_high": say("app", "{name} is returning more errors than usual", "", "returned errors"),
	"app_latency_high":    say("app", "{name} is answering more slowly than usual", "", "was slow"),
	"lb_5xx": say("lb", "The load balancer returned server errors (HTTP 5xx) for {name}", "", "returned errors").
		with("", "", "why the errors were returned", ""),
	"lb_4xx_high": say("lb", "The load balancer returned more client errors (HTTP 4xx) for {name}", "", "rejected more requests").
		with("rejected requests of {name}: status code, path, client, and time of the first one", "one client: contact its owner; one path: compare with the last release; many clients and paths: escalate to the application team", "whether clients or the application changed", ""),
	"lb_target_unhealthy": say("lb", "The load balancer marked backends of {name} unhealthy", "", "lost some of its servers"),

	// Cloud.
	"cloud_health":          providerEvent("The provider reported a health event for {name}"),
	"cloud_health_event":    providerEvent("The provider reported a health event for {name}"),
	"provider_event":        providerEvent("The provider reported an event for {name}"),
	"cloud_resource_health": say("cloud", "Cloud resource {name} {v:became unhealthy}", "", "{v:became unhealthy}"),
	"cloud_status_check_failed": say("cloud", "The provider's status check of {name} failed", "", "failed the provider's status check").
		with("which status check of {name} fails: provider host or guest system, and the instance console log", "provider host: move or restart the instance through the provider; guest system: check its network settings and last change", "whether the host or the guest system failed", ""),
	"cloud_resource_anomaly": say("cloud", "Metrics of cloud resource {name} left their normal range", "", "had readings outside their normal range"),
	"cloud_metric":           say("cloud", "A metric of cloud resource {name} left its normal range", "", "had a reading outside its normal range"),
	"cloud_gw_anomaly": say("cloud", "Metrics of cloud gateway {name} left their normal range", "", "had readings outside their normal range").
		with("{name}: packets dropped by reason, attachment state, and route table associations", "blackhole or no-route drops: correct the route table with its owner; attachment is down: check that side; no drops: compare traffic with the previous day", "whether traffic was dropped", ""),
	"database_metric": say("app", "A metric of database {name} left its normal range", "", "had a reading outside its normal range").
		with("{name}: connections against the limit, query latency, and storage latency", "at the connection limit: identify the clients that hold them; latency is high: escalate to the database owner with the time range", "whether applications were affected", ""),
	"cloud_flow_log": say("fw", "The provider's flow log recorded rejected traffic for {name}", "", "rejected some traffic").plain("a cloud network resource").
		with("the rejected flow of {name}: source, destination, port, and direction, then the security group, network ACL and route that apply", "the rejection is intended: no action; not intended: review the change history of that rule before any remediation", "which rule rejected it, and whether that is intended", "whether the rejection is intended"),
	"cloud_lb_log":  say("lb", "The provider's load balancer returned more errors for {name}", "", "returned errors"),
	"cloud_dns_log": say("dns", "DNS lookups of {name} failed at the provider", "", "failed at the provider"),
	"cloud_waf_log": say("fw", "The web application firewall blocked requests to {name}", "", "had requests blocked by a security filter").plain("{name}").
		with("blocked requests to {name}: rule ID, path, client, and count", "legitimate requests: ask Security to review that rule; attack traffic: no network action; mixed: separate them by client and path", "whether the blocked requests were legitimate", "whether valid users were blocked"),
	"cloud_change":                 change("Cloud resource {name} was changed", "was changed"),
	"cloud_audit":                  change("An administrator acted on cloud resource {name}", "had an administrator action"),
	"security_policy_change":       change("A security policy changed on {name}", "had a security policy change"),
	"cloud_bgp_session_down":       say("dx", "The provider reported the BGP session of {name} down[ (peer {peer})]", "", "lost its routing session"),
	"cloud_bgp_flap":               say("dx", "The provider reported an unstable BGP session of {name}", "", "was unstable"),
	"cloud_arp_unresolved":         say("dx", "The provider cannot resolve the hardware address of your router on {name}", "", "lost its layer 2 connection").plain("a private cloud connection"),
	"cloud_physical_link_down":     say("dx", "The provider reported the physical link of {name} down", "", "lost its physical link"),
	"cloud_vpn_tunnel_down":        say("ipsec", "The provider reported VPN tunnel {name} down", "", "went down"),
	"cloud_route_count_drop":       say("route", "{name} is receiving fewer routes than before", "", "received fewer routes than before").plain("a private cloud connection").with("prefixes received on {name} against the expected list, and what the far end advertises", "missing at the source: restore the advertisement; advertised but not received: compare filters and prefix limits; none missing: record the new count", "which destinations lost their route", "whether any destination lost its route"),
	"cloud_gateway_blackhole_drop": say("route", "Cloud gateway {name} dropped traffic on a blackhole route", "", "dropped traffic").plain("a cloud gateway").with("the blackhole route on {name}: prefix, target, and when the target was removed", "target was deleted: correct the route with its owner; blackhole is intended: identify what still sends traffic there", "which traffic was dropped", ""),
	"cloud_gateway_no_route_drop":  say("route", "Cloud gateway {name} dropped traffic that had no route", "", "dropped traffic").plain("a cloud gateway").with("the route table of {name} for the dropped destination, and the attachment that should supply it", "route is missing: check propagation from that attachment; route exists: check the route table association of the source", "which traffic was dropped", ""),
	"cloud_nat_port_exhaustion":    say("nat", "Cloud NAT {name} ran out of ports", "", "reached its connection limit"),

	// Wireless. A failed join names its step; it never names the server.
	"wireless_ap_down":           say("ap", "Access point {name} went down", "Access points went down", "lost an access point"),
	"wireless_ap_join_flap":      say("ap", "Access point {name} keeps rejoining its controller", "", "had an unstable access point").with("{name}: last disconnect reason, join history, and loss between it and the controller", "keepalive timeouts: test the path to the controller for loss; restarts: check its power and software; stable: monitor", "whether the path or the access point is unstable", ""),
	"wireless_channel_util_high": say("radio", "The Wi-Fi channel of {name} is busy", "", "had a busy Wi-Fi channel").with("the channel and channel use of {name} and of the access points near it", "several busy radios on one channel: spread the channels; one busy radio: count its clients; below 50 %: monitor", "what fills the channel", ""),
	"wireless_radio_down":        say("radio", "A radio went down on access point {name}", "", "lost a radio").with("the radio of {name}: administrative state, radar events, channel, and transmit power", "radar event: wait for the channel to return; administratively down: read the change record; neither: restart the radio in a planned window", "why the radio stopped", ""),
	"client_onboarding_fail": say("client", "Wireless clients failed to join[ {wlan}]", "", "refused some client connections").
		with("the failed step[ on {wlan}] (association, authentication, or address assignment), its reason code, and how many clients and access points are affected", "one client: check that client; one step for many clients: check what that step depends on; one access point: compare it with its neighbors", "which step or component failed", "how many users cannot connect"),
	"wireless_onboarding_dhcp_failure": say("dhcp", "A wireless client did not get an address[ on {wlan}]", "", "failed for a wireless client"),
	"wireless_onboarding_auth_failure": say("auth", "A wireless client was not authenticated[ on {wlan}]", "", "was refused for a wireless client"),

	// Security.
	"security_posture": security("{dev|name} does not meet a hardening rule", "was recorded"), "security_exposure": security("{dev|name} has a known exposure", "was recorded"),
	"security_signal": security("A security detection fired on {dev|name}", "was recorded"),
	"security_login_failure": say("aaa", "Logins to {dev|name} failed", "", "failed").plain("administrator sign-in to {dev|name}").
		with("failed logins on {dev|name}: account, source address, method, and count", "one known administrator: confirm it with that person; unknown source: pass it to Security with the addresses", "whether the attempts were legitimate", "whether the attempts were legitimate"),
	"security_alarm": security("The controller raised a security alarm for {dev|name}", "was recorded"),
}

func slow(fault string) Term {
	t := check(fault, "were slower than usual").first("compare response time to {target} per hop from {observer} and from a second location")
	t.Results = "delay starts at one hop and continues to the target: examine that hop's outgoing link; only {observer} is slow: check its access path; both are normal: record the earlier readings"
	t.Open = "which segment or server adds the delay"
	t.Ask = "whether the delay continues and where it starts"
	return t
}

func tcp(fault string) Term {
	t := check(fault, "failed").first("test the TCP connection to {target} from {observer} and from a second location, and note whether it is refused or times out")
	t.Results = "refused: the host replies, so ask the service owner whether the service is listening; times out: trace the path and check firewall records for this flow; connects: review the check history for repeats"
	return t
}

func providerEvent(fault string) Term {
	return say("cloud", fault, "", "was covered by a provider notice").
		with("the provider's notice for {name}: status, affected zone, and expected end", "still open: move workloads to another zone if one is available; closed: confirm that the resource is healthy", "whether your workloads were affected", askCloud)
}

// generic words an event the table does not know: by the technology and the
// state its own name gives, on its own object.
func generic(kind string, class Class) Term {
	if class == ClassFailed || class == ClassDegraded || class == ClassPassed {
		return check("{label} for {target}", "reported a problem")
	}
	fam := familyOf(kind)
	words := strings.FieldsFunc(kind, func(r rune) bool { return r == '_' || r == '.' })
	if n := len(words); n > 1 {
		if verb, ok := states[strings.ToLower(words[n-1])]; ok { // "bfd_down": the event's own name states what happened
			subject := Proper(strings.Join(words[:n-1], "_"))
			if n == 2 && fam.Noun != unknownFamily.Noun {
				subject = fam.Noun
			}
			return Term{Fault: subject + "[ to {peer}] on {at} " + verb, Many: subject + " " + verb + " on {n} objects of {dev}", Does: verb, Family: fam}
		}
	}
	return Term{Fault: "{label} on {at}", Many: "{label} on {n} objects of {dev}", Does: "reported the event \"{label}\"", Family: fam}
}

// aliases are other names producers use for the same event.
var aliases = map[string]string{"synthetic_http_failure": "synthetic_http_fail", "synthetic_dns_failure": "synthetic_dns_fail",
	"synthetic_tcp_failure": "synthetic_tcp_connect_fail", "synthetic_tls_failure": "synthetic_tls_fail", "probe_timeout": "synthetic_timeout"}

func termFor(kind string, class Class) Term {
	if a, ok := aliases[kind]; ok {
		kind = a
	}
	if t, ok := vocabulary[kind]; ok {
		return t
	}
	return generic(kind, class)
}

// Known reports whether a kind has its own vocabulary row.
func Known(kind string) bool {
	_, ok := vocabulary[kind]
	return ok || aliases[kind] != ""
}
