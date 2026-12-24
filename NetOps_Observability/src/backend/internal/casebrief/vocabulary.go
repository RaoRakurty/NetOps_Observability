// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package casebrief

// vocabulary.go — the controlled engineering vocabulary. One row per kind of
// evidence (never per signature or per case), written as sentence parts:
//
//	Fault    what happened. {name} the object, {dev} its device, {peer} {if} … a
//	         recorded detail; [..] is dropped when a detail inside it is missing.
//	         {v:dropped} is that verb only when the recorded state proves it,
//	         otherwise "changed state".
//	Many     the same, for {n} sibling objects.
//	Check    the first thing to read, with its target.
//	OK / Bad the two results, each "result: next step".
//	Plain    the object for an executive reader.
//	Risk     what is at stake while it is not repaired, stated as a condition.
//
// Rules for a row: use the verb the evidence proves, name no impact, no cause
// and no vendor, and keep each check to one target.

// Term is one vocabulary row.
type Term struct {
	Fault, Many, Check, OK, Bad, Plain, Risk string
}

const (
	riskRoutes  = "the destinations behind it are lost if no other route exists"
	riskLink    = "traffic on it is lost if no other link carries it"
	riskService = "users may be affected"
	riskOverlay = "the sites behind it are cut off if no other tunnel carries the traffic"
	riskWifi    = "wireless users in that area may be affected"
	riskCloud   = "the workloads that depend on it may be affected"
)

func routing(proto, detail string) Term {
	return Term{
		Fault: proto + "[ to {peer}][ on {dev}] {v:dropped}", Many: proto + "s dropped on {n} devices",
		Check: "read the state of the " + proto + "[ to {peer}][ on {dev}] and its last reset reason",
		OK:    "up: confirm that " + detail, Bad: "down: test reachability to the neighbor, then compare its log",
		Plain: "a routing session", Risk: riskRoutes,
	}
}

func iface(fault, many, read, bad string) Term {
	return Term{
		Fault: fault, Many: many,
		Check: "read " + read + " on {ifs}",
		OK:    "normal: watch for a repeat", Bad: bad,
		Plain: "a network link", Risk: riskLink,
	}
}

func optic(what string) Term {
	return iface(what+"[ on {ifs}]", what+" on {n} interfaces of {dev}", "receive and transmit power and error counters",
		"out of range: read the far end, then clean or replace the optic")
}

func check(fault, stage string) Term {
	return Term{
		Fault: fault, Check: "rerun the check of {target} from {observer} and a second location",
		OK: "both pass: watch for a repeat", Bad: "both fail: call the service owner; one fails: trace that path" + stage,
		Plain: "monitoring checks of {target}", Risk: riskService,
	}
}

func device(fault, read, bad string) Term {
	return Term{Fault: fault, Many: fault, Check: "read " + read + " on {dev}", OK: "normal: watch for a repeat", Bad: bad,
		Plain: "a network device", Risk: "services through this device may be affected"}
}

func cloudRes(fault, read, bad string) Term {
	return Term{Fault: fault, Check: "read " + read + " of {name} in the provider console", OK: "healthy: watch for a repeat", Bad: bad,
		Plain: "a cloud resource", Risk: riskCloud}
}

func change(fault string) Term {
	return Term{Fault: fault, Check: "read the change record for {dev|name}", OK: "planned: confirm it finished cleanly",
		Bad: "not planned: ask the person who made it, then review a rollback", Plain: "a configuration change", Risk: "the change may have side effects"}
}

func sdwan(fault, read string) Term {
	return Term{Fault: fault, Check: read, OK: "up: watch for a repeat", Bad: "down: test the transport between both edges",
		Plain: "an SD-WAN connection", Risk: riskOverlay}
}

func wifi(fault, read, bad string) Term {
	return Term{Fault: fault, Many: fault, Check: "read " + read + " on the wireless controller", OK: "normal: watch for a repeat", Bad: bad,
		Plain: "wireless coverage", Risk: riskWifi}
}

func security(fault string) Term {
	return Term{Fault: fault, Check: "open the finding on {dev|name}", OK: "expected: record why", Bad: "not expected: escalate to the security team",
		Plain: "a security finding", Risk: "exposure remains until it is reviewed"}
}

// vocabulary is the table. A kind that is not here is worded by generic().
var vocabulary = map[string]Term{
	// Routing.
	"bgp_adjacency_change":        routing("BGP session", "it receives the expected prefixes"),
	"bgp_state_anomaly":           routing("BGP session", "it receives the expected prefixes"),
	"bgp_peer_down":               routing("BGP session", "it receives the expected prefixes"),
	"bgp_session_not_established": {Fault: "BGP session[ to {peer}][ on {dev}] is not coming up", Check: "read the state of the BGP session[ to {peer}][ on {dev}] and its last error", OK: "established: confirm that it receives the expected prefixes", Bad: "not established: test reachability to the neighbor, then compare AS number and authentication", Plain: "a routing session", Risk: riskRoutes},
	"bgp_peer_flap":               {Fault: "BGP session[ to {peer}][ on {dev}] is flapping", Check: "read the reset reasons of the BGP session[ to {peer}][ on {dev}]", OK: "stable: confirm that it receives the expected prefixes", Bad: "still resetting: test the link to the neighbor for loss", Plain: "a routing session", Risk: riskRoutes},
	"bgp_route_churn":             {Fault: "BGP routes[ from {peer}] are changing repeatedly[ on {dev}]", Check: "count the prefixes received[ from {peer}][ on {dev}]", OK: "stable: watch for a repeat", Bad: "still changing: ask the neighbor's operator about the source", Plain: "routing", Risk: riskRoutes},
	"bgp_path_change":             {Fault: "The BGP path to {name} changed", Check: "read the current path to {name}", OK: "expected: no action", Bad: "not expected: compare it with the last known path and ask the upstream provider", Plain: "internet routing", Risk: "traffic may take a longer route"},
	"bgp_origin_change":           {Fault: "The origin AS of {name} changed", Check: "compare the origin AS of {name} with the registered owner", OK: "matches: record the change", Bad: "does not match: escalate as a possible route hijack", Plain: "internet routing", Risk: "traffic may be sent to the wrong network"},
	"bgp_transit_change":          {Fault: "The upstream provider for {name} changed", Check: "read the current path to {name}", OK: "expected: no action", Bad: "not expected: ask the upstream provider", Plain: "internet routing", Risk: "traffic may take a longer route"},
	"bgp_visibility_loss":         {Fault: "{name} is no longer seen by some internet route collectors", Check: "confirm that {name} is still advertised to every upstream provider", OK: "advertised: ask the provider about filtering", Bad: "not advertised: restore the advertisement", Plain: "internet routing", Risk: "parts of the internet may not reach these addresses"},
	"bgp_rpki_invalid":            {Fault: "The route for {name} fails origin validation (RPKI invalid)", Check: "compare the route's origin AS with its ROA", OK: "ROA is wrong: correct it", Bad: "origin is wrong: escalate as a possible route hijack", Plain: "internet routing", Risk: "networks that validate origins may drop the route"},
	"bgp_bogon_seen":              {Fault: "A reserved address range, {name}, was advertised", Check: "find which neighbor advertises {name}", OK: "already withdrawn: watch for a repeat", Bad: "still advertised: filter it and contact the neighbor", Plain: "internet routing", Risk: "traffic may be misdirected"},
	"ospf_adjacency_change":       routing("OSPF adjacency", "the expected routes are installed"),
	"ospf_adjacency_not_full":     {Fault: "OSPF adjacency[ to {peer}][ on {dev}] is not reaching Full", Check: "read the state of the OSPF adjacency[ to {peer}][ on {dev}] and the router roles on that segment", OK: "2-Way between two non-designated routers: normal, no action", Bad: "any other state: compare MTU, area and authentication on both ends", Plain: "a routing session", Risk: riskRoutes},
	"isis_adjacency_change":       routing("IS-IS adjacency", "the expected routes are installed"),
	"routing_adjacency_change":    routing("Routing adjacency", "the expected routes are installed"),
	"igp_state_anomaly":           routing("Interior routing adjacency", "the expected routes are installed"),
	"bfd_session_flap":            {Fault: "BFD session[ to {peer}][ on {dev}] {v:dropped}", Check: "read the state of the BFD session[ to {peer}][ on {dev}] and the routing protocol that uses it", OK: "up: watch for a repeat", Bad: "down: test the link for loss", Plain: "a link health check", Risk: riskRoutes},
	"bfd_admin_down":              {Fault: "BFD session[ to {peer}][ on {dev}] was administratively shut down", Check: "read the change record for this BFD session[ on {dev}]", OK: "planned: no action", Bad: "not planned: restore the session", Plain: "a link health check", Risk: "link failures will be detected more slowly"},

	// Links and layer 2.
	"link_state_change":    iface("Interface {ifs} {v:went down}", "{n} interfaces of {dev} {v:went down}", "link state and optical or error counters", "down: check the far end, then the cable or optic"),
	"interface_down":       iface("Interface {ifs} went down", "{n} interfaces of {dev} went down", "link state and optical or error counters", "down: check the far end, then the cable or optic"),
	"if_state_anomaly":     iface("Interface {ifs} {v:went down}", "{n} interfaces of {dev} {v:went down}", "link state and optical or error counters", "down: check the far end, then the cable or optic"),
	"if_errors":            iface("Errors increased on {ifs}", "Errors increased on {n} interfaces of {dev}", "error counters", "still rising: check the far end, then the cable or optic"),
	"if_crc":               iface("CRC errors increased on {ifs}", "CRC errors increased on {n} interfaces of {dev}", "CRC counters", "still rising: check the far end, then the cable or optic"),
	"if_discards":          iface("Packet discards increased on {ifs}", "Packet discards increased on {n} interfaces of {dev}", "queue drops and utilization", "still rising: find the top flows, then review capacity"),
	"if_util_high":         iface("Utilization is high on {ifs}", "Utilization is high on {n} interfaces of {dev}", "utilization and queue drops", "still high: find the top flows, then review capacity"),
	"if_metric_anomaly":    iface("Interface readings moved away from normal on {ifs}", "Interface readings moved away from normal on {n} interfaces of {dev}", "link state, traffic rate and error counters", "abnormal: check the far end of the same link"),
	"qos_drops":            iface("Queue drops increased on {ifs}", "Queue drops increased on {n} interfaces of {dev}", "drops per queue", "still rising: check shaping and the traffic marked for that queue"),
	"lldp_neighbor_change": {Fault: "The LLDP neighbor {v:disappeared} on {ifs}", Many: "LLDP neighbors changed on {n} interfaces of {dev}", Check: "read the LLDP neighbor on {ifs}", OK: "expected neighbor: watch for a repeat", Bad: "missing or different: check cabling and the far end", Plain: "a network link", Risk: riskLink},
	"stp_topology_change":  {Fault: "Spanning tree changed[ in {instance}][ on {dev}]", Check: "read the spanning-tree root and blocked ports[ in {instance}][ on {dev}]", OK: "expected roles: no action, this can be normal convergence", Bad: "unexpected root or role: find the port that last changed", Plain: "the local network", Risk: "a loop or a blocked path may follow if roles are wrong"},
	"topology_change":      {Fault: "The topology around {dev|name} changed", Check: "compare the neighbors of {dev|name} with the design", OK: "as designed: no action", Bad: "different: check the last change on it", Plain: "the network layout", Risk: "a redundant path may be missing"},
	"mac_flap":             {Fault: "A MAC address is moving between ports[ {port_a} and {port_b}][ in VLAN {vlan}][ on {dev}]", Check: "read spanning-tree state on those ports[ of {dev}]", OK: "expected: confirm that the host uses both links", Bad: "not expected: look for a loop, then shut the wrong port", Plain: "the local network", Risk: "a loop can disrupt the whole VLAN"},
	"evpn_mac_move":        {Fault: "A MAC address moved between fabric endpoints[ in VLAN {vlan}][ on {dev}]", Check: "find where that address is attached now[ in VLAN {vlan}]", OK: "one place: a normal host move", Bad: "two places: look for a loop or a duplicate address", Plain: "the data center network", Risk: "a loop can disrupt the whole VLAN"},
	"fhrp_state_change":    {Fault: "The gateway role[ of group {group}] changed[ on {dev}][ to {state}]", Check: "read the gateway role[ of group {group}] on both routers", OK: "one active, one standby: test the gateway address from the access network", Bad: "two active or none: check the link between the routers", Plain: "the local gateway", Risk: "gateway redundancy may be reduced"},
	"vtep_state_change":    {Fault: "VXLAN tunnel endpoint {vtep|name} {v:became unreachable}[ from {dev}]", Check: "ping {vtep|name} from {dev} using the loopback source", OK: "answers: read the state of that tunnel endpoint", Bad: "no answer: check the underlay route to it", Plain: "the data center network", Risk: "hosts behind that switch may be unreachable from this one"},

	// Optics.
	"dom_rx_power_low": optic("Received optical power is low"), "dom_temperature_high": optic("Transceiver temperature is high"),
	"dom_lane_bias_anomaly": optic("Laser bias current is out of range"), "fec_corrected_rate_high": optic("Corrected bit errors are high"),
	"prefec_ber_rising": optic("Bit errors are rising"), "hi_ber_indication": optic("The bit error rate is high"),
	"pcs_local_fault": optic("The port reported a local fault"), "pcs_remote_fault": optic("The far end reported a fault"),
	"pcs_deskew_fault": optic("The port lost lane alignment"), "transceiver_unsupported": optic("The transceiver is not supported"),
	"link_down_no_light": optic("The port receives no light"), "link_flap_on_insert": optic("The link flapped after a transceiver was inserted"),

	// Devices.
	"device_alarm":            {Fault: "{dev|name} raised an alarm[ ({mnemonic})]", Check: "read the alarm log on {dev|name}", OK: "cleared: watch for a repeat", Bad: "still active: follow the alarm's own procedure", Plain: "a network device", Risk: "its meaning is not yet known"},
	"device_resource_anomaly": device("{resource|CPU or memory} use moved away from normal on {dev|name}", "CPU and memory use", "still high: find the process that uses it"),
	"device_cpu_context":      device("CPU use rose on {dev|name}", "CPU use", "still high: find the process that uses it"),
	"device_restart":          device("{dev|name} restarted", "the restart reason", "crash or power loss: collect the crash file"),
	"clock_skew":              device("The clock on {dev|name} is out of sync", "NTP state", "not synchronized: check the path to the NTP server"),
	"device_config_change":    change("Configuration changed on {dev|name}[ by {user}]"),
	"login_activity":          change("An administrator logged in to {dev|name}"),
	"sot_drift":               {Fault: "{dev|name} differs from the inventory", Check: "compare {dev|name} with its inventory record", OK: "inventory is out of date: update it", Bad: "device is wrong: correct the device", Plain: "an inventory record", Risk: "later troubleshooting may start from wrong data"},

	"metric_anomaly": {Fault: "A reading of {dev|name} moved away from normal", Check: "read the metric history of {dev|name}", OK: "back to normal: watch for a repeat", Bad: "still abnormal: compare it with the last change", Plain: "a network device", Risk: "its effect is not yet known"},

	// SD-WAN and tunnels.
	"controller_bfd_down":                sdwan("SD-WAN tunnel[ {tunnel}] {v:went down}", "read the BFD session of that tunnel on both edges"),
	"controller_tunnel_state":            sdwan("SD-WAN tunnel[ {tunnel}] {v:went down}", "read the BFD session of that tunnel on both edges"),
	"tunnel_down":                        sdwan("Tunnel {name} went down", "read the tunnel state on both ends"),
	"tunnel_flap":                        sdwan("Tunnel {name} is flapping", "read the tunnel's state changes on both ends"),
	"tunnel_degraded":                    sdwan("Tunnel {name} is degraded", "read loss and latency of the tunnel on both ends"),
	"tloc_change":                        sdwan("An SD-WAN transport changed[ on {dev}]", "read the transport state on {dev|name}"),
	"controller_control_connection_loss": {Fault: "{dev|name} lost its connection to the SD-WAN controller", Check: "read the control connections on {dev|name}", OK: "up: watch for a repeat", Bad: "down: test reachability from it to the controller", Plain: "an SD-WAN site's link to its controller", Risk: "policy and route updates do not reach that site"},
	"controller_device_unreachable":      {Fault: "The controller cannot reach {dev|name}", Check: "log in to {dev|name} directly", OK: "login works: check its connection to the controller", Bad: "login fails: check its power and uplink", Plain: "a network device", Risk: "its real state is not known"},
	"controller_alarm":                   {Fault: "The controller raised an alarm for {dev|name}", Check: "open the alarm on the controller", OK: "cleared: watch for a repeat", Bad: "still active: follow the alarm's own procedure", Plain: "a network device", Risk: "its meaning is not yet known"},
	"controller_activity":                change("The controller recorded activity on {dev|name}"),
	"controller_policy_change":           change("A controller policy changed[ on {dev}]"),
	"ipsec_tunnel_status":                {Fault: "IPsec tunnel {name} {v:went down}", Check: "read the tunnel state on {observer}", OK: "up: test an address behind the tunnel", Bad: "down: read the last keepalive and rekey times, then ping the peer outside the tunnel", Plain: "an encrypted site connection", Risk: riskOverlay},
	"ipsec_underlay_status":              {Fault: "The peer of IPsec tunnel {name} {v:stopped answering} outside the tunnel", Check: "ping the tunnel peer's public address from {observer}", OK: "answers: read the tunnel state", Bad: "no answer: trace the path and contact the provider with the result", Plain: "the internet path under an encrypted connection", Risk: riskOverlay},
	"ipsec_rekey":                        {Fault: "IPsec tunnel {name} had a rekey event", Check: "read the tunnel state on {observer}", OK: "up: watch for a repeat", Bad: "down: compare the encryption settings on both ends", Plain: "an encrypted site connection", Risk: riskOverlay},

	// Traffic and active checks.
	"flow_volume_anomaly":         {Fault: "Traffic volume moved away from normal[ on {dev|name}]", Check: "compare the top flows[ on {dev|name}] with the same hour last week", OK: "demand changed: no action", Bad: "traffic is missing: check where it was rerouted or dropped", Plain: "traffic volume", Risk: "it may be a sign of lost traffic"},
	"probe_loss":                  check("Packet loss {v2:measured} from {from|observer} to {target}", ""),
	"probe_rtt_anomaly":           check("Response time to {target} moved away from normal", ""),
	"probe_latency_departure":     check("Response time to {target} moved away from normal", ""),
	"dns_latency_high":            check("DNS lookups of {target} are slow", ""),
	"dns_failure_rate":            check("DNS lookups of {target} are failing", ""),
	"synthetic_icmp_loss":         check("Pings to {target} were lost", ""),
	"synthetic_dns_fail":          check("DNS lookup of {target} failed", ""),
	"synthetic_tcp_connect_fail":  check("TCP connection to {target} failed", ""),
	"synthetic_tcp_probe_fail":    check("TCP connection to {target} failed", ""),
	"synthetic_tls_fail":          check("TLS handshake with {target} failed", ""),
	"synthetic_http_fail":         check("Web check of {target} failed", ""),
	"synthetic_http_4xx":          check("{target} rejected the web check with a client error (HTTP 4xx)", ""),
	"synthetic_http_5xx":          check("{target} answered the web check with a server error (HTTP 5xx)", ""),
	"synthetic_http_latency_high": check("{target} answered the web check slowly", ""),
	"synthetic_timeout":           check("The check of {target} timed out", ""),
	"fqdn_probe_fail":             check("The check of {target} by name failed", ""),
	"synthetic_cert_expired":      {Fault: "The certificate of {target} expired", Check: "read the certificate {target} presents", OK: "already renewed: rerun the check", Bad: "still expired: renew it with the service owner", Plain: "the security certificate of {target}", Risk: "browsers and clients refuse the connection"},
	"synthetic_cert_expiring":     {Fault: "The certificate of {target} expires soon", Check: "read the expiry date of the certificate {target} presents", OK: "already renewed: no action", Bad: "not renewed: ask the service owner to renew it", Plain: "the security certificate of {target}", Risk: "connections fail when it expires"},
	"active_verification_healthy": check("The check of {target} passed", ""),
	"active_verification_result":  check("A verification check of {target} reported a problem", ""),

	// Applications and load balancers.
	"app_error_rate_high": {Fault: "{name} is returning more errors than usual", Check: "read the error rate of {name} by status code", OK: "back to normal: watch for a repeat", Bad: "still high: escalate to the application team", Plain: "{name}", Risk: riskService},
	"app_latency_high":    {Fault: "{name} is answering more slowly than usual", Check: "read the response time of {name} by dependency", OK: "back to normal: watch for a repeat", Bad: "still slow: escalate to the application team", Plain: "{name}", Risk: riskService},
	"lb_5xx":              {Fault: "The load balancer returned server errors (HTTP 5xx) for {name}", Check: "test one backend of {name} directly, then through the load balancer", OK: "backend answers: check the load balancer's health probe", Bad: "backend fails: escalate to the application team", Plain: "{name}", Risk: riskService},
	"lb_4xx_high":         {Fault: "The load balancer returned more client errors (HTTP 4xx) for {name}", Check: "read the rejected requests of {name} by path and client", OK: "one client: contact its owner", Bad: "many clients: escalate to the application team", Plain: "{name}", Risk: riskService},
	"lb_target_unhealthy": {Fault: "The load balancer marked backends of {name} unhealthy", Check: "test one unhealthy backend of {name} directly", OK: "answers: check the health probe's source and port", Bad: "fails: escalate to the application team", Plain: "{name}", Risk: "capacity is reduced and may run out"},

	// Cloud.
	"cloud_health":                 cloudRes("The provider reported a health event for {name}", "the health status", "still unhealthy: open a provider case with the event ID"),
	"cloud_health_event":           cloudRes("The provider reported a health event for {name}", "the health status", "still unhealthy: open a provider case with the event ID"),
	"provider_event":               cloudRes("The provider reported an event for {name}", "the event status", "still open: open a provider case with the event ID"),
	"cloud_resource_health":        cloudRes("Cloud resource {name} {v:became unhealthy}", "the health status", "still unhealthy: check its last change"),
	"cloud_status_check_failed":    cloudRes("The provider's status check of {name} failed", "the status check result", "still failing: check the instance's console and its last change"),
	"cloud_resource_anomaly":       cloudRes("Readings of cloud resource {name} moved away from normal", "the metrics", "still abnormal: check its last change"),
	"cloud_metric":                 cloudRes("A metric of cloud resource {name} moved away from normal", "the metrics", "still abnormal: check its last change"),
	"cloud_gw_anomaly":             cloudRes("Readings of cloud gateway {name} moved away from normal", "attachments and drop counters", "still abnormal: read the route tables attached to it"),
	"database_metric":              cloudRes("A metric of database {name} moved away from normal", "the connection and latency metrics", "still abnormal: escalate to the database owner"),
	"cloud_flow_log":               cloudRes("The provider's flow log recorded rejected traffic for {name}", "the security rules and route table", "traffic should be allowed: correct the rule that rejects it"),
	"cloud_lb_log":                 cloudRes("The provider's load balancer returned more errors for {name}", "the target health", "targets unhealthy: escalate to the application team"),
	"cloud_dns_log":                cloudRes("DNS lookups of {name} failed at the provider", "the DNS records", "record missing or wrong: correct it"),
	"cloud_waf_log":                cloudRes("The web application firewall blocked requests to {name}", "the rule that blocked them", "legitimate traffic: adjust the rule with the security team"),
	"cloud_change":                 change("Cloud resource {name} was changed"),
	"cloud_audit":                  change("An administrator acted on cloud resource {name}"),
	"security_policy_change":       change("A security policy changed on {name}"),
	"cloud_bgp_session_down":       {Fault: "The provider reported the BGP session of {name} down[ (peer {peer})]", Check: "read the BGP state of {name} at both ends", OK: "up: confirm the expected prefixes at both ends", Bad: "down: read the connection's link state, then open a provider case", Plain: "a private cloud connection", Risk: "cloud workloads lose this path if no backup carries it"},
	"cloud_bgp_flap":               {Fault: "The BGP session of {name} is flapping at the provider", Check: "read the BGP state changes of {name} at both ends", OK: "stable: confirm the expected prefixes", Bad: "still resetting: check the link for errors", Plain: "a private cloud connection", Risk: "cloud workloads lose this path if no backup carries it"},
	"cloud_physical_link_down":     {Fault: "The provider reported the physical link of {name} down", Check: "read light levels at your end of {name}", OK: "light is normal: open a provider case", Bad: "no light: check the cross-connect with the facility", Plain: "a private cloud connection", Risk: "cloud workloads lose this path if no backup carries it"},
	"cloud_vpn_tunnel_down":        {Fault: "The provider reported VPN tunnel {name} down", Check: "read the tunnel state on your gateway and at the provider", OK: "up at both ends: test an address behind it", Bad: "down: read the last negotiation error on your gateway", Plain: "a private cloud connection", Risk: "cloud workloads lose this path if no backup carries it"},
	"cloud_route_count_drop":       {Fault: "{name} is receiving fewer routes than before", Check: "compare the prefixes on {name} with the expected list", OK: "none missing: record the new count", Bad: "some missing: check what the other end advertises", Plain: "a private cloud connection", Risk: riskRoutes},
	"cloud_gateway_blackhole_drop": cloudRes("Cloud gateway {name} dropped traffic on a blackhole route", "the blackhole routes", "route points to a deleted attachment: correct the route"),
	"cloud_gateway_no_route_drop":  cloudRes("Cloud gateway {name} dropped traffic that had no route", "the route table", "route missing: add it or restore its source"),
	"cloud_nat_port_exhaustion":    cloudRes("Cloud NAT {name} ran out of ports", "the port use per destination", "still exhausted: add addresses or reduce connections"),

	// Wireless.
	"wireless_ap_down":       wifi("Access point {name} went down", "the state of {name} and its switch port", "down: check power and link on its switch port"),
	"wireless_ap_join_flap":  wifi("Access point {name} keeps rejoining its controller", "the join log of {name}", "still rejoining: test the path from the access point to the controller"),
	"wireless_radio_down":    wifi("A radio went down on access point {name}", "the radio state of {name}", "down: check for an admin or radar shutdown"),
	"client_onboarding_fail": wifi("Wireless clients failed to join[ {wlan}]", "the failed step (association, authentication or DHCP)", "one step fails: test the server for that step"),

	// Security.
	"security_posture": security("{dev|name} does not meet a hardening rule"), "security_exposure": security("{dev|name} has a known exposure"),
	"security_signal": security("A security detection fired on {dev|name}"), "security_login_failure": security("Logins to {dev|name} failed"),
	"security_alarm": security("The controller raised a security alarm for {dev|name}"),
}

// generic words an event the table does not know: by its own name, on its own
// object, with the checks any object supports.
func generic(class Class) Term {
	if class == ClassFailed || class == ClassDegraded || class == ClassPassed {
		t := check("{label} for {target}", "")
		return t
	}
	return Term{
		Fault: "{label} on {where}", Many: "{label} on {n} objects of {dev}",
		Check: "read the current state of {where}", OK: "normal: watch for a repeat",
		Bad:   "still abnormal: escalate with the recorded details to the team that runs {dev|name}",
		Plain: "a network component", Risk: "its effect is not yet known",
	}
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
	return generic(class)
}

// Known reports whether a kind has its own vocabulary row.
func Known(kind string) bool {
	_, ok := vocabulary[kind]
	return ok || aliases[kind] != ""
}
