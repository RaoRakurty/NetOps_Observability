// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package casepriority

// Class is a family of faults that one rule judges.
type Class string

const (
	SiteSilent        Class = "site_silent"
	DeviceDown        Class = "device_down"
	LinkDown          Class = "link_down"
	TunnelDown        Class = "tunnel_down"
	ControllerLost    Class = "controller_connection"
	BGPDown           Class = "bgp_down"
	BGPNeverUp        Class = "bgp_never_up"
	AdjacencyDown     Class = "routing_adjacency"
	RoutesOutside     Class = "routes_outside"
	RoutesMissing     Class = "routes_missing"
	FabricNode        Class = "fabric_node"
	GatewayMoved      Class = "gateway_moved"
	WirelessControl   Class = "wireless_controller"
	AccessPointDown   Class = "access_point_down"
	PathFailed        Class = "path_failed"
	PathSlow          Class = "path_slow"
	CloudImpaired     Class = "cloud_impaired"
	HardwareProtected Class = "hardware_spare_lost"
	LayerTwo          Class = "layer_two"
	LinkQuality       Class = "link_quality"
	DeviceLoad        Class = "device_load"
	DeviceRestarted   Class = "device_restarted"
	RadioQuality      Class = "radio_quality"
	Minor             Class = "minor"
	// NotAFault marks context and activity: it explains a case and never sets
	// its priority.
	NotAFault Class = "not_a_fault"
)

// order is the broadest class first; it breaks ties between equal levels.
var order = []Class{
	SiteSilent, DeviceDown, LinkDown, TunnelDown, ControllerLost, BGPDown, AdjacencyDown,
	PathFailed, RoutesOutside, FabricNode, RoutesMissing, WirelessControl, AccessPointDown, HardwareProtected,
	GatewayMoved, CloudImpaired, PathSlow, LayerTwo, LinkQuality, DeviceLoad, DeviceRestarted,
	RadioQuality, BGPNeverUp, Minor,
}

var classRank = func() map[Class]int {
	m := make(map[Class]int, len(order))
	for i, c := range order {
		m[c] = i
	}
	return m
}()

// titles say what is wrong when the facts that decide its weight are missing.
var titles = map[Class]string{
	SiteSilent: "no device at this site answers", DeviceDown: "a device is down", LinkDown: "a link is down",
	TunnelDown: "a tunnel is down", ControllerLost: "a controller connection is down", BGPDown: "a BGP session is down",
	AdjacencyDown: "a routing neighbor is down", AccessPointDown: "an access point is down", PathFailed: "tests are failing",
	HardwareProtected: "a power supply, fan or temperature fault", LinkQuality: "errors or a weak signal on a link",
	DeviceLoad: "high load on a device", DeviceRestarted: "the device restarted and answers again",
}

// RulesRev names this revision of the rules. It is written with every automatic
// level, so a level can always be traced to the rules that set it. Bump it with
// any change to this file; rules_rev_test.go pins the file to the revision.
const RulesRev = "2026-12-31.1"

// always returns the same outcome whatever the facts.
func always(o outcome) rule { return func(func(Question) bool) outcome { return o } }

// rules is the whole policy. Nothing here reads a vendor, a severity or a
// verdict, and nothing builds a link-state graph: an adjacency rule knows the
// device's role and whether the same box has another adjacency, no more.
var rules = map[Class]rule{
	SiteSilent: func(ask func(Question) bool) outcome {
		if ask(SecondWitness) || ask(CollectorReachesOther) {
			return on(Lost, Site, "no device at this site answers")
		}
		return on(Lost, Part, "no device at this site answers, and our own path to it may be the reason")
	},
	DeviceDown: func(ask func(Question) bool) outcome {
		switch {
		case ask(CoreOrHub):
			if ask(PeerDeviceUp) {
				return on(Unprotected, Wide, "a hub, core or data center device is down; a second one is still up")
			}
			return on(Lost, Wide, "a hub, core or data center device is down and nothing takes its place")
		case ask(WANEdgeDevice):
			if ask(PeerDeviceUp) {
				return on(Unprotected, Site, "one of the site's WAN devices is down; another is still up")
			}
			return on(Lost, Site, "the site's only WAN device is down")
		}
		return on(Lost, Part, "the device is down")
	},
	LinkDown: func(ask func(Question) bool) outcome {
		if ask(WANLink) {
			if !ask(OtherPathUp) {
				return on(Lost, Site, "the last WAN link is down")
			}
			if ask(CoreOrHub) {
				return on(Unprotected, Wide, "a WAN link of a hub or data center is down; another path is up and carrying traffic")
			}
			return on(Unprotected, Site, "a WAN link is down; another path is up and carrying traffic")
		}
		if ask(Uplink) {
			if ask(OtherPathUp) {
				return on(Unprotected, Part, "a link between network devices is down; another path is up and carrying traffic")
			}
			return on(Lost, Part, "the last link to the next network device is down")
		}
		return on(Degraded, Part, "a port is down")
	},
	TunnelDown: func(ask func(Question) bool) outcome {
		switch {
		case ask(ThreeSites):
			return on(Lost, Wide, "tunnels to three or more sites are down")
		case !ask(OtherPathUp):
			return on(Lost, Site, "every tunnel of this site is down")
		case ask(SeveralDown):
			return on(Unprotected, Site, "several tunnels of this site are down; others are up")
		}
		return on(Degraded, Part, "one tunnel is down; others are up")
	},
	ControllerLost: func(ask func(Question) bool) outcome {
		switch {
		case ask(ThreeSites):
			return on(Unprotected, Wide, "three or more sites lost their controller connection").at(P1)
		case ask(OtherPathUp):
			return on(Unprotected, Part, "one controller connection is down; another is up").at(P4)
		}
		return on(Unprotected, Site, "every controller connection is down; the site forwards on its last routes until they expire").at(P2)
	},
	BGPDown: func(ask func(Question) bool) outcome {
		if !ask(OtherPathUp) {
			if ask(CoreOrHub) || ask(WANEdgeDevice) {
				return on(Lost, Site, "every BGP session of this device is down")
			}
			return on(Lost, Part, "every BGP session of this device is down")
		}
		if ask(CoreOrHub) {
			return on(Unprotected, Wide, "a BGP session of a hub, core or data center device is down; others are up")
		}
		return on(Unprotected, Site, "a BGP session is down; others are up")
	},
	BGPNeverUp: always(on(Degraded, Part, "a BGP session is configured but has never come up")),
	AdjacencyDown: func(ask func(Question) bool) outcome {
		if !ask(OtherPathUp) {
			if ask(CoreOrHub) || ask(WANEdgeDevice) && !ask(PeerDeviceUp) {
				return on(Lost, Site, "the last routing neighbor of this device is down")
			}
			return on(Lost, Part, "the last routing neighbor of this device is down")
		}
		if ask(CoreOrHub) || ask(DistributionDevice) {
			return on(Unprotected, Wide, "a routing neighbor is down; others are up")
		}
		return on(Unprotected, Part, "a routing neighbor is down; others are up")
	},
	RoutesOutside:   always(on(Lost, Part, "the internet sees your address range wrongly, or not at all")),
	RoutesMissing:   always(on(Degraded, Site, "a BGP session is up but receives far fewer routes than usual")),
	FabricNode:      always(on(Lost, Part, "a fabric tunnel endpoint is down")),
	GatewayMoved:    always(on(Unprotected, Site, "the default gateway moved to its standby")),
	WirelessControl: always(on(Unprotected, Wide, "a wireless controller failed over to its partner")),
	AccessPointDown: func(ask func(Question) bool) outcome {
		if ask(ThreeAccessPoints) {
			return on(Lost, Part, "three or more access points are down at this site")
		}
		return on(Unprotected, Part, "an access point is down")
	},
	PathFailed: func(ask func(Question) bool) outcome {
		if !ask(CompleteLoss) {
			return on(Degraded, Site, "some test traffic is lost")
		}
		if ask(TwoVantages) {
			return on(Lost, Site, "tests fail completely from more than one place")
		}
		return on(Lost, Part, "tests fail completely from one place")
	},
	PathSlow:      always(on(Degraded, Site, "the path or application is slower than usual, or returns errors")),
	CloudImpaired: always(on(Degraded, Site, "a cloud resource is impaired or dropping traffic")),
	HardwareProtected: func(ask func(Question) bool) outcome {
		if ask(CoreOrHub) {
			return on(Unprotected, Wide, "a power supply, fan or temperature fault on a hub, core or data center device")
		}
		return on(Unprotected, Part, "a power supply, fan or temperature fault")
	},
	LayerTwo: always(on(Degraded, Site, "addresses or spanning tree are moving between ports")),
	LinkQuality: func(ask func(Question) bool) outcome {
		if ask(WANLink) || ask(Uplink) {
			return on(Degraded, Site, "errors or a weak signal on a WAN link or uplink")
		}
		return on(Degraded, Part, "errors or a weak signal on a port")
	},
	DeviceLoad: func(ask func(Question) bool) outcome {
		if ask(CoreOrHub) {
			return on(Degraded, Wide, "high load on a hub, core or data center device").at(P3)
		}
		return on(Degraded, Part, "high load on a device")
	},
	DeviceRestarted: func(ask func(Question) bool) outcome {
		if ask(CoreOrHub) {
			return on(Recovered, Wide, "a hub, core or data center device restarted and answers again").at(P3)
		}
		return on(Recovered, Part, "the device restarted and answers again")
	},
	RadioQuality: always(on(Degraded, Part, "wireless quality is poor, or clients fail to join")),
	Minor:        always(on(Degraded, Part, "a measurement is outside its usual range")),
}

// fixed answers what the kind itself already says.
var fixed = map[string]Answers{
	"BGPAllPeersDown":          {OtherPathUp: false},
	"OMPNoControllers":         {OtherPathUp: false},
	"cloud_physical_link_down": {WANLink: true},
	"ipsec_underlay_status":    {WANLink: true},
	"synthetic_http_fail":      {CompleteLoss: true},
	"synthetic_timeout":        {CompleteLoss: true},
	"synthetic_tcp_probe_fail": {CompleteLoss: true},
	"synthetic_dns_fail":       {CompleteLoss: true},
	"synthetic_tls_fail":       {CompleteLoss: true},
	"synthetic_cert_expired":   {CompleteLoss: true},
}

// ClassOf returns the class of a signal kind or alert rule; false when no rule
// covers it. A kind must be listed here on purpose: TestEveryEngineKindIsClassified
// fails the build when the engine learns one this table does not have.
func ClassOf(kind string) (Class, bool) {
	c, ok := kinds[kind]
	return c, ok
}

var kinds = func() map[string]Class {
	m := map[string]Class{}
	for c, list := range map[Class][]string{
		SiteSilent:     {"SiteCollectionLost"},
		DeviceDown:     {"DeviceUnreachable", "controller_device_unreachable"},
		LinkDown:       {"link_state_change", "if_state_anomaly", "link_down_no_light", "pcs_deskew_fault", "pcs_local_fault", "pcs_remote_fault", "cloud_physical_link_down", "ipsec_underlay_status", "InterfaceDown", "InterfaceLowerLayerDown", "InterfaceFlapping"},
		TunnelDown:     {"controller_bfd_down", "controller_tunnel_state", "tunnel_down", "ipsec_tunnel_status", "cloud_vpn_tunnel_down", "TunnelDown"},
		ControllerLost: {"controller_control_connection_loss", "OMPPeerDown", "OMPNoControllers"},
		BGPDown:        {"bgp_adjacency_change", "bgp_state_anomaly", "bgp_peer_down", "cloud_bgp_session_down", "cloud_bgp_flap", "BGPSessionDown", "BGPPeerFlapping", "BGPAllPeersDown"},
		BGPNeverUp:     {"bgp_session_not_established", "BGPPeerNotEstablished"},
		// A BFD session on its own says what a lost neighbor says: this box no
		// longer sees that one.
		AdjacencyDown: {"ospf_adjacency_change", "isis_adjacency_change", "routing_adjacency_change", "igp_state_anomaly", "ospf_adjacency_not_full", "isis_adjacency_not_up", "bfd_session_flap", "OSPFAdjacencyDown", "OSPFAdjacencyFlapping", "ISISAdjacencyDown", "ISISAdjacencyFlapping"},
		RoutesMissing: {"BGPPrefixDrop"},
		RoutesOutside: {"bgp_visibility_loss", "bgp_origin_change", "bgp_rpki_invalid"},
		FabricNode:    {"vtep_state_change"},
		GatewayMoved:  {"fhrp_state_change"},

		WirelessControl: {"wireless_wlc_member_failover"},
		AccessPointDown: {"wireless_ap_down", "wireless_ap_join_flap"},
		RadioQuality: {"wireless_radio_down", "wireless_channel_util_high", "wireless_coverage_low_rssi", "wireless_interference", "wireless_noise_high", "wireless_retry_rate_high",
			"wireless_onboarding_assoc_failure", "wireless_onboarding_auth_failure", "wireless_onboarding_dhcp_failure", "wireless_onboarding_dns_failure", "wireless_onboarding_key_failure"},

		PathFailed: {"probe_loss", "path_check_failed", "synthetic_icmp_loss", "synthetic_http_fail", "synthetic_http_5xx", "synthetic_timeout", "synthetic_tcp_connect_fail", "synthetic_tcp_probe_fail", "synthetic_dns_fail", "synthetic_tls_fail", "synthetic_cert_expired", "lb_5xx", "lb_target_unhealthy", "TunnelLossHigh"},
		PathSlow: {"probe_rtt_anomaly", "path_check_degraded", "app_error_rate_high", "app_latency_high", "synthetic_http_4xx", "synthetic_http_latency_high", "bgp_route_churn",
			"TunnelLatencyHigh", "TunnelLatencyCritical", "TunnelJitterHigh", "TunnelLatencyAnomaly", "ExperienceAvailabilityBelowBudget", "ExperienceLatencyOverBudget", "ExperiencePathUnstable"},
		CloudImpaired: {"cloud_health", "cloud_lb_log", "cloud_nat_port_exhaustion", "cloud_resource_health", "cloud_dns_log", "cloud_flow_log", "cloud_gateway_blackhole_drop", "cloud_gateway_no_route_drop", "cloud_link_error", "cloud_arp_unresolved", "cloud_resource_anomaly", "cloud_route_count_drop", "cloud_vpn_packet_drop", "cloud_waf_log"},

		HardwareProtected: {"PowerSupplyFailed", "FanFailed", "TemperatureCritical", "TemperatureStateAbnormal"},
		LayerTwo:          {"evpn_mac_move", "mac_flap", "stp_topology_change"},
		LinkQuality: {"if_crc", "if_discards", "if_errors", "dom_lane_bias_anomaly", "dom_rx_power_low", "dom_temperature_high", "fec_corrected_rate_high", "prefec_ber_rising", "hi_ber_indication", "link_flap_on_insert", "transceiver_unsupported",
			"InterfaceInputErrors", "InterfaceOutputErrors", "InterfaceInputErrorsHigh", "InterfaceInputDiscards", "InterfaceOutputDiscards", "InterfaceErrorRatioHigh", "InterfaceErrorAnomaly", "InterfaceCRCErrors",
			"LinkInboundUtilHigh", "LinkInboundUtilCritical", "LinkOutboundUtilHigh", "LinkOutboundUtilCritical", "OpticRxPowerLow", "OpticRxPowerCritical", "OpticTxPowerLow", "OpticTemperatureHigh", "OpticBiasDrift"},
		DeviceLoad:      {"device_resource_anomaly", "device_resource_saturation", "HighCPU", "CriticalCPU", "HighMemory", "CriticalMemory", "HighMemoryBytes", "StorageUtilHigh", "StorageUtilCritical", "FirewallDiskHigh", "FirewallSessionsHigh"},
		DeviceRestarted: {"device_restart", "DeviceRebooted"},
		Minor:           {"TemperatureHigh", "GenericSensorAnomaly", "AdminDownButReceivingTraffic", "TrafficZScoreAnomalyIn", "TrafficDropAnomaly", "SustainedLinkGrowth", "MemoryLeakTrend", "StorageWillFill24h", "CPUBaselineRising"},

		// Context and activity in the engine's own table (significance.py).
		NotAFault: {"active_verification_healthy", "active_verification_result", "app_identity", "bgp_bogon_seen", "clock_skew", "cloud_flow_pair", "cloud_flow_volume", "cloud_metric", "cloud_state_unknown",
			"controller_health_score", "controller_inventory_context", "controller_topology_context", "database_metric", "device_cpu_context", "flow_volume_anomaly", "if_metric_anomaly", "lb_4xx_high", "provider_event",
			"security_alarm", "security_login_failure", "synthetic_cert_expiring", "bfd_admin_down", "bgp_transit_change", "cloud_audit", "cloud_change", "controller_activity", "controller_policy_change",
			"device_config_change", "ipsec_rekey", "tunnel_closed", "lldp_neighbor_change", "login_activity", "security_policy_change", "tloc_change", "wireless_radar_event", "cloud_bgp_session_up", "cloud_vpn_tunnel_up", "cloud_arp_unresolved_clear"},
	} {
		for _, k := range list {
			m[k] = c
		}
	}
	return m
}()
