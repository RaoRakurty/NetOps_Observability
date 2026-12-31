// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package noclabel

import (
	"sort"
	"strings"

	"netops/backend/internal/casebrief"
)

// kindLabels — every engine evidence kind in plain words (tracker 533). An
// unmatched case is titled by its observed kind (RCA v2 §3.1), and any kind the
// engine emits can be that kind, so every one of them has an entry here: a raw
// engine id ("Bgp state anomaly", "Lb 5xx") never reaches a title. A protocol
// name an operator quotes to a vendor (BGP, OSPF, IS-IS, BFD, TLS, RPKI) stays
// in the label; the rest is plain words.
//
// This table is the definition. src/contracts/noc_label_parity.json pins it
// (labels_parity_test.go, NOCLABEL_UPDATE_PARITY=1), the UI's kindLabel
// (frontend labels.ts) must say the same words, and
// telemetry-catalog/test_kind_labels.py fails when the engine emits a kind
// that is not here. A `_clear` suffix shares its fault's label.
var kindLabels = map[string]string{
	// routing
	"bgp_adjacency_change":     "BGP neighbor change",
	"bgp_state_anomaly":        "BGP neighbor change",
	"bgp_peer_down":            "BGP neighbor down",
	"bgp_peer_flap":            "BGP neighbor flap",
	"bgp_route_churn":          "BGP route churn",
	"bgp_path_change":          "Route change",
	"bgp_origin_change":        "Route origin changed",
	"bgp_transit_change":       "Upstream transit changed",
	"bgp_visibility_loss":      "Route visibility loss",
	"bgp_rpki_invalid":         "Route origin not authorised (RPKI invalid)",
	"bgp_bogon_seen":           "Route for a reserved address range (bogon)",
	"ospf_adjacency_change":    "OSPF neighbor change",
	"isis_adjacency_change":    "IS-IS neighbor change",
	"ospf_adjacency_not_full":  "OSPF neighbor stuck below Full",
	"routing_adjacency_change": "Routing neighbor change",
	"igp_state_anomaly":        "IGP neighbor state change",
	"bfd_session_flap":         "BFD session flap",
	"bfd_admin_down":           "BFD session administratively down",
	// the A4 BGP polled check (significance PR 5c): a peer that stays below Established
	"bgp_session_not_established": "BGP neighbor not coming up",
	// link and layer 2
	"link_state_change":    "Link up/down",
	"lldp_neighbor_change": "Neighbor change",
	"stp_topology_change":  "Spanning-tree change",
	"topology_change":      "Topology change",
	"mac_flap":             "MAC address flap",
	"evpn_mac_move":        "EVPN MAC move",
	"fhrp_state_change":    "Gateway redundancy change (HSRP/VRRP)",
	"vtep_state_change":    "VXLAN tunnel endpoint change",
	// interface counters
	"if_errors":   "Interface errors",
	"if_discards": "Interface discards", // ENGINE_SEMVER 3.7.0 kind split
	"if_crc":      "Interface CRC errors",
	// optics and port hardware (syslog port rules)
	"dom_rx_power_low":        "Low receive light on an optic",
	"dom_temperature_high":    "Optic temperature high",
	"dom_lane_bias_anomaly":   "Optic laser current out of range",
	"link_down_no_light":      "Link down, no light received",
	"link_flap_on_insert":     "Link dropped after an optic was inserted",
	"transceiver_unsupported": "Unsupported optic",
	"fec_corrected_rate_high": "Rising corrected errors on a link",
	"prefec_ber_rising":       "Rising errors before correction",
	"hi_ber_indication":       "High bit error rate on a link",
	"pcs_local_fault":         "Port fault reported by this end",
	"pcs_remote_fault":        "Port fault reported by the far end",
	"pcs_deskew_fault":        "Lanes of a link not aligned",
	// a counter/rate departure on an interface, NOT a state change (RCA v2
	// §3.1: the observed condition that titles P-3E0400)
	"if_metric_anomaly":          "Interface metric anomaly",
	"if_state_anomaly":           "Interface state change",
	"if_util_high":               "High link utilization",
	"qos_drops":                  "QoS drops",
	"metric_anomaly":             "Metric change",
	"wireless_channel_util_high": "Wi-Fi channel busy",
	// device
	"device_alarm":            "Device alarm", // never a routing or link event (§3.7)
	"device_config_change":    "Device config change",
	"device_resource_anomaly": "Device resource use change",
	"device_cpu_context":      "Device CPU (expected high)", // tracker 489: context, not a cause
	"device_restart":          "Device restart",
	"clock_skew":              "Clock out of sync",
	"login_activity":          "Admin login activity",
	"sot_drift":               "Inventory drift",
	// SD-WAN controller and overlay
	"controller_alarm":                   "Controller alarm",
	"controller_activity":                "Controller activity",
	"controller_policy_change":           "Controller policy change",
	"controller_control_connection_loss": "Controller connection lost",
	"controller_device_unreachable":      "Device unreachable from the controller",
	"controller_bfd_down":                "BFD session down (controller view)",
	"controller_tunnel_state":            "Tunnel state change (controller view)",
	"tloc_change":                        "SD-WAN transport change",
	"tunnel_degraded":                    "Tunnel degraded",
	"tunnel_flap":                        "Tunnel flap",
	"tunnel_down":                        "Tunnel down",
	"tunnel_closed":                      "Tunnel closed after no use",
	"path_check_failed":                  "WAN health check failed",
	"path_check_degraded":                "WAN health check below target",
	"ipsec_tunnel_status":                "IPsec/IKE tunnel state",
	"ipsec_underlay_status":              "Underlay path check (gateway to peer)",
	"ipsec_rekey":                        "IPsec rekey",
	// traffic flow
	"flow_volume_anomaly": "Traffic volume change",
	// active checks
	"probe_monitoring_status":     "Check stopped or resumed reporting",
	"probe_loss":                  "Packet loss",
	"probe_rtt_anomaly":           "Response-time change",
	"probe_latency_departure":     "Response-time change",
	"dns_latency_high":            "Slow DNS",
	"dns_failure_rate":            "DNS failures",
	"synthetic_icmp_loss":         "Ping loss",
	"synthetic_dns_fail":          "DNS lookup failed",
	"synthetic_tcp_connect_fail":  "TCP connection failed",
	"synthetic_tcp_probe_fail":    "TCP check failed",
	"synthetic_tls_fail":          "TLS handshake failed",
	"synthetic_http_fail":         "Web check failed",
	"synthetic_http_4xx":          "Web check client errors (4xx)",
	"synthetic_http_5xx":          "Web check server errors (5xx)",
	"synthetic_http_latency_high": "Slow web response",
	"synthetic_timeout":           "Check timed out",
	"fqdn_probe_fail":             "Name-based check failed",
	"synthetic_cert_expired":      "Certificate expired",
	"synthetic_cert_expiring":     "Certificate expiring soon",
	"active_verification_result":  "Verification check result",
	"active_verification_healthy": "Verification check passed",
	// application and load balancer
	"app_error_rate_high": "Application error rate high",
	"app_latency_high":    "Slow application response",
	"lb_5xx":              "Gateway errors",
	"lb_4xx_high":         "Load-balancer client errors (4xx)",
	"lb_target_unhealthy": "Load-balancer target unhealthy",
	// cloud
	"cloud_health":                 "Cloud app health event",
	"cloud_health_event":           "Cloud health event",
	"cloud_resource_health":        "Cloud resource health change",
	"cloud_resource_anomaly":       "Cloud resource change",
	"cloud_metric":                 "Cloud metric change",
	"cloud_gw_anomaly":             "Cloud gateway change",
	"database_metric":              "Database metric change",
	"cloud_flow_log":               "Cloud flow-log change",
	"cloud_arp_unresolved":         "Private circuit layer 2 down",
	"cloud_bgp_session_down":       "Cloud BGP session down",
	"cloud_route_count_drop":       "Fewer routes from the cloud",
	"cloud_gateway_blackhole_drop": "Cloud gateway blackhole drops",
	"cloud_gateway_no_route_drop":  "Cloud gateway drops with no route",
	"cloud_nat_port_exhaustion":    "Cloud NAT out of ports",
	"provider_event":               "Cloud provider event",
	"cloud_lb_log":                 "Load-balancer error rate",
	"cloud_dns_log":                "Cloud DNS errors",
	"cloud_waf_log":                "Web firewall blocks",
	"cloud_change":                 "Cloud configuration change",
	"cloud_audit":                  "Cloud audit event",
	// wireless
	"wireless_ap_down":      "Access point down",
	"wireless_ap_join_flap": "Access point rejoining repeatedly",
	"wireless_radio_down":   "Access point radio down",
	// security (stored rows only since ENGINE_SEMVER 3.12.0; never a title)
	"security_posture":       "Security hardening finding",
	"security_exposure":      "Security exposure finding",
	"security_signal":        "Security detection",
	"security_policy_change": "Security policy change",
	// controller security records (tracker 532 b): stored, never windowed
	"security_login_failure": "Failed login",
	"security_alarm":         "Security alarm",
}

// KnownKinds lists every kind with a label, sorted: the coverage tests of other
// vocabularies read it.
func KnownKinds() []string {
	out := make([]string, 0, len(kindLabels))
	for k := range kindLabels {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Labelled reports whether a kind has its own label.
func Labelled(kind string) bool {
	_, ok := kindLabels[strings.TrimSuffix(kind, "_clear")]
	return ok
}

// Kind is a signal kind in plain words. A kind the table does not know reads
// as its humanized id — the honest last resort, never a guess.
func Kind(kind string) string {
	base := strings.TrimSuffix(kind, "_clear")
	if l, ok := kindLabels[base]; ok {
		return l
	}
	if title := casebrief.Proper(base); title != "" {
		return title
	}
	return "Event"
}
