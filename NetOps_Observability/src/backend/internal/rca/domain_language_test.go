// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// domain_language_test.go: one event per technology of the owner's list (2026-12-25,
// section 5). Each first view names the object, says what to read on which device and
// what each result means, in the words of that technology.

const (
	today = false // the product collects this event
	// later: HYPOTHETICAL. No collector produces this event yet. The row proves only
	// that the report would be readable, never that the fault is detected.
	later = true
)

type domainEvent struct {
	domain, topic string
	hypothetical  bool
	kind          string
	typ, object   string
	attrs         mm
	names, check  string // must be in the headline; must be in the first check
}

func domainEvents() []domainEvent {
	const dc, lan, wan, sdwan, cloud = "Data center", "LAN and campus", "WAN and service provider", "SD-WAN", "Cloud and hybrid"
	return []domainEvent{
		{dc, "EVPN-VXLAN", later, "evpn_route_missing", "device", "leaf-12", mm{"prefix": "10.40.8.0/24", "vni": "50012"}, "leaf-12", "VTEP"},
		{dc, "VTEP", today, "vtep_state_change", "device", "leaf-3", mm{"vtep": "10.255.0.9", "state": "down"}, "10.255.0.9", "NVE"},
		{dc, "Underlay routing", today, "ospf_adjacency_change", "device", "spine-1", mm{"peer": "10.0.0.6", "state": "down"}, "10.0.0.6", "dead timer"},
		{dc, "vPC", later, "vpc_peer_link_down", "device", "nx-1", nil, "nx-1", "vPC"},
		{dc, "MLAG", later, "mlag_peer_down", "device", "leaf-7", nil, "leaf-7", "MLAG"},
		{dc, "Anycast gateway", later, "anycast_gateway_mac_mismatch", "device", "leaf-4", nil, "leaf-4", "gateway"},
		{dc, "ARP suppression", later, "arp_suppression_miss", "device", "leaf-5", mm{"vni": "50012"}, "leaf-5", "ARP"},
		{dc, "Multicast", later, "pim_neighbor_down", "device", "core-2", mm{"peer": "10.0.0.4"}, "core-2", "PIM"},
		{dc, "Service insertion", later, "service_insertion_redirect_down", "device", "leaf-9", nil, "leaf-9", "redirect"},
		{dc, "Firewall", today, "firewall_deny", "device", "fw-dc-1", mm{"rule": "block-crm"}, "fw-dc-1", "policy"},
		{dc, "Load balancer", today, "lb_target_unhealthy", "app", "checkout", nil, "checkout", "backends"},

		{lan, "VLAN", later, "vlan_reachability_fail", "device", "acc-3", mm{"vlan": "210"}, "acc-3", "VLAN 210"},
		{lan, "Trunk", later, "trunk_allowed_vlan_mismatch", "interface", "acc-3:Te1/1/1", mm{"vlan": "210"}, "acc-3", "VLAN"},
		{lan, "STP", today, "stp_topology_change", "device", "dist-1", mm{"instance": "MST1"}, "dist-1", "root bridge"},
		{lan, "RSTP", later, "rstp_root_change", "device", "dist-2", nil, "dist-2", "root bridge"},
		{lan, "LAG", later, "lag_member_down", "interface", "dist-1:Po10", nil, "dist-1", "LACP"},
		{lan, "Port channel", later, "port_channel_min_links", "interface", "dist-1:Po11", nil, "dist-1", "LACP"},
		{lan, "Switch stack", later, "stack_member_lost", "device", "acc-9", nil, "acc-9", "stack"},
		{lan, "HSRP", today, "fhrp_state_change", "device", "gw-1", mm{"group": "10", "state": "init", "proto": "hsrp"}, "gw-1", "group"},
		{lan, "VRRP", later, "vrrp_master_lost", "device", "gw-2", mm{"group": "20"}, "gw-2", "priority"},
		{lan, "DHCP", later, "dhcp_scope_util_high", "device", "dhcp-1", nil, "dhcp-1", "leases"},
		{lan, "Wireless access", today, "wireless_ap_down", "access_point", "ap-floor3-12", nil, "ap-floor3-12", "controller"},

		{wan, "BGP", today, "bgp_adjacency_change", "device", "wan-r2:192.0.2.5", mm{"peer": "192.0.2.5", "state": "down"}, "192.0.2.5", "last reset reason"},
		{wan, "OSPF", today, "ospf_adjacency_not_full", "device", "pe-2", mm{"peer": "10.0.0.6"}, "10.0.0.6", "OSPF"},
		{wan, "IS-IS", today, "isis_adjacency_change", "device", "p-1", mm{"peer": "p-2", "state": "down"}, "p-2", "hold time"},
		{wan, "EIGRP", later, "eigrp_neighbor_down", "device", "br-4", mm{"peer": "10.8.0.1"}, "br-4", "EIGRP"},
		{wan, "MPLS", later, "ldp_session_down", "device", "p-core-4", mm{"peer": "10.0.0.8"}, "p-core-4", "LDP"},
		{wan, "Circuit failure", today, "link_state_change", "interface", "wan-r4:Gi0/0/1", mm{"interface": "Gi0/0/1", "state": "down"}, "Gi0/0/1", "operational state"},
		{wan, "Optical degradation", today, "dom_rx_power_low", "interface", "wan-r4:Te0/1", nil, "Te0/1", "power"},
		{wan, "Packet loss", today, "probe_loss", "path", "prober-nyc->10.60.1.1", nil, "10.60.1.1", "second location"},
		{wan, "Latency", today, "probe_rtt_anomaly", "path", "prober-nyc->10.60.1.1", nil, "10.60.1.1", "per hop"},
		{wan, "MTU", later, "mtu_mismatch", "interface", "wan-r4:Gi0/0/2", nil, "wan-r4", "MTU"},

		{sdwan, "BFD", today, "controller_bfd_down", "device", "edge-20", mm{"peer": "10.3.0.1"}, "edge-20", "BFD"},
		{sdwan, "Tunnel health", today, "controller_tunnel_state", "device", "edge-20", mm{"state": "down", "peer": "10.3.0.1"}, "edge-20", "tunnel"},
		{sdwan, "Transport degradation", later, "transport_loss_high", "device", "edge-40", nil, "edge-40", "transport"},
		{sdwan, "SLA violation", later, "sla_violation", "device", "edge-40", nil, "edge-40", "SLA"},
		{sdwan, "Path steering", later, "path_steering_change", "device", "edge-50", nil, "edge-50", "policy"},
		{sdwan, "Failover", later, "transport_failover", "device", "edge-60", nil, "edge-60", "SD-WAN"},

		{cloud, "AWS Direct Connect", today, "cloud_bgp_session_down", "cloud_resource", "dxvif-12ab", nil, "dxvif-12ab", "BGP"},
		{cloud, "Azure ExpressRoute", today, "cloud_arp_unresolved", "cloud_resource", "er-circuit-7", nil, "er-circuit-7", "ARP"},
		{cloud, "Google Cloud Interconnect", today, "cloud_resource_anomaly", "cloud_resource", "ic-attach-3", nil, "ic-attach-3", "provider console"},
		{cloud, "Routing", today, "cloud_gateway_blackhole_drop", "cloud_resource", "tgw-0a1b", nil, "tgw-0a1b", "route"},
		{cloud, "Security policy", later, "cloud_flow_reject", "cloud_resource", "sg-0c4d", nil, "sg-0c4d", "rule"},
		{cloud, "DNS", today, "synthetic_dns_fail", "service", "crm.example", nil, "crm.example", "resolver"},
	}
}

var vagueSteps = regexp.MustCompile(`(?i)\b(investigate the network|validate the infrastructure|check all|all relevant)\b`)

func TestEveryTechnologyReadsLikeItsEngineersWrite(t *testing.T) {
	src, err := os.ReadFile("../../../correlation/coverage.py")
	if err != nil {
		t.Fatal(err)
	}
	_, pending, _ := strings.Cut(string(src), "COLLECTION_PENDING: dict")
	catalogue, err := os.ReadFile("../../../correlation/producers.py")
	if err != nil {
		t.Fatal(err)
	}
	cloudKinds, err := os.ReadFile("../../../correlation/cloud_producers.py")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range domainEvents() {
		t.Run(d.domain+"/"+d.topic, func(t *testing.T) {
			lane := "control_plane"
			observer := strings.SplitN(d.object, ":", 2)[0]
			if strings.HasPrefix(d.kind, "probe_") || strings.HasPrefix(d.kind, "synthetic_") {
				lane, observer = "active_probe", "prober-nyc"
			}
			rep := BuildReport(caseOf("suspected", obs(d.kind, lane, observer, d.typ, d.object, "high", "19:40:00", d.attrs)))
			b := rep.Brief
			first := strings.Join([]string{b.Headline.Text, b.Finding.Text, b.Impact.Text, b.Now.Text, b.Next.Check}, " ")
			t.Logf("%s | %s | %s | %v", b.Headline.Text, b.Finding.Text, b.Next.Check, b.Next.Outcomes)
			if len(rep.Quality.Errors) > 0 {
				t.Errorf("held as a draft: %+v", rep.Quality.Errors)
			}
			if !strings.Contains(b.Headline.Text, d.names) {
				t.Errorf("the headline does not name %s: %s", d.names, b.Headline.Text)
			}
			if !strings.Contains(strings.ToLower(b.Next.Check+" "+b.Next.Text), strings.ToLower(d.check)) {
				t.Errorf("the first check does not say %q: %s", d.check, b.Next.Check)
			}
			if len(b.Next.Outcomes) < 2 || vagueSteps.MatchString(b.Next.Check) {
				t.Errorf("the first check does not say what its results mean: %+v", b.Next)
			}
			for _, p := range vaguePhrases {
				if strings.Contains(strings.ToLower(first), p) {
					t.Errorf("says %q: %s", p, first)
				}
			}
			if n := len(strings.Fields(b.Finding.Text + " " + b.Impact.Text)); n > 55 {
				t.Errorf("finding and impact take %d words", n)
			}
			quoted := `"` + d.kind + `"`
			made := !strings.Contains(pending, quoted) && (strings.Contains(string(catalogue), quoted) || strings.Contains(string(cloudKinds), quoted))
			if !d.hypothetical && strings.Contains(pending, quoted) || d.hypothetical && made {
				t.Errorf("collected today: %v, the table says hypothetical: %v", made, d.hypothetical)
			}
		})
	}
}
