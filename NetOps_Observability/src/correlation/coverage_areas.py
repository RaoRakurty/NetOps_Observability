# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""The parts of an enterprise network, and what the engine has for each.

This is an inventory, not a claim of support: `signature_readiness.area_state` computes
the state from the signatures and the events the product produces.

  signatures   the fault patterns of this part (without the "sig.ent." prefix)
  events       events that name a condition of this part and that no signature here requires.
               A generic event (CPU, traffic, "the configuration changed") is not listed:
               it says nothing about one protocol
  open         what is missing, in one line; "" only when the part is covered
"""
from __future__ import annotations

from typing import NamedTuple


class Area(NamedTuple):
    layer: str
    name: str
    signatures: tuple[str, ...] = ()
    events: tuple[str, ...] = ()
    open: str = ""


_L1, _L2, _L3 = "Layer 1 and interfaces", "Layer 2 and campus", "Routing and layer 3"
_DC, _MC, _FW = "Data-center fabric", "Multicast", "Firewalls and security services"
_LB, _WAN, _CL = "Load balancers and application delivery", "WAN, SD-WAN and provider", "Cloud and hybrid"
_SV = "Supporting services and access"

AREAS: tuple[Area, ...] = (
    Area(_L1, "Link down, and shut down by an operator", ("access.local-link-fault", "access.admin-link-change-induced")),
    Area(_L1, "Optics: light, temperature, unsupported parts",
         ("spdc.optical-receive-degraded", "spdc.high-power-module-thermal-throttle", "spdc.osfp-incompatible-part"),
         ("dom_lane_bias_anomaly",), "never confirmed: many parts look alike"),
    Area(_L1, "Optical lanes and bit errors",
         ("spdc.fec-masking-highspeed", "spdc.pcs-lane-deskew-failure", "spdc.pam4-lane-ber-divergence", "spdc.pam4-lane-skew-excessive",
          "spdc.qsfpdd-single-lane-failure", "spdc.parallel-optic-lane-swap"),
         ("hi_ber_indication",), "no reading per lane"),
    Area(_L1, "Fibre, connectors and patch panels",
         ("spdc.mpo-broken-strand", "spdc.mpo-cassette-type-mismatch", "spdc.mpo-dirty-multifiber", "spdc.mpo-missing-fibers",
          "spdc.mpo-pinout-gender-mismatch", "spdc.mpo-polarity-mismatch", "spdc.mpo-row-flip", "spdc.patchpanel-crossconnect-error",
          "spdc.patchpanel-label-drift"), (), "needs a cable test or a patching record"),
    Area(_L1, "Long-distance optics (DWDM, coherent)",
         ("spdc.coherent-osnr-degradation", "spdc.dwdm-mux-demux-attenuation", "spdc.edfa-saturation-or-gain-tilt",
          "spdc.roadm-filter-edge-impairment", "spdc.channel-frequency-misalignment", "spdc.cfp-osfp-vendor-interoperability-risk"),
         (), "no reading from the optical line system"),
    Area(_L1, "Interface errors", ("middle-mile.physical-degradation", "access.local-link-fault")),
    Area(_L1, "Discards, queues and congestion", ("wan-edge.congestion",), ("if_discards",), "no reading per queue"),
    Area(_L1, "Speed, duplex and negotiation", (), (), "no event"),
    Area(_L1, "Bundle members and reduced capacity", (), (), "a member that goes down is a link event; the bundle is not known"),
    Area(_L1, "Packet size", ("access.pmtud-blackhole", "wan-edge.tunnel-mtu-blackhole", "middle-mile.interconnect-jumbo-mtu-mismatch"),
         (), "needs a check with large packets"),

    Area(_L2, "VLANs and trunks", ("access.vlan-trunk-mismatch",), (), "no event"),
    Area(_L2, "Spanning tree", ("access.stp-topology-change",), (), "root changes and expected convergence look the same"),
    Area(_L2, "Loops, storms and port protection",
         ("access.stp-loop-broadcast-storm", "access.portsecurity-errdisable", "access.mac-flap"), (), "no event for a storm or a port the switch disabled"),
    Area(_L2, "Port channels", (), (), "no event"),
    Area(_L2, "Switch stacks", (), (), "a stack member is not known as such"),
    Area(_L2, "MAC moves", ("access.mac-flap",), (), "a full table is not reported"),
    Area(_L2, "ARP, IPv6 neighbours, duplicate addresses", ("access.dupip-arp-flux",), (), "no event"),
    Area(_L2, "Gateway redundancy (HSRP, VRRP)", ("access.fhrp-failover", "access.fhrp-split-brain"), (), "two active gateways are not reported"),

    Area(_L3, "OSPF", ("access.ospf-adjacency-flap", "access.ospf-adjacency-stuck"), (),
         "OSPFv3 is not told apart"),
    Area(_L3, "IS-IS", ("fabric.isis-adjacency-flap",)),
    Area(_L3, "EIGRP and RIP", (), ("routing_adjacency_change",), "supporting evidence only; RIP has no event"),
    Area(_L3, "BGP sessions", ("wan-edge.bgp-peer-flap", "wan-edge.routing-instability"),
         ("bgp_session_not_established", "bgp_peer_down"), "a session that never came up has no signature"),
    Area(_L3, "BGP routes: withdrawal, churn, leaks", (), ("bgp_route_churn", "bgp_origin_change", "bgp_rpki_invalid", "bgp_visibility_loss"),
         "evidence only; no route selection or next hop"),
    Area(_L3, "Static and policy routing, filters, redistribution", (), (), "only that the configuration changed"),
    Area(_L3, "Equal-cost paths, asymmetric routing", (), (), "flows hold both directions; no event is made from them"),
    Area(_L3, "VRFs, route leaking, overlapping addresses", (), (), "only a check can name its network context"),
    Area(_L3, "BFD", (), ("bfd_session_flap", "bfd_admin_down"), "supporting evidence only"),
    Area(_L3, "Quality of service", (), (), "no reading per class"),

    Area(_DC, "VXLAN tunnel endpoints and underlay", ("fabric.vtep-unreachable", "fabric.spine-leaf-path-degradation")),
    Area(_DC, "EVPN routes, VNIs, route targets", ("fabric.evpn-route-missing",), (), "no event"),
    Area(_DC, "EVPN loops and MAC moves", ("fabric.evpn-l2-loop",)),
    Area(_DC, "Multihoming, vPC and other MLAG", (), (), "no event for the peer link, the keepalive or a consistency check"),
    Area(_DC, "Service insertion, orphan ports", (), (), "no event"),

    Area(_MC, "IGMP, MLD, PIM, rendezvous point, RPF", (), (), "no state of a multicast protocol is collected"),

    Area(_FW, "Policy denial", ("app.edge-firewall-reject", "cloud.sg-nacl-block"), (), "cloud flow logs only; no on-premises firewall log names the denied connection"),
    Area(_FW, "High availability, split brain, session state",
         ("security.fw-ha-failover-drift", "security.fw-aa-session-owner-mismatch"), (), "no event"),
    Area(_FW, "NAT", ("security.nat-snat-exhaustion",), (), "cloud NAT gateways only"),
    Area(_FW, "IPsec and IKE", ("cloud.ipsec-tunnel-down", "middle-mile.ipsec-underlay-down", "wan-edge.ipsec-rekey-mismatch"),
         ("ipsec_rekey",), "a failed negotiation is not reported"),
    Area(_FW, "Session table and resources", (), (), "a full session table is not reported"),
    Area(_FW, "Web firewall and proxy", ("security.waf-rule-false-positive", "app.edge-waf-block", "security.waf-body-limit-block",
                                       "security.proxy-pac-wpad-failure"), (), "no event for the body limit or the proxy file"),

    Area(_LB, "Pool and member health", ("app.lb-target-health-failure", "app.edge-lb-5xx"), ("lb_4xx_high",)),
    Area(_LB, "Health check against real service", ("cloud.lb-probe-source-blocked", "cloud.lb-probe-semantics-mismatch"), (), "a wrong check setting is not reported"),
    Area(_LB, "Certificates and TLS", ("app.tls-cert-expired", "cloud.mesh-mtls-cert-rotation-failure"), ("synthetic_cert_expiring",), "service mesh is not collected"),
    Area(_LB, "Source address exhaustion", ("cloud.lb-snat-hotspot-imbalance",), (), "no event"),
    Area(_LB, "Persistence, limits, resets, failover", (), (), "no event"),
    Area(_LB, "What a customer sees", ("app.saas-experience-degraded",), (), "a check is not a customer transaction"),

    Area(_WAN, "Access circuits", ("middle-mile.lastmile-circuit-flap", "middle-mile.dia-egress-latency", "middle-mile.dia-egress-corroborated")),
    Area(_WAN, "SD-WAN tunnels", ("wan-edge.sdwan-tunnel-degraded", "wan-edge.sdwan-tunnel-controller-corroborated"),
         ("tloc_change",), "loss per tunnel arrives half an hour late"),
    Area(_WAN, "SD-WAN controllers", ("wan-edge.sdwan-control-connection-loss", "wan-edge.sdwan-controller-unreachable",
                                     "wan-edge.sdwan-controller-resource-sustained")),
    Area(_WAN, "Application steering and policy", ("wan-edge.controller-change-induced",), (), "which path an application took is not reported"),
    Area(_WAN, "MPLS VPN, RSVP-TE, segment routing", (), (), "no event"),
    Area(_WAN, "Provider handoff", ("middle-mile.interconnect-vlan-tag-mismatch",), ("provider_event",), "which circuit carries a service is entered by hand"),

    Area(_CL, "Private connections (Direct Connect, ExpressRoute, Interconnect)",
         ("cloud.private-connectivity-down", "middle-mile.private-interconnect-bgp-down", "middle-mile.private-interconnect-missing-prefix",
          "middle-mile.expressroute-arp-unresolved", "middle-mile.dx-optics-degrade")),
    Area(_CL, "Route tables, peering, transit", ("cloud.route-table-blackhole",), (), "what the provider reports as dropped at its gateway"),
    Area(_CL, "Provider and zone incidents", ("cloud.region-degradation", "cloud.app-dependency-down"), (), "a zone is not told apart from its region"),
    Area(_CL, "Private name resolution", ("cloud.private-dns-ruleset-gap", "cloud.private-endpoint-dns-mismatch"), (), "no event"),
    Area(_CL, "Kubernetes", ("cloud.k8s-pod-ip-exhaustion", "cloud.k8s-service-endpoint-empty"), (), "not collected"),

    Area(_SV, "DNS", ("access.dns-local-resolver-failure", "app.edge-dns-failure", "internet.dns-impairment", "app.dns-failover-wrong-target"),
         (), "a wrong answer is not reported"),
    Area(_SV, "DHCP and address management", ("access.dhcp-scope-exhaustion",), (), "no event"),
    Area(_SV, "Access points and wireless controllers",
         ("wireless.ap-down-power", "wireless.ap-software-fault", "wireless.capwap-instability", "wireless.wlc-failover"), ("wireless_radio_down",)),
    Area(_SV, "Radio", ("wireless.rf-co-channel-interference", "wireless.rf-coverage-hole", "wireless.rf-non-wifi-interference"), (), "no reading of signal or noise"),
    Area(_SV, "Wireless sign-in, RADIUS and 802.1X", ("wireless.onboarding-auth-radius", "wireless.onboarding-dhcp-exhaustion"), (), "waits for the wireless privacy work"),
    Area(_SV, "Changes and maintenance", ("wan-edge.controller-change-induced", "access.admin-link-change-induced"), ("device_config_change", "cloud_audit")),
    Area(_SV, "Device not reachable, or not monitored", ("campus.controller-device-unreachable", "access.checking-side"), (),
         "collectors that stop are alarms of the platform, not cases"),
)
