# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""W1b — parser PROVENANCE and coverage observability.

Until now a Signal recorded WHAT was classified and never WHICH RULE did it, or
which revision of that rule. A parser edit that silently re-routed a vendor line
produced the same `kind` from a different branch and no stored field disagreed,
so the change was invisible in the data. This file pins the fix:

  1. PROVENANCE — every Signal from `syslog_control_signal`,
     `trap_control_signal`, `port_event_signal` and both generic `device_alarm`
     nets carries `rule_id`, `parser_rev`, `rules_hash` and `fidelity` in
     `attrs` (the `corr_signals.attrs` JSON String column — no DDL change).
  2. IDENTITY IS UNTOUCHED — none of the four enters `native_id`, therefore none
     enters `signal_id`. The tracker-198 pinned ids still hold BYTE-FOR-BYTE.
  3. THE TABLE IS THE SOURCE — the ingest screen's marker/pattern tables and the
     port-event rule list are DERIVED from `producers.RULES`, and `rules_hash`
     moves when any rule does.
  4. BYTE-IDENTICAL OUTPUT — the whole fixture corpus (telemetry-catalog's raw
     syslog fixtures, the in-tree test corpora, the trap matrix) replays through
     the new path and reproduces the OLD path's (kind, entity, state, tokens,
     native_id, signal_id) exactly. Provenance is excluded from that comparison
     because it is the only thing that is allowed to be new.
  5. COVERAGE METRICS — rule hits, generic fallbacks and the semantic-promotion
     rate are exported and arithmetically correct.
"""

from __future__ import annotations

import json
import os
from dataclasses import replace
from datetime import datetime, timezone

import pytest

import main
import producers as P
from optical_reading import optical_reading
from producers import EMITTED_KINDS, RULES
from signals import DeadLetter

T0 = datetime(2026, 9, 2, 10, 0, 0, tzinfo=timezone.utc)
TS = "2026-09-02T10:00:00.000Z"

# The four keys this change adds. They are the ONLY difference the corpus
# equivalence test below tolerates.
PROVENANCE_KEYS = frozenset({"rule_id", "parser_rev", "rules_hash", "fidelity"})

HERE = os.path.dirname(os.path.abspath(__file__))
CATALOG_DIR = os.path.abspath(os.path.join(HERE, "..", "..", "telemetry-catalog"))
GOLDEN = os.path.join(HERE, "fixtures", "parser_golden_corpus.jsonl")


@pytest.fixture(autouse=True)
def _clean_counters():
    """Every test starts from a zeroed parser window — the counters are module
    globals and the whole suite shares this process."""
    P.reset_parser_counters()
    yield
    P.reset_parser_counters()


def syslog_ev(tag: str, msg: str, severity: str = "notice", host: str = "leaf1") -> dict:
    return {"hostname": host, "appname": tag, "message": msg,
            "severity": severity, "timestamp": TS}


def trap_ev(**over) -> dict:
    ev = {"device": "leaf9", "trap_oid": "", "trap_name": "", "event_type": "",
          "severity": "err", "authenticated": True, "varbinds": [],
          "timestamp": TS}
    ev.update(over)
    return ev


# ══ one triggering fixture per RULE ══════════════════════════════════════════
#
# Keyed by rule_id so a new rule with no fixture is RED (see
# `test_every_rule_in_the_table_has_a_triggering_fixture`). Each entry is
# (producer, event) and the branch it fires must stamp exactly that rule_id.

IFN = "1.3.6.1.2.1.31.1.1.1.1"          # ifName column
BGP_PEER = "1.3.6.1.2.1.15.3.1.7"       # bgpPeerRemoteAddr column

RULE_FIXTURES: dict[str, tuple[str, dict]] = {
    # -- syslog control plane -------------------------------------------------
    "syslog.isis.adjacency_change": ("control", syslog_ev(
        "%CLNS-5-ADJCHANGE", "IS-IS adjacency 1921.6800.1001 to state Down")),
    "syslog.bgp.adjacency_change": ("control", syslog_ev(
        "%BGP-5-ADJCHANGE", "neighbor 10.0.0.1 Down Interface flap")),
    "syslog.ospf.adjacency_change": ("control", syslog_ev(
        "%OSPF-5-ADJCHG", "Process 1, Nbr 10.0.0.2 on Ethernet1 from FULL to DOWN")),
    "syslog.routing.adjacency_change": ("control", syslog_ev(
        "%RIB-5-ADJCHANGE", "adjacency to 10.9.9.9 changed state to down")),
    "syslog.bgp.notification": ("control", syslog_ev(
        "%BGP-3-NOTIFICATION",
        "received from neighbor 10.0.0.200 6/4 (Administrative Reset) 0 bytes")),
    "syslog.bgp.route_churn": ("control", syslog_ev(
        "%BGP-5-NBR_RESET", "Neighbor 10.0.0.200 reset (BGP Notification received)")),
    "syslog.link.state_change": ("control", syslog_ev(
        "%LINK-3-UPDOWN", "Interface GigabitEthernet0/1, changed state to down")),
    "syslog.lldp.neighbor_change": ("control", syslog_ev(
        "%LLDP-5-NEIGHBOR_REMOVED", "neighbor removed on interface Ethernet1")),
    "syslog.stp.topology_change": ("control", syslog_ev(
        "%SPANTREE-6-INTERFACE", "Interface Gi0/1 moved to discarding")),
    "syslog.stp.topology_notification": ("control", syslog_ev(
        "%SPANTREE-5-TOPOTRAP", "Topology Change Trap for instance MST0")),
    "syslog.vtep.state_change": ("control", syslog_ev(
        "%NVE-5-BFD_CC_STATE_CHANGE", "BFD CC down for bfd-neighbor 10.1.1.1")),
    "syslog.evpn.mac_move": ("control", syslog_ev(
        "%EVPN-3-BLACKLISTED_DUPLICATE_MAC",
        "host 0011.2233.4455 blacklisted in vlan 10 vni 100 VTEP 10.1.1.1")),
    "syslog.fhrp.state_change": ("control", syslog_ev(
        "%HSRP-5-STATECHANGE", "Vlan10 Grp 1 state Standby -> Active")),
    "syslog.mac.flap": ("control", syslog_ev(
        "%SW_MATM-4-MACFLAP_NOTIF",
        "Host 0011.2233.4455 in vlan 5 is flapping between port Gi0/1 and port Gi0/2")),
    "syslog.generic.device_alarm": ("control", syslog_ev(
        "%ENVMON-2-FAN_FAILED", "Fan 2 in chassis 1 has failed", "critical")),
    # -- syslog port intelligence ---------------------------------------------
    "syslog.port.transceiver_unsupported": ("port", syslog_ev(
        "%PLATFORM-4-XCVR", "Unsupported transceiver found in Gi0/1")),
    "syslog.port.dom_rx_power_low": ("port", syslog_ev(
        "%OPTICS-4-DOM", "Transceiver rx power low alarm on Et1/2 below threshold")),
    "syslog.port.dom_temperature_high": ("port", syslog_ev(
        "%OPTICS-4-DOM", "Transceiver temperature high alarm on Et1/3 above threshold")),
    "syslog.port.dom_lane_bias_anomaly": ("port", syslog_ev(
        "%OPTICS-4-DOM", "Tx bias current high alarm threshold exceeded Et1/5")),
    "syslog.port.prefec_ber_rising": ("port", syslog_ev(
        "%FEC-3-ERR", "Uncorrectable FEC codeword errors on Ethernet1/7")),
    "syslog.port.fec_corrected_rate_high": ("port", syslog_ev(
        "%FEC-4-BER", "pre-FEC BER exceeded on Et1/8")),
    "syslog.port.pcs_local_fault": ("port", syslog_ev(
        "%ETH-3-LOCAL_FAULT", "local fault detected on Ethernet1/10")),
    "syslog.port.pcs_remote_fault": ("port", syslog_ev(
        "%ETH-3-REMOTE_FAULT", "remote fault REMOTE_FAULT on Et1/11")),
    "syslog.port.pcs_deskew_fault": ("port", syslog_ev(
        "%PCS-3-DESKEW", "deskew failure on lane 2 Ethernet1/12")),
    "syslog.port.hi_ber_indication": ("port", syslog_ev(
        "%PCS-3-HIBER", "hi-ber detected Ethernet1/14")),
    "syslog.port.link_down_no_light": ("port", syslog_ev(
        "%OPTICS-3-LOS", "no light detected on Ethernet1/16")),
    "syslog.port.link_flap_on_insert": ("port", syslog_ev(
        "%XCVR-4-FLAP", "transceiver removed then insert on Et1/18 flap")),
    # -- SNMP traps -----------------------------------------------------------
    "trap.link.state_change": ("trap", trap_ev(
        trap_oid="1.3.6.1.6.3.1.1.5.3", trap_name="linkDown",
        varbinds=[{"oid": IFN + ".7", "name": "ifName", "value": "Ethernet7"}])),
    "trap.device.restart": ("trap", trap_ev(
        trap_oid="1.3.6.1.6.3.1.1.5.1", trap_name="coldStart")),
    "trap.bgp.adjacency_change": ("trap", trap_ev(
        trap_oid="1.3.6.1.2.1.15.7.2", trap_name="bgpBackwardTransition",
        varbinds=[{"oid": BGP_PEER + ".10.0.0.5", "name": "bgpPeerRemoteAddr",
                   "value": "10.0.0.5"}])),
    "trap.bgp.adjacency_change.event_type": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.30065.3.1", trap_name="vendorTrap",
        event_type="arista_bgp4_v2_backward_transition",
        varbinds=[{"oid": "1.3.6.1.4.1.30065.9.1", "name": "srlPeerAddr",
                   "value": "10.0.0.9"}])),
    "trap.bgp.cisco_bgp4": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.9.9.187.0.8", trap_name="cbgpPeer2BackwardTransition",
        varbinds=[{"oid": "1.3.6.1.4.1.9.9.187.1.2.5.1.3.10.0.0.7", "name": "cbgpPeer2State",
                   "value": "idle(1)"},
                  {"oid": "1.3.6.1.4.1.9.9.187.1.2.5.1.29.10.0.0.7", "name": "cbgpPeer2PrevState",
                   "value": "established(6)"}])),
    "trap.sdwan.cpu_threshold.clear": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.41916.100.2.114", trap_name="viptelaSystemCpuUsage",
        event_state="clear", severity_native_text="minor", varbinds=[{"oid": "1.3.6.1.4.1.41916.100.1.54.0", "value": "System cpu usage back to normal level"}, {"oid": "1.3.6.1.4.1.41916.100.1.190.0", "value": "12.23"}])),
    "trap.sdwan.cpu_threshold": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.41916.100.2.114", trap_name="viptelaSystemCpuUsage",
        event_state="raise", severity_native_text="critical", varbinds=[{"oid": "1.3.6.1.4.1.41916.100.1.54.0", "value": "System cpu usage is above 90% (critically high)"}, {"oid": "1.3.6.1.4.1.41916.100.1.190.0", "value": "88.10"}])),
    "trap.sdwan.memory_threshold.clear": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.41916.100.2.44", trap_name="viptelaSystemMemoryUsage",
        event_state="clear", severity_native_text="minor", varbinds=[{"oid": "1.3.6.1.4.1.41916.100.1.54.0", "value": "System memory usage back to normal level"}, {"oid": "1.3.6.1.4.1.41916.100.1.55.0", "value": "4096"}])),
    "trap.sdwan.memory_threshold": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.41916.100.2.44", trap_name="viptelaSystemMemoryUsage",
        event_state="raise", severity_native_text="minor", varbinds=[{"oid": "1.3.6.1.4.1.41916.100.1.54.0", "value": "System memory usage is above 75%"}, {"oid": "1.3.6.1.4.1.41916.100.1.56.0", "value": "512"}])),
    "trap.sdwan.control_connection.clear": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.41916.100.2.23", trap_name="viptelaSecurityControlConnectionStateChange",
        event_state="clear", severity_native_text="minor", varbinds=[{"oid": "1.3.6.1.4.1.41916.100.1.33.0", "value": "10.255.255.1"}, {"oid": "1.3.6.1.4.1.41916.100.1.39.0", "value": "up(0)"}])),
    "trap.sdwan.control_connection": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.41916.100.2.27", trap_name="viptelaSecurityControlNoActiveVsmart",
        event_state="raise", severity_native_text="critical", varbinds=[])),
    "trap.sdwan.omp.clear": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.41916.100.2.20", trap_name="viptelaOmpOmpPeerStateChange",
        event_state="clear", severity_native_text="minor", varbinds=[{"oid": "1.3.6.1.4.1.41916.100.1.27.0", "value": "10.255.255.1"}, {"oid": "1.3.6.1.4.1.41916.100.1.28.0", "value": "up(3)"}])),
    "trap.sdwan.omp": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.41916.100.2.20", trap_name="viptelaOmpOmpPeerStateChange",
        event_state="raise", severity_native_text="major", varbinds=[{"oid": "1.3.6.1.4.1.41916.100.1.27.0", "value": "10.255.255.1"}, {"oid": "1.3.6.1.4.1.41916.100.1.28.0", "value": "down(4)"}])),
    "trap.sdwan.omp_tloc_change": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.41916.100.2.21", trap_name="viptelaOmpOmpTlocStateChange",
        event_state="point", severity_native_text="minor", varbinds=[{"oid": "1.3.6.1.4.1.41916.100.1.29.0", "value": "ipv4(1)"}])),
    "trap.sdwan.bfd.clear": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.41916.100.2.4", trap_name="viptelaBfdBfdStateChange",
        event_state="clear", severity_native_text="minor", varbinds=[{"oid": "1.3.6.1.4.1.41916.100.1.9.0", "value": "10.255.255.52"}, {"oid": "1.3.6.1.4.1.41916.100.1.10.0", "value": "biz-internet"}, {"oid": "1.3.6.1.4.1.41916.100.1.11.0", "value": "10.255.255.20"}, {"oid": "1.3.6.1.4.1.41916.100.1.12.0", "value": "mpls"}, {"oid": "1.3.6.1.4.1.41916.100.1.13.0", "value": "up(0)"}])),
    # tracker 532 d: an on-demand tunnel's idle-timeout teardown is deliberate.
    "trap.sdwan.bfd.admin_down": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.41916.100.2.4", trap_name="viptelaBfdBfdStateChange",
        event_state="raise", severity_native_text="major", varbinds=[{"oid": "1.3.6.1.4.1.41916.100.1.9.0", "value": "10.255.255.52"}, {"oid": "1.3.6.1.4.1.41916.100.1.10.0", "value": "biz-internet"}, {"oid": "1.3.6.1.4.1.41916.100.1.11.0", "value": "10.255.255.20"}, {"oid": "1.3.6.1.4.1.41916.100.1.12.0", "value": "mpls"}, {"oid": "1.3.6.1.4.1.41916.100.1.13.0", "value": "down(1)"}, {"oid": "1.3.6.1.4.1.41916.100.1.164.0", "value": "ondemand-idle-timeout-delete(6)"}])),
    "trap.sdwan.bfd": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.41916.100.2.4", trap_name="viptelaBfdBfdStateChange",
        event_state="raise", severity_native_text="major", varbinds=[{"oid": "1.3.6.1.4.1.41916.100.1.9.0", "value": "10.255.255.52"}, {"oid": "1.3.6.1.4.1.41916.100.1.10.0", "value": "biz-internet"}, {"oid": "1.3.6.1.4.1.41916.100.1.11.0", "value": "10.255.255.20"}, {"oid": "1.3.6.1.4.1.41916.100.1.12.0", "value": "mpls"}, {"oid": "1.3.6.1.4.1.41916.100.1.13.0", "value": "down(1)"}])),
    "trap.fortios.tunnel.up": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.12356.101.2.0.301", varbinds=[{"oid": "1.3.6.1.4.1.12356.101.12.3.2.0", "value": "203.0.113.10"}, {"oid": "1.3.6.1.4.1.12356.101.12.3.3.0", "value": "198.51.100.10"}, {"oid": "1.3.6.1.4.1.12356.101.12.3.4.0", "value": "HUB1-wan1"}])),
    "trap.fortios.tunnel.down": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.12356.101.2.0.302", varbinds=[{"oid": "1.3.6.1.4.1.12356.101.12.3.2.0", "value": "203.0.113.10"}, {"oid": "1.3.6.1.4.1.12356.101.12.3.3.0", "value": "198.51.100.10"}, {"oid": "1.3.6.1.4.1.12356.101.12.3.4.0", "value": "HUB1-wan1"}])),
    "trap.versa.path.state": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.42359.2.2.2.2.7.2.2", varbinds=[{"oid": "1.3.6.1.4.1.42359.2.2.2.2.7.1.2.0", "value": "branch-1"}, {"oid": "1.3.6.1.4.1.42359.2.2.2.2.7.1.3.0", "value": "WAN1"}, {"oid": "1.3.6.1.4.1.42359.2.2.2.2.7.1.4.0", "value": "hub-1"}, {"oid": "1.3.6.1.4.1.42359.2.2.2.2.7.1.5.0", "value": "Internet"}])),
    "trap.versa.link.state_change": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.42359.2.2.2.1.3.2.2", varbinds=[{"oid": "1.3.6.1.4.1.42359.2.2.2.3.1.14.0", "value": "Interface vni-0/0 is down"}])),
    "trap.versa.nexthop.down": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.42359.2.2.2.2.3.2.3", varbinds=[{"oid": "1.3.6.1.4.1.42359.2.2.2.2.3.1.2.0", "value": "192.0.2.1"}])),
    "trap.versa.ipsec.state": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.42359.2.2.2.2.4.2.4", varbinds=[{"oid": "1.3.6.1.4.1.42359.2.2.2.3.1.18.0", "value": "203.0.113.9|10"}])),
    "trap.panos.tunnel.state": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.25461.2.1.3.2.0.1790", varbinds=[{"oid": "1.3.6.1.4.1.25461.2.1.3.1.3.0", "value": "007251000362138"}, {"oid": "1.3.6.1.4.1.25461.2.1.3.1.301.0", "value": "tl_0101_007251000362133_0101"}, {"oid": "1.3.6.1.4.1.25461.2.1.3.1.304.0", "value": "Tunnel tl_0101_007251000362133_0101 is down"}])),
    "trap.panos.link.state_change": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.25461.2.1.3.2.0.1200", varbinds=[{"oid": "1.3.6.1.4.1.25461.2.1.3.1.3.0", "value": "007251000362138"}, {"oid": "1.3.6.1.4.1.25461.2.1.3.1.301.0", "value": "ethernet1/1"}, {"oid": "1.3.6.1.4.1.25461.2.1.3.1.304.0", "value": "ethernet1/1: Down 1Gb/s-full duplex"}])),
    "trap.panos.bgp.state": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.25461.2.1.3.2.0.1532", varbinds=[{"oid": "1.3.6.1.4.1.25461.2.1.3.1.3.0", "value": "007251000362138"}, {"oid": "1.3.6.1.4.1.25461.2.1.3.1.301.0", "value": "hub-1"}, {"oid": "1.3.6.1.4.1.25461.2.1.3.1.304.0", "value": "BGP peer session left established state. peer name: hub-1, peer IP: 172.16.255.1."}])),
    "trap.prisma.link.state": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.50114.10.1.0.2", varbinds=[{"oid": "1.3.6.1.4.1.50114.10.1.1.5.2.0", "value": "branch-1"}, {"oid": "1.3.6.1.4.1.50114.10.1.1.5.4.0", "value": "hub-1"}, {"oid": "1.3.6.1.4.1.50114.10.1.1.4.6.0", "value": "Circuit 1"}, {"oid": "1.3.6.1.4.1.50114.10.1.1.2.1.0", "value": "150000000000001"}, {"oid": "1.3.6.1.4.1.50114.10.1.1.6.2.0", "value": "Example MPLS"}, {"oid": "1.3.6.1.4.1.50114.10.1.1.6.5.0", "value": "Example MPLS"}])),
    "trap.prisma.circuit.state": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.50114.10.1.0.206", varbinds=[{"oid": "1.3.6.1.4.1.50114.10.1.1.5.2.0", "value": "branch-1"}, {"oid": "1.3.6.1.4.1.50114.10.1.1.4.6.0", "value": "Circuit 1"}, {"oid": "1.3.6.1.4.1.50114.10.1.1.6.2.0", "value": "Example Internet"}])),
    "trap.prisma.bgp.state": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.50114.10.1.0.102", varbinds=[{"oid": "1.3.6.1.4.1.50114.10.1.1.5.2.0", "value": "branch-1"}, {"oid": "1.3.6.1.4.1.50114.10.1.1.3.3.0", "value": "192.0.2.1"}])),
    "trap.sdwan.interface": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.41916.100.2.55", trap_name="viptelaVpnInterfaceStateChange",
        event_state="raise", severity_native_text="major", varbinds=[{"oid": "1.3.6.1.4.1.41916.100.1.67.0", "value": "0"}, {"oid": "1.3.6.1.4.1.41916.100.1.73.0", "value": "ge0/1"}, {"oid": "1.3.6.1.4.1.41916.100.1.74.0", "value": "down(1)"}])),
    "trap.sdwan.bgp_peer": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.41916.100.2.54", trap_name="viptelaVpnBgpPeerStateChange",
        event_state="raise", severity_native_text="major", varbinds=[{"oid": "1.3.6.1.4.1.41916.100.1.67.0", "value": "1"}, {"oid": "1.3.6.1.4.1.41916.100.1.68.0", "value": "192.168.200.34"}, {"oid": "1.3.6.1.4.1.41916.100.1.69.0", "value": "active(2)"}])),
    "trap.resource.cpu_threshold.clear": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.9.9.109.2.0.2", trap_name="cpmCPUFallingThreshold",
        varbinds=[])),
    "trap.resource.cpu_threshold": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.9.9.109.2.0.1", trap_name="cpmCPURisingThreshold",
        varbinds=[])),
    "trap.bfd.session.clear": ("trap", trap_ev(
        trap_oid="1.3.6.1.2.1.222.0.1", trap_name="bfdSessUp",
        varbinds=[{"oid": "1.3.6.1.2.1.222.1.2.1.13.4", "name": "bfdSessDiag", "value": "up(4)"}])),
    "trap.bfd.session": ("trap", trap_ev(
        trap_oid="1.3.6.1.2.1.222.0.2", trap_name="bfdSessDown",
        varbinds=[{"oid": "1.3.6.1.2.1.222.1.2.1.13.4", "name": "bfdSessDiag", "value": "down(2)"}])),
    "trap.bgp.nokia_ng": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.6527.3.1.3.14.0.8", trap_name="tBgpNgBackwardTransition",
        varbinds=[{"oid": "1.3.6.1.4.1.6527.3.1.2.14.4.7.1.59.1.2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.9",
                   "name": "tBgpPeerNgConnState", "value": "idle(1)"}])),
    "trap.link.state_change.event_type": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.9.9.41.2.0.1", trap_name="vendorTrap",
        event_type="if_link_down",
        varbinds=[{"oid": IFN + ".3", "name": "ifName", "value": "Ethernet3"}])),
    "trap.device.restart.event_type": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.9.9.41.2.0.2", trap_name="vendorTrap",
        event_type="cold_start")),
    # -- A9: the trap twins of the syslog control-plane symptoms --------------
    "trap.ospf.adjacency_change": ("trap", trap_ev(
        trap_oid="1.3.6.1.2.1.14.16.2.2", trap_name="ospfNbrStateChange",
        event_type="ospf_nbr_state_change",
        varbinds=[{"oid": "1.3.6.1.2.1.14.10.1.1.10.0.0.2.0",
                   "name": "ospfNbrIpAddr", "value": "10.0.0.2"},
                  {"oid": "1.3.6.1.2.1.14.10.1.6.10.0.0.2.0",
                   "name": "ospfNbrState", "value": "down(1)"}])),
    "trap.isis.adjacency_change": ("trap", trap_ev(
        trap_oid="1.3.6.1.2.1.138.0.17", trap_name="isisAdjacencyChange",
        event_type="isis_adjacency_change",
        varbinds=[{"oid": "1.3.6.1.2.1.138.1.6.1.1.6.1.1",
                   "name": "isisISAdjNeighSysID", "value": "1921.6800.1001"},
                  {"oid": "1.3.6.1.2.1.138.1.10.1.12.0",
                   "name": "isisAdjState", "value": "down(1)"}])),
    "trap.stp.topology_change": ("trap", trap_ev(
        trap_oid="1.3.6.1.2.1.17.0.2", trap_name="topologyChange",
        event_type="topology_change")),
    # -- tracker 525: VRRP decodes by name (VRRP-MIB / VRRPV3-MIB in the index);
    # HSRP keys on cHsrpStateChange's literal OID (CISCO-HSRP-MIB is not compiled,
    # tracker 390), so the HSRP trap now has its own row -------------------------
    "trap.fhrp.state_change": ("trap", trap_ev(
        trap_oid="1.3.6.1.2.1.68.0.1", trap_name="vrrpTrapNewMaster",
        event_type="vrrp_trap_new_master",
        varbinds=[{"oid": IFN + ".5", "name": "ifName", "value": "Vlan100"},
                  {"oid": "1.3.6.1.2.1.68.1.3.1.7.5.1",
                   "name": "vrrpOperMasterIpAddr", "value": "10.0.100.1"}])),
    "trap.fhrp.hsrp": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.9.9.106.2.0.1", trap_name="enterpriseSpecific",
        event_type="enterprise_specific", severity="notice",
        varbinds=[{"oid": "1.3.6.1.4.1.9.9.106.1.2.1.1.15.5.1", "name": "", "value": "6"}])),
    "trap.generic.device_alarm": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.9.9.999.0.1", trap_name="vendorAlarm",
        varbinds=[{"oid": "1.3.6.1.4.1.9.9.999.1.1", "name": "alarmText",
                   "value": "PSU 1 failed"}])),
    # -- A9b: device configuration change, on both observers ------------------
    # The syslog row is SHADOW (see events.yaml): its guard matches this line
    # and it emits nothing, so the tests below read `SHADOW_HITS` for it rather
    # than a Signal. The fixture is still required — an unexercised shadow row
    # is a grammar nobody is measuring, which is the opposite of the point.
    "syslog.config.change": ("control", syslog_ev(
        "%SYS-5-CONFIG_I", "Configured from console by admin on vty0")),
    # -- significance PR 1: a config READ (destination commandSource(2), the raw
    # integer the lab's traps carry) is known_benign; a BFD down with diag
    # administrativelyDown(7) is AdminDown, not a flap ---------------------------
    "trap.config.read": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.9.9.43.2.0.1", trap_name="ciscoConfigManEvent",
        event_type="cisco_config_man_event",
        varbinds=[{"oid": "1.3.6.1.4.1.9.9.43.1.1.6.1.3.7",
                   "name": "ccmHistoryEventCommandSource", "value": "commandLine(1)"},
                  {"oid": "1.3.6.1.4.1.9.9.43.1.1.6.1.5.7",
                   "name": "ccmHistoryEventConfigDestination", "value": "2"}])),
    "trap.bfd.session.admin_down": ("trap", trap_ev(
        trap_oid="1.3.6.1.2.1.222.0.2", trap_name="bfdSessDown",
        varbinds=[{"oid": "1.3.6.1.2.1.222.1.2.1.13.4", "name": "bfdSessDiag",
                   "value": "administrativelyDown(7)"}])),
    "trap.config.change": ("trap", trap_ev(
        trap_oid="1.3.6.1.4.1.9.9.43.2.0.1", trap_name="ciscoConfigManEvent",
        event_type="cisco_config_man_event",
        varbinds=[{"oid": "1.3.6.1.4.1.9.9.43.1.1.6.1.8.7",
                   "name": "ccmHistoryEventTerminalUser", "value": "admin"}])),
}

# Tracker 387: a vendor pack's rows are fixtured by the corpus lines the pack's own
# fixtures recorded (telemetry-catalog/record_pack_corpus.py), so adding a vendor adds no
# entry here. Keyed by the rule that claims each line.
def _pack_rule_fixtures() -> dict[str, tuple[str, dict]]:
    out: dict[str, tuple[str, dict]] = {}
    with open(GOLDEN, encoding="utf-8") as fh:
        rows = [json.loads(line) for line in fh if line.strip()]
    for row in rows:
        if not str(row.get("origin") or "").startswith("pack:"):
            continue
        before = dict(P.KNOWN_BENIGN_HITS)
        sig = P.syslog_control_signal(dict(row["ev"]), "t1", T0)
        if sig is not None:
            out.setdefault(sig.attrs["rule_id"], ("control", row["ev"]))
            continue
        for rid, hits in P.KNOWN_BENIGN_HITS.items():
            if hits > before.get(rid, 0):
                out.setdefault(rid, ("control", row["ev"]))
    return out


RULE_FIXTURES.update(_pack_rule_fixtures())

PRODUCERS = {
    "control": P.syslog_control_signal,
    "port": P.port_event_signal,
    "trap": P.trap_control_signal,
}


def fire(rule_id: str):
    lane, ev = RULE_FIXTURES[rule_id]
    return PRODUCERS[lane](dict(ev), "t1", T0)


# ══ 1. the table itself ══════════════════════════════════════════════════════

def test_every_rule_in_the_table_has_a_triggering_fixture():
    """The canary. Without it every parametrized test below can go vacuous by
    simply not covering a new rule."""
    missing = sorted({r.rule_id for r in RULES} - set(RULE_FIXTURES))
    assert not missing, (
        f"rules with no triggering fixture: {missing} — add one to "
        "RULE_FIXTURES, or the provenance tests do not cover that branch")
    extra = sorted(set(RULE_FIXTURES) - {r.rule_id for r in RULES})
    assert not extra, f"fixtures for rules that no longer exist: {extra}"


def test_rule_ids_are_unique_and_bounded():
    """`rule_id` is a Prometheus LABEL. Its value set must be fixed at import
    and small — no device string may ever widen it."""
    ids = [r.rule_id for r in RULES]
    assert len(ids) == len(set(ids))
    assert len(ids) < 200, "the rule label set has grown past 'bounded cardinality'"
    assert set(P.RULES_BY_ID) == set(ids)


def test_every_control_and_trap_rule_kind_is_a_declared_emitted_kind():
    """`EMITTED_KINDS` is the coverage check's dead-template guard (#80 §5)."""
    assert {r.kind for r in RULES if r.lane != "port"} <= set(EMITTED_KINDS)


def test_the_port_lane_kinds_are_emitted_kinds():
    """The port rules emit these kinds, so the inventory lists them. Until
    2026-12-24 this test pinned the opposite, and the coverage check reported
    them as not collected; the owner approved the correction (spec section 9)."""
    assert {r.kind for r in RULES if r.lane == "port"} <= EMITTED_KINDS


# The kinds in EMITTED_KINDS that come from OTHER lanes (probes, metric
# episodes, cloud, controller, wireless, synthetics, the clock-skew meta
# finding). Written out rather than computed, so a NEW kind added to
# EMITTED_KINDS is red here until someone decides which lane owns it.
OTHER_LANE_KINDS = frozenset({
    "active_verification_healthy", "active_verification_result",
    "app_error_rate_high", "app_latency_high", "bgp_state_anomaly",
    "clock_skew", "cloud_audit", "cloud_change", "cloud_dns_log",
    "cloud_flow_log", "cloud_health", "cloud_lb_log", "cloud_resource_anomaly",
    "cloud_waf_log", "controller_bfd_down",
    # cloud-ingest seam lanes and AWS Health (W1, 3.15.0); resolver finding (derived_events.py)
    "cloud_arp_unresolved", "cloud_bgp_session_down", "cloud_gateway_blackhole_drop",
    "cloud_gateway_no_route_drop", "cloud_nat_port_exhaustion", "cloud_route_count_drop",
    "provider_event", "dns_failure_rate",
    "controller_control_connection_loss", "controller_device_unreachable",
    "controller_policy_change", "controller_tunnel_state",
    # significance PR 1: typed controller activity (nms/vmanage_kinds.go), the
    # controller lane's; bfd_admin_down also has trap / NX-OS rule rows.
    "login_activity", "ipsec_rekey", "tloc_change", "controller_activity",
    "device_resource_anomaly", "flow_volume_anomaly", "if_metric_anomaly",
    # ENGINE_SEMVER 3.7.0 kind split: the METRIC lane's interface fault / state
    # episodes (producers.INTERFACE_METRIC_KINDS via main.metric_identity).
    "if_errors", "if_discards", "if_crc", "if_state_anomaly",
    # ENGINE_SEMVER 3.8.0 (tracker 489): a busy-poll platform's CPU signal, recast at
    # the window entry (resource_dwell.recast_busy_poll), owned by no rule.
    "device_cpu_context",
    # tracker 222: the METRIC lane's IGP adjacency episode
    # (device_ospf_nbr_state / device_isis_adj_state → the `igp` signal family
    # → main.metric_identity). Its SIGNAL-lane twins, ospf_adjacency_change and
    # isis_adjacency_change, are rule-owned and stay that way.
    "igp_state_anomaly",
    # significance PR 5b: the A4 plane's promoted OSPF polled check
    # (proactive.ospf.nbr_state_not_full, proactive.PROMOTABLE_KINDS), owned by
    # the proactive lane (collection_path "proactive_check"), no parser rule.
    "ospf_adjacency_not_full", "ospf_adjacency_not_full_clear",
    # significance PR 5c: the promoted BGP polled check (proactive.bgp.not_established),
    # the same lane, no parser rule.
    "bgp_session_not_established", "bgp_session_not_established_clear",
    "ipsec_tunnel_status", "ipsec_underlay_status", "lb_4xx_high", "lb_5xx",
    "lb_target_unhealthy", "probe_loss", "probe_rtt_anomaly",
    "synthetic_cert_expired", "synthetic_cert_expiring", "synthetic_dns_fail",
    "synthetic_http_4xx", "synthetic_http_5xx", "synthetic_http_fail",
    "synthetic_http_latency_high", "synthetic_icmp_loss",
    "synthetic_tcp_connect_fail", "synthetic_tcp_probe_fail",
    "synthetic_timeout", "synthetic_tls_fail", "wireless_ap_down",
    "wireless_ap_join_flap", "wireless_ap_down_clear", "wireless_radio_down",
    "wireless_radio_down_clear",  # tracker 442: recoveries are clears
    # Derived from telemetry of other lanes (derived_events.py, synthetic_normalize.py,
    # nms/wireless_events.go): repeated session losses, a full link, a slow name
    # lookup, a busy Wi-Fi channel.
    "bgp_peer_flap", "tunnel_flap", "if_util_high", "dns_latency_high",
    "wireless_channel_util_high", "wireless_channel_util_high_clear",
    # check_recovery.py: a failing check passed again (engine 3.18.0)
    "probe_loss_clear",
})


@pytest.mark.parametrize("kind", sorted(EMITTED_KINDS))
def test_every_emitted_kind_is_owned_by_a_rule_or_another_lane(kind):
    """Parametrized over EMITTED_KINDS. A kind the syslog/trap/port parsers can
    emit MUST have a rule (and therefore a rule_id); anything else must be
    explicitly declared as another lane's."""
    owned = {r.kind for r in RULES}
    # Tracker 380: a rule with emit.clear_when also emits `<kind>_clear`.
    owned |= {f"{r.kind}_clear" for r in RULES if r.emit is not None and r.emit.clear_when}
    assert kind in owned or kind in OTHER_LANE_KINDS, (
        f"kind {kind!r} belongs to no parser rule and is not declared in "
        "OTHER_LANE_KINDS — give it a Rule (so its signals carry provenance) "
        "or declare which lane emits it")


# ══ 2. provenance on every emitted signal ════════════════════════════════════

@pytest.mark.parametrize("rule_id", sorted(RULE_FIXTURES))
def test_every_rule_stamps_its_own_provenance(rule_id):
    rule = P.RULES_BY_ID[rule_id]
    if rule.shadow:
        # A8: a shadow row is EVALUATED and COUNTED and emits nothing, so there
        # is no signal to carry provenance. What must hold is that its fixture
        # reaches it (otherwise the row is unmeasured) and that it changed
        # nothing — asserted here rather than skipped, so a shadow row cannot
        # quietly opt out of this file's coverage.
        before = P.SHADOW_HITS[rule_id]
        assert fire(rule_id) is None, (
            f"{rule_id} is a shadow row and must emit nothing")
        assert P.SHADOW_HITS[rule_id] == before + 1, (
            f"the fixture for {rule_id!r} never reaches its guard")
        return
    if rule.known_benign:
        # Tracker 387: counted, no signal, and the walk ends.
        before = P.KNOWN_BENIGN_HITS[rule_id]
        assert fire(rule_id) is None, f"{rule_id} is known_benign and must emit nothing"
        assert P.KNOWN_BENIGN_HITS[rule_id] == before + 1
        return
    sig = fire(rule_id)
    assert sig is not None, f"fixture for {rule_id!r} classified as nothing"
    assert sig.attrs["rule_id"] == rule_id, (
        f"branch stamped {sig.attrs['rule_id']!r} but the fixture targets "
        f"{rule_id!r} — the fixture fires the wrong branch, or the branch reads "
        "the wrong Rule")
    if rule.emit is not None and rule.emit.clear_when and sig.kind == f"{rule.kind}_clear":
        # Tracker 380: the fixture is an up line — a recovery clear, at info.
        assert sig.attrs.get("state") == "up" and sig.severity.value == "info", sig
    else:
        assert sig.kind == rule.kind, "the table's kind and the branch's kind disagree"
    assert sig.attrs["parser_rev"] == P.PARSER_REV
    assert sig.attrs["rules_hash"] == P.RULES_HASH_TAG
    assert sig.attrs["fidelity"] == rule.fidelity


@pytest.mark.parametrize("kind", sorted({r.kind for r in RULES}))
def test_every_emitted_kind_carries_a_rule_id(kind):
    """The product claim, stated per KIND rather than per rule: no signal this
    parser emits is ever anonymous."""
    fired = [fire(rid) for rid, r in
             ((rid, P.RULES_BY_ID[rid]) for rid in sorted(RULE_FIXTURES))
             if r.kind == kind and not r.shadow and not r.known_benign]
    assert fired, (
        f"no fixture emits {kind!r} — every rule that CAN emit it is a shadow "
        "row, so the kind is unreachable in production")
    for sig in fired:
        assert sig is not None
        assert sig.attrs.get("rule_id") in P.RULES_BY_ID
        assert PROVENANCE_KEYS <= set(sig.attrs)


def test_provenance_survives_the_clickhouse_row_serialization():
    """attrs is a JSON String column (`corr_signals.attrs`), so provenance
    lands with NO DDL change. Prove it round-trips through `to_ch_row`."""
    sig = fire("syslog.bgp.adjacency_change")
    row = sig.to_ch_row()
    attrs = json.loads(row["attrs"])
    assert attrs["rule_id"] == "syslog.bgp.adjacency_change"
    assert attrs["parser_rev"] == P.PARSER_REV
    assert attrs["rules_hash"] == P.RULES_HASH_TAG
    assert attrs["fidelity"] == "code"
    # The identity that reaches ClickHouse is `signal_id`, derived from
    # `native_id` — and neither carries a provenance key.
    assert "rule_id" not in sig.native_id
    assert row["signal_id"] == sig.signal_id_str


# ══ 3. IDENTITY IS UNTOUCHED (tracker 198) ═══════════════════════════════════

def test_the_tracker_198_pinned_identities_still_hold():
    """The exact byte strings pinned by test_alarm_identity_198.py. Provenance
    must never reach native_id — and therefore never reach signal_id."""
    ev = {"hostname": "core1", "appname": "%ENVMON-2-FAN_FAILED",
          "message": "Fan 2 in chassis 1 has failed", "severity": "critical",
          "timestamp": "2026-06-12T10:00:01Z", "tenant_id": ""}
    s = P.syslog_control_signal(ev, "", datetime(2026, 6, 12, 10, 0, tzinfo=timezone.utc))
    assert s is not None
    assert s.native_id == "core1|alarm|ENVMON|FAN_FAILED|-|1781258401000|ee1fc7b0"
    assert str(s.signal_id) == "f97967e3-3ddd-5153-bbb8-d62871448093"
    assert s.attrs["rule_id"] == "syslog.generic.device_alarm"

    link = P.syslog_control_signal(
        {"hostname": "leaf1", "appname": "%LINK-3-UPDOWN",
         "message": "Interface Ethernet3, changed state to down",
         "severity": "err", "timestamp": "2026-06-12T10:00:01Z"},
        "", datetime(2026, 6, 12, 10, 0, tzinfo=timezone.utc))
    assert link is not None
    assert link.native_id == "leaf1|link|Ethernet3|down|1781258401000"

    port = P.port_event_signal(
        {"hostname": "leaf1", "appname": "%OPTICS-3-LOS",
         "message": "no light detected on Ethernet4", "interface": "Ethernet4",
         "severity": "err", "timestamp": "2026-06-12T10:00:01Z"},
        "", datetime(2026, 6, 12, 10, 0, tzinfo=timezone.utc))
    assert port is not None
    assert port.native_id == "leaf1|portevt|link_down_no_light|Ethernet4|1781258401000"


@pytest.mark.parametrize("rule_id", sorted(RULE_FIXTURES))
def test_bumping_parser_rev_never_re_identifies_a_signal(monkeypatch, rule_id):
    """The whole point of keeping provenance out of the identity key: a rule
    revision must not orphan the signals already stored."""
    if P.RULES_BY_ID[rule_id].shadow or P.RULES_BY_ID[rule_id].known_benign:
        pytest.skip("this row emits no signal, so none can be re-identified")
    before = fire(rule_id)
    assert before is not None
    monkeypatch.setattr(P, "PARSER_REV", "9999-12-31-mutant")
    monkeypatch.setattr(P, "RULES_HASH_TAG", "0" * 16)
    after = fire(rule_id)
    assert after is not None
    assert after.native_id == before.native_id
    assert after.signal_id == before.signal_id
    assert after.attrs["parser_rev"] == "9999-12-31-mutant", "the mutant did not take"


# ══ 4. rules_hash — the machine's "the rules changed" ════════════════════════

#: PINNED. A3 re-serialized the rule table (the rows now carry the grammar, so
#: `digest_fields` includes guard/extract/emit), which MOVED this value from
#: 44f1e46426eb39e2… — the last W1b hash — to 1b69ab8f5c4cd610….
#:
#: A9 (the trap-coverage audit) then ADDED four rows — the OSPF/IS-IS adjacency,
#: STP topology-change and FHRP state-change trap twins of symptoms the syslog
#: lane already typed — which moves it again, to the value below. No EXISTING
#: rule's grammar changed: every pre-A9 corpus entry still replays
#: byte-identically (the corpus below is the proof), and the four new rows are
#: only reachable by traps that previously fell to the generic alarm.
#: Re-pinning it is a deliberate act, and `parser_rev` moves with it.
RULES_HASH_A9 = "5ebe16c3b9b6f06fe5db50954b4d2fd7071d7f89d0660b36e7e9b1e1d659021f"
#:
#: A9b (the config-change follow-up) adds TWO more rows — `syslog.config.change`
#: and `trap.config.change`, one symptom (`device_config_change`) on two
#: observers — so the table moved again and so does this pin. Again no EXISTING
#: rule's grammar changed: the whole pre-A9b corpus replays byte-for-byte except
#: the single `entConfigChange` trap fixture A9 recorded as a generic alarm,
#: which is now typed (that entry declares the baseline skip and carries its new
#: recorded output). The syslog half ships `shadow: true` — it is counted and
#: emits nothing — so the SYSLOG lane's emission is byte-identical to A9's.
RULES_HASH_A9B = "a0be9de50a0657bc8a8a029305b23909cf5a09d72179f294b96cec889426eade"
#:
#: 218 (the linkDown/linkUp status enrichment A9 deferred) is the FIRST re-pin
#: that changes an EXISTING rule's grammar rather than adding rows: both link
#: rules now extract `ifAdminStatus`/`ifOperStatus` and emit them as
#: `omit_empty` attrs. It is still additive on the wire — no corpus event
#: carries either varbind, so every recorded output below replays byte-for-byte,
#: and `state`/`entity`/`severity`/`native_id` (therefore `signal_id`) are
#: untouched by construction. `test_link_status_enrichment_218.py` is the proof
#: of both halves.
RULES_HASH_218 = "34cce98ee1a4ee8fb1d6d990930400506f993e61be19b4e30a23c886419a2039"
#:
#: E5b (config-change precision) narrows `trap.config.change`: ENTITY-MIB
#: `entConfigChange` and Nokia `tmnxHwConfigChange` are INVENTORY changes, not
#: configuration changes, so they fall back to the generic `device_alarm`, and
#: Nokia's three TIMETRA-SYSTEM-MIB config traps are named by their index OIDs.
#: The one corpus entry this moves (`entConfigChange`) replays byte-for-byte to
#: the output A9 recorded before A9b typed it, so its baseline skip is gone.
RULES_HASH_E5B = "9c24e4aaec5f5cab0cfb16250a5de8877edd5a31ba2d2d0cf64007f8cdf48e26"
#:
#: BGP peer index (2026-11-03): the two BGP trap rules take the session's peer
#: from the bgpPeerTable INDEX when the agent sends no bgpPeerRemoteAddr (the
#: original RFC 4273 notifications carry only bgpPeerLastError.<peer> /
#: bgpPeerState.<peer>; IOS-XE, recorded on the lab). Additive for every corpus
#: entry: none carries an index-only BGP varbind, so all replay byte-for-byte.
RULES_HASH_BGP_PEER_INDEX = "f3626ce02562f8d68191b2c7eeef9e2c90b54475c9b9d0bebe708fed843288a5"
#:
#: CISCO-BGP4-MIB decoded (2026-11-03): the event_type BGP rule excludes the
#: cbgp subtree until one-signal-per-transition identity exists (IOS-XE sends
#: up to six traps per transition). One synthetic, pre-decoded corpus entry
#: moves (it declares the baseline skip); production never decoded the name.
RULES_HASH_CBGP_DECODED = "e10dccf5309615886d4b9bcc826ccbfb01df2f1ca13551524c8b7d1f5bb536a2"
#:
#: CISCO-BGP4-MIB transitions (2026-11-07, tracker 376): `trap.bgp.cisco_bgp4`
#: types cbgp*/cbgpPeer2* session transitions in the RFC vocabulary, and the
#: rule DSL gains `inetaddr`. Additive: every earlier corpus entry replays
#: byte-for-byte; seven new entries record the new rule's outputs.
RULES_HASH_CBGP_TRANSITIONS = "3a1a5257f4ef396de0d5ca68e001deb101d711283755eeeb062a172d52481f0e"
#:
#: Nokia TIMETRA-BGP-MIB (2026-11-07, tracker 377): `trap.bgp.nokia_ng` types the
#: IPv6-only tBgpNg* session transitions, and the event_type BGP rule excludes
#: the Nokia notification subtree. Additive: every earlier corpus entry replays
#: byte-for-byte; new entries record the new rule's outputs.
RULES_HASH_NOKIA_NG = "236233760faf5ab4161af599678918420c59f464e2d7a8c9add76b9f72038d2d"
#:
#: Link cause (2026-11-08, tracker 378): both link rules read Cisco locIfReason
#: and emit `link_cause` (admin|fault|unknown) + `link_reason`, both
#: `omit_empty` — the 218 shape. Additive: no earlier corpus entry carries
#: locIfReason, so every one replays byte-for-byte; five new entries record the
#: new outputs (baseline-absent: the frozen code lacks the two keys).
RULES_HASH_LINK_CAUSE = "57ca1621aa6729b30fdedf20303f26a95622311548c2a01de409196d86ed4735"
#:
#: Trap packs (2026-11-09, tracker 387): 17 trap rows, and the BGP event_type rule
#: excludes VIPTELA-TRAPS. Additive: every earlier corpus entry replays
#: byte-for-byte; 17 new entries record the new rules' outputs (baseline-absent).
RULES_HASH_TRAP_PACKS = "9d9f28ca5b30e1288358d5421f37faff70fa6e980ec29b58160e0f3baa477522"
#:
#: Vendor packs (2026-11-09, tracker 387): the hash now also covers the pack grammars
#: and envelopes, because they change what the parser emits (severity, alarm floor).
#: No rule row moved; every earlier corpus entry replays byte-for-byte.
RULES_HASH_VENDOR_PACKS = "6ee65c7a91d889e221319fc03cef07efd9dabafa33ba9becf899b0918bda96d8"
#:
#: Cisco SD-WAN typed rows (2026-11-09, tracker 387 PR 9): the pack's CPU, DNS, control
#: connection and BFD rows, the FTMD known_benign row and the below-floor rows, all behind
#: the older rules, plus the known_benign digest field. No older rule's grammar moved.
RULES_HASH_SDWAN_RULES = "60245d18d78bafc2e5232ab7b3292607c8f19a709f6e451b81b559dc0302e883"
#:
#: Management audit grammars (2026-11-09, tracker 387 PR 11): pack rows classify ConfD and
#: SSH audit lines, non-alarm. No rule row and no severity moved; the hash covers the packs.
RULES_HASH_MGMT_AUDIT = "567960e225d82b2f34e4a7673cf55b7d1a8dd49e7f71f508da4266f9fe58353e"
#:
#: vBond DNS as device_alarm (2026-11-09, tracker 387): syslog.sdwan.dns.failed moves off
#: dns_failure_rate, which the ISP-owned dns-impairment template needs alone, and the
#: success row is removed. No other row moved.
RULES_HASH_VBOND_DNS_ALARM = "e3caac0e27f0ae5cc6159606a9365435c285cfcb71111b904073de1f3ec11d99"
#:
#: Train 2026-11-09-c (tracker 387): the trap packs and the syslog vendor packs together.
#: Each stream's rows are pinned above on its own; this is the merged table.
RULES_HASH_TRAIN_C = "72841087e8f1bce0d1296f4f5a2eb3d5b22a755eb3310adac6f3cc9bc1f43dd1"
#:
#: Syslog framing (2026-11-09, tracker 387 PR 10, owner D3): the generic net's err rung moves
#: below the open floor, the IOS protocol line is `warn`, and the SSH banner probe gains a
#: known_benign row and an audit grammar. The envelope row is deleted.
RULES_HASH_SYSLOG_FRAMING = "d19827e7fab000f30aa0927227758436a2c9d4ce0c0d77685bc83da35062cdb4"
#:
#: Vendor packs, wave 1 (2026-11-09, tracker 387 §6a, 388): the Nokia SR OS, Cisco IOS XR
#: (+ IOS/NX-OS link cause) and Junos packs, behind every older rule; the IS-IS row reads
#: an ISIS ADJCHANGE/ADJCHG mnemonic and the link row keeps an XR protocol line at warn.
RULES_HASH_VENDOR_PACKS_WAVE1 = "dbdb40fd72cf71f6360acf8788350afdcc3942d8830117a996297d4e71df2aef"
#:
#: SD-WAN SNMP-agent poll records (2026-11-10, tracker 387, D2): the vEdge confd agent's
#: errors while answering our interfaceTable walk become audit-shaped records and one
#: known_benign row; the vEdge daemon `<function>[<line>]:` lines gain a grammar; the
#: SYSMGR process-table dump and the confd NETCONF action are classified (no rule row).
RULES_HASH_SDWAN_SNMP_POLL = "8cb2e8c96dbc50e28d9a36f1a08638d721797bd096a6c5a0d21307043272bf0a"
#:
#: Syslog event model (2026-11-10, tracker 387): two grammars join the SD-WAN pack (the
#: cpu-usage notification with its CPU numbers, the vBond DNS lines with their own event
#: types), the generic vEdge daemon grammar leaves, and audit grammars capture the session
#: id and port. Titles, metrics and guidance are presentation and stay out of the hash.
RULES_HASH_SYSLOG_EVENTS = "cefbeeaad8aad30602f755d299f952abbe9f8162f348edad7eca482ec788ad36"
#:
#: SONiC (2026-11-10, tracker 387 wave 2): the orchagent interface line, one link row.
RULES_HASH_SONIC = "4ec6197fc47602455a8b3fd9e224ff71bf36394e08d529e37f0ba724f282399d"
#:
#: Trap BGP classes (2026-11-10, tracker 387 trap semantics): cisco_bgp4 backward is
#: 6>[1-5] or a backward notification with no/established prior state and no
#: never_established/progressing class; sdwan.bgp_peer gated on the class; the event_type
#: BGP row reads bgp.peer_address instead of the varbind-name scan.
RULES_HASH_TRAP_BGP_CLASSES = "69f51d4ca5c71595989d4be57b13e2c2dcaa6f5997de6e5da2ebb466ff945342"
#:
#: Process snapshot (2026-11-10, tracker 387 owner feedback): the SD-WAN `ps` row reads
#: every column and the process basename; its summary reads the pack's `process` label
#: table, so the labels ride in the hash. dump_id and the typed metrics are presentation.
RULES_HASH_PROCESS_SNAPSHOT = "d2fedca84b9be1446e959be28105f0830579431c824b2be566d521804f8a6e7f"
#:
#: SD-WAN DNS success path and ConfD SNMP auth refusal (2026-11-10, tracker 387): three
#: grammars, no rule row. The vBond `DNS cache expired` and `FQDN ... resolved to` lines
#: share the lookup's correlation key; the ConfD refusal reads no community.
RULES_HASH_SDWAN_DNS_SNMP_REFUSAL = "6c6ab197a2a5a8b386be041720b6f3128f843aafec01e6033a314f028f33ff41"
#:
#: The final syslog wave (2026-11-11, tracker 387): SD-WAN DNS refresh, RESOLVD gateway,
#: CFGMGR, fp-um and IOS XE banner grammars, neutral syslogd/ntpd/kernel/OSPF grammars and
#: the ntp_event label table (read by a summary, so in the hash); five rule rows (the
#: gateway lost at warn from either of its two lines, three known_benign).
RULES_HASH_SYSLOG_FINAL_WAVE = "63f78614003890a5296798154fe3e6d75a02fe9823af01161cb186b5597bfae4"
#:
#: SD-WAN controller token (2026-11-11): the two `syslog.sdwan.control_connection` rows
#: also emit the lost controller (`peer-system-ip`) as a grounding token, as the trap
#: rows do, so several edges' losses of one controller meet on it. No grammar moved.
RULES_HASH_SDWAN_CONTROLLER_PEER = "eb753644980b5c19d411211381c9c8f2c6273e83f9de30d1ff4688fea52dd2a3"
#:
#: ConfD SNMP session (2026-11-11), merged onto the final wave: the `created new session
#: via snmp` grammar matches the user slot without capturing it (ConfD names a v1/v2c
#: session by its community). One grammar, no rule row.
RULES_HASH_FINAL_WAVE_CONFD_SNMP_SESSION = "55b109a4e67d0843bb3206402d6348513356ee53a0fa958f7c1d57ce8b9dcd5b"
#:
#: Merged (2026-11-11): the SD-WAN controller peer token and the ConfD SNMP session
#: grammar, both on the final wave. Nothing else moved.
RULES_HASH_CONTROLLER_PEER_CONFD_MERGE = "ecd6ccfb94a2ea72bfa9887e6321bf4d6d9941df8206e71018d92b347ace9bb0"
#:
#: Tracker 388 syslog link cause (2026-11-12): the nokia_srlinux pack (chassis port and
#: subinterface events, cause from oper-down-reason) and the SONiC portmgrd admin-status
#: grammar and row; orchagent also reads `swss#orchagent`. Two rule rows, both warn.
RULES_HASH_LINK_CAUSE_SRLINUX_SONIC = "246b7761c983b90677e247d8d5d83177a582708929f75e4e1dbdd277e26702af"
#:
#: Tracker 387 vendor wave 2 (2026-11-13): packs hpe_comware (four grammars, one row for
#: V7 PHY_UPDOWN at warn) and dell_dnos6 (two grammars, no row); the vendor-neutral link
#: row also names the port of `<if> link status is DOWN.`; the ConfD NETCONF session
#: grammar reads a quoted user without its quotes.
RULES_HASH_VENDOR_PACKS_WAVE2 = "5061534a0a9c9fbb8804eff7b0d7768321cf1c951ce056b459e4c4351eba6cba"
#:
#: Tracker 382 BGP IPv6 peer (2026-11-21): the generic BGP adjacency and churn rows, and
#: the three nokia_sros BGP rows, read an IPv6 peer as a second extract alternative after
#: the IPv4 one. No rule matches a different line; only the peer attribute is added.
RULES_HASH_BGP_IPV6_PEER = "c908929ca5617b8fdf79fca5224787e5660237bed93aa262940f53c602988e61"
#:
#: Tracker 380 PR 2 (2026-11-22): `up` is a positional claim. The OSPF, routing, link
#: and VTEP syslog rows read the state a transition goes TO; eight else-up rows match
#: up explicitly and default to unknown.
RULES_HASH_POSITIONAL_STATE = "5923e8c68405e06755ce6d6df6b8397198221384f1fb049034d2e47fa4d1dc0c"
#:
#: Tracker 380 PR 3 (2026-11-22): 32 device-lane link/adjacency rows gain
#: `emit.clear_when` — an up is reported as `<kind>_clear` at info.
RULES_HASH_RECOVERY_CLEARS = "90f3505fe7152e2667b73abebb6f67b4ae596be64ec1b6f31e9bbe1f0be890a4"
#:
#: Tracker 444 (2026-11-23): trap.ospf.adjacency_change reads twoWay(4) as unknown (the
#: syslog row's `to 2WAY` reading) and the bare exchangeStart label as a down.
RULES_HASH_OSPF_TRAP_TWOWAY = "d661c88b8c08fd6e92a0c5090e996170c4dc2e0e5d59a5fdf84bb2e74058c7a0"
#:
#: Tracker 374 (2026-11-29): syslog.link.state_change takes a port name with spaces whole
#: (recorded cEDGE-40 "SDWAN System Intf IDB"); single-word names read as before.
RULES_HASH_LINK_PORT_NAME_SPACES = "9486a908c40d80615682f8b761d2adf6269dd2369cc208c7d9b31149f7b35ff3"
#:
#: 2026-11-30 (owner report, Logs page headlines): no rule row moved; the vendor packs'
#: presentation did (titles carry every summary fact, the process-snapshot rows and
#: labels, three SD-WAN grammars), and the pack digest is part of the hash.
RULES_HASH_HEADLINES = "12a56dd7e78f035fe97c7a31cd8a7f4eb3cac102081a818041b5cc5eff2a29ba"
#:
#: Tracker 220 (owner, 2026-12-02): syslog.config.change leaves shadow and emits; its
#: guard requires the mnemonic to END at CONFIG_I and its Junos UI_COMMIT arms go (the
#: pack's completion row keeps answering Junos). The workload profile is versioned to V2.
RULES_HASH_CONFIG_CHANGE_SYSLOG = "78885ec9c00283eaac9fd38bf487423ce7866dbbabb8ef66ef1fc55ca746eed2"
#:
#: Audit D4 (2026-12-05): the twelve syslog port-lane rows' port extract ends on a word
#: character (`Te1/0/1:` → `Te1/0/1`; Gi0/0/0.100 and xe-0/0/0:1 kept). Extract only.
RULES_HASH_PORT_DELIMITER = "df3407eced9447da58e79a1073e027c6f24cac4c451478d5c5e0b8305057008f"
#:
#: Significance PR 1 (owner, 2026-12-05): `trap.config.read` (known_benign: a
#: ciscoConfigManEvent copied to the terminal, a local file or the network is a READ),
#: `trap.bfd.session.admin_down` and the NX-OS pack's `syslog.nxos.bfd.admin_down`
#: (RFC 5880 AdminDown → bfd_admin_down at info), each ahead of the row it narrows. Merged onto D4.
RULES_HASH_SIGNIFICANCE_PR1 = "e0e4481f9bf272930c37827064eeafd1aac7f79feb754ef773c608a59f95727c"
#:
#: Trackers 525 / 532 d (2026-12-06): `trap.fhrp.hsrp` (cHsrpStateChange by literal
#: OID), the VRRP VRID read from the row index on `trap.fhrp.state_change`, NX-OS's
#: two HSRP wordings on `syslog.fhrp.state_change`, and the Viptela BFD deliberate-down
#: rows (`trap.sdwan.bfd.admin_down`, the pack's `syslog.sdwan.bfd.admin_down`).
RULES_HASH_FHRP_525 = "18c23ca33acab25120caa0b34e04471b01489d206abfe85ad1f50875d91958b3"
#:
#: Decision 12 (owner 2026-12-19): the generic device-alarm net, its three vendor-pack
#: twins and the twelve port-lane rows stop copying the line into `attrs.text` /
#: `attrs.message`. Attrs only: no line changes rule, kind, severity or entity.
RULES_HASH_NO_FREE_TEXT_549 = "d9e611a524806ac150ed27060d8f456a2afb7020608736ec86f7f6e5e2c87db1"
#:
#: SD-WAN syslog ends (2026-12-30): an edge's BFD line keeps both ends of the tunnel as
#: `tunnel_id`, its control-connection line both colours. Attrs only: no line changes
#: rule, kind, severity, entity, tokens or native_id.
RULES_HASH_SDWAN_SYSLOG_ENDS = "d4e7ada249535ef26215a769033b162d92e129a15257fe4a7abba013a026219d"
#:
#: SD-WAN BFD and OMP sentences (2026-12-30): six rows, each reading a line that was the
#: below-floor alarm or nothing. No other line reclassifies.
RULES_HASH_SDWAN_TEXT = "855b9819c18bdcd28d07a46136a6e3a5301e187951e8d89a5ba3a026515303db"
#:
#: The BFD trap of a cEdge (2026-12-31): read by the three rows a vEdge's trap already
#: had. It was named and claimed nothing. No other line reclassifies.
RULES_HASH_CEDGE_BFD = "dbb3dcd63db03d5e78da30b0938acb15b4579cac4e3fb4f949c358649c3213fa"
#:
#: FortiGate SD-WAN (2026-12-31): the pack's 12 rows and the two tunnel traps. FortiOS lines
#: were the below-floor alarm or nothing. No other line reclassifies.
RULES_HASH_FORTINET_SDWAN = "4ea8e2386ccfa9946b06dfa4f511a71219f589444271c8cd2ed17ca35ba721bf"
RULES_HASH_A3 = RULES_HASH_FORTINET_SDWAN


def _guard_patterns(node) -> list[str]:
    """Every regex SOURCE string reachable in a guard tree (test-local walker:
    the point is to re-derive, not to reuse the bake's own helper)."""
    out: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "re" and isinstance(v, list) and len(v) >= 2:
                out.append(str(v[1]))
            else:
                out.extend(_guard_patterns(v))
    elif isinstance(node, list):
        for v in node:
            out.extend(_guard_patterns(v))
    return out


def test_rules_hash_is_stable_and_matches_the_exported_tag():
    assert P.RULES_HASH == RULES_HASH_A3, (
        "rules_hash moved — a rule changed. If that was intended, re-pin "
        "RULES_HASH_A3 and bump parser_rev in telemetry-catalog/events.yaml.")
    assert P.rules_hash(RULES, P.PACK_DIGEST) == P.RULES_HASH
    assert P.RULES_HASH_TAG == P.RULES_HASH[:16]
    assert len(P.RULES_HASH) == 64      # sha256 hex


@pytest.mark.parametrize("field,value", [
    ("kind", "something_else"),
    ("entity_type", "device_or_interface"),
    ("state", "down"),
    ("state_re", r"\bmutant\b"),
    ("markers", ("MUTANT",)),
    ("pattern_src", r"\bmutant\b"),
    ("fidelity_key", "mutant_family"),
    ("vendors", ("mutant",)),
])
def test_mutating_any_rule_field_moves_the_hash(field, value):
    """MUTANT. A silent edit to a rule must be detectable from the stored data
    alone, even when the author forgot to bump PARSER_REV."""
    mutant = (replace(RULES[0], **{field: value}),) + RULES[1:]
    assert P.rules_hash(mutant) != P.RULES_HASH, (
        f"changing {field!r} left rules_hash unchanged — the field is not in "
        "Rule.digest_fields() and a silent edit to it is invisible")


def test_reordering_the_table_moves_the_hash():
    """Order is behaviour: these branches run in sequence and the port rules are
    first-match-wins, so a swap must not hash the same."""
    swapped = (RULES[1], RULES[0]) + RULES[2:]
    assert P.rules_hash(swapped) != P.RULES_HASH


def test_a_catalog_promotion_is_not_a_parser_edit():
    """`fidelity` is the catalog's claim about a grammar, not the grammar.
    Promoting a family must not read as an edit to the rules."""
    assert "fidelity" not in RULES[0].digest_fields()
    promoted = dict(P.CATALOG_EVENT_FIDELITY, bgp_route_churn="live_validated")
    original = P.CATALOG_EVENT_FIDELITY.copy()
    try:
        P.CATALOG_EVENT_FIDELITY.clear()
        P.CATALOG_EVENT_FIDELITY.update(promoted)
        assert P.rules_hash(RULES, P.PACK_DIGEST) == P.RULES_HASH
    finally:
        P.CATALOG_EVENT_FIDELITY.clear()
        P.CATALOG_EVENT_FIDELITY.update(original)


# ══ 5. fidelity comes from the telemetry catalog ════════════════════════════

def test_the_baked_fidelity_map_matches_the_telemetry_catalog():
    """`CATALOG_EVENT_FIDELITY` is a BUILD-TIME snapshot of events.yaml (the
    catalog is not shipped inside the correlation image). This is the drift
    guard that keeps the snapshot honest."""
    yaml = pytest.importorskip("yaml")
    path = os.path.join(CATALOG_DIR, "events.yaml")
    if not os.path.exists(path):        # pragma: no cover - repo layout only
        pytest.skip("telemetry-catalog not present in this tree")
    with open(path, encoding="utf-8") as fh:
        fams = yaml.safe_load(fh)["families"]
    declared = {name: fam["fidelity_status"] for name, fam in fams.items()
                if fam.get("fidelity_status") is not None}
    assert P.CATALOG_EVENT_FIDELITY == declared, (
        "producers.CATALOG_EVENT_FIDELITY has drifted from "
        "telemetry-catalog/events.yaml — update the snapshot and bump PARSER_REV")


def test_every_rule_fidelity_key_names_a_real_catalog_family():
    yaml = pytest.importorskip("yaml")
    path = os.path.join(CATALOG_DIR, "events.yaml")
    if not os.path.exists(path):        # pragma: no cover - repo layout only
        pytest.skip("telemetry-catalog not present in this tree")
    with open(path, encoding="utf-8") as fh:
        fams = set(yaml.safe_load(fh)["families"])
    for r in RULES:
        if r.fidelity_key is not None:
            assert r.fidelity_key in fams, (
                f"rule {r.rule_id!r} points at catalog family "
                f"{r.fidelity_key!r}, which events.yaml does not define")


@pytest.mark.parametrize("rule_id,expected", [
    # the three families the catalog declares (all doc_claimed today)
    ("syslog.bgp.route_churn", "doc_claimed"),
    ("syslog.mac.flap", "doc_claimed"),
    ("syslog.stp.topology_notification", "doc_claimed"),
    # a family the catalog knows but makes NO fidelity claim about
    ("syslog.bgp.adjacency_change", "code"),
    ("syslog.stp.topology_change", "code"),
    # a branch with no catalog family at all
    ("syslog.fhrp.state_change", "code"),
    # the generic safety nets are never "validated"
    ("syslog.generic.device_alarm", "code"),
    ("trap.generic.device_alarm", "code"),
])
def test_fidelity_is_stamped_from_the_catalog_row(rule_id, expected):
    sig = fire(rule_id)
    assert sig is not None
    assert sig.attrs["fidelity"] == expected


def test_an_undeclared_family_never_reads_as_validated():
    """The honest default. "code" means the grammar lives only in producers.py
    and the catalog vouches for nothing."""
    assert P._fidelity_of(None) == "code"
    assert P._fidelity_of("a_family_nobody_catalogued") == "code"
    assert set(P.CATALOG_EVENT_FIDELITY.values()) <= {
        "doc_claimed", "lab_validated", "live_validated"}


# ══ 6. the screen is DERIVED from the table ═════════════════════════════════

def test_the_guard_markers_are_derived_from_the_rule_table():
    """…from the EMITTING syslog rules. A9b: a `shadow` row emits nothing, so
    widening the ingest screen for it would admit more raw lines into both
    producers and buy no evidence at all — it is observed only on lines the
    screen already admits for some other rule. Re-derived here independently of
    `producers._SCREEN_RULES`, so the exclusion cannot be assumed."""
    expected = []
    for r in RULES:
        if r.lane != "syslog" or r.shadow:
            continue
        for m in r.markers:
            if m not in expected:
                expected.append(m)
    assert list(P._CP_GUARD_MARKERS) == expected
    leaked = {m for r in RULES if r.shadow for m in r.markers} - set(expected)
    assert leaked or not any(r.shadow for r in RULES), (
        "a shadow row's markers are all also declared by an emitting rule — "
        "this test would pass vacuously; pick a different assertion")


def test_the_guard_patterns_are_derived_from_the_rule_table():
    expected = []
    for r in RULES:
        if r.lane == "syslog" and r.pattern_src and r.pattern_src not in expected:
            expected.append(r.pattern_src)
    assert list(P._CP_GUARD_PATTERNS) == expected


def test_every_registered_guard_pattern_is_in_its_own_guard_tree():
    """The table→guard direction of the screen contract.

    `test_ingest_prefilter_p3` walks the guard trees and fails on a regex
    missing from `_CP_GUARD_PATTERNS`; this is the other way round — an entry in
    the table that no longer appears in the rule's OWN guard would silently
    widen the screen (harmless) while advertising coverage for a gate that is
    gone (not harmless: it hides that a rule was deleted).

    Before A3 this read the branch function's source text. The branches are data
    now, so it reads the data — a strictly stronger check: a pattern that merely
    APPEARED in the file used to satisfy it, where a pattern must now be a live
    `re` node of that exact rule's guard."""
    for r in RULES:
        if r.pattern_src:
            assert r.pattern_src in _guard_patterns(r.guard_src), (
                f"rule {r.rule_id!r} registers guard pattern {r.pattern_src!r}, "
                "which is not a `re` node of its own guard tree")


def test_the_port_event_rule_list_is_derived_from_the_rule_table():
    port_rules = [r for r in RULES if r.lane == "port"]
    assert len(P._PORT_EVENT_RULES) == len(port_rules)
    for (pat, kind, iface, sev), rule in zip(P._PORT_EVENT_RULES, port_rules):
        assert kind == rule.kind
        assert pat is rule.pattern, "the screen and the branch must share ONE pattern"
        assert iface == (rule.entity_type == "interface")
        assert sev == rule.severity


def test_a_new_marker_reaches_the_screen_through_the_table_alone():
    """The derivation is the point: registering a branch's screen coverage is
    now the same act as registering the branch."""
    extra = P.Rule(rule_id="syslog.test.mutant", lane="syslog", source="syslog",
                   kind="device_alarm", entity_type="device",
                   markers=("ZZZ_MUTANT_MARKER",))
    markers = []
    for r in (*RULES, extra):
        if r.lane == "syslog":
            markers.extend(r.markers)
    assert "ZZZ_MUTANT_MARKER" in markers
    assert "ZZZ_MUTANT_MARKER" not in P._CP_GUARD_MARKERS


def test_the_screen_still_admits_every_rule_fixture():
    """SOUNDNESS after the refactor: the screen must not reject a line one of
    these rules classifies. Held at INFO severity so the generic device-alarm
    net cannot mask a hole in the derived markers."""
    for rule_id, (lane, ev) in sorted(RULE_FIXTURES.items()):
        rule = P.RULES_BY_ID[rule_id]
        if lane == "trap" or rule.generic:
            continue
        probe = dict(ev, severity="info")
        if rule.shadow:
            # A9b: a shadow row emits nothing, so the screen is NOT widened for
            # it and rejecting its line loses no signal. Asserted in the
            # REJECTING direction so the exclusion is a stated contract rather
            # than a hole in this test's coverage.
            assert not P.syslog_promotable(probe), (
                f"{rule_id!r} is a shadow row — the screen must not be widened "
                "for a rule that cannot emit")
            continue
        assert P.syslog_promotable(probe), (
            f"the derived screen rejects {rule_id!r}: {ev['message']!r}")


# ══ 7. coverage metrics ═════════════════════════════════════════════════════

def test_rule_hits_are_counted_per_rule_and_pre_seeded():
    assert set(P.RULE_HITS) == {r.rule_id for r in RULES}
    assert set(P.RULE_HITS.values()) == {0}, "counters must start at zero"
    fire("syslog.bgp.adjacency_change")
    fire("syslog.bgp.adjacency_change")
    fire("syslog.link.state_change")
    assert P.RULE_HITS["syslog.bgp.adjacency_change"] == 2
    assert P.RULE_HITS["syslog.link.state_change"] == 1
    assert P.RULE_HITS["syslog.mac.flap"] == 0


def test_generic_fallbacks_are_counted_by_lane():
    fire("syslog.generic.device_alarm")
    fire("syslog.generic.device_alarm")
    fire("trap.generic.device_alarm")
    assert P.GENERIC_FALLBACKS == {"syslog": 2, "trap": 1}


def test_an_empty_window_makes_no_promotion_claim():
    """1.0, never 0.0 — an empty window must not page as 'the parser stopped
    classifying'."""
    assert P.semantic_promotion_rate() == 1.0


def test_the_promotion_rate_is_typed_over_admitted():
    for _ in range(7):
        fire("syslog.link.state_change")          # typed
    for _ in range(3):
        fire("syslog.generic.device_alarm")       # generic
    assert P.semantic_promotion_rate() == pytest.approx(0.7)
    stats = P.parser_stats()
    assert stats["promotion_window_used"] == 10
    assert stats["promotion_window"] == P.PROMOTION_WINDOW == 10_000


def test_lines_that_classify_as_nothing_are_not_in_the_denominator():
    """The rate measures PARSER COVERAGE, not the noise mix. A line nothing
    claims is the pre-filter's business."""
    fire("syslog.link.state_change")
    for _ in range(50):
        assert P.syslog_control_signal(
            syslog_ev("%SYS-6-LOGGINGHOST", "Logging to host 10.0.0.2 started",
                      "info"), "t1", T0) is None
    assert P.parser_stats()["promotion_window_used"] == 1
    assert P.semantic_promotion_rate() == 1.0


def test_the_window_rolls_and_forgets(monkeypatch):
    """A ROLLING window: an old generic must age out, not weigh forever. Run at
    a small window so the test stays fast, then prove the arithmetic."""
    monkeypatch.setattr(P, "PROMOTION_WINDOW", 4)
    P.reset_parser_counters()
    fire("syslog.generic.device_alarm")
    for _ in range(3):
        fire("syslog.link.state_change")
    assert P.semantic_promotion_rate() == pytest.approx(0.75)
    for _ in range(4):
        fire("syslog.link.state_change")
    assert P.semantic_promotion_rate() == 1.0
    assert P.parser_stats()["promotion_window_used"] == 4


def test_the_ring_never_grows_past_the_window(monkeypatch):
    monkeypatch.setattr(P, "PROMOTION_WINDOW", 8)
    P.reset_parser_counters()
    for i in range(200):
        fire("syslog.link.state_change" if i % 2 else "syslog.generic.device_alarm")
    assert len(P._PROMO_RING) == 8
    assert P.semantic_promotion_rate() == pytest.approx(0.5)


# ══ 8. exposition ═══════════════════════════════════════════════════════════

def test_the_parser_metrics_are_exported():
    fire("syslog.bgp.adjacency_change")
    fire("syslog.generic.device_alarm")
    fire("trap.generic.device_alarm")
    body = main._metrics_text()
    assert "# TYPE corr_parser_rule_hits_total counter" in body
    assert 'corr_parser_rule_hits_total{rule_id="syslog.bgp.adjacency_change"} 1' in body
    assert 'corr_parser_generic_fallback_total{source="syslog"} 1' in body
    assert 'corr_parser_generic_fallback_total{source="trap"} 1' in body
    assert "# TYPE corr_semantic_promotion_rate gauge" in body
    assert "corr_semantic_promotion_rate 0.333333" in body
    assert f'parser_rev="{P.PARSER_REV}"' in body
    assert f'rules_hash="{P.RULES_HASH_TAG}"' in body
    # the pre-existing pre-filter series must survive untouched
    assert "# TYPE corr_ingest_prefilter_total counter" in body


def test_every_rule_id_gets_a_series_even_at_zero():
    """A rule that stops firing must read as a FLAT series, not a missing one —
    that is what makes a silently dead branch visible."""
    body = main._metrics_text()
    for r in RULES:
        assert f'corr_parser_rule_hits_total{{rule_id="{r.rule_id}"}} ' in body


def test_the_health_payload_carries_the_parser_block():
    fire("syslog.mac.flap")
    parser = main._health_payload()["parser"]
    assert parser["parser_rev"] == P.PARSER_REV
    assert parser["rules_hash"] == P.RULES_HASH_TAG
    assert parser["rules"] == len(RULES)
    assert parser["rule_hits"]["syslog.mac.flap"] == 1
    assert parser["semantic_promotion_rate"] == 1.0


def test_the_rule_label_set_is_the_only_label_the_parser_metrics_carry():
    """LLM-free zero trust on cardinality: no device/tenant string may reach a
    label on these series."""
    fire("syslog.generic.device_alarm")
    for line in main._metrics_text().splitlines():
        if not line.startswith("corr_parser_rule_hits_total{"):
            continue
        label = line.split('rule_id="', 1)[1].split('"', 1)[0]
        assert label in P.RULES_BY_ID


# ══ 9. BYTE-IDENTICAL OUTPUT over the whole fixture corpus ══════════════════
#
# `fixtures/parser_golden_corpus.jsonl` is the OLD path, frozen: every raw
# syslog line in telemetry-catalog/fixtures/syslog_events.jsonl, every syslog-
# shaped string literal harvested from the in-tree `test_*.py` corpora (crossed
# with the RFC5424 severities, and used as both the tag and the message so the
# classification-token gates are exercised), a curated line per vendor grammar,
# and a trap matrix over every classified OID / trap name / event_type /
# varbind shape. Each entry records what the PRE-provenance parser produced.
#
# Regenerating it is a deliberate act, never a way to make this test pass: the
# file IS the old behaviour, and if the new parser disagrees with it the parser
# changed.


def _shot(sig) -> dict | None:
    """The comparison surface: identity + classification + attrs, MINUS the four
    provenance keys, which are the only thing allowed to be new."""
    if sig is None:
        return None
    attrs = sig.attrs if isinstance(sig.attrs, dict) else {}
    return {
        "kind": sig.kind,
        "entity_type": sig.entity_type.value,
        "entity_id": sig.entity_id,
        "state": str(attrs.get("state", "")),
        "tokens": list(sig.entity_tokens),
        "native_id": sig.native_id,
        "signal_id": str(sig.signal_id),
        "severity": sig.severity.value,
        "metric_name": sig.metric_name,
        "modality_class": sig.modality_class.value,
        "attrs": {k: v for k, v in sorted(attrs.items())
                  if k not in PROVENANCE_KEYS},
    }


def _strip(expected: dict | None) -> dict | None:
    if expected is None or "attrs" not in expected:
        return expected
    out = dict(expected)
    # Decision 12 (owner 2026-12-19): attrs.text / attrs.message, recorded before
    # it, are no longer emitted. Every other recorded field must still match, and
    # the replay below refuses a signal that carries either key.
    out["attrs"] = {k: v for k, v in expected["attrs"].items()
                    if k not in PROVENANCE_KEYS and k not in ("text", "message")}
    return out


@pytest.fixture(scope="module")
def golden() -> list[dict]:
    with open(GOLDEN, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def test_the_golden_corpus_is_big_enough_to_prove_something(golden):
    """A canary on the corpus itself: an empty or shrunken file would make the
    equivalence test below vacuously green."""
    assert len(golden) >= 1000, f"corpus shrank to {len(golden)} entries"
    kinds = {out["kind"] for e in golden for out in e["out"].values()
             if out and "kind" in out}
    missing = sorted({r.kind for r in RULES} - kinds)
    assert not missing, f"the corpus no longer exercises: {missing}"


def test_the_whole_fixture_corpus_replays_byte_identically(golden):
    """THE REGRESSION. Old path vs new path over every fixture: same kind, same
    entity, same state, same tokens, same native_id, same signal_id, same
    attrs — provenance excluded."""
    mismatches = []
    for entry in golden:
        ev = entry["ev"]
        lanes = (("trap_control_signal", P.trap_control_signal),) \
            if entry["lane"] == "trap" else \
            (("syslog_control_signal", P.syslog_control_signal),
             ("port_event_signal", P.port_event_signal))
        for name, fn in lanes:
            # A malformed-provenance line is DeadLetter'd by the producer; the
            # corpus records that outcome too, so it has to survive the replay
            # as an outcome rather than as a test error. (Today's corpus holds
            # none — the assertion below is what would notice a NEW one.)
            try:
                got = _shot(fn(dict(ev), "t1", T0))
            except DeadLetter as exc:
                got = {"error": type(exc).__name__}
            want = _strip(entry["out"][name])
            if isinstance(got, dict) and {"text", "message"} & set(got.get("attrs", {})):
                mismatches.append((name, "free text on the signal (decision 12)", want, got))
                continue
            if isinstance(got, dict) and isinstance(want, dict) and "attrs" in got:
                # Engine 3.18.0: an optics alarm also carries the lane, reading and
                # limit its text states. Those numbers and nothing else may be new.
                stated = optical_reading(got["kind"], str(ev.get("message") or ""))
                new = {k: v for k, v in got["attrs"].items() if k not in want.get("attrs", {})}
                if new and new == stated:
                    got = {**got, "attrs": {k: v for k, v in got["attrs"].items() if k not in new}}
            if got != want:
                mismatches.append((name, ev.get("message") or ev.get("trap_oid"),
                                   want, got))
    assert not mismatches, (
        f"{len(mismatches)} fixture(s) classify differently than before this "
        f"change. First: {mismatches[0]}")


def test_every_classified_corpus_entry_now_carries_provenance(golden):
    """The other half of the same replay: everything that WAS classified is now
    also attributed."""
    seen: set[str] = set()
    for entry in golden:
        ev = entry["ev"]
        lanes = (P.trap_control_signal,) if entry["lane"] == "trap" else \
            (P.syslog_control_signal, P.port_event_signal)
        for fn in lanes:
            try:
                sig = fn(dict(ev), "t1", T0)
            except DeadLetter:
                continue          # no signal, so nothing to attribute
            if sig is None:
                continue
            assert PROVENANCE_KEYS <= set(sig.attrs), (
                f"{sig.kind} from {ev!r} carries no provenance")
            seen.add(sig.attrs["rule_id"])
    assert seen <= set(P.RULES_BY_ID)
    assert len(seen) >= 20, f"the corpus only exercised {len(seen)} rules"
