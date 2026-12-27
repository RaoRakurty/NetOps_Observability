# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""The eight stored scenarios whose event a real parser sends at another severity or under
another name (owner review 2026-12-27, section 2E). Each row starts from a device message.

What one parser rule sends says nothing about another vendor or another way of collecting:
the vendors a rule claims are asserted, and a value read by SNMP has no producer here."""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

import engine
from catalog import builtin_catalog
from coverage import COLLECTION_PENDING, NORMALIZATION_PENDING
from parser_rules import RULES
from producers import port_event_signal, syslog_control_signal
from signals import Severity
from test_fixtures import signal_from_fixture
from test_sdwan_controller_fan_in import vmanage_control_down

CATALOG = builtin_catalog(significance=True)
CFG = engine.EngineConfig(significance=True)
W, H = Severity.WARN, Severity.HIGH

LIGHT = ("OPTICS-3-RX_POWER_LOW", "{port} receive power below low alarm threshold")
CORRECTED = ("PORT-4-CORRECTED_FEC", "{port} corrected errors rate high")
MAC = ("SW_MATM-4-MACFLAP_NOTIF", "Host aabb.ccdd.eeff in vlan 10 is flapping between port Gi1/0/5 and port Gi1/0/24")

# stored event -> (message a device writes, the parser rule, vendors the rule claims, severity it sends)
MESSAGES = {
    "mac_flap": (MAC, "syslog.mac.flap", ("cisco", "arista"), H),
    "evpn_mac_move": (("EVPN-3-BLACKLISTED_DUPLICATE_MAC", "MAC address aabb.ccdd.eeff on VLAN 10 has been blacklisted for moving 5 times"),
                      "syslog.evpn.mac_move", ("arista", "cisco"), H),
    "stp_topology_change": (("SPANTREE-5-TOPOTRAP", "Topology Change Trap for vlan 10 on port {port}"),
                            "syslog.stp.topology_change", None, W),
    "dom_rx_power_low": (LIGHT, "syslog.port.dom_rx_power_low", ("generic",), H),
    "dom_temperature_high": (("OPTICS-3-TEMP_HIGH", "{port} transceiver temperature above high alarm threshold"),
                             "syslog.port.dom_temperature_high", ("generic",), H),
    "prefec_ber_rising": (("PORT-3-FEC", "{port} uncorrectable codewords detected"), "syslog.port.prefec_ber_rising", ("generic",), H),
    # Not every optical reading arrives at high: corrected errors are a warning.
    "fec_corrected_rate_high": (CORRECTED, "syslog.port.fec_corrected_rate_high", ("generic",), W),
    # The stored name is one no collector sends. The device's own message is a warning.
    "sdwan_control_down": (("Viptela-br17-edge-VDAEMON_0-5-NTCE-1000001",
                            ("control-connection-state-change new-state:down peer-type:vsmart "
                             "peer-system-ip:10.255.0.3")), "syslog.sdwan.control_connection.down", ("cisco",), W),
}

# scenario: (what the stored one opens, what the collected one opens)
OUTCOMES = {
    "evpn-l2-loop-confirmed": ([], [("fabric.evpn-l2-loop", "confirmed")]),
    "mac-flap-confirmed": ([], [("access.mac-flap", "confirmed")]),
    "mac-flap-with-stp-prefers-stp": ([("access.stp-topology-change", "confirmed")],) * 2,
    "fx_dirty_multifiber_v": ([("spdc.mpo-dirty-multifiber", "suspected")], [("spdc.optical-receive-degraded", "suspected")]),
    "fx_fec_masking_i": ([("spdc.fec-masking-highspeed", "suspected")],) * 2,
    "fx_optical_receive_degraded_v": ([("spdc.optical-receive-degraded", "suspected")],) * 2,
    "fx_osfp_thermal_h": ([("spdc.high-power-module-thermal-throttle", "suspected")],) * 2,
    "sdwan-control-connection-loss-suspected": ([], []),
}


def heard(kind: str, stored):
    """The stored event as its parser reads the device's message, at the stored time."""
    (tag, text), rule, vendors, severity = MESSAGES[kind]
    host, _, port = stored.entity_id.partition(":")
    lane = port_event_signal if rule.startswith("syslog.port.") else syslog_control_signal
    text = text.format(port=port)
    s = lane({"hostname": host, "appname": f"%{tag}", "message": f"%{tag}: {text}", "timestamp": stored.ts.isoformat(),
              "tenant_id": "t1", "interface": port}, "t1", stored.ts)
    assert s is not None and s.attrs["rule_id"] == rule and s.severity is severity, (kind, s)
    claimed = next(r for r in RULES if r.rule_id == rule).vendors
    assert vendors is None or tuple(claimed) == vendors, claimed
    return replace(s, tenant_id=stored.tenant_id)


def collected(events):
    """What the collectors would have sent of a stored scenario: each message through its
    parser, a value read by polling as stored, and nothing for a name nobody sends."""
    pending = set(COLLECTION_PENDING) | set(NORMALIZATION_PENDING)
    return [heard(s.kind, s) if s.kind in MESSAGES else s for s in events if s.kind in MESSAGES or s.kind not in pending]


def opened(events):
    return [(c.ranking.top_hypothesis.removeprefix("sig.ent."), c.ranking.verdict_tier.value)
            for c in engine.run_window(tuple(events), CATALOG, (), CFG)]


@pytest.mark.parametrize("name", OUTCOMES)
def test_a_stored_scenario_and_what_a_device_would_have_sent(name):
    path = Path(__file__).parent / "fixtures" / f"{name}.json"
    events = [signal_from_fixture(s, i) for i, s in enumerate(json.loads(path.read_text())["signals"])]
    assert (opened(events), opened(collected(events))) == OUTCOMES[name]


def test_the_source_decides_whether_a_lost_control_connection_opens_alone():
    """One edge's syslog says warning: one loss is an event. The controller calls the same
    loss high, and that opens a case. Several edges that lose one controller open one from
    the syslog too (test_sdwan_controller_fan_in.py)."""
    edge = signal_from_fixture({"kind": "sdwan_control_down", "entity_id": "br17-edge", "observer_id": "syslog-br17-edge",
                                "modality": "control_plane"}, 0)
    assert opened([heard("sdwan_control_down", edge)]) == []
    told = vmanage_control_down("br17-edge", 0)
    assert (told.kind, told.severity) == ("controller_control_connection_loss", H)
    assert opened([told]) == [("wan-edge.sdwan-control-connection-loss", "suspected")]


# ── section 2A: thirty stored scenarios rest on events nobody collects ────────
#
# The event that names the cause is missing. That may keep the cause from being named; it must
# not keep a fault out of sight that something else reports. So each scenario is replayed with
# only the events a collector sends, at the severity that collector gives them.
AS_SENT = {
    "mac_flap": H, "synthetic_http_fail": H, "dom_rx_power_low": H, "prefec_ber_rising": H, "app_error_rate_high": H,
    "probe_loss": H,  # a quarter of the pings or more (producers._loss_severity)
    "fec_corrected_rate_high": W, "dom_lane_bias_anomaly": W, "tunnel_flap": W, "stp_topology_change": W,
    "if_util_high": W, "wireless_channel_util_high": W, "lldp_neighbor_change": W,
}
FAULT_WITHOUT_ITS_CAUSE = {  # another event reports the fault: a case opens, under what is known
    "dupip-arp-flux-suspected": [("access.mac-flap", "suspected")],
    "fw-ha-failover-drift-confirmed": [("app.saas-experience-degraded", "suspected")],
    "fx_mux_loss_k": [("spdc.optical-receive-degraded", "suspected")],
    "fx_remote_degrade_s": [("undetermined", "undetermined")],
    "mesh-mtls-cert-rotation-failure-suspected": [("undetermined", "undetermined")],
    "wan-congestion-fires": [("undetermined", "undetermined")],
    "wan-congestion-vs-routing-lookalike": [("undetermined", "undetermined")],
}
A_WARNING_REMAINS = {  # one warning below the opening mark: an event, not a case
    "fx_lane_divergence_f", "fx_qsfpdd_lane_fail_g", "ipsec-rekey-mismatch-suspected", "stp-loop-broadcast-storm-suspected",
    "wireless-rf-co-channel-suspected", "portsecurity-errdisable-suspected",
}
NOTHING_IS_COLLECTED = {
    "cloud-region-fires", "fw-aa-session-owner-mismatch-suspected", "fx_admin_q", "fx_congestion_t", "fx_doc_drift_p",
    "fx_edfa_tilt_m", "fx_freq_offset_n", "fx_mpo_missing_fibers_c", "fx_no_dom_r", "fx_patch_crossconnect_d",
    "fx_roadm_filter_l", "interconnect-vlan-tag-mismatch-suspected", "k8s-pod-ip-exhaustion-suspected",
    "lb-snat-hotspot-imbalance-suspected", "vlan-trunk-mismatch-suspected", "wireless-onboarding-dhcp-suspected",
    "wireless-rf-non-wifi-suspected",
}


def as_sent(name: str):
    path = Path(__file__).parent / "fixtures" / f"{name}.json"
    events = [signal_from_fixture(s, i) for i, s in enumerate(json.loads(path.read_text())["signals"])]
    pending = set(COLLECTION_PENDING) | set(NORMALIZATION_PENDING)
    unknown = {s.kind for s in events} - set(AS_SENT) - pending
    assert unknown <= {"circuit_id_conflict"}, unknown  # a name in the fixture that nothing defines
    return events, [replace(s, severity=AS_SENT[s.kind]) for s in events if s.kind in AS_SENT]


@pytest.mark.parametrize("name", [*FAULT_WITHOUT_ITS_CAUSE, *sorted(A_WARNING_REMAINS), *sorted(NOTHING_IS_COLLECTED)])
def test_a_missing_cause_does_not_hide_a_reported_fault(name):
    stored, sent = as_sent(name)
    assert opened(stored) == []
    assert bool(sent) is (name not in NOTHING_IS_COLLECTED)
    assert (opened(sent) if sent else []) == FAULT_WITHOUT_ITS_CAUSE.get(name, [])


def test_the_thirty_scenarios_are_all_here():
    assert (len(FAULT_WITHOUT_ITS_CAUSE), len(A_WARNING_REMAINS), len(NOTHING_IS_COLLECTED)) == (7, 6, 17)


@pytest.mark.parametrize("name", ["fx_mpo_missing_fibers_c", "fx_no_dom_r", "fx_edfa_tilt_m", "fx_roadm_filter_l"])
def test_a_port_that_loses_its_light_opens_a_case_without_the_optical_detail(name):
    """The four scenarios hold no collected event at all. If the fault takes the light away,
    the port says so itself, and that message is collected."""
    stored, _ = as_sent(name)
    host, _, port_ = stored[0].entity_id.partition(":")
    s = port_event_signal({"hostname": host, "message": f"%PORT-3-LOS: loss of signal on {port_}", "interface": port_,
                           "timestamp": stored[0].ts.isoformat(), "tenant_id": "t1"}, "t1", stored[0].ts)
    assert s is not None and (s.kind, s.severity) == ("link_down_no_light", H)
    assert len(opened([s])) == 1
