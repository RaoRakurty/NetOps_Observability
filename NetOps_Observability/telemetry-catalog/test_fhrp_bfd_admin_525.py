# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Pytest: FHRP evidence (tracker 525, coverage audit D9/D10) and the Viptela BFD
deliberate-down reading (tracker 532 d), through the REAL producer.

D9: the FHRP trap rule keyed on a MIB-decoded type whose MIBs were not in the
index, so it never fired. VRRP-MIB / VRRPV3-MIB are now compiled (vendored RFC
text); CISCO-HSRP-MIB is not (tracker 390), so `trap.fhrp.hsrp` keys on the
literal OID and reads the bare HsrpState integer.

D10: NX-OS writes `state changed from <a> to <b>` (HSRP_ENGINE-5-GRPSTATECHANGE),
which `syslog.fhrp.state_change` read as warn with an empty state.

532 d: Viptela's BFD trap cannot carry RFC 5880 AdminDown (OperState is up|down);
its one deliberate down is the on-demand idle-timeout teardown. The syslog line can
say `new-state:admin-down`. Both read as `bfd_admin_down` at info.
"""
from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timezone

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ENGINE = os.path.abspath(os.path.join(HERE, "..", "src", "correlation"))
MIB_INDEX = os.path.abspath(os.path.join(
    HERE, "..", "src", "backend", "collectors", "mibs", "index", "oididx.json"))
VENDORED = os.path.abspath(os.path.join(
    HERE, "..", "src", "backend", "collectors", "mibs", "vendored"))
sys.path.insert(0, ENGINE)

P = pytest.importorskip("producers")

T0 = datetime(2026, 12, 6, 10, 0, 0, tzinfo=timezone.utc)
HSRP_NOTIF = "1.3.6.1.4.1.9.9.106.2.0.1"
HSRP_STATE_COL = "1.3.6.1.4.1.9.9.106.1.2.1.1.15"
VT, VF = "1.3.6.1.4.1.41916.100.2.", "1.3.6.1.4.1.41916.100.1."

#: Stage B's classic three-part parse (deployment/docker/vector/vector.yaml, the
#: `ios_style.v1` branch): the facility and the lower-cased mnemonic become the
#: event's `facility` / `event_type`, which the syslog rows read as `ctoken`.
_IOS_STYLE = re.compile(r"%(?P<facility>[A-Z][A-Z0-9_]+)-(?P<sev>[0-7])-(?P<mnemonic>[A-Z0-9_]+):\s*(?P<text>.*)")


def _syslog(msg: str, host: str = "n7k-agg1") -> dict:
    m = _IOS_STYLE.search(msg)
    assert m, msg
    return {"hostname": host, "appname": "unknown", "severity": "notice", "message": msg,
            "facility": m["facility"], "event_type": m["mnemonic"].lower(),
            "parser_id": "ios_style.v1", "parser_status": "parsed",
            "timestamp": "2026-12-06T10:00:00.000Z"}


def _trap(oid: str, name: str, etype: str, vbs: list[dict], **over) -> dict:
    ev = {"_signal": "snmptrap", "timestamp": "2026-12-06T10:00:00.000Z", "device": "leaf1",
          "host": "10.0.0.1", "snmp_version": "2c", "authenticated": False,
          "trap_oid": oid, "trap_name": name, "event_type": etype, "severity": "notice",
          "varbinds": vbs}
    ev.update(over)
    return ev


# ══ D10: NX-OS HSRP wording ══════════════════════════════════════════════════

# The two GRPSTATECHANGE lines are verbatim from a Nexus 7K log quoted in Cisco
# Community, "HSRP failover on Nexus 7k for no reason" (2019),
# https://community.cisco.com/t5/routing/hsrp-failover-on-nexus-7k-for-no-reason/m-p/3838112
# and match Cisco's template (NX-OS System Messages Reference 10.6(2)F):
#   HSRP_ENGINE-5-GRPSTATECHANGE: Interface [chars] [chars] Grp [dec] state changed
#   from [chars] to [chars] reason [chars]
#   HSRP_ENGINE-6-STATECHANGE: [chars] [chars] Grp [dec] state move to [chars]
@pytest.mark.parametrize("msg,state,severity,ifname,group", [
    ("%HSRP_ENGINE-5-GRPSTATECHANGE: Interface Vlan1010 IPV4 Grp 1010 state changed from "
     "Standby to Active reason Act Timer Expired", "active", "high", "Vlan1010", "1010"),
    ("%HSRP_ENGINE-5-GRPSTATECHANGE: Interface Vlan1010 IPV4 Grp 1010 state changed from "
     "Active to Speak reason Rx Hello-Hi Pri Act", "speak", "warn", "Vlan1010", "1010"),
    # The template's short form; the [chars] are illustrative.
    ("%HSRP_ENGINE-6-STATECHANGE: Vlan10 IPV4 Grp 10 state move to Active",
     "active", "high", "Vlan10", "10"),
    # Regression: the IOS arrow form the row read before (illustrative values).
    ("%HSRP-5-STATECHANGE: GigabitEthernet0/0 Grp 0 state Standby -> Active",
     "active", "high", "GigabitEthernet0/0", "0"),
    ("%HSRP-5-STATECHANGE: GigabitEthernet0/0 Grp 0 state Active -> Speak",
     "speak", "warn", "GigabitEthernet0/0", "0"),
])
def test_the_hsrp_line_names_its_new_role(msg, state, severity, ifname, group):
    sig = P.syslog_control_signal(_syslog(msg), "t1", T0)
    assert sig is not None
    assert sig.attrs["rule_id"] == "syslog.fhrp.state_change"
    assert sig.kind == "fhrp_state_change" and sig.severity.value == severity
    assert sig.attrs["state"] == state
    assert sig.attrs["interface"] == ifname and sig.attrs["group"] == group
    assert sig.attrs["proto"] == "hsrp"


def test_the_nxos_takeover_was_warn_with_no_state_before():
    """What D10 saw: the old ladder (`->` then a trailing state word) reads nothing
    from the NX-OS wording. Pinned so the regexes this change added stay the reason."""
    msg = ("%HSRP_ENGINE-5-GRPSTATECHANGE: Interface Vlan1010 IPV4 Grp 1010 state changed "
           "from Standby to Active reason Act Timer Expired")
    old = [re.compile(r"->\s*(\w+)"), re.compile(r"\bstate\s+(\w+)\s*$", re.I)]
    assert not any(rx.search(msg) for rx in old)


# ══ D9: the trap twins ═══════════════════════════════════════════════════════

@pytest.mark.parametrize("value,state,severity", [
    ("6", "active", "high"), ("active(6)", "active", "high"), ("active", "active", "high"),
    ("5", "standby", "warn"), ("standby(5)", "standby", "warn"),
    ("4", "speak", "warn"), ("3", "listen", "warn"), ("2", "learn", "warn"),
    ("1", "initial", "warn"),
    # Outside the enum, or absent: a role change we cannot name, never a takeover.
    ("7", "unknown", "warn"), ("16", "unknown", "warn"), ("", "unknown", "warn"),
])
def test_the_hsrp_trap_reads_hsrpstate_by_literal_oid(value, state, severity):
    ev = _trap(HSRP_NOTIF, "enterpriseSpecific", "enterprise_specific",
               [{"oid": f"{HSRP_STATE_COL}.12.30", "name": "", "value": value}])
    sig = P.trap_control_signal(ev, "t1", T0)
    assert sig is not None and sig.attrs["rule_id"] == "trap.fhrp.hsrp"
    assert sig.kind == "fhrp_state_change" and sig.severity.value == severity
    assert sig.attrs["state"] == state and sig.attrs["proto"] == "hsrp"
    assert sig.attrs["group"] == "30" and sig.attrs["ifindex"] == "12"
    assert sig.attrs["fidelity"] == "doc_claimed"


def test_the_hsrp_row_is_keyed_on_the_oid_alone():
    """Another enterprise-specific trap whose varbind happens to sit under a
    similar column is not HSRP."""
    ev = _trap("1.3.6.1.4.1.9.9.106.2.0.2", "enterpriseSpecific", "enterprise_specific",
               [{"oid": f"{HSRP_STATE_COL}.12.30", "name": "", "value": "6"}])
    sig = P.trap_control_signal(ev, "t1", T0)
    assert sig is None or sig.attrs["rule_id"] != "trap.fhrp.hsrp"


def test_cisco_hsrp_mib_is_not_compiled_into_the_index():
    """Tracker 390: Cisco MIB facts are an open licence question. The row names its
    two OIDs; the module itself is neither vendored nor in the index."""
    with open(MIB_INDEX, encoding="utf-8") as fh:
        nodes = json.load(fh)["nodes"]
    assert not any(oid.startswith("1.3.6.1.4.1.9.9.106.") for oid in nodes)
    assert not os.path.exists(os.path.join(VENDORED, "CISCO-HSRP-MIB"))


def test_the_vrrp_notifications_decode_and_clear_the_alarm_floor():
    with open(MIB_INDEX, encoding="utf-8") as fh:
        nodes = json.load(fh)["nodes"]
    for oid, name in (("1.3.6.1.2.1.68.0.1", "vrrpTrapNewMaster"),
                      ("1.3.6.1.2.1.207.0.1", "vrrpv3NewMaster")):
        node = nodes[oid]
        assert node["name"] == name and node["kind"] == "notification"
        assert node.get("severity_hint") == "warning", name
    assert nodes["1.3.6.1.2.1.68.1.3.1.7"]["name"] == "vrrpOperMasterIpAddr"
    assert nodes["1.3.6.1.2.1.207.1.1.1.1.3"]["name"] == "vrrpv3OperationsMasterIpAddr"


@pytest.mark.parametrize("oid,name,etype,vbs,group", [
    ("1.3.6.1.2.1.68.0.1", "vrrpTrapNewMaster", "vrrp_trap_new_master",
     [{"oid": "1.3.6.1.2.1.68.1.3.1.7.4.42", "name": "vrrpOperMasterIpAddr", "value": "10.0.42.1"}], "42"),
    ("1.3.6.1.2.1.207.0.1", "vrrpv3NewMaster", "vrrpv3_new_master",
     [{"oid": "1.3.6.1.2.1.207.1.1.1.1.3.4.42.2", "name": "vrrpv3OperationsMasterIpAddr", "value": "fe80::1"},
      {"oid": "1.3.6.1.2.1.207.1.2.5.1.2.4.42.2", "name": "vrrpv3StatisticsNewMasterReason",
       "value": "masterNoResponse(3)"}], "42"),
])
def test_a_vrrp_new_master_is_a_takeover_with_its_vrid(oid, name, etype, vbs, group):
    sig = P.trap_control_signal(_trap(oid, name, etype, vbs, severity="warning"), "t1", T0)
    assert sig is not None and sig.attrs["rule_id"] == "trap.fhrp.state_change"
    assert sig.severity.value == "high" and sig.attrs["state"] == "master"
    assert sig.attrs["proto"] == "vrrp" and sig.attrs["group"] == group


@pytest.mark.parametrize("oid,name,etype", [
    ("1.3.6.1.2.1.68.0.2", "vrrpTrapAuthFailure", "vrrp_trap_auth_failure"),
    ("1.3.6.1.2.1.207.0.2", "vrrpv3ProtoError", "vrrpv3_proto_error"),
])
def test_vrrp_errors_are_not_role_changes(oid, name, etype):
    sig = P.trap_control_signal(_trap(oid, name, etype, []), "t1", T0)
    assert sig is None or sig.kind != "fhrp_state_change"


# ══ 532 d: Viptela BFD, a deliberate down is activity ════════════════════════

def _viptela_bfd(flap_reason: str | None, state: str = "down(1)", event_state: str = "raise") -> dict:
    vbs = [{"oid": VF + "9.0", "value": "10.255.255.52"}, {"oid": VF + "10.0", "value": "biz-internet"},
           {"oid": VF + "11.0", "value": "10.255.255.20"}, {"oid": VF + "12.0", "value": "mpls"},
           {"oid": VF + "13.0", "value": state}]
    if flap_reason is not None:
        vbs.append({"oid": VF + "164.0", "value": flap_reason})
    return _trap(VT + "4", "viptelaBfdBfdStateChange", "viptela_bfd_bfd_state_change", vbs,
                 severity="critical", event_state=event_state, severity_native_text="major")


TUNNEL = "10.255.255.20/mpls|10.255.255.52/biz-internet"


@pytest.mark.parametrize("flap_reason,rule,kind,severity", [
    ("ondemand-idle-timeout-delete(6)", "trap.sdwan.bfd.admin_down", "bfd_admin_down", "info"),
    ("6", "trap.sdwan.bfd.admin_down", "bfd_admin_down", "info"),
    # Every other reason stays the fault row: a deleted session may follow a TLOC
    # withdrawn after a control-plane loss, and remote-down is the far end's word.
    ("bfd-deleted(1)", "trap.sdwan.bfd", "controller_bfd_down", None),
    ("remote-down(2)", "trap.sdwan.bfd", "controller_bfd_down", None),
    ("timeout(3)", "trap.sdwan.bfd", "controller_bfd_down", None),
    ("not-known(5)", "trap.sdwan.bfd", "controller_bfd_down", None),
    ("66", "trap.sdwan.bfd", "controller_bfd_down", None),
    (None, "trap.sdwan.bfd", "controller_bfd_down", None),
])
def test_the_viptela_bfd_trap_reads_a_deliberate_teardown(flap_reason, rule, kind, severity):
    sig = P.trap_control_signal(_viptela_bfd(flap_reason), "t1", T0)
    assert sig is not None and sig.attrs["rule_id"] == rule and sig.kind == kind
    assert sig.entity_id == TUNNEL, "the admin row binds the tunnel the fault row would"
    if severity:
        assert sig.severity.value == severity
        assert sig.attrs["state"] == "admin_down"
        assert sig.attrs["admin_basis"] == "ondemand_idle_timeout"
        assert "bfd_admin_down" in P.EMITTED_KINDS


def test_a_viptela_bfd_recovery_stays_the_clear_whatever_its_reason():
    sig = P.trap_control_signal(_viptela_bfd("ondemand-idle-timeout-delete(6)", "up(0)", "clear"), "t1", T0)
    assert sig is not None and sig.attrs["rule_id"] == "trap.sdwan.bfd.clear"
