# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""Invented SD-WANs of other vendors, told in the vendor's own messages, and the case each fault must open.

The expected answers were written before the first run and follow from the network
(docs/design/sdwan-vendors-2026-12-31.md). Every message goes through the parser: nothing is handed
to the engine that a device would not send."""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import timedelta
from zlib import crc32

import pytest

import common_cause as cc
import dependencies as d
import test_common_cause as t
from controller_events import controller_event_to_signal
from entity_resolver import EntityResolver
from network_state import NetworkState
from producers import syslog_control_signal, trap_control_signal

TABLE = d.load_table()
BRANCHES = [f"branch-{x}" for x in "abcdefgh"]
HUBS = ["hub-1", "hub-2"]

#: The address of every WAN port, as the inventory reads it from the devices.
WAN = {(h, p): f"203.0.113.{10 * (i + 1) + j}" for i, h in enumerate(HUBS) for j, p in enumerate(("wan1", "wan2"))}
WAN |= {(b, p): f"198.51.100.{10 * (i + 1) + j}" for i, b in enumerate(BRANCHES) for j, p in enumerate(("wan1", "wan2"))}
#: The address of every device inside the overlay, where BGP runs.
INSIDE = {n: f"10.200.0.{i + 1}" for i, n in enumerate([*HUBS, *BRANCHES])}


def heard(device, message, at=0.0, app="event/vpn", severity="notice", tenant="t1"):
    ts = t.NOW + timedelta(seconds=at)
    s = syslog_control_signal({"hostname": device, "appname": app, "message": message, "severity": severity, "tenant_id": tenant,
                               "timestamp": ts.isoformat()}, tenant, ts)
    return [] if s is None else [replace(s, ts=ts, attrs={**s.attrs, "origin_device": device})]


# ── Fortinet ─────────────────────────────────────────────────────────────────

def forti(device, logid, body, at, app):
    kind, sub = app.split("/")
    return heard(device, f'date=2026-01-02 time=03:00:00 devname="{device}" devid="FGVM000000000000" logid="{logid}" type="{kind}" '
                         f'subtype="{sub}" level="notice" vd="root" {body}', at, app)


def tunnel_said(device, port, far, name, at, action="tunnel-down", shortcut=0, outintf=None):
    return forti(device, "0101037138", 'logdesc="IPsec connection status changed" msg="IPsec connection status change" '
                 f'action="{action}" remip={far} locip={WAN[device, port]} remport=500 locport=500 outintf="{outintf or port}" '
                 f'cookies="0/0" user="{far}" group="N/A" useralt="N/A" xauthuser="N/A" xauthgroup="N/A" assignip=N/A vpntunnel="{name}" '
                 f'tunnelip=N/A tunnelid=1 tunneltype="ipsec" duration=60 sentbyte=0 rcvdbyte=0 nextstat=0 advpnsc={shortcut}', at, "event/vpn")


@dataclass
class Tunnel:
    branch: str
    hub: str
    port: str

    def lost(self, at, by=("branch", "hub"), action="tunnel-down", **kw):
        """Both ends name the tunnel in their own way: the branch by its hub, the hub by a number."""
        number = HUBS.index(self.hub) + 1
        out = []
        if "branch" in by:
            out += tunnel_said(self.branch, self.port, WAN[self.hub, self.port], f"HUB{number}-{self.port}", at, action, **kw)
        if "hub" in by:
            out += tunnel_said(self.hub, self.port, WAN[self.branch, self.port], f"{self.port}-spokes_{BRANCHES.index(self.branch)}", at, action, **kw)
        return out


ALL = [Tunnel(b, h, p) for b in BRANCHES for h in HUBS for p in ("wan1", "wan2")]


def lose(tunnels, at=0.0, **kw):
    return [s for i, x in enumerate(tunnels) for s in x.lost(at + 0.3 * i, **kw)]


def bgp(a, b, at, by=("a", "b")):
    return [s for x, y in (((a, b),) if "a" in by else ()) + (((b, a),) if "b" in by else ()) for s in forti(x, "0103020300", 'logdesc="BGP neighbor status changed" '
            f'msg="BGP: %BGP-5-ADJCHANGE: VRF 0 neighbor {INSIDE[y]} Down Hold Timer Expired"', at, "event/router")]


def port_down(device, port, at, state="down"):
    return forti(device, "0100020099", f'logdesc="Interface status changed" action="interface-stat-change" status="{state.upper()}" '
                 f'msg="Link monitor: Interface {port} was turned {state}"', at, "event/system")


def shut(device, port, at):
    return forti(device, "0100044547", 'logdesc="Object attribute configured" user="operator-a" ui="GUI" action="Edit" cfgtid=1 '
                 f'cfgpath="system.interface" cfgobj="{port}" cfgattr="status[up->down]" msg="Edit system.interface {port}"', at, "event/system")


def check(device, member, at, name="INET_PING", state="dead"):
    old = "alive" if state == "dead" else "dead"
    return forti(device, "0113022931", 'logdesc="SDWAN SLA information warning" eventtype="Health Check" '
                 f'healthcheck="{name}" interface="{member}" probeproto="ping" oldvalue="{old}" newvalue="{state}" '
                 'msg="SD-WAN health-check member changed state."', at, "event/sdwan")


def manager_lost(device, at):
    return forti(device, "0100053401", 'logdesc="FortiManager tunnel connection down" action="connect" status="failure" '
                 'msg="Tunnel to FortiManager is down"', at, "event/system")


# ── asking ───────────────────────────────────────────────────────────────────

def known(addresses=True):
    """The inventory of the tenant: every device, and the addresses of its ports where they were read."""
    devices = [{"device": n, "name": n, "mgmt_ip": f"192.0.2.{i + 1}"} for i, n in enumerate([*HUBS, *BRANCHES])]
    ports = [{"device": n, "ip": ip, "ifname": p} for (n, p), ip in WAN.items()]
    inside = [{"device": n, "ip": ip, "ifname": "overlay"} for n, ip in INSIDE.items()]
    return EntityResolver.from_rows(devices, ports + inside if addresses else [], [])


def causes(events, addresses=True, serials=()):
    """``serials`` are the devices whose serial number the inventory holds."""
    state = NetworkState(None)
    state._facts = {"t1": [{"tenant_id": "t1", "fact": "name", "device": n, "also": SERIAL[n]} for n in serials]}
    resolver = known(addresses)
    spelling = state.spelling("t1", resolver, events)
    return cc.judge(tuple(sorted(events, key=lambda s: s.ts)), TABLE, spelling,
                    lambda records, newest: state.rows_about("t1", records, newest, spelling, resolver))


def titles(events, addresses=True):
    found = causes(events, addresses)
    return cc.tell_case(found).title if found else None


def of(tunnels, **want):
    return [x for x in tunnels if all(getattr(x, k) in (v if isinstance(v, list) else [v]) for k, v in want.items())]


@pytest.mark.parametrize("addresses", [True, False], ids=["addresses known", "addresses not known"])
def test_the_circuit_of_a_hub(addresses):
    lost = lose(of(ALL, hub="hub-1", port="wan1"))
    assert titles(lost, addresses) == "The WAN circuit behind wan1 on hub-1 is down"
    (cause,) = causes(lost, addresses)
    assert (cause.lost, cause.devices) == (16, 9)


def test_a_hub_that_says_nothing_itself():
    """Then nobody can tell its circuit from its port or from the hub. The endpoint is gone in each case."""
    lost = lose(of(ALL, hub="hub-1", port="wan1"), by=("branch",))
    assert titles(lost) == "The tunnel endpoint 203.0.113.10 (wan1 on hub-1) is down or cut off"
    (cause,) = causes(lost)
    assert cause.behind == ("hub-1", "the WAN circuit behind wan1 on hub-1", "wan1 on hub-1")
    assert titles(lost, addresses=False) == "The tunnel endpoint 203.0.113.10 is down or cut off"


def test_a_hub_that_dies():
    lost = lose(of(ALL, hub="hub-1"), by=("branch",))
    assert titles(lost) == "hub-1 is down or cut off"


@pytest.mark.parametrize("addresses", [True, False], ids=["addresses known", "addresses not known"])
def test_the_circuit_of_one_branch(addresses):
    lost = lose(of(ALL, branch="branch-c", port="wan2"))
    assert titles(lost, addresses) == "The WAN circuit behind wan2 on branch-c is down"


@pytest.mark.parametrize("addresses", [True, False], ids=["addresses known", "addresses not known"])
def test_the_port_that_took_the_circuit_down(addresses):
    lost = port_down("hub-1", "wan1", 0.0) + lose(of(ALL, hub="hub-1", port="wan1"), 0.5)
    assert titles(lost, addresses) == "Port wan1 on hub-1 is down"


def test_routing_runs_inside_the_tunnels_and_is_never_the_cause():
    """The layers of this vendor stand the other way round than those of Cisco."""
    lost = lose(of(ALL, hub="hub-1"), by=("branch",)) + [s for b in BRANCHES for s in bgp(b, "hub-1", 60, by=("a",))]      # a dead hub says nothing
    assert titles(lost) == "hub-1 is down or cut off"
    one = lose(of(ALL, hub="hub-1", port="wan1")) + [s for b in BRANCHES for s in bgp(b, "hub-1", 60)]
    assert titles(one) == "The WAN circuit behind wan1 on hub-1 is down"


def test_the_health_checks_over_the_lost_tunnels_belong_to_the_same_case():
    lost = lose(of(ALL, hub="hub-1", port="wan1")) + [s for b in BRANCHES for s in check(b, "HUB1-wan1", 3, "to-hub-1")]
    (cause,) = causes(lost)
    assert cause.object == "circuit:hub-1:wan1" and "path_check_failed" in cause.kinds


def test_shortcuts_that_end_because_nobody_uses_them_are_no_fault():
    ended = [s for i, b in enumerate(BRANCHES[1:]) for s in tunnel_said("branch-a", "wan1", WAN[b, "wan1"], f"HUB1-wan1_{i}", i, shortcut=1)
             + tunnel_said(b, "wan1", WAN["branch-a", "wan1"], "HUB1-wan1_0", i, shortcut=1)]
    assert len(ended) == 14 and causes(ended) == ()


def test_the_loss_of_the_manager_is_no_fault_of_the_network():
    assert causes([s for i, b in enumerate(BRANCHES) for s in manager_lost(b, i)]) == ()


def test_a_message_that_leaves_the_port_out_still_counts():
    """FortiOS 8.0 can write outintf="N/A"."""
    lost = lose(of(ALL, hub="hub-1", port="wan1"), by=("branch",), outintf="N/A")
    assert len(lost) == 8 and not any("wan_port" in s.attrs for s in lost)
    assert titles(lost) == "The tunnel endpoint 203.0.113.10 (wan1 on hub-1) is down or cut off"


def test_one_lost_tunnel_is_no_case():
    assert causes(lose(ALL[:1])) == ()


def test_everything_that_came_back_is_told_as_a_recovery():
    back = lose(of(ALL, hub="hub-1", port="wan1"), action="tunnel-up")
    assert {s.kind for s in back} == {"tunnel_down_clear"} and causes(back) == ()


def test_an_address_that_many_sites_use_joins_none_of_them():
    """Behind address translation every branch can have the same address on its own port."""
    private = [s for b in BRANCHES for s in heard(b, f'devname="{b}" logid="0101037138" action="tunnel-down" remip=203.0.113.{BRANCHES.index(b) + 100} '
                                                     'locip=192.168.1.2 outintf="wan1" vpntunnel="to-provider"')]
    assert len(private) == 8 and causes(private, addresses=False) == ()


# ── Fortinet, by traps only ──────────────────────────────────────────────────

def trap(device, local, far, name, at, up=False):
    """fgTrapVpnTunDown / fgTrapVpnTunUp with the three values of the vendor's MIB page."""
    ts, vb = t.NOW + timedelta(seconds=at), "1.3.6.1.4.1.12356.101.12.3."
    s = trap_control_signal({"hostname": device, "device": device, "tenant_id": "t1", "timestamp": ts.isoformat(), "severity": "warning",
                             "trap_oid": f"1.3.6.1.4.1.12356.101.2.0.{301 if up else 302}", "event_type": "",
                             "varbinds": [{"oid": f"{vb}{n}.0", "value": v} for n, v in ((2, local), (3, far), (4, name))]}, "t1", ts)
    assert s is not None
    return replace(s, ts=ts, attrs={**s.attrs, "origin_device": device})


def trapped(tunnels, at=0.0, by=("branch", "hub"), up=False):
    """The branch dials and names its hub; the hub calls each branch that dialled in by a number."""
    out = []
    for i, x in enumerate(tunnels):
        near, far, when = WAN[x.branch, x.port], WAN[x.hub, x.port], at + 0.3 * i
        if "branch" in by:
            out.append(trap(x.branch, near, far, f"HUB{HUBS.index(x.hub) + 1}-{x.port}", when, up))
        if "hub" in by:
            out.append(trap(x.hub, far, near, f"{x.port}-spokes_{BRANCHES.index(x.branch)}", when, up))
    return out


def test_what_a_trap_says():
    (static, dialled), (back,) = trapped(ALL[:1]), trapped(ALL[:1], by=("branch",), up=True)
    assert (static.kind, static.severity.value, static.entity_id) == ("tunnel_down", "warn", "branch-a:HUB1-wan1")
    assert (static.attrs["local_ip"], static.attrs["remote_ip"], static.attrs["tunnel"]) == ("198.51.100.10", "203.0.113.10", "HUB1-wan1")
    assert "on_demand" not in static.attrs and dialled.attrs["on_demand"] == "possible"
    assert (back.kind, back.entity_id) == ("tunnel_down_clear", static.entity_id)


@pytest.mark.parametrize("addresses,where", [(True, " (wan1 on hub-1)"), (False, "")], ids=["addresses known", "addresses not known"])
def test_traps_of_the_branches_name_the_endpoint_of_the_hub(addresses, where):
    """The hub's own traps are about tunnels that others dialled: they add no loss, and take nothing away."""
    lost = trapped(of(ALL, hub="hub-1", port="wan1"))
    (cause,) = causes(lost, addresses)
    assert (cause.lost, cause.devices) == (8, 8)
    assert titles(lost, addresses) == f"The tunnel endpoint 203.0.113.10{where} is down or cut off"


@pytest.mark.parametrize("addresses,where", [(True, " (wan1 on hub-1)"), (False, "")], ids=["addresses known", "addresses not known"])
def test_traps_about_tunnels_with_a_name_at_both_ends(addresses, where):
    """A network without dial-up: the hub has one tunnel of its own to each site."""
    lost = [s for i, b in enumerate(BRANCHES) for s in (trap("hub-1", WAN["hub-1", "wan1"], WAN[b, "wan1"], f"to-{b}", i),
                                                        trap(b, WAN[b, "wan1"], WAN["hub-1", "wan1"], "to-hub-1", i))]
    assert titles(lost, addresses) == f"The WAN circuit of hub-1 behind 203.0.113.10{where} is down"
    (cause,) = causes(lost, addresses)
    assert (cause.lost, cause.devices) == (16, 9)


def test_shortcuts_that_end_are_no_outage_by_traps_either():
    ended = [s for i, b in enumerate(BRANCHES[1:]) for s in (trap("branch-a", WAN["branch-a", "wan1"], WAN[b, "wan1"], f"HUB1-wan1_{i}", i),
                                                             trap(b, WAN[b, "wan1"], WAN["branch-a", "wan1"], "HUB1-wan1_0", i))]
    assert len(ended) == 14 and causes(ended) == () and causes(ended, addresses=False) == ()


@pytest.mark.parametrize("addresses", [True, False], ids=["addresses known", "addresses not known"])
def test_syslog_and_traps_of_one_outage_make_one_case(addresses):
    down = of(ALL, hub="hub-1", port="wan1")
    (cause,) = causes(lose(down) + trapped(down, 0.1), addresses)
    assert (cause.lost, cause.devices) == (16, 9) and "WAN circuit" in cause.title and "hub-1" in cause.title


def test_an_address_that_many_sites_use_joins_none_of_them_by_traps():
    private = [trap(b, "192.168.1.2", f"203.0.113.{100 + i}", "to-provider", i) for i, b in enumerate(BRANCHES)]
    assert causes(private) == () and causes(private, addresses=False) == ()


def test_traps_that_say_up_again_are_a_recovery():
    assert causes(trapped(of(ALL, hub="hub-1", port="wan1"), up=True)) == ()


# ── Versa ────────────────────────────────────────────────────────────────────
# Every site names its own circuits. "WAN1" is an internet line at one branch and something else at the
# next, so equal names prove nothing. Paths run from every branch to both controllers and to one hub.

CONTROLLERS = ["controller-1", "controller-2"]
VERSA_HUB = "hub-1"
#: What the far ends call the two networks that the branches call WAN1 and WAN2.
FAR = {"WAN1": "Internet", "WAN2": "C-MPLS"}
PORT = {"WAN1": "vni-0/0", "WAN2": "vni-0/1"}


def versa(device, alarm, key, text, at, cls="new", sent_by="analytics-1"):
    """A line as Versa Analytics sends it on. Its host name is that of Analytics, not of the device."""
    ts = t.NOW + timedelta(seconds=at)
    message = (f"2026-01-02T03:00:00+0000 alarmLog, applianceName={device}, tenantName=Tenant1, alarmType={alarm}, alarmKey={key}, "
               f"generateTime=1767322800, applianceId=1, vsnId=0, tenantId=2, alarmCause=causeOther, alarmClearable=yes, alarmClass={cls}, "
               f'alarmKind=symptom, alarmEventType=communicationsAlarm, alarmSeverity=major, alarmOwner=tenant, alarmSeqNo=1, alarmText="{text}", '
               f"alarmKeyExt={device}, serialNum=N/A")
    s = syslog_control_signal({"hostname": sent_by, "appname": "unknown", "message": message, "severity": "notice", "tenant_id": "t1",
                               "timestamp": ts.isoformat()}, "t1", ts)
    return [] if s is None else [replace(s, ts=ts)]


def path(branch, circuit, far, at, by=("branch", "far"), state="down", classes=("fc_nc",)):
    out, ends = [], ((branch, circuit), (far, FAR[circuit]))
    for told, (a, b) in (("branch", ends), ("far", ends[::-1])):
        if told in by:
            out += [s for c in classes for s in versa(a[0], "sdwan-datapath-down", "|".join((*a, *b, c)),
                    f"Datapath from {a[0]}/{a[1]} to {b[0]}/{b[1]} for fwdClass {c} is {state}", at, "new" if state == "down" else "cleared")]
    return out


def paths(branches=BRANCHES, circuits=("WAN1", "WAN2"), far=(*CONTROLLERS, VERSA_HUB), at=0.0, **kw):
    every = [(b, c, f) for b in branches for c in circuits for f in far]
    return [s for i, x in enumerate(every) for s in path(*x, at + 0.3 * i, **kw)]


def branch_lost(branch, controller, at):
    return versa(controller, "sdwan-branch-disconnect", branch, f"Branch {branch} disconnected", at)


def test_versa_the_circuit_of_a_hub():
    lost = paths(circuits=("WAN1",), far=(VERSA_HUB,))
    (cause,) = causes(lost)
    assert cause.title == "WAN circuit Internet is down at hub-1"
    assert (cause.lost, cause.devices) == (8, 9)


def test_versa_one_network_lost_everywhere_is_told_by_its_far_ends():
    """No message names the network that the circuits share, so each far end is named with its own circuit. The
    server that sent the lines on is never one of them."""
    found = causes(paths(circuits=("WAN1",)))
    assert sorted(c.title for c in found) == [f"WAN circuit Internet is down at {x}" for x in (*CONTROLLERS, VERSA_HUB)]
    assert "analytics" not in cc.tell_case(found).title + cc.tell_case(found).phrase


def test_versa_the_circuit_of_one_branch():
    assert titles(paths(["branch-c"], ("WAN2",))) == "WAN circuit WAN2 is down at branch-c"


@pytest.mark.parametrize("name", ["WAN1", "wan1", "internet"])
def test_versa_equal_names_of_circuits_at_many_sites_are_no_common_cause(name, monkeypatch):
    """Three branches each lose the line they happen to call by one name, to a different far end each. The far
    ends use that name too, and it may look like a colour of another vendor."""
    monkeypatch.setitem(FAR, name, name)
    lost = [s for i, (b, f) in enumerate(zip(BRANCHES, (*CONTROLLERS, VERSA_HUB))) for s in path(b, name, f, i)]
    assert len(lost) == 6 and not causes(lost)
    everywhere = causes(paths(circuits=(name,)))
    assert sorted(c.title for c in everywhere) == [f"WAN circuit {name} is down at {x}" for x in (*CONTROLLERS, VERSA_HUB)]


def test_versa_each_path_counts_once_whatever_the_number_of_alarms():
    lost = paths(["branch-c"], ("WAN2",), classes=("fc_nc", "fc_ef", "fc_be"))
    (cause,) = causes(lost)
    assert len(lost) == 18 and cause.lost == 3


def test_versa_a_branch_that_is_gone():
    lost = paths(["branch-c"], by=("far",)) + [s for i, c in enumerate(CONTROLLERS) for s in branch_lost("branch-c", c, 5 + i)]
    (cause,) = causes(lost)
    assert cause.title == "branch-c is down or cut off" and "controller_control_connection_loss" in cause.kinds


def test_versa_a_controller_that_is_gone_takes_no_branch_with_it():
    lost = paths(far=("controller-1",), by=("branch",))
    assert titles(lost) == "controller-1 is down or cut off"


def test_versa_the_port_that_took_the_circuit_down():
    """The line of a path names no port, so the port is told beside the circuit and not above it."""
    port = versa("hub-1", "interface-down", "vni-0/0", "Interface vni-0/0 is down", 0.0)
    assert [(s.kind, s.entity_id) for s in port] == [("link_state_change", "hub-1:vni-0/0")]
    assert "hub-1" in titles(port + paths(circuits=("WAN1",), far=(VERSA_HUB,), at=0.5))


def test_versa_a_recovery_is_no_loss_although_its_alarm_is_called_down():
    back = paths(circuits=("WAN1",), far=(VERSA_HUB,), state="up")
    assert {s.kind for s in back} == {"tunnel_down_clear"} and causes(back) == ()


def test_versa_a_line_belongs_to_the_device_it_names_and_not_to_the_sender():
    (s,) = path("branch-a", "WAN1", "hub-1", 0.0, by=("branch",))
    assert s.attrs["origin_device"] == "branch-a" and s.observer.observer_id == "analytics-1"


def test_versa_a_tenant_named_in_the_line_changes_nothing():
    (s,) = path("branch-a", "WAN1", "hub-1", 0.0, by=("branch",))
    assert s.tenant_id == "t1" and "Tenant1" not in str(s.attrs)


def test_versa_the_name_of_a_person_goes_no_further():
    lines = versa("branch-a", "ipsec-ike-down", "203.0.113.9|10|user-a@example.net",
                  "IKE connection with peer 203.0.113.9 user user-a@example.net (routing-instance Internet-Transport-VR) is down", 0.0)
    assert lines == []


# ── Versa, by traps only ─────────────────────────────────────────────────────

VERSA = "1.3.6.1.4.1.42359.2.2.2"


def versa_trap(device, number, values, at):
    ts = t.NOW + timedelta(seconds=at)
    s = trap_control_signal({"hostname": device, "device": device, "tenant_id": "t1", "timestamp": ts.isoformat(), "severity": "notice",
                             "trap_oid": f"{VERSA}.{number}", "event_type": "",
                             "varbinds": [{"oid": f"{VERSA}.{n}.0", "value": v} for n, v in values.items()]}, "t1", ts)
    return [] if s is None else [replace(s, ts=ts, attrs={**s.attrs, "origin_device": device})]


def path_trap(device, circuit, far, far_circuit, at, port, up=False):
    return versa_trap(device, f"2.7.2.{1 if up else 2}", {"3.1.7": "2" if up else "0", "3.1.15": "Tenant1", "2.7.1.2": device, "2.7.1.3": circuit,
                                                          "2.7.1.4": far, "2.7.1.5": far_circuit, "2.7.1.6": "fc_nc", "2.7.1.7": port}, at)


def path_traps(circuit="WAN1", far="hub-1", branches=BRANCHES, up=False):
    return [s for i, b in enumerate(branches) for s in (*path_trap(b, circuit, far, FAR[circuit], i, PORT[circuit], up),
                                                        *path_trap(far, FAR[circuit], b, circuit, i, PORT[circuit], up))]


def test_versa_a_trap_and_a_line_of_one_path_name_one_object():
    (by_trap,), (by_line,) = path_trap("branch-a", "WAN1", "hub-1", "Internet", 0, "vni-0/0"), path("branch-a", "WAN1", "hub-1", 0, by=("branch",))
    assert (by_trap.kind, by_trap.entity_type, by_trap.entity_id) == (by_line.kind, by_line.entity_type, by_line.entity_id) == (
        "tunnel_down", by_line.entity_type, "branch-a/WAN1|hub-1/Internet")
    assert by_trap.attrs["wan_port"] == "vni-0/0" and "Tenant1" not in str(by_trap.attrs)


def test_versa_the_circuit_of_a_hub_by_traps():
    (cause,) = causes(path_traps())
    assert cause.title == "WAN circuit Internet is down at hub-1" and (cause.lost, cause.devices) == (8, 9)


def test_versa_the_port_below_the_circuit_by_traps():
    """The trap names the port of the circuit, so the port that failed is the cause."""
    port = versa_trap("hub-1", "1.3.2.2", {"3.1.14": "Interface vni-0/0 is down", "1.3.1.2": "2", "1.3.1.3": "1"}, 0)
    assert [(s.kind, s.entity_id, s.attrs.get("link_cause")) for s in port] == [("link_state_change", "hub-1:vni-0/0", None)]
    assert titles(port + path_traps()) == "Port vni-0/0 on hub-1 is down"


def test_versa_a_port_that_was_shut_on_purpose_says_so():
    (s,) = versa_trap("hub-1", "1.3.2.2", {"3.1.4": "vni-0/0", "1.3.1.2": "2", "1.3.1.3": "2"}, 0)
    assert (s.entity_id, s.attrs["link_cause"]) == ("hub-1:vni-0/0", "admin")
    (up,) = versa_trap("hub-1", "1.3.2.1", {"3.1.4": "vni-0/0", "1.3.1.3": "1"}, 0)
    assert (up.kind, "link_cause" in up.attrs) == ("link_state_change_clear", False)


def test_versa_traps_that_say_up_again_are_a_recovery():
    back = path_traps(up=True)
    assert {s.kind for s in back} == {"tunnel_down_clear"} and causes(back) == ()


def test_versa_the_tunnel_of_a_person_is_no_event_by_trap_either():
    assert versa_trap("branch-a", "2.4.2.2", {"3.1.18": "203.0.113.9|10|user-a@example.net"}, 0) == []
    (s,) = versa_trap("branch-a", "2.4.2.4", {"3.1.18": "203.0.113.9|10"}, 0)
    assert (s.kind, s.entity_id, s.attrs["remote_ip"]) == ("tunnel_down", "branch-a:ipsec-10", "203.0.113.9")


def test_versa_a_next_hop_that_does_not_answer_by_trap():
    (s,) = versa_trap("branch-a", "2.3.2.3", {"2.3.1.2": "192.0.2.1", "2.3.1.3": "Internet-Transport-VR"}, 0)
    assert (s.kind, s.attrs["failure"], s.attrs["gateway"]) == ("device_alarm", "default_gateway_unreachable", "192.0.2.1")


# ── Versa, by its manager only ───────────────────────────────────────────────

def director(kind, device, at, **k):
    """An event as the Director connector hands it on (src/backend/nms/versa_director.go)."""
    ts = t.NOW + timedelta(seconds=at)
    hints = {"org": "tenant-a", **k.pop("hints", {})}
    s = controller_event_to_signal({"tenant_id": "t1", "integration_id": "int-1", "source_system": "versa_director", "vendor": "versa",
                                    "product": "Versa Director", "event_id": f"{device}|{kind}|{sorted(k.items())}|{at}", "event_time": ts.isoformat(),
                                    "normalized_event_type": kind, "severity": "crit", "device_id": device, "correlation_hints": hints, **k}, ts)
    return [] if s is None else [replace(s, ts=ts, attrs={**s.attrs, "origin_device": device})]


def director_path(branch, circuit, far, at, by=("branch", "far")):
    ends = (branch, circuit), (far, FAR[circuit])
    name = "|".join(sorted("/".join(e) for e in ends))
    return [s for told, (near, _) in (("branch", ends), ("far", ends[::-1])) if told in by
            for s in director("controller_tunnel_state", near[0], at, tunnel_id=name, hints={"tunnel_scheme": "site_circuit"})]


def director_paths(branches=BRANCHES, circuits=("WAN1",), far=(*CONTROLLERS, VERSA_HUB), **kw):
    every = [(b, c, f) for b in branches for c in circuits for f in far]
    return [s for i, x in enumerate(every) for s in director_path(*x, 0.3 * i, **kw)]


def test_versa_the_manager_alone_names_the_circuit_of_a_hub():
    (cause,) = causes(director_paths(far=(VERSA_HUB,)))
    assert (cause.title, cause.lost, cause.devices) == ("WAN circuit Internet is down at hub-1", 8, 9)


@pytest.mark.parametrize("name", ["WAN1", "wan1"])
def test_versa_the_manager_alone_takes_equal_names_for_no_transport(name, monkeypatch):
    monkeypatch.setitem(FAR, name, name)
    lost = [s for i, (b, f) in enumerate(zip(BRANCHES, (*CONTROLLERS, VERSA_HUB))) for s in director_path(b, name, f, i)]
    assert len(lost) == 6 and not causes(lost)


def test_versa_the_manager_and_the_devices_name_one_path():
    """A customer who has both routes gets each path once."""
    (cause,) = causes(director_paths(far=(VERSA_HUB,)) + paths(circuits=("WAN1",), far=(VERSA_HUB,), at=0.1))
    assert (cause.title, cause.lost, cause.devices) == ("WAN circuit Internet is down at hub-1", 8, 9)


def test_versa_a_branch_that_the_manager_calls_gone():
    lost = [s for i, c in enumerate(CONTROLLERS) for s in director("controller_control_connection_loss", "branch-c", 5 + i, peer_id=c,
                                                                   hints={"reported_by": c, "session_direction": "edge_lost_controller"})]
    assert titles(director_paths(["branch-c"], by=("far",)) + lost) == titles(paths(["branch-c"], ("WAN1",), by=("far",)) + [
        s for i, c in enumerate(CONTROLLERS) for s in branch_lost("branch-c", c, 5 + i)])


# ── Palo Alto PAN-OS ─────────────────────────────────────────────────────────
# The name of a tunnel holds its own port, the serial number of the peer and the port of the peer, so the
# two ends give one tunnel two mirrored names. No message names a circuit or a provider.

SERIAL = {n: f"0072510003621{i:02d}" for i, n in enumerate([*HUBS, *BRANCHES])}


def tl(peer, port, peer_port, serials=SERIAL):
    return f"tl_01{port:02d}_{serials[peer]}_01{peer_port:02d}"


def panos(device, subtype, event, obj, text, at, serials=SERIAL, tail=True):
    """A line of the system log, in the published frame."""
    ts = t.NOW + timedelta(seconds=at)
    end = f",0,0,0,0,,{device},0,0,2026-01-02T03:00:00.000-07:00" if tail else ""
    message = (f'1,2026/01/02 03:00:00,{serials[device]},SYSTEM,{subtype},2817,2026/01/02 03:00:00,,{event},{obj},0,0,general,critical,'
               f'"{text}",7286123782408765846,0x0{end}')
    s = syslog_control_signal({"hostname": device, "appname": "unknown", "message": message, "severity": "crit", "tenant_id": "t1",
                               "timestamp": ts.isoformat()}, "t1", ts)
    return [] if s is None else [replace(s, ts=ts, attrs={**s.attrs, "origin_device": device})]


def pan_tunnel(device, name, at, state="down", **kw):
    return panos(device, "vpn", f"tunnel-status-{state}", name, f"Tunnel {name} is {state}", at, **kw)


def pan_lost(pairs, at=0.0, by=("branch", "hub"), state="down", tell=pan_tunnel):
    out = []
    for i, (branch, port, hub, hub_port) in enumerate(pairs):
        if "branch" in by:
            out += tell(branch, tl(hub, port, hub_port), at + 0.3 * i, state)
        if "hub" in by:
            out += tell(hub, tl(branch, hub_port, port), at + 0.3 * i, state)
    return out


#: Every branch reaches both hubs over both of its ports, each time over the same port of the hub.
PAN = [(b, p, h, p) for b in BRANCHES for h in HUBS for p in (1, 2)]


def pan(branch=None, port=None, hub=None):
    return [x for x in PAN if branch in (None, x[0]) and port in (None, x[1]) and hub in (None, x[2])]


def pan_trap(device, name, at, state="down"):
    base, ts = "1.3.6.1.4.1.25461.2.1.3", t.NOW + timedelta(seconds=at)
    s = trap_control_signal({"hostname": device, "device": device, "tenant_id": "t1", "timestamp": ts.isoformat(), "severity": "notice",
                             "trap_oid": f"{base}.2.0.{1790 if state == 'down' else 1789}", "event_type": "",
                             "varbinds": [{"oid": f"{base}.1.{n}.0", "value": v} for n, v in
                                          ((3, SERIAL[device]), (12, device), (301, name), (304, f"Tunnel {name} is {state}"))]}, "t1", ts)
    return [] if s is None else [replace(s, ts=ts, attrs={**s.attrs, "origin_device": device})]


BOTH_ROUTES = pytest.mark.parametrize("tell", [pan_tunnel, pan_trap], ids=["syslog", "traps"])


@BOTH_ROUTES
def test_panos_the_circuit_of_a_hub(tell):
    (cause,) = causes(pan_lost(pan(port=1, hub="hub-1"), tell=tell))
    assert cause.title == "The WAN circuit behind ethernet1/1 on hub-1 is down"
    assert (cause.lost, cause.devices) == (8, 9)


@BOTH_ROUTES
def test_panos_the_circuit_of_a_branch(tell):
    branches = pan_lost([(b, 2, h, p) for b in ("branch-c",) for h in HUBS for p in (1, 2)], tell=tell)
    assert titles(branches) == "The WAN circuit behind ethernet1/2 on branch-c is down"


def test_panos_both_ends_name_one_tunnel_and_both_routes_do():
    (said,), (heard_,) = pan_tunnel("branch-a", tl("hub-1", 1, 2), 0), pan_tunnel("hub-1", tl("branch-a", 2, 1), 0)
    (trapped_,) = pan_trap("branch-a", tl("hub-1", 1, 2), 0)
    assert said.attrs["port_path"] == heard_.attrs["port_path"] == trapped_.attrs["port_path"]
    assert (said.attrs["wan_port"], said.attrs["peer_port"], heard_.attrs["wan_port"]) == ("ethernet1/1", "ethernet1/2", "ethernet1/2")
    (cause,) = causes(pan_lost(pan(port=1, hub="hub-1")) + pan_lost(pan(port=1, hub="hub-1"), 0.1, tell=pan_trap))
    assert cause.lost == 8


def test_panos_a_hub_that_dies():
    """It sends nothing any more, so only the inventory can say whose serial number the branches name."""
    lost = pan_lost(pan(hub="hub-1"), by=("branch",))
    assert [c.title for c in causes(lost, serials=("hub-1",))] == ["hub-1 is down or cut off"]
    assert [c.title for c in causes(lost)] == [f"The device with serial number {SERIAL['hub-1']} is down or cut off"]


def pan_pair(pairs, unit="branch-c"):
    """``unit`` is one of two redundant firewalls. Its peers know the pair by the serial number of the other one."""
    sends = {**SERIAL, unit: "007251000369999"}
    return [s for i, (b, p, h, q) in enumerate(pairs) for s in (*pan_tunnel(b, tl(h, p, q), 0.3 * i, serials=sends), *pan_tunnel(h, tl(b, q, p), 0.3 * i))]


def test_panos_a_pair_of_firewalls_is_one_device():
    """Two tunnels of one branch are two losses, and not four with a hub that seems to be behind all of them."""
    assert causes(pan_pair([("branch-c", 1, "hub-1", 1), ("branch-c", 2, "hub-1", 1)])) == ()
    (cause,) = causes(pan_pair([("branch-c", 2, h, p) for h in HUBS for p in (1, 2)]))
    assert (cause.title, cause.lost) == ("The WAN circuit behind ethernet1/2 on branch-c is down", 4)
    (cause,) = causes(pan_pair(pan(port=1, hub="hub-1")))
    assert (cause.title, cause.lost, cause.devices) == ("The WAN circuit behind ethernet1/1 on hub-1 is down", 8, 9)


def test_panos_a_silent_device_is_not_taken_for_one_that_speaks():
    """branch-d is dead, and branch-c lost the same ports. The hub names both, so neither is the other."""
    lost = pan_lost(pan("branch-c", 1, "hub-1")) + pan_lost(pan("branch-d", 1, "hub-1"), by=("hub",))
    named = NetworkState(None).spelling("t1", known(), lost)["device"]
    assert (named(SERIAL["branch-c"]), named(SERIAL["branch-d"])) == ("branch-c", SERIAL["branch-d"])


def test_panos_the_port_that_took_the_circuit_down():
    port = panos("hub-1", "port", "link-change", "ethernet1/1", "ethernet1/1: Down 1Gb/s-full duplex", 0.0)
    assert titles(port + pan_lost(pan(port=1, hub="hub-1"), 0.5)) == "Port ethernet1/1 on hub-1 is down"


def test_panos_the_sdwan_interface_and_bgp_fall_with_the_tunnels():
    """One hub is lost behind both of its circuits. The interfaces over the tunnels and BGP inside them are no cause."""
    lost = pan_lost(pan(hub="hub-1"), by=("branch",))
    lost += [s for b in BRANCHES for s in panos(b, "sdwan", "sdwan-vif-status-down", "sdwan.901", "sdwan.901 is down", 6)]
    lost += [s for b in BRANCHES for s in panos(b, "routing", "routed-BGP-peer-left-established", "hub-1", "BGP peer session left established "
                                                f"state. peer name: hub-1, peer IP: {INSIDE['hub-1']}.", 60)]
    (cause,) = causes(lost, serials=("hub-1",))
    assert cause.title == "hub-1 is down or cut off"
    assert set(cause.kinds) == {"tunnel_down", "link_state_change", "bgp_adjacency_change"}


def test_panos_the_loss_of_panorama_is_no_fault_of_the_network():
    assert causes([s for i, b in enumerate(BRANCHES) for s in panos(b, "panorama-check", "panorama-check-test", "",
                                                                   "Panorama connectivity check for panorama-1 failed. Reason: timeout", i)]) == ()


def test_panos_everything_that_came_back_is_told_as_a_recovery():
    back = pan_lost(pan(port=1, hub="hub-1"), state="up")
    assert {s.kind for s in back} == {"tunnel_down_clear"} and causes(back) == ()


def test_panos_the_short_frame_of_old_releases():
    (s,) = pan_tunnel("branch-a", tl("hub-1", 1, 1), 0, tail=False)
    assert s.attrs["port_path"] == "|".join(sorted(f"{SERIAL[x]}:ethernet1/1" for x in ("branch-a", "hub-1")))


@pytest.mark.parametrize("name", ["to-hub", "tl_0101_0072_0101", "tl_101_007251000362133_0101", "tl_0101_007251000362133_0101_x"])
def test_panos_a_name_in_another_form_gives_no_port_away(name):
    (s,) = pan_tunnel("branch-a", name, 0)
    assert s.attrs["tunnel"] == name and not {"wan_port", "peer_port", "port_path"} & set(s.attrs)


def test_panos_slots_and_ports_with_two_digits():
    (s,) = pan_tunnel("branch-a", f"tl_0312_{SERIAL['hub-1']}_1020", 0)
    assert (s.attrs["wan_port"], s.attrs["peer_port"]) == ("ethernet3/12", "ethernet10/20")


def test_panos_a_serial_that_two_devices_send_names_neither():
    state = NetworkState(None)
    (a,), (b,) = pan_tunnel("branch-a", "x", 0), pan_tunnel("branch-b", "x", 0, serials={"branch-b": SERIAL["branch-a"]})
    assert state.spelling("t1", known(), [a])["device"](SERIAL["branch-a"]) == "branch-a"
    assert state.spelling("t1", known(), [a, b])["device"](SERIAL["branch-a"]) == SERIAL["branch-a"]


# ── Prisma SD-WAN ────────────────────────────────────────────────────────────
#
# A trap names both devices and the WAN network at both ends. The network has one name at all sites,
# so a network that is lost everywhere gets its own name, as a colour does at Cisco.

CGX = "1.3.6.1.4.1.50114.10.1"


def ion(device, number, values, at):
    ts = t.NOW + timedelta(seconds=at)
    s = trap_control_signal({"hostname": device, "device": device, "tenant_id": "t1", "timestamp": ts.isoformat(), "severity": "notice",
                             "trap_oid": f"{CGX}.0.{number}", "event_type": "enterprise_specific",
                             "varbinds": [{"oid": f"{CGX}.1.{k}.0", "value": v} for k, v in values.items()]}, "t1", ts)
    return [] if s is None else [replace(s, ts=ts, attrs={**s.attrs, "origin_device": device})]


def ion_link(a, net_a, b, net_b, at, state="down", bfd=False, link=None):
    return ion(a, {("up", False): 1, ("down", False): 2, ("up", True): 5, ("down", True): 6}[state, bfd],
               {"5.2": a, "5.4": b, "4.2": f"site of {a}", "4.4": f"site of {b}", "4.6": f"{net_a} line of {a}",
                "2.1": link or f"{crc32(repr(sorted([(a, net_a), (b, net_b)])).encode())}", "6.2": net_a, "6.5": net_b}, at)


#: Every branch reaches both hubs over a private network and over the internet lines of different providers.
PRIVATE = "Example MPLS"
LINE = {n: ("Alpha Internet", "Beta Broadband", "LTE & Backup")[i % 3] for i, n in enumerate([*HUBS, *BRANCHES])}
ION = [(b, n, h, m) for b in BRANCHES for h in HUBS for n, m in ((PRIVATE, PRIVATE), (LINE[b], LINE[h]))]


def ion_lost(links, at=0.0, by=("branch", "hub"), state="down", **kw):
    return [s for i, (b, n, h, m) in enumerate(links) for s in
            (ion_link(b, n, h, m, at + 0.3 * i, state, **kw) if "branch" in by else []) + (ion_link(h, m, b, n, at + 0.3 * i, state, **kw) if "hub" in by else [])]


@pytest.mark.parametrize("by", [("branch", "hub"), ("branch",)], ids=["both ends tell", "the branches tell"])
def test_prisma_a_network_that_is_lost_everywhere_has_its_name(by):
    lost = ion_lost([x for x in ION if x[1] == PRIVATE], by=by)
    assert titles(lost) == "WAN transport Example MPLS is down"
    (cause,) = causes(lost)
    assert cause.lost == 16


def test_prisma_the_line_of_one_hub():
    assert titles(ion_lost([x for x in ION if x[1] == PRIVATE and x[2] == "hub-1"])) == "WAN transport Example MPLS is down at hub-1"


def test_prisma_the_line_of_one_branch_among_different_providers():
    direct = [("branch-c", LINE["branch-c"], b, LINE[b]) for b in ("branch-a", "branch-b")]             # branches also link to each other
    lost = ion_lost([x for x in ION if x[0] == "branch-c" and x[1] != PRIVATE] + direct)
    more = ion("branch-c", 206, {"5.2": "branch-c", "4.6": "line 1", "6.2": LINE["branch-c"]}, 1.0)
    assert titles(lost + more) == f"WAN transport {LINE['branch-c']} is down at branch-c"


def test_prisma_a_hub_that_dies():
    assert titles(ion_lost([x for x in ION if x[2] == "hub-2"], by=("branch",))) == "hub-2 is down or cut off"


def test_prisma_both_ends_and_the_check_inside_name_one_link():
    a = ion_link("branch-a", PRIVATE, "hub-1", PRIVATE, 0, link="150000000000001")
    b = ion_link("hub-1", PRIVATE, "branch-a", PRIVATE, 1, bfd=True, link="150000000000001")
    assert a[0].entity_id == b[0].entity_id == a[0].attrs["wan_link"] == "branch-a/Example MPLS|hub-1/Example MPLS@150000000000001"
    assert (a[0].kind, a[0].attrs["check"], b[0].attrs["check"]) == ("tunnel_down", "link", "bfd")


def test_prisma_a_recovery_is_no_loss():
    lost = ion_lost([x for x in ION if x[1] == PRIVATE])
    assert {s.kind for s in ion_lost(ION, state="up")} == {"tunnel_down_clear"}
    assert not causes(ion_lost(ION, state="up"))
    assert causes(lost)


def test_prisma_a_private_line_that_reaches_no_data_center_blames_nobody():
    """The vendor: all data centers are out of reach over it. With one data center that can be its own line."""
    said = [s for i, b in enumerate(BRANCHES) for s in ion(b, 208, {"5.2": b, "4.6": "line 2", "6.2": PRIVATE}, 0.3 * i)]
    assert {(s.kind, s.attrs["circuit_type"]) for s in said} == {("path_check_failed", "private")}
    assert not causes(said)
    lost = ion_lost([x for x in ION if x[1] == PRIVATE and x[2] == "hub-1"])
    assert titles(lost + said) == "WAN transport Example MPLS is down at hub-1"


def test_prisma_internet_lines_of_one_provider():
    said = [s for i, b in enumerate(BRANCHES) for s in ion(b, 206, {"5.2": b, "4.6": "line 1", "6.2": "Alpha Internet"}, 0.3 * i)]
    assert titles(said) == "WAN transport Alpha Internet is down"
    assert {s.kind for s in ion("branch-a", 205, {"6.2": "Alpha Internet"}, 0)} == {"path_check_failed_clear"}


def test_prisma_a_name_with_a_colon_is_read():
    (s,) = ion_link("branch-a", "Provider: Internet", "hub-1", PRIVATE, 0, link="1")
    assert s.entity_id == "branch-a/Provider: Internet|hub-1/Example MPLS@1"


def test_prisma_names_that_hold_a_separator_are_left_out():
    (s,) = ion_link("branch-a", "A/B|C", "hub-1", PRIVATE, 0)
    assert "wan_link" not in s.attrs and s.entity_id == "branch-a"
    assert not causes([s])


def test_prisma_a_routing_neighbor():
    (s,) = ion("hub-1", 102, {"5.2": "hub-1", "3.3": "192.0.2.77", "3.4": "bgp"}, 0)
    assert (s.kind, s.attrs["peer"], s.attrs["state"]) == ("bgp_adjacency_change", "192.0.2.77", "down")


# ── Prisma SD-WAN, by its cloud controller only ──────────────────────────────

def cloud(kind, near, far, name, at, scheme="wan_link", works=(), **k):
    """An event as the connector hands it on (src/backend/nms/sdwan_state_events.go): one for each end of a link."""
    ts = t.NOW + timedelta(seconds=at)
    out = []
    for i, (me, peer) in enumerate(((near, far), (far, near))):
        s = controller_event_to_signal({"tenant_id": "t1", "integration_id": "int-1", "source_system": "prisma_sdwan", "vendor": "paloalto",
                                        "product": "Palo Alto Prisma SD-WAN", "event_id": f"{name}|{kind}|{i}|{at}", "event_time": ts.isoformat(),
                                        "normalized_event_type": kind, "severity": "high", "device_id": me, "peer_id": peer, "tunnel_id": name,
                                        "correlation_hints": {"state_kind": "wan_link", **({"tunnel_scheme": scheme} if scheme else {}),
                                                              **({"end_works": "true"} if me in works else {})}, **k}, ts)
        out += [] if s is None else [replace(s, ts=ts, attrs={**s.attrs, "origin_device": me})]
    return out


def link_name(b, n, h, m, link):
    return "|".join(sorted((f"{b}/{n}", f"{h}/{m}"))) + f"@{link}"


def cloud_lost(links, at=0.0, kind="controller_tunnel_state"):
    """One poll sees all of them at one time, and it sees which ends still have a link that is up."""
    works = {end for x in ION if x not in links for end in (x[0], x[2])}
    return [s for i, (b, n, h, m) in enumerate(links) for s in cloud(kind, b, h, link_name(b, n, h, m, 100 + i), at, works=works)]


@pytest.mark.parametrize("gone, title", [
    (lambda x: x[1] == PRIVATE, "WAN transport Example MPLS is down"),
    (lambda x: x[1] == PRIVATE and x[2] == "hub-1", "WAN transport Example MPLS is down at hub-1"),
    (lambda x: x[2] == "hub-2", "hub-2 is down or cut off"),
], ids=["everywhere", "at one hub", "a hub"])
def test_prisma_the_cloud_alone_tells_what_the_traps_tell(gone, title):
    links = [x for x in ION if gone(x)]
    (cause,), (same,) = causes(cloud_lost(links)), causes(ion_lost(links, by=("branch",) if title.startswith("hub") else ("branch", "hub")))
    assert (cause.title, cause.lost) == (same.title, same.lost) and cause.title == title


def test_prisma_the_cloud_and_the_traps_name_one_link():
    """A customer who has both routes gets each link once. The name is the one of the connector's own test."""
    (trap,) = ion_link("branch-1-ion", PRIVATE, "hub-1-ion", PRIVATE, 0, link="17000000000000051")
    said = cloud("controller_tunnel_state", "branch-1-ion", "hub-1-ion", "branch-1-ion/Example MPLS|hub-1-ion/Example MPLS@17000000000000051", 1)
    assert {s.entity_id for s in said} == {trap.entity_id}
    links = [x for x in ION if x[1] == PRIVATE]
    traps = [s for i, (b, n, h, m) in enumerate(links) for s in ion_link(b, n, h, m, 0.1, link=str(100 + i))]
    (cause,) = causes(cloud_lost(links) + traps)
    assert cause.lost == len(links)


def test_prisma_a_link_that_is_switched_off_or_back_is_no_loss():
    links = [x for x in ION if x[1] == PRIVATE]
    for kind in ("bfd_admin_down", "controller_tunnel_state_clear"):
        assert causes(cloud_lost(links, kind=kind)) == ()


def test_prisma_links_without_their_names_are_not_counted():
    assert causes([s for i, b in enumerate(BRANCHES) for s in cloud("controller_alarm", b, "hub-1", "", i, scheme="")]) == ()


def test_prisma_the_events_of_the_cloud_do_not_change_the_cause():
    """The controller has an alarm of its own for every lost link. It names a site and nothing more."""
    links = [x for x in ION if x[1] == PRIVATE]
    alarms = [s for i, (b, *_) in enumerate(links) for s in cloud("controller_alarm", b, "hub-1", "", 1 + i, scheme="", severity="crit")]
    assert titles(cloud_lost(links) + alarms) == "WAN transport Example MPLS is down"
