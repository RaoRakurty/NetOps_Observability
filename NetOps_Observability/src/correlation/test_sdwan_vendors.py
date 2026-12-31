# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""Invented SD-WANs of other vendors, told in the vendor's own messages, and the case each fault must open.

The expected answers were written before the first run and follow from the network
(docs/design/sdwan-vendors-2026-12-31.md). Every message goes through the parser: nothing is handed
to the engine that a device would not send."""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import timedelta

import pytest

import common_cause as cc
import dependencies as d
import test_common_cause as t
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


def causes(events, addresses=True):
    state = NetworkState(None)
    resolver = known(addresses)
    spelling = state.spelling("t1", resolver)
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
