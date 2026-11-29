# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""Tracker 374 on RECORDED lab evidence: one port, three lanes, one node.

test_source_parity_e7.py proves D1/D2/D4 with SYNTHETIC syslog messages under a
recorded hostname, because the lab's BGP session never came up and logged no
transition. This file replaces "synthetic" with "recorded" for D2 and D4: on
2026-11-29 cEDGE-40 (inventory id cedge-40-fdf7b64f, management address
192.168.222.107) reloaded, and the platform recorded the SAME two port
transitions on two lanes — its IOS-XE syslog line and its IF-MIB linkUp trap —
plus the box's rows of the API-exported entity_resolver.json
(fixtures/source_parity/cedge40_link_20261129.json, see its `_recorded`).

What the recording showed, and what is pinned here:

  * D2 — the syslog lane names the box by its management ADDRESS
    (`192.168.222.107:<port>`), the trap lane by its inventory id. With stage [1]
    identity canonicalisation (CORR_IDENTITY_CANON) both are the inventory id.
  * D4 — `Tunnel1` (syslog, trap ifDescr) and `Tu1` (IF-MIB ifName, the metric
    lane) are one key (`tu1`) under canonicalisation: three lanes, one node.
  * A defect no synthetic vector had: the syslog rule cut a port name at its first
    SPACE, so cEDGE-40's "Line protocol on Interface SDWAN System Intf IDB" became
    port `SDWAN` while the same transition's trap names `SDWAN System Intf IDB`
    (ifDescr). Fixed in telemetry-catalog/events.yaml (syslog.link.state_change
    takes a multi-word name up to ", changed state"); with it, syslog and trap
    are one node under canonicalisation.
  * Still divergent, declared (KNOWN_ON): the metric lane keys that port by IF-MIB
    ifName `Sdwan-intf`, which shares no spelling with ifDescr and which the
    inventory export does not carry (entity_resolver.json `ifindex` rows hold
    ifName only). Joining it needs ifDescr in the export.

A ratchet like E7's: every observed divergence must be declared, and a declared
one that stops reproducing fails too.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone

import pytest

import main
import producers as P
import signals
from canon import canonicalize_series
from entity_resolver import identity_resolver_for
from signals import set_identity_canon, set_origin_observer, set_series_admission

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURE = os.path.join(HERE, "fixtures", "source_parity", "cedge40_link_20261129.json")
TENANT = "t_lab"
DEVICE = "cedge-40-fdf7b64f"
MGMT = "192.168.222.107"
INGEST = datetime(2026, 11, 29, 4, 0, tzinfo=timezone.utc)  # after every recorded event

with open(FIXTURE, encoding="utf-8") as _fh:
    REC = json.load(_fh)

# port -> its IF-MIB ifName as the metric lane reports it (the fixture's ifindex rows)
PORTS = {"Tunnel1": ("9", "Tu1"), "SDWAN System Intf IDB": ("12", "Sdwan-intf")}

KNOWN_DIVERGENCES = {
    "syslog_names_the_box_by_its_address:Tunnel1": "D2 (tracker 374), healed by CORR_IDENTITY_CANON",
    "syslog_names_the_box_by_its_address:SDWAN System Intf IDB": "D2 (tracker 374), healed by CORR_IDENTITY_CANON",
    "metric_port_spelling_differs:Tunnel1": "D4 (tracker 374): ifName Tu1 vs Tunnel1, healed by CORR_IDENTITY_CANON",
    "metric_port_spelling_differs:SDWAN System Intf IDB": "D4 (tracker 374): ifName Sdwan-intf vs ifDescr",
}
KNOWN_DIVERGENCES_ON = {
    "metric_port_spelling_differs:SDWAN System Intf IDB": (
        "tracker 374: IF-MIB ifName `Sdwan-intf` shares no spelling with ifDescr `SDWAN System Intf "
        "IDB` (trap, syslog), and entity_resolver.json's ifindex rows carry ifName only — joining it "
        "needs ifDescr in the inventory export"),
}


@pytest.fixture(autouse=True)
def _restore(monkeypatch):
    prev = (signals.origin_observer_enabled(), signals.series_admission_enabled(),
            signals.identity_canon_requested())
    res = identity_resolver_for(REC["inventory"], TENANT)
    monkeypatch.setattr(main, "cached_identity_resolver_for",
                        lambda tenant: res if tenant == TENANT else identity_resolver_for({}, tenant))
    monkeypatch.setattr(main, "IDENTITY_CANON_COUNTS", {})
    yield
    set_origin_observer(prev[0])
    set_series_admission(prev[1])
    set_identity_canon(prev[2])


def held(sig, canon: bool):
    """What the engine's window holds for a lane's signal (`main.buffer_signal`)."""
    set_origin_observer(canon)
    set_series_admission(canon)
    set_identity_canon(canon)
    assert main.identity_canon_enabled() is canon
    main.WINDOW_BUFFER.clear()
    main._BUFFERED_ID_ORDER.clear()
    main._BUFFERED_IDS.clear()
    main.buffer_signal(sig)
    return main.WINDOW_BUFFER[-1]


def syslog_signal(port: str):
    rec = next(r for r in REC["syslog"] if f"Interface {port}," in r["message"])
    sig = P.syslog_control_signal(dict(rec), TENANT, INGEST)
    assert sig is not None, rec["message"]
    return sig


def trap_signal(port: str):
    rec = next(t for t in REC["traps"] if any(v.get("value") == port for v in t["varbinds"]))
    sig = P.trap_control_signal(dict(rec), TENANT, INGEST)
    assert sig is not None, port
    return sig


def metric_key(port: str, canon: bool) -> str:
    index, if_name = PORTS[port]
    ev = {"device": DEVICE, "signal_family": "interface", "if_name": if_name, "index": index,
          "metric": "device_if_oper_status"}
    entity_id, _etype, _kp, tokens = main.metric_identity(ev)
    if not canon:
        return entity_id
    return canonicalize_series(ev, entity_id, tokens, main.cached_identity_resolver_for(TENANT),
                               TENANT).entity_id


def observed(canon: bool) -> set[str]:
    seen: set[str] = set()
    for port in PORTS:
        s = held(syslog_signal(port), canon)
        t = held(trap_signal(port), canon)
        if s.entity_id.split(":", 1)[0] != t.entity_id.split(":", 1)[0]:
            seen.add(f"syslog_names_the_box_by_its_address:{port}")
        if s.entity_id.split(":", 1)[1] != t.entity_id.split(":", 1)[1]:
            seen.add(f"syslog_port_spelling_differs:{port}")
        if metric_key(port, canon) != t.entity_id:
            seen.add(f"metric_port_spelling_differs:{port}")
    return seen


# ── the fixture is what it claims to be ──────────────────────────────────────

def test_the_fixture_is_two_transitions_recorded_on_two_lanes() -> None:
    assert [r["hostname"] for r in REC["syslog"]] == [MGMT, MGMT]
    assert {t["device"] for t in REC["traps"]} == {DEVICE}
    assert {t["trap_name"] for t in REC["traps"]} == {"linkUp"}
    for port in PORTS:
        assert sum(f"Interface {port}," in r["message"] for r in REC["syslog"]) == 1
        assert sum(any(v.get("value") == port for v in t["varbinds"]) for t in REC["traps"]) == 1
    devices = REC["inventory"]["devices"][TENANT]
    assert devices == [{**devices[0], "device": DEVICE, "mgmt_ip": MGMT, "tenant_id": TENANT}]
    ifnames = {r["ifindex"]: r["ifname"] for r in REC["inventory"]["ifindex"][TENANT]}
    assert {idx: ifnames[idx] for idx, _n in PORTS.values()} == {idx: n for idx, n in PORTS.values()}


# ── the parser defect the recording found ────────────────────────────────────

def test_a_port_name_with_spaces_is_kept_whole() -> None:
    """cEDGE-40's own line: the syslog port must be the trap's ifDescr, not `SDWAN`."""
    sig = syslog_signal("SDWAN System Intf IDB")
    assert sig.entity_id == f"{MGMT}:SDWAN System Intf IDB"
    assert sig.attrs["interface"] == "SDWAN System Intf IDB"
    assert sig.attrs["state"] == "up" and sig.kind == "link_state_change_clear"


@pytest.mark.parametrize("line,port,state", [
    ("%LINK-3-UPDOWN: Interface GigabitEthernet1, changed state to down", "GigabitEthernet1", "down"),
    ("%LINEPROTO-5-UPDOWN: Line protocol on Interface Ethernet1, changed state to up", "Ethernet1", "up"),
    (("%PKT_INFRA-LINEPROTO-5-UPDOWN : Line protocol on Interface GigabitEthernet0/0/0/0, changed "
      "state to Down"), "GigabitEthernet0/0/0/0", "down"),
    ("%LINK-5-CHANGED: Interface Port-channel1, changed state to administratively down", "Port-channel1", "down"),
    ("%LINEPROTO-5-UPDOWN: Line protocol on Interface SDWAN System Intf IDB, changed state to down",
     "SDWAN System Intf IDB", "down"),
    # No ", changed state" terminator: the single-word form still names the port.
    ("%LINK-3-UPDOWN: Interface Gi1 is down", "Gi1", "down"),
])
def test_single_word_names_are_unchanged_and_multi_word_names_are_whole(line, port, state) -> None:
    tag = line.split(":", 1)[0].strip()
    fac, _sev, mnem = tag[1:].split("-")[-3:]
    sig = P.syslog_control_signal({"hostname": "r1", "message": line, "facility": fac,
                                   "event_type": mnem.lower(), "timestamp": "2026-11-29T03:50:41Z"},
                                  TENANT, INGEST)
    assert sig is not None and sig.entity_id == f"r1:{port}" and sig.attrs["state"] == state


def test_a_name_never_swallows_the_rest_of_the_line() -> None:
    line = ("%LINEPROTO-5-UPDOWN: Line protocol on Interface a b c d e f g h i j, changed state to up")
    sig = P.syslog_control_signal({"hostname": "r1", "message": line, "facility": "LINEPROTO",
                                   "event_type": "updown", "timestamp": "2026-11-29T03:50:41Z"},
                                  TENANT, INGEST)
    assert sig is not None and sig.entity_id == "r1:a"   # > 8 words: the single-word form


# ── the ratchet ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize("canon,declared", [(False, KNOWN_DIVERGENCES), (True, KNOWN_DIVERGENCES_ON)],
                         ids=["canon_off", "canon_on"])
def test_every_recorded_divergence_is_declared_and_every_declaration_holds(canon, declared) -> None:
    seen = observed(canon)
    assert seen - set(declared) == set(), f"undeclared divergence(s): {sorted(seen - set(declared))}"
    assert set(declared) - seen == set(), f"declared but healed — delete: {sorted(set(declared) - seen)}"


def test_with_canon_on_syslog_and_trap_are_one_node_for_both_recorded_ports() -> None:
    for port in PORTS:
        s, t = held(syslog_signal(port), True), held(trap_signal(port), True)
        assert s.entity_id == t.entity_id, (port, s.entity_id, t.entity_id)
        assert s.entity_id.startswith(f"{DEVICE}:")
        assert s.attrs.get("canon", {}).get("raw") == f"{MGMT}:{port}"


def test_tunnel1_is_one_node_across_syslog_trap_and_metric() -> None:
    keys = {held(syslog_signal("Tunnel1"), True).entity_id, held(trap_signal("Tunnel1"), True).entity_id,
            metric_key("Tunnel1", True)}
    assert keys == {f"{DEVICE}:tu1"}


def test_canon_off_is_what_the_lanes_send() -> None:
    """Flag OFF the window holds each lane's own spelling — byte-for-byte the producer's."""
    for port in PORTS:
        assert held(syslog_signal(port), False).entity_id == f"{MGMT}:{port}"
        assert held(trap_signal(port), False).entity_id == f"{DEVICE}:{port}"
