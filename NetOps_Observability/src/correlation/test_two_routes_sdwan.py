# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""Cisco SD-WAN is collected from the devices or from the manager, seldom from both (owner,
2026-12-30). Each route must find the cause alone, and the two must agree.

The events of the manager are the ones its connector makes (src/backend/nms/vmanage_outage_test.go
writes the file), so this is the whole way from what vManage says to the name of the case."""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from controller_events import controller_event_to_signal
from producers import parse_event_ts
from test_common_cause import NOW, bfd, cases, control, judge, title, up

TOLD = json.loads((Path(__file__).parents[1] / "backend" / "testdata" / "vmanage_outage.golden.json").read_text(encoding="utf-8"))


def by_the_manager(name):
    out = []
    for ev in TOLD[name]:
        ts = parse_event_ts(ev["event_time"], reference=NOW)
        # The bus adds the instance: two managers of one customer may use the same addresses.
        s = controller_event_to_signal({**ev, "controller_instance": ev["integration_id"]}, ts)
        assert s is not None
        out.append(replace(s, ts=ts, attrs={**s.attrs, "origin_device": ev["device_id"]}))
    return out


def by_the_devices(name):
    """The same reports as each device writes them to its log."""
    rows = []
    for i, ev in enumerate(TOLD[name]):
        said = dict(x.split("=", 1) for x in ev["message"].split(" ", 1)[1].split("; "))
        rows.append(bfd(ev["device_id"], ev["peer_id"], said["local-color"], i * 0.1, said["new-state"]))
    return rows


@pytest.mark.parametrize("name, cause, lost", [
    ("a transport everywhere", "WAN transport biz-internet is down", 6),
    ("a transport at one site", "WAN transport biz-internet is down at 10.0.0.1", 3),
    ("a dead edge", "10.0.0.4 is down or cut off", 6),
])
def test_each_route_alone_finds_the_cause(name, cause, lost):
    manager, devices = by_the_manager(name), by_the_devices(name)
    (a,), (b,) = judge(manager), judge(devices)
    assert (a.title, a.lost, a.devices) == (b.title, b.lost, b.devices) == (cause, lost, len({s.attrs["origin_device"] for s in devices}))
    (one,), (other,) = cases(manager), cases(devices)
    assert title(one) == title(other) == cause


@pytest.mark.parametrize("name", ["back again", "switched off", "idle, built on need"])
def test_what_is_no_loss_on_one_route_is_none_on_the_other(name):
    assert judge(by_the_manager(name)) == () and cases(by_the_manager(name)) == []


@pytest.mark.parametrize("name", ["a dead controller", "a dead controller, by its own word"])
def test_a_dead_controller_is_found_on_both_routes(name):
    manager = by_the_manager(name)
    edges = sorted({s.attrs["origin_device"] for s in manager})
    devices = [control(e, "10.0.9.1", c, i * 0.1) for i, (e, c) in enumerate((e, c) for e in edges for c in ("biz-internet", "mpls"))]
    (a,), (b,) = judge(manager), judge(devices)
    assert (a.title, a.lost, a.devices) == (b.title, b.lost, b.devices) == ("10.0.9.1 is down or cut off", 8, 4)
    assert title(cases(manager)[0]) == title(cases(devices)[0]) == a.title


def test_a_customer_with_both_routes_gets_one_case_and_each_tunnel_once():
    name = "a transport everywhere"
    both = by_the_manager(name) + by_the_devices(name)
    (cause,), (case,) = judge(both), cases(both)
    assert cause.lost == 6 and title(case) == "WAN transport biz-internet is down"


def test_the_other_transport_that_works_supports_it_on_both_routes():
    name = "a transport everywhere"
    edges = sorted({ev["device_id"] for ev in TOLD[name]})
    pairs = [(a, b) for a in edges for b in edges if a < b]
    known = up("mpls", pairs) + [{**f, "state": "listed"} for f in up("biz-internet", pairs)]
    for route in (by_the_manager, by_the_devices):
        assert cases(route(name))[0].ranking.hypotheses[0].confidence_label() == "suspected"
        assert cases(route(name), known)[0].ranking.hypotheses[0].confidence_label() == "likely", route.__name__
