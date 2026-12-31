# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""What the network says now: is what these events lost still down?"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone

import pytest

from entity_resolver import EntityResolver
from network_state import MAX_FACTS_AGE_S, NetworkState

NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
AT = NOW.timestamp()
NOBODY = EntityResolver.from_rows([], [], [])
A, B, C = "10.0.0.1/net-one|10.0.0.2/net-one", "10.0.0.1/net-one|10.0.0.3/net-one", "10.0.0.2/net-one|10.0.0.3/net-one"


def tunnel(tid, state, tenant="a", **more):
    return {"tenant_id": tenant, "fact": "tunnel", "tunnel": tid, "state": state, **more}


def lost(tid, kind="controller_bfd_down"):
    return {"kind": kind, "entity_id": "x", "metric_name": "", "attrs": {"tunnel_id": f"{tid}@ci"}}


@pytest.fixture()
def net(tmp_path):
    return NetworkState(tmp_path / "facts.json")


def read(net, *rows, as_of=NOW):
    net.path.write_text(json.dumps({"as_of": as_of.isoformat(), "facts": list(rows)}), encoding="utf-8")
    os.utime(net.path, (net._mtime + 10, net._mtime + 10))
    return net.refresh()


def test_what_the_case_lost_and_is_down_now(net):
    read(net, tunnel(A, "down"), tunnel(B, "up"), tunnel(C, "down"))
    assert net.still_down("a", [lost(A), lost(B)], AT, NOBODY) == (f"tunnel:{A}",)


def test_a_tunnel_that_left_every_list_is_still_down(net):
    read(net, tunnel(A, "down", last_seen=NOW.isoformat()))
    assert net.still_down("a", [lost(A)], AT, NOBODY)


@pytest.mark.parametrize("state", ["up", "at rest", "listed", ""])
def test_nothing_else_counts_as_down(net, state):
    read(net, tunnel(A, state))
    assert net.still_down("a", [lost(A)], AT, NOBODY) == ()


def test_a_recovered_tunnel_that_failed_again_is_down(net):
    read(net, tunnel(A, "down"))
    assert net.still_down("a", [lost(A), lost(A, "controller_bfd_down_clear")], AT, NOBODY)


def test_a_case_about_something_else_is_not_held_by_it(net):
    read(net, tunnel(A, "down"))
    assert net.still_down("a", [{"kind": "cpu_high", "entity_id": "10.0.0.1", "metric_name": "", "attrs": {}}], AT, NOBODY) == ()


def test_a_connection_told_without_its_transport_is_the_one_the_edge_lists(net):
    """The edge's list names the transport of a lost connection, the message did not."""
    read(net, {"tenant_id": "a", "fact": "controller session", "device": "e1", "controller": "c1",
               "transport": "net-one", "state": "down"})
    event = {"kind": "controller_control_connection_loss", "entity_id": "e1", "metric_name": "",
             "attrs": {"peer_type": "vsmart", "origin_device": "e1", "peer": "c1"}}
    assert net.still_down("a", [event], AT, NOBODY)


def test_an_old_reading_does_not_know(net):
    read(net, tunnel(A, "down"))
    assert net.still_down("a", [lost(A)], AT + MAX_FACTS_AGE_S, NOBODY)
    assert net.still_down("a", [lost(A)], AT + MAX_FACTS_AGE_S + 1, NOBODY) == ()


def test_another_tenants_lost_tunnel_says_nothing(net):
    """§3a: the same addresses in two tenants."""
    assert read(net, tunnel(A, "down", tenant="b"), tunnel(A, "up")) == ("a", "b")
    assert net.still_down("a", [lost(A)], AT, NOBODY) == ()
    assert net.still_down("b", [lost(A)], AT, NOBODY)
    assert net.still_down("", [lost(A)], AT, NOBODY) == () == net.still_down("global", [lost(A)], AT, NOBODY)


def test_an_unreadable_file_changes_nothing(net):
    read(net, tunnel(A, "down"))
    net.path.write_text('{"as_of": "odd", "facts": []}', encoding="utf-8")
    os.utime(net.path, (AT, AT))
    assert net.refresh() == () and net.errors == 1
    assert net.still_down("a", [lost(A)], AT, NOBODY)
