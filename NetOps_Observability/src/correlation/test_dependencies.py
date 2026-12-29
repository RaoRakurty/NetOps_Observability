# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""The dependency table and its reader, on invented networks."""
from __future__ import annotations

import io
import itertools
import json
import re
import tokenize
from pathlib import Path

import pytest

import dependencies as d
from shared_cause import shared_causes

TABLE = d.load_table()
EDGES = [f"10.0.0.{i}" for i in range(1, 8)]


def ev(kind, entity="x", **attrs):
    return {"kind": kind, "entity_id": entity, "attrs": attrs}


def tid(a, b, t, u=None):
    return "|".join(sorted((f"{a}/{t}", f"{b}/{u or t}")))


def answer(records, state="down", **kw):
    return shared_causes(d.situations(TABLE, records, **kw)[state])


def causes(records, state="down", **kw):
    return [c.object for c in answer(records, state, **kw).causes]


def links(*transports):
    return [{"a": tid(a, b, t) + "@ci", "b": a} for a, b in itertools.combinations(EDGES, 2) for t in transports]


@pytest.mark.parametrize("name", ["net-one", "net-two", "net-five"])
def test_any_transport_is_named_as_the_devices_call_it(name):
    lost = [ev("controller_bfd_down", tunnel_id=tid(a, b, name) + "@ci") for a, b in itertools.combinations(EDGES, 2)]
    (c,) = answer(lost, links=links("net-one", "net-two", "net-three", "net-four", "net-five")).causes
    assert (c.object, c.tested, c.instead) == (f"transport:{name}", True, ())


def test_without_a_list_of_tunnels_the_answer_is_marked_as_not_tested():
    lost = [ev("controller_bfd_down", tunnel_id=tid(a, b, "net-one")) for a, b in itertools.combinations(EDGES, 2)]
    (c,) = answer(lost).causes
    assert c.object == "transport:net-one" and not c.tested


def test_a_transport_lost_at_one_site_is_named_there():
    lost = [ev("controller_bfd_down", tunnel_id=tid(EDGES[0], b, "net-two")) for b in EDGES[1:]]
    (c,) = answer(lost, links=links("net-one", "net-two")).causes
    assert (c.object, c.instead) == (f"underlay:net-two@{EDGES[0]}", ())


def test_a_transport_can_be_degraded_with_nothing_down():
    slow = [ev("tunnel_degraded", tunnel_id=tid(a, b, "net-one")) for a, b in itertools.combinations(EDGES, 2)]
    assert set(d.situations(TABLE, slow)) == {"degraded"}
    assert causes(slow, "degraded", links=links("net-one", "net-two")) == ["transport:net-one"]


def test_a_controller_that_fails_over_every_transport_is_the_controller():
    lost = [ev("controller_control_connection_loss", origin_device=f"e{i}", peer="ctl", local_color=f"{t}(4)")
            for i in range(1, 6) for t in ("net-one", "net-two")]
    assert causes(lost) == ["device:ctl"]


def test_a_controller_reached_over_another_transport_is_not_the_cause():
    lost = [ev("controller_control_connection_loss", origin_device=f"e{i}", peer="ctl", local_color="net-one") for i in range(1, 6)]
    back = [ev("controller_control_connection_loss_clear", origin_device="e1", peer="ctl", local_color="net-two")]
    a = answer(lost + back)
    assert [c.object for c in a.causes] == ["transport:net-one"] and "device:ctl" in dict(a.ruled_out)


def test_a_message_without_the_transport_gives_way_to_one_that_names_it():
    both = [ev("controller_control_connection_loss", origin_device="e1", peer="ctl", local_color="net-one"),
            ev("controller_control_connection_loss", origin_device="e1", peer="ctl")]
    assert d.situations(TABLE, both)["down"].failed == {"controller session:net-one@e1>ctl"}


@pytest.mark.parametrize("kind,peer", [("bgp_adjacency_change", "peer"), ("ospf_adjacency_change", "peer"),
                                       ("isis_adjacency_change", "peer"), ("vtep_state_change", "vtep")])
def test_a_device_that_all_the_others_lost_is_named(kind, peer):
    lost = [ev(kind, f"r{i}", origin_device=f"r{i}", **{peer: "hub"}) for i in range(1, 7)]
    assert causes(lost) == ["device:hub"]


def test_one_device_under_two_names_is_one_object():
    lost = [ev("bgp_adjacency_change", f"r{i}", origin_device=f"r{i}", peer=p) for i, p in enumerate(["192.0.2.1", "hub", "HUB"])]
    assert causes(lost, known_as={"192.0.2.1": "hub", "HUB": "hub"}) == ["device:hub"]


@pytest.mark.parametrize("record", [{}, {"kind": 7}, {"kind": "controller_bfd_down"}, ev("controller_bfd_down", tunnel_id=None),
                                    ev("controller_bfd_down", tunnel_id="a|b"), ev("controller_bfd_down", tunnel_id="x" * 9999),
                                    {"kind": "bgp_adjacency_change", "entity_id": "r1", "attrs": "text"}, ev("not_in_the_table")])
def test_an_event_that_names_no_object_is_left_out(record):
    assert d.situations(TABLE, [record]) == {}


# ── the table ────────────────────────────────────────────────────────────────

def _load(tmp_path, change):
    raw = json.loads(d.TABLE_FILE.read_text(encoding="utf-8"))
    change(raw)
    p = tmp_path / "t.json"
    p.write_text(json.dumps(raw), encoding="utf-8")
    return d.load_table(p)


@pytest.mark.parametrize("change,says", [
    (lambda r: r["objects"]["tunnel"].update(source=" "), "no source"),
    (lambda r: r["objects"]["tunnel"].update(needs=[["nothing:{a}"]]), "unknown object"),
    (lambda r: r["objects"]["tunnel"].update(needs=[["device:{zz}"]]), "does not have"),
    (lambda r: r["objects"]["device"].update(needs=[["port:{device}"]]), "needs itself"),
    (lambda r: r["events"].append({"kinds": ["k"], "state": "down", "object": "port", "read": [{"entity_id": "(?P<device>.+)"}]}), "does not give"),
])
def test_a_table_that_contradicts_itself_is_refused(tmp_path, change, says):
    with pytest.raises(d.TableError, match=says):
        _load(tmp_path, change)


def test_a_new_technology_needs_rows_only(tmp_path):
    def change(r):
        r["objects"]["feed"] = {"id": "(?P<feed>.+)", "needs": [], "source": "invented"}
        r["objects"]["shelf"] = {"id": "(?P<shelf>[^/]+)/(?P<x>[^/]+)/(?P<y>.+)", "needs": [["feed:{x}", "feed:{y}"]], "source": "invented"}
        r["events"].append({"kinds": ["shelf_dark"], "state": "down", "object": "shelf",
                            "read": [{"attrs.s": "(?P<shelf>.+)", "attrs.x": "(?P<x>.+)", "attrs.y": "(?P<y>.+)"}]})
    t = _load(tmp_path, change)
    s = d.situations(t, [ev("shelf_dark", s=f"s{i}", x="left", y="right") for i in range(4)])["down"]
    # Two feeds, one is enough: neither alone explains a dark shelf.
    assert "feed:left" not in {c.object for c in shared_causes(s).causes if len(c.explains) == 4}


def test_the_code_names_no_technology():
    """Every word of the table (kinds, objects, names in ids) and the usual names of vendors and
    protocols. A new row must never need a change here."""
    raw = json.loads(d.TABLE_FILE.read_text(encoding="utf-8"))
    words = {k for e in raw["events"] for k in e["kinds"]} | set(raw["objects"]) - {"device", "port"}
    words |= set("bfd bgp ospf isis vxlan vtep evpn ipsec sdwan sd-wan viptela cisco juniper arista nokia mpls internet lte "
                 "wan tunnel vsmart vmanage vbond radius dhcp dns wireless cloud aws azure gcp lab color colour tloc".split())
    for name in ("shared_cause.py", "dependencies.py"):
        src = Path(d.__file__).with_name(name).read_text(encoding="utf-8")
        code = " ".join(t.string.lower() for t in tokenize.generate_tokens(io.StringIO(src).readline)
                        if t.type != tokenize.COMMENT)
        found = {w for w in words if re.search(rf"(?<![a-z]){re.escape(w)}(?![a-z])", code)}
        assert not found, f"{name} names {sorted(found)}"
