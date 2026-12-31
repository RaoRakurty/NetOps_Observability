# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""The dependency table and its reader, on invented networks."""
from __future__ import annotations

import io
import itertools
import json
import re
import tokenize
from datetime import datetime, timezone
from pathlib import Path

import pytest

import dependencies as d
from producers import syslog_control_signal
from shared_cause import shared_causes

TABLE = d.load_table()
EDGES = [f"10.0.0.{i}" for i in range(1, 8)]


def ev(kind, entity="x", **attrs):
    return {"kind": kind, "entity_id": entity, "attrs": attrs}


def tid(a, b, t, u=None):
    return "|".join(sorted((f"{a}/{t}", f"{b}/{u or t}")))


def answer(records, state="down", **kw):
    return shared_causes(d.situations(TABLE, records, **kw)[state])


def over(edge, port, transport, **kw):
    return {"fact": "transport port", "device": edge, "port": port, "transport": transport, **kw}


def find(table, records, facts=(), state="down"):
    return shared_causes(d.situations(table, records, facts=facts)[state]).causes


def causes(records, state="down", **kw):
    return [c.object for c in answer(records, state, **kw).causes]


def links(*transports):
    return [{"fact": "tunnel", "tunnel": tid(a, b, t), "state": "listed"} for a, b in itertools.combinations(EDGES, 2) for t in transports]


@pytest.mark.parametrize("name", ["net-one", "net-two", "net-five"])
def test_any_transport_is_named_as_the_devices_call_it(name):
    lost = [ev("controller_bfd_down", tunnel_id=tid(a, b, name) + "@ci") for a, b in itertools.combinations(EDGES, 2)]
    (c,) = answer(lost, facts=links("net-one", "net-two", "net-three", "net-four", "net-five")).causes
    assert (c.object, c.tested, c.instead) == (f"transport:{name}", True, ())


def test_without_a_list_of_tunnels_the_answer_is_marked_as_not_tested():
    lost = [ev("controller_bfd_down", tunnel_id=tid(a, b, "net-one")) for a, b in itertools.combinations(EDGES, 2)]
    (c,) = answer(lost).causes
    assert c.object == "transport:net-one" and not c.tested


def test_a_transport_lost_at_one_site_is_named_there():
    lost = [ev("controller_bfd_down", tunnel_id=tid(EDGES[0], b, "net-two")) for b in EDGES[1:]]
    (c,) = answer(lost, facts=links("net-one", "net-two")).causes
    assert (c.object, c.instead) == (f"underlay:net-two@{EDGES[0]}", ())


def test_a_transport_can_be_degraded_with_nothing_down():
    slow = [ev("tunnel_degraded", tunnel_id=tid(a, b, "net-one")) for a, b in itertools.combinations(EDGES, 2)]
    assert set(d.situations(TABLE, slow)) == {"degraded"}
    assert causes(slow, "degraded", facts=links("net-one", "net-two")) == ["transport:net-one"]


def test_a_controller_that_fails_over_every_transport_is_the_controller():
    lost = [ev("controller_control_connection_loss", origin_device=f"e{i}", peer="ctl", local_color=f"{t}(4)")
            for i in range(1, 6) for t in ("net-one", "net-two")]
    assert causes(lost) == ["device:ctl"]


def test_a_controller_reached_over_another_transport_is_not_the_cause():
    lost = [ev("controller_control_connection_loss", origin_device=f"e{i}", peer="ctl", local_color="net-one") for i in range(1, 6)]
    back = [ev("controller_control_connection_loss_clear", origin_device="e1", peer="ctl", local_color="net-two")]
    a = answer(lost + back)
    assert [c.object for c in a.causes] == ["transport:net-one"] and "device:ctl" in dict(a.ruled_out)


def test_the_one_who_reports_a_lost_session_does_not_change_what_was_lost():
    """An edge names its own transport as the local colour. A controller names the edge's as
    the far one, and its own is only "default". The manager's events carry it as a hint."""
    loss = "controller_control_connection_loss"
    by_edge = ev(loss, origin_device="e1", peer="ctl", peer_type="vsmart(3)", local_color="net-one(4)", remote_color="default(1)")
    by_controller = ev(loss, origin_device="ctl", peer="e1", peer_type="vedge(1)", local_color="default(1)", remote_color="net-one(4)")
    by_manager = ev(loss, origin_device="e1", peer_id="ctl", correlation_hints={"state_kind": "control_conn", "transport": "net-one"})
    for r in (by_edge, by_controller, by_manager):
        assert d.situations(TABLE, [r])["down"].failed == {"controller session:net-one@e1>ctl"}


def test_a_lost_routing_session_is_not_a_lost_connection():
    loss = "controller_control_connection_loss"
    by_edge = {**ev(loss, origin_device="e1", peer="ctl"), "metric_name": "sdwan_omp"}
    by_manager = {**ev(loss, origin_device="e1", peer_id="ctl", correlation_hints={"state_kind": "omp"}), "metric_name": loss}
    for r in (by_edge, by_manager):
        assert d.situations(TABLE, [r])["down"].failed == {"overlay routing session:e1>ctl"}


def test_a_message_without_the_transport_gives_way_to_one_that_names_it():
    both = [ev("controller_control_connection_loss", origin_device="e1", peer="ctl", local_color="net-one"),
            ev("controller_control_connection_loss", origin_device="e1", peer="ctl")]
    assert d.situations(TABLE, both)["down"].failed == {"controller session:net-one@e1>ctl"}


def test_a_controller_that_gives_no_address_is_not_one_shared_device():
    lost = [ev("controller_control_connection_loss", origin_device=f"e{i}", peer="::", local_color=f"net-{i}") for i in range(1, 6)]
    assert d.situations(TABLE, lost) == {}


def test_tunnels_between_two_transports_go_down_with_either():
    """Without a restriction every edge joins each of its transports to each of the others'."""
    both = ("net-one", "net-two")
    every = [(tid(a, b, t, u), {t, u}) for a, b in itertools.combinations(EDGES, 2) for t in both for u in both]
    lost = [ev("controller_bfd_down", tunnel_id=t) for t, over in every if "net-one" in over]
    assert causes(lost, facts=[{"fact": "tunnel", "tunnel": t, "state": "listed"} for t, _ in every]) == ["transport:net-one"]


def test_edges_of_one_site_have_no_tunnel_and_none_is_missed():
    pairs = [p for p in itertools.combinations(EDGES, 2) if p != (EDGES[2], EDGES[3])]
    lost = [ev("controller_bfd_down", tunnel_id=tid(a, b, "net-one")) for a, b in pairs]
    (c,) = answer(lost, facts=[{"fact": "tunnel", "tunnel": tid(a, b, t), "state": "listed"} for a, b in pairs for t in ("net-one", "net-two")]).causes
    assert c.object == "transport:net-one" and c.silent == ()


def test_tunnels_that_go_down_with_the_controllers_do_not_blame_the_controllers():
    """The tunnels do not need a controller, so what both ran over is the cause."""
    lost = [ev("controller_bfd_down", tunnel_id=tid(a, b, "net-one")) for a, b in itertools.combinations(EDGES, 2)]
    lost += [ev("controller_control_connection_loss", origin_device=e, peer=c, local_color="net-one(4)") for e in EDGES for c in ("ctl", "mgr")]
    assert causes(lost, facts=links("net-one", "net-two")) == ["transport:net-one"]


@pytest.mark.parametrize("kind,peer", [("bgp_adjacency_change", "peer"), ("ospf_adjacency_change", "peer"),
                                       ("isis_adjacency_change", "peer"), ("vtep_state_change", "vtep")])
def test_a_device_that_all_the_others_lost_is_named(kind, peer):
    lost = [ev(kind, f"r{i}", origin_device=f"r{i}", **{peer: "hub"}) for i in range(1, 7)]
    assert causes(lost) == ["device:hub"]


def test_one_device_under_two_names_is_one_object():
    lost = [ev("bgp_adjacency_change", f"r{i}", origin_device=f"r{i}", peer=p) for i, p in enumerate(["192.0.2.1", "hub", "HUB"])]
    assert causes(lost, spelling={"device": lambda n: {"192.0.2.1": "hub", "HUB": "hub"}.get(n, n)}) == ["device:hub"]


@pytest.mark.parametrize("record", [{}, {"kind": 7}, {"kind": "controller_bfd_down"}, ev("controller_bfd_down", tunnel_id=None),
                                    ev("controller_bfd_down", tunnel_id="a|b"), ev("controller_bfd_down", tunnel_id="x" * 9999),
                                    {"kind": "bgp_adjacency_change", "entity_id": "r1", "attrs": "text"}, ev("not_in_the_table")])
def test_an_event_that_names_no_object_is_left_out(record):
    assert d.situations(TABLE, [record]) == {}


# ── facts ────────────────────────────────────────────────────────────────────

def test_a_dead_port_explains_the_transport_lost_behind_it():
    lost = [ev("controller_bfd_down", tunnel_id=tid(EDGES[0], b, "net-one")) for b in EDGES[1:]]
    lost.append(ev("link_state_change", f"{EDGES[0]}:ge0/0"))
    facts = links("net-one", "net-two") + [over(e, "ge0/0", "net-one") for e in EDGES] + [over(e, "ge0/1", "net-two") for e in EDGES]
    (c,) = find(TABLE, lost, facts)
    assert c.object == f"port:{EDGES[0]}:ge0/0" and len(c.explains) == 7


def test_routing_with_the_controllers_survives_on_the_second_transport():
    """It fell although a transport was left, so the lost transport does not explain it."""
    facts = links("net-one", "net-two") + [over(e, p, t) for e in EDGES for p, t in (("p1", "net-one"), ("p2", "net-two"))]
    lost = [ev("controller_bfd_down", tunnel_id=tid(a, b, "net-one")) for a, b in itertools.combinations(EDGES, 2)]
    lost += [{**ev("controller_control_connection_loss", origin_device=e, peer="ctl"), "metric_name": "sdwan_omp"} for e in EDGES]
    assert [c.object for c in find(TABLE, lost, facts)] == ["transport:net-one", "device:ctl"]


def test_routing_with_the_controllers_falls_with_the_only_transport():
    facts = links("net-one") + [over(e, "p1", "net-one") for e in EDGES]
    lost = [ev("controller_bfd_down", tunnel_id=tid(a, b, "net-one")) for a, b in itertools.combinations(EDGES, 2)]
    lost += [{**ev("controller_control_connection_loss", origin_device=e, peer="ctl"), "metric_name": "sdwan_omp"} for e in EDGES]
    assert [c.object for c in find(TABLE, lost, facts)] == ["transport:net-one"]


def test_two_edges_of_one_site_lead_to_the_site_and_one_edge_to_the_edge():
    facts = links("net-one", "net-two") + [{"fact": "place", "device": e, "site": f"s{min(i, 5)}"} for i, e in enumerate(EDGES)]
    gone = lambda *who: [ev("controller_bfd_down", tunnel_id=tid(a, b, t)) for a, b in itertools.combinations(EDGES, 2)
                         for t in ("net-one", "net-two") if {a, b} & set(who)]
    assert [c.object for c in find(TABLE, gone(*EDGES[5:]), facts)] == ["site:s5"]
    (c,) = find(TABLE, gone(EDGES[0]), facts)
    assert c.object == f"device:{EDGES[0]}" and "site:s0" in c.instead


def test_a_tunnel_that_the_device_itself_put_down_is_no_failure():
    t = tid(*EDGES[:2], "net-one")
    assert d.situations(TABLE, [ev("bfd_admin_down", tunnel_id=t), ev("controller_bfd_down", tunnel_id=t)]) == {}


def test_a_circuit_of_last_resort_that_rests_is_no_failure():
    lost = [ev("controller_bfd_down", tunnel_id=tid(EDGES[0], b, "net-four")) for b in EDGES[1:]]
    assert set(d.situations(TABLE, lost, facts=[over(EDGES[0], "c0", "net-four")])) == {"down"}
    assert d.situations(TABLE, lost, facts=[over(EDGES[0], "c0", "net-four", state="at rest")]) == {}


def test_a_tunnel_that_is_down_is_not_a_silent_one_among_the_degraded():
    slow = [ev("tunnel_degraded", tunnel_id=tid(a, b, "net-one")) for a, b in itertools.combinations(EDGES[1:], 2)]
    down = [ev("controller_bfd_down", tunnel_id=tid(EDGES[0], b, "net-one")) for b in EDGES[1:]]
    (c,) = answer(slow + down, "degraded", facts=links("net-one", "net-two")).causes
    assert c.object == "transport:net-one" and c.silent == ()


def test_a_gateway_that_stopped_answering_belongs_to_its_transport():
    facts = [over(e, "ge0/0", "net-one") for e in EDGES] + [over(e, "ge0/1", "net-two") for e in EDGES]
    lost = [ev("device_alarm", e, failure="default_gateway_unreachable", origin_device=e, interface="ge0/0") for e in EDGES[:4]]
    lost += [ev("controller_bfd_down", tunnel_id=tid(a, b, "net-one")) for a, b in itertools.combinations(EDGES, 2)]
    assert [c.object for c in find(TABLE, lost, facts)] == ["transport:net-one"]


def test_the_first_hop_of_a_port_is_read_from_the_message():
    r = ev("device_alarm", "edge-x", failure="default_gateway_unreachable", origin_device="e1", interface="ge0/0", gateway="192.0.2.1")
    assert d.situations(TABLE, [r])["down"].failed == {"first hop:e1:ge0/0"}
    assert d.situations(TABLE, [ev("device_alarm", "edge-x", failure="fan", origin_device="e1", interface="ge0/0")]) == {}


def standing(a, b, transport, state):
    return {"fact": "tunnel", "tunnel": tid(a, b, transport), "state": state}


def test_a_transport_that_stays_down_is_found_with_no_event_at_all():
    pairs = list(itertools.combinations(EDGES, 2))
    facts = [standing(a, b, "net-two", "up") for a, b in pairs]
    (c,) = shared_causes(d.situations(TABLE, [], facts=facts + [standing(a, b, "net-one", "down") for a, b in pairs])["down"]).causes
    assert (c.object, c.tested, c.instead) == ("transport:net-one", True, ())
    # Some lost tunnels are no longer listed. What is left still leads to the same place.
    few = [standing(a, b, "net-one", "down") for a, b in pairs[::3]]
    (c,) = shared_causes(d.situations(TABLE, [], facts=facts + few)["down"]).causes
    assert c.object == "transport:net-one"


def test_a_tunnel_at_rest_in_the_facts_is_no_failure():
    assert d.situations(TABLE, [], facts=[standing(*EDGES[:2], "net-one", "at rest"), standing(*EDGES[1:3], "net-one", "up")]) == {}


# ── layers ───────────────────────────────────────────────────────────────────

def connection(edge, controller, transport, state):
    return {"fact": "controller session", "device": edge, "controller": controller, "transport": transport, "state": state}


def test_connections_that_stand_clear_the_controller_and_the_transport():
    """One edge loses its connection over one transport. The others keep theirs, to the same
    controller and over the same transport, so neither is the cause."""
    lost = [ev("controller_control_connection_loss", origin_device="e1", peer=c, peer_type="vsmart(3)", local_color="net-one(4)") for c in ("c1", "c2")]
    stand = [connection(e, c, t, "up") for e in ("e2", "e3") for c in ("c1", "c2") for t in ("net-one", "net-two")]
    (c,) = find(TABLE, lost, stand)
    # Nothing says what the edge itself still reaches, so it may be the edge.
    assert (c.object, c.tested, c.instead) == ("underlay:net-one@e1", False, ("device:e1",))
    stand.append(connection("e1", "c1", "net-two", "up"))
    (c,) = find(TABLE, lost, stand)
    # The edge is cleared. All that is known of this underlay was lost with it, so nothing
    # could have spoken for it yet. A tunnel over it that is watched could have.
    assert (c.object, c.tested, c.instead) == ("underlay:net-one@e1", False, ())
    (c,) = find(TABLE, lost, [*stand, {"fact": "tunnel", "tunnel": tid("e1", "e2", "net-one"), "state": "down"}])
    assert (c.object, c.tested, c.instead) == ("underlay:net-one@e1", True, ())


def test_a_controller_that_stays_down_is_found_with_no_event_at_all():
    down = [connection(e, "c1", t, "down") for e in EDGES for t in ("net-one", "net-two")]
    stand = [connection(e, "c2", t, "up") for e in EDGES for t in ("net-one", "net-two")]
    assert [c.object for c in find(TABLE, [], down + stand)] == ["device:c1"]


CONTROLLED = [(e, c, t) for e in EDGES for c in ("c1", "c2") for t in ("net-one", "net-two")]


def refused(which, *others):
    """Every connection of the network: these were refused, those lost, and the rest stand."""
    return [connection(e, c, t, "refused" if which(e, c, t) else "down" if (e, c, t) in others else "up") for e, c, t in CONTROLLED]


@pytest.mark.parametrize("which,cause", [
    (lambda e, c, t: c == "c1", "sign-in:c1"),
    (lambda e, c, t: e == EDGES[0], f"sign-in:{EDGES[0]}"),
], ids=["the certificate of a controller ran out", "the certificate of one edge ran out"])
def test_a_refusal_leads_to_the_certificate_and_clears_what_carried_it(which, cause):
    (c,) = answer([], facts=refused(which)).causes
    assert (c.object, c.tested, c.instead) == (cause, True, ())
    # Without a word on what still stands, the refusals clear the circuits and the device.
    (c,) = answer([], facts=[f for f in refused(which) if f["state"] == "refused"]).causes
    assert (c.object, c.instead) == (cause, ())


def test_a_routing_session_inside_refused_connections_follows_from_them():
    facts = refused(lambda e, c, t: c == "c1") + [routing(e, c, "down" if c == "c1" else "up") for e in EDGES for c in ("c1", "c2")]
    lost = [{**ev("controller_control_connection_loss", origin_device=e, peer="c1"), "metric_name": "sdwan_omp"} for e in EDGES]
    assert causes(lost, facts=facts) == ["sign-in:c1"]


def test_an_edge_that_has_not_tried_again_changes_nothing():
    late = (EDGES[4], "c1", "net-one")
    first, *_ = answer([], facts=refused(lambda e, c, t: c == "c1" and (e, c, t) != late, late)).causes
    assert first.object == "sign-in:c1" and len(first.explains) >= 2 * len(EDGES) - 1


def test_a_lost_path_is_no_refusal():
    facts = [connection(e, c, t, "down" if t == "net-one" else "up") for e, c, t in CONTROLLED]
    assert [c.object for c in answer([], facts=facts).causes] == ["transport:net-one"]


def routing(edge, controller, state):
    return {"fact": "routing session", "device": edge, "controller": controller, "state": state}


def test_a_routing_session_that_stands_clears_its_controller():
    lost = [connection(e, "ctl-1", "net-one", "down") for e in EDGES]
    alone = answer([], facts=lost)
    assert next(c.object for c in alone.causes) in ("device:ctl-1", "transport:net-one")
    (c,) = answer([], facts=lost + [routing(e, "ctl-1", "up") for e in EDGES]).causes
    assert (c.object, c.tested) == ("transport:net-one", True)
    (c,) = answer([], facts=[routing(e, "ctl-1", "down") for e in EDGES] + [routing(e, "ctl-2", "up") for e in EDGES]).causes
    assert (c.object, c.tested) == ("device:ctl-1", True)


# An SD-WAN edge's own messages, with no manager and no list: invented values in the shape
# that virtual vEdges send.
def said(edge, tag, text):
    s = syslog_control_signal({"hostname": edge, "appname": f"%Viptela-{edge}-{tag}", "message": f"%Viptela-{edge}-{tag}: Notification: {text}",
                               "tenant_id": "t1"}, "t1", datetime(2026, 1, 2, tzinfo=timezone.utc))
    assert s is not None, text
    return {"kind": s.kind, "entity_id": s.entity_id, "metric_name": s.metric_name, "attrs": {**s.attrs, "origin_device": edge}}


def bfd(a, b, color, state="down", reason="na"):
    return said(a, "ftmd-6-INFO-1400002", f'bfd-state-change severity-level:major host-name:"{a}" system-ip:{a} src-ip:192.0.2.1 '
                f'dst-ip:192.0.2.2 proto:ipsec src-port:12346 dst-port:12346 local-system-ip:{a} local-color:"{color}" '
                f'remote-system-ip:{b} remote-color:"{color}" new-state:{state} deleted:false flap-reason:{reason}')


def control(edge, role, peer, color, state="down"):
    return said(edge, "vdaemon-6-INFO-1400002", f'control-connection-state-change severity-level:major host-name:"{edge}" system-ip:{edge} '
                f'personality:vedge peer-type:{role} peer-system-ip:{peer} peer-vmanage-system-ip:0.0.0.0 public-ip:192.0.2.9 '
                f'public-port:12346 src-color:{color} remote-color:default uptime:"0:00:10:00" new-state:{state}')


def test_the_messages_of_the_edges_alone_lead_to_the_transport():
    lost = [bfd(a, b, "net-one") for a, b in itertools.permutations(EDGES, 2)]
    lost += [control(e, "vsmart", "10.0.1.1", "net-one") for e in EDGES]
    lost += [control(e, "vbond", "::", "net-one") for e in EDGES]
    s = d.situations(TABLE, lost)["down"]
    assert sum(o.startswith("tunnel:") for o in s.failed) == len(EDGES) * (len(EDGES) - 1) // 2  # both ends name one tunnel
    assert f"controller session:net-one@{EDGES[0]}>10.0.1.1" in s.failed
    assert not [o for o in s.needs if "::" in o]
    (c,) = shared_causes(s).causes
    assert (c.object, c.tested) == ("transport:net-one", False)
    kept = [control(e, "vsmart", "10.0.1.1", "net-two", "up") for e in EDGES] + [bfd(EDGES[0], EDGES[1], "net-two", "up")]
    assert causes(lost + kept, facts=links("net-one", "net-two")) == ["transport:net-one"]


def sentence(edge, tag, text):
    s = syslog_control_signal({"hostname": edge, "message": f"%{tag}: {text}", "tenant_id": "t1"}, "t1", datetime(2026, 1, 2, tzinfo=timezone.utc))
    assert s is not None, text
    return {"kind": s.kind, "entity_id": s.entity_id, "metric_name": s.metric_name, "attrs": {**s.attrs, "origin_device": edge}}


def xe_bfd(a, b, color, state="DOWN"):
    return sentence(a, f"Cisco-SDWAN-{a}-FTMD-5-NTCE-1000009", f"BFD-session 192.0.2.1:12346 -> 192.0.2.2:12366, local-tloc-index: 32775 -> "
                    f"remote-tloc-index: 32777, TLOC- local sys-ip: {a}, local color: {color} -> remote sys-ip: {b}, remote color: {color}, "
                    f"encap: IPSEC, new state->{state} delete:false, reason:TIMEOUT")


def short_bfd(a, b, color, state="down"):
    return sentence(a, f"Viptela-{a}-FTMD-5-NTCE-1000010", f"%BFD-5-STATE_CHANGE: BFD session to {b} (192.0.2.1:12346 -> 192.0.2.2:12346, "
                    f"{color} -> {color}, ipsec) changed state to {state} (reason: rx-timeout)")


@pytest.mark.parametrize("form", [xe_bfd, short_bfd])
def test_every_wording_of_a_lost_tunnel_names_the_same_tunnel(form):
    pairs = list(itertools.permutations(EDGES, 2))
    mixed = [(form if i % 2 else bfd)(a, b, "net-one") for i, (a, b) in enumerate(pairs)]
    s = d.situations(TABLE, mixed)["down"]
    assert s.failed == {"tunnel:" + tid(a, b, "net-one") for a, b in itertools.combinations(EDGES, 2)}
    assert causes([form(a, b, "net-one") for a, b in pairs]) == ["transport:net-one"]
    assert form(EDGES[0], EDGES[1], "net-one", "UP")["kind"] == "controller_bfd_down_clear"


def test_a_lost_routing_session_names_its_controller_and_no_transport():
    lost = [sentence(e, f"Viptela-{e}-OMPD-3-ERRO-400002", "vSmart peer 10.0.1.1 state changed to Init") for e in EDGES]
    assert {x["kind"] for x in lost} == {"controller_control_connection_loss"}
    s = d.situations(TABLE, lost)["down"]
    assert s.failed == {f"overlay routing session:{e}>10.0.1.1" for e in EDGES}
    assert [c.object for c in shared_causes(s).causes] == ["device:10.0.1.1"]


def test_a_tunnel_that_a_message_says_was_put_to_rest_is_no_failure():
    assert d.situations(TABLE, [bfd(EDGES[0], EDGES[1], "net-one", reason="ondemand-idle-timeout-delete")]) == {}
    s = d.situations(TABLE, [bfd(EDGES[0], EDGES[1], "net-one"), bfd(EDGES[0], EDGES[2], "net-one", "admin-down")])["down"]
    assert s.failed == {"tunnel:" + tid(EDGES[0], EDGES[1], "net-one")}


def test_an_old_reading_of_a_port_does_not_accuse_a_transport_that_works():
    """The port came back and its tunnels with it, and the list of ports is some minutes old."""
    works = [{"fact": "tunnel", "tunnel": tid(a, b, "net-one"), "state": "up"} for a, b in itertools.combinations(EDGES, 2)]
    for state in ("down", "at rest"):
        assert d.situations(TABLE, [], facts=[over(EDGES[0], "p1", "net-one", state=state), *works]) == {}
    # Without the tunnels there is no reason to doubt it.
    assert [c.object for c in find(TABLE, [], [over(EDGES[0], "p1", "net-one", state="down")])] == [f"underlay:net-one@{EDGES[0]}"]


def test_a_backup_circuit_in_use_can_fail_like_any_other():
    """It is listed as resting, and tunnels work over it: the list is older than its use."""
    facts = [over(EDGES[0], "p1", "backup", state="at rest")]
    facts += [{"fact": "tunnel", "tunnel": tid(EDGES[0], b, "backup"), "state": "up"} for b in EDGES[1:4]]
    lost = [ev("controller_bfd_down", tunnel_id=tid(EDGES[0], EDGES[5], "backup"))]
    assert d.situations(TABLE, lost, facts=facts)["down"].failed == {f"tunnel:{tid(EDGES[0], EDGES[5], 'backup')}"}


def test_an_event_is_kept_when_something_above_it_still_works():
    works = [{"fact": "tunnel", "tunnel": tid(EDGES[0], EDGES[1], "net-one"), "state": "up"}]
    seen = [ev("device_alarm", EDGES[0], failure="default_gateway_unreachable", origin_device=EDGES[0], interface="p1")]
    assert d.situations(TABLE, seen, facts=[over(EDGES[0], "p1", "net-one"), *works])["down"].failed == {f"first hop:{EDGES[0]}:p1"}


def test_the_layers_run_from_the_cause_up_to_the_last_effect():
    facts = links("net-one", "net-two") + [over(e, p, t) for e in EDGES for p, t in (("p1", "net-one"), ("p2", "net-two"))]
    lost = [ev("controller_bfd_down", tunnel_id=tid(a, b, "net-one")) for a, b in itertools.combinations(EDGES, 2)]
    lost += [ev("controller_control_connection_loss", origin_device=e, peer="ctl", local_color="net-one") for e in EDGES]
    s = d.situations(TABLE, lost, facts=facts)["down"]
    chain = d.layers(s, "transport:net-one")
    assert [(x.type, x.failed, x.implied, x.works) for x in chain] == [
        ("transport", 0, 1, 0), ("underlay", 0, 7, 0), ("controller session", 7, 0, 0), ("tunnel", 21, 0, 21)]
    assert all(len(x.examples) <= 3 for x in chain)


def test_the_layers_of_a_dead_edge_start_with_the_edge():
    facts = links("net-one") + [over(e, "p1", "net-one") for e in EDGES]
    lost = [ev("controller_bfd_down", tunnel_id=tid(EDGES[0], b, "net-one")) for b in EDGES[1:]]
    chain = [x.type for x in d.layers(d.situations(TABLE, lost, facts=facts)["down"], f"device:{EDGES[0]}")]
    assert chain[0] == "device" and chain.index("port") < chain.index("underlay") < chain.index("tunnel")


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
    (lambda r: r["objects"]["tunnel"].update(needs=[["device:{zz}"]]), "not given"),
    (lambda r: r["objects"]["device"].update(needs=[["port:{device}"]]), "needs itself"),
    (lambda r: r["facts"].append({"object": "port", "read": [{"x": "(?P<device>[^:]+):(?P<name>.+)"}]}), "either a state or a need"),
    (lambda r: r["events"][0].update(state="odd"), "cannot say"),
    (lambda r: r["objects"]["transport"]["says"].update(one="{edge} is down"), "not given"),
    (lambda r: r["objects"]["transport"]["says"].update(many="They are down"), "not complete"),
    (lambda r: r["objects"]["transport"]["says"].update(first=[]), "not complete"),
    (lambda r: r["objects"]["controller session"].update(carries="overlay routing session:{nobody}"), "not given"),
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


def test_a_lost_member_of_a_redundant_pair_explains_nothing_above_it(tmp_path):
    def change(r):
        r["facts"].append({"object": "port", "choice": True, "needs": [["port:{device}:{member}"]],
                           "read": [{"proto": "bundle", "device": "(?P<device>.+)", "name": "(?P<name>.+)", "member": "(?P<member>.+)"}]})
    t = _load(tmp_path, change)
    facts = [{"proto": "bundle", "device": "sw", "name": "po1", "member": m} for m in ("e1", "e2")]
    down = lambda *ports: [ev("link_state_change", f"sw:{p}") for p in ports]
    works = [ev("link_state_change_clear", "sw:e9")]            # so the switch itself is not the cause
    assert [c.object for c in find(t, down("e1") + works, facts)] == ["port:sw:e1"]
    # One member is lost and the other is not, so the bundle has a fault of its own.
    assert {c.object for c in find(t, down("e1", "po1") + works, facts)} == {"port:sw:e1", "port:sw:po1"}
    # Both members are lost: the bundle follows from them.
    assert {c.object for c in find(t, down("e1", "e2", "po1") + works, facts)} == {"port:sw:e1", "port:sw:e2"}


def test_ports_of_one_switch_with_nothing_known_to_work_lead_to_the_switch_untested():
    (c,) = answer([ev("link_state_change", f"sw:e{i}") for i in range(4)]).causes
    assert (c.object, c.tested) == ("device:sw", False)


def test_the_code_names_no_technology():
    """Every word of the table (kinds, objects, names in ids) and the usual names of vendors and
    protocols. A new row must never need a change here."""
    raw = json.loads(d.TABLE_FILE.read_text(encoding="utf-8"))
    words = {k for e in raw["events"] for k in e["kinds"]} | set(raw["objects"]) - {"device", "port"}
    words |= {"bfd", "bgp", "ospf", "isis", "vxlan", "vtep", "evpn", "ipsec", "sdwan", "sd-wan", "viptela", "cisco",
              "juniper", "arista", "nokia", "mpls", "internet", "lte", "wan", "tunnel", "vsmart", "vmanage", "vbond",
              "radius", "dhcp", "dns", "wireless", "cloud", "aws", "azure", "gcp", "lab", "color", "colour", "tloc"}
    for name in ("shared_cause.py", "dependencies.py"):
        src = Path(d.__file__).with_name(name).read_text(encoding="utf-8")
        code = " ".join(t.string.lower() for t in tokenize.generate_tokens(io.StringIO(src).readline)
                        if t.type != tokenize.COMMENT)
        found = {w for w in words if re.search(rf"(?<![a-z]){re.escape(w)}(?![a-z])", code)}
        assert not found, f"{name} names {sorted(found)}"
