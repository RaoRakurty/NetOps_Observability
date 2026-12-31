# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""A tunnel's loss read from an edge's own history: the same evidence as its trap, once, under the
tenant of the device, and never a second witness of what the edge already said."""
from __future__ import annotations

import itertools
import json
import math
from datetime import datetime, timedelta, timezone

import pytest

import main
import polled_tunnels as pt
from engine import EngineConfig
from producers import trap_control_signal
from test_affected_monotone_187 import (
    lifecycle,  # noqa: F401 — the fixture: an engine with an empty window
)
from test_common_cause import cases
from test_registry_identity_attribution import run
from verdicts import coverage, witness_of

NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
A, B = "10.255.255.20", "10.255.255.51"
TUNNEL = f"{A}/mpls|{B}/mpls"
#: What src/backend/internal/tunnelview/changes_test.go says the api sends.
WIRE = json.loads(
    '{"tenant_id":"a","observer_type":"device","modality_class":"control_plane","collection_path":"snmp_poll","device":"e20",'
    '"signal_family":"overlay_tunnel","metric":"sdwan_bfd","value":0,"tunnel_id":"10.255.255.20/mpls|10.255.255.51/mpls","state":"down",'
    '"local_color":"mpls","remote_color":"mpls","remote_system_ip":"10.255.255.51","ts":"2026-01-02T03:03:25Z"}')


@pytest.fixture
def on(monkeypatch):
    monkeypatch.setenv("CORR_POLLED_TUNNELS", "1")


def trap(state="down", device="e20", at=NOW - timedelta(seconds=40), reason=""):
    base = "1.3.6.1.4.1.41916.100.1."
    vb = [(9, A), (10, "mpls"), (11, B), (12, "mpls")] + ([(164, reason)] if reason else [])
    return trap_control_signal(
        {"device": device, "trap_oid": "1.3.6.1.4.1.41916.100.2.4", "trap_name": "viptelaBfdStateChange", "event_state": "clear" if state == "up" else "raise",
         "timestamp": at.isoformat(), "varbinds": [{"oid": base + str(n) + ".0", "value": v} for n, v in vb]}, "a", NOW)


# ── the event is the one the trap would have been ────────────────────────────

@pytest.mark.parametrize("state,reason", [("down", ""), ("up", ""), ("admin-down", "administrativelyDown"), ("inactive", "ondemandIdleTimeout")])
def test_a_polled_change_is_the_same_evidence_as_its_trap(on, state, reason):
    polled, sent = pt.PolledTunnels().signal({**WIRE, "state": state}, "a", NOW), trap(state, reason=reason)
    assert polled is not None and sent is not None
    for field in ("kind", "entity_type", "entity_id", "entity_tokens", "modality_class", "severity", "metric_name", "ts", "tenant_id"):
        assert getattr(polled, field) == getattr(sent, field), field
    assert polled.observer.observer_id == sent.observer.observer_id == "e20"
    assert polled.attrs["tunnel_id"] == sent.attrs["tunnel_id"] == TUNNEL
    assert polled.attrs.get("admin_basis") == sent.attrs.get("admin_basis")
    assert (polled.source.value, polled.observer.collection_path) == ("metric", "snmp_poll"), "it says how it was read"
    assert polled.signal_id != sent.signal_id


def test_off_by_default_it_is_counted_and_nothing_else(monkeypatch):
    monkeypatch.delenv("CORR_POLLED_TUNNELS", raising=False)
    p = pt.PolledTunnels()
    assert p.signal(WIRE, "a", NOW) is None and p.counts["off"] == 1
    assert "corr_polled_tunnels_enabled 0" in p.metrics_lines()
    assert 'corr_polled_tunnel_changes_total{outcome="off"} 1' in p.metrics_lines()


def test_an_event_that_is_sent_again_counts_once(on):
    p = pt.PolledTunnels()
    first = p.signal(WIRE, "a", NOW)
    assert first and p.signal(WIRE, "a", NOW) is None and p.counts["repeated"] == 1
    # §3a: what one tenant sent does not make another tenant's event a repetition.
    other = p.signal(WIRE, "b", NOW)
    assert other and other.tenant_id == "b"
    # A restart forgets, and the event keeps its id.
    again = pt.PolledTunnels().signal(WIRE, "a", NOW)
    assert again and again.signal_id == first.signal_id


def test_the_memory_is_bounded(on, monkeypatch):
    monkeypatch.setattr(pt, "MAX_REMEMBERED", 3)
    p = pt.PolledTunnels()
    for i in range(9):
        p.signal({**WIRE, "device": f"e{i}"}, "a", NOW)
    assert len(p._seen) == 3 and p.counts["used"] == 9


@pytest.mark.parametrize("change,why", [
    ({"device": ""}, "invalid"), ({"device": None}, "invalid"), ({"tunnel_id": ""}, "invalid"), ({"tunnel_id": "e20"}, "invalid"),
    ({"tunnel_id": TUNNEL + "|x"}, "invalid"), ({"tunnel_id": TUNNEL + "\n"}, None), ({"tunnel_id": TUNNEL.upper()}, "invalid"),
    ({"state": "init"}, "invalid"), ({"state": {}}, "invalid"), ({"ts": "soon"}, "invalid"), ({"ts": None}, "invalid"), ({"ts": math.nan}, "invalid"),
    ({"ts": (NOW - timedelta(seconds=pt.MAX_AGE_S + 1)).isoformat()}, "time_out_of_bounds"),
    ({"ts": (NOW + timedelta(seconds=pt.FUTURE_SKEW_S + 1)).isoformat()}, "time_out_of_bounds"),
    ({"ts": (NOW + timedelta(seconds=60)).isoformat()}, None),
    ({"device": "tenant:a"}, "invalid"),  # it would join everything of the tenant
])
def test_what_is_refused(on, change, why):
    p = pt.PolledTunnels()
    got = p.signal({**WIRE, **change}, "a", NOW)
    assert (got is None) == (why is not None)
    assert why is None or p.counts[why] == 1


def test_a_colour_that_is_no_colour_is_left_out(on):
    got = pt.PolledTunnels().signal({**WIRE, "local_color": "<b>mpls</b>", "remote_color": 7}, "a", NOW)
    assert got and "local_color" not in got.attrs and got.attrs["remote_color"] == "7"


# ── what the engine makes of it ──────────────────────────────────────────────

def polled(device, a, b, color, at, state="down"):
    got = pt.PolledTunnels().signal(
        {**WIRE, "device": device, "tunnel_id": "|".join(sorted((f"{a}/{color}", f"{b}/{color}"))), "state": state,
         "local_color": color, "remote_color": color, "ts": (NOW + timedelta(seconds=at)).isoformat()}, "a", NOW)
    assert got
    return got


EDGES = [f"10.0.0.{i}" for i in range(1, 7)]


def test_a_customer_who_only_polls_gets_the_case_named_after_the_lost_transport(on):
    lost = [polled(a, a, b, "net-one", -90 + i * 0.1) for i, (a, b) in enumerate(itertools.permutations(EDGES, 2))]
    (case,) = cases(lost)
    assert case.ranking.top_hypothesis == "sig.shared-cause.transport|WAN transport net-one is down"
    assert "15 tunnels were lost" in case.ranking.hypotheses[0].operator_phrase
    assert case.ranking.verdict_tier.value == "suspected"


def test_poll_trap_and_both_ends_of_one_loss_confirm_nothing(on):
    """Three records of one loss: the edge's trap, its history, and the history of the far edge."""
    near, far = pt.PolledTunnels().signal(WIRE, "a", NOW), pt.PolledTunnels().signal({**WIRE, "device": "e51"}, "a", NOW)
    sent = trap()
    assert not witness_of(near).independent_of(witness_of(sent)), "one device, told twice"
    assert coverage([near, far, sent]).independent_pair is None
    for case in cases([near, far, sent], cfg=EngineConfig()):
        assert case.ranking.verdict_tier.value != "confirmed"


def test_a_tunnel_lost_three_times_is_a_flap_and_a_repeated_record_is_none(on):
    from derived_events import SessionFlaps
    flaps, p, out = SessionFlaps(), pt.PolledTunnels(), []
    told = [("down", -300), ("up", -290), ("down", -200), ("down", -200), ("up", -190), ("up", -290), ("down", -100)]
    for state, at in told:
        s = p.signal({**WIRE, "state": state, "ts": (NOW + timedelta(seconds=at)).isoformat()}, "a", NOW)
        out.append(s and flaps.observe(s))
    assert [bool(x) for x in out] == [False] * 6 + [True]
    assert out[-1].kind == "tunnel_flap" and out[-1].entity_id == TUNNEL and out[-1].attrs["losses"] == 3


# ── the lane ─────────────────────────────────────────────────────────────────

@pytest.fixture
def lane(lifecycle, monkeypatch, tmp_path):  # noqa: F811
    p = tmp_path / "device_tenant.csv"
    p.write_text("identity,tenant_id\ne20,acme\ne51,globex\n")
    monkeypatch.setattr(main, "TENANT_ENRICHMENT_FILE", str(p))
    monkeypatch.setattr(main, "_tenant_map", {})
    monkeypatch.setattr(main, "_tenant_mtime", -1.0)
    monkeypatch.setattr(main, "CORR_SIGNALS_ENABLED", True)
    monkeypatch.setattr(main, "POLLED_TUNNELS", pt.PolledTunnels())
    main.TENANT_REFUSALS.clear()
    main.QUARANTINE.clear()
    yield main.POLLED_TUNNELS
    main.WINDOW_BUFFER.clear()
    main.TENANT_REFUSALS.clear()
    main.QUARANTINE.clear()


def event(**over):
    return {**WIRE, "ts": datetime.now(timezone.utc).isoformat(), "tenant_id": "acme", **over}


def test_the_lane_takes_a_device_of_the_inventory_under_its_own_tenant_only(on, lane):
    """§3a: the claim is checked against the inventory. A device of another tenant, and one that
    nobody knows, are refused and kept aside."""
    run(main.handle_metric(event()))
    run(main.handle_metric(event(device="e51")))                       # globex's edge, claimed for acme
    run(main.handle_metric(event(device="stranger")))
    run(main.handle_metric(event(device="e51", tenant_id="globex")))
    held = [s for s in main.WINDOW_BUFFER if s.kind == "controller_bfd_down"]
    assert sorted((s.tenant_id, s.observer.observer_id) for s in held) == [("acme", "e20"), ("globex", "e51")]
    assert lane.counts["tenant_refused"] == 2 and lane.counts["used"] == 2
    assert len(main.QUARANTINE) == 2


def test_off_the_lane_holds_nothing(lane, monkeypatch):
    monkeypatch.delenv("CORR_POLLED_TUNNELS", raising=False)
    run(main.handle_metric(event()))
    assert not list(main.WINDOW_BUFFER) and lane.counts["off"] == 1
