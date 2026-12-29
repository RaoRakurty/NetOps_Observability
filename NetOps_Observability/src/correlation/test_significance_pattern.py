# SPDX-FileCopyrightText: 2026 The Correlix Authors
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""Warning-level events that complete a fault pattern open a case (owner 2026-12-27).

The controls matter as much as the cases: one protocol transition, a gateway that took
over, a login or a small CPU rise must stay events, whatever signature they resemble.
"""
from __future__ import annotations

from dataclasses import replace

import pytest

import engine
from catalog import builtin_catalog
from producers import syslog_control_signal
from signals import Severity
from test_fixtures import T0, signal_from_fixture
from test_producers import syslog_event

CATALOG = builtin_catalog(significance=True)
CFG = engine.EngineConfig(significance=True)
PORT = "acc-sw1:Gi1/0/24"
CONTROL = {"modality": "control_plane"}
TELEMETRY = {"modality": "device_telemetry", "deviation": 5.0}


def _ev(kind, entity, modality, at=0.0, observer="", etype="", **kw):
    dev = entity.split(":")[0]
    return {"kind": kind, "entity_id": entity, "ts_offset_s": at,
            "entity_type": etype or ("interface" if ":" in entity else "device"),
            "observer_id": observer or f"{modality['modality']}-{dev}", **modality, **kw}


def stp(at=0.0, port=PORT):
    return _ev("stp_topology_change", port, CONTROL, at)


def fhrp(at=0.0, dev="gw1"):
    return _ev("fhrp_state_change", dev, CONTROL, at)


def rtt(vantage, at=0.0, **kw):
    return _ev("probe_rtt_anomaly", f"{vantage}->aws-use1", {"modality": "active_probe", "deviation": 6.0},
               at, f"probe-agent-{vantage}", "path", observer_type="vantage_agent", **kw)


def syslog_signal(tag, text, host="sw1"):
    return syslog_control_signal(syslog_event(tag, text, host=host), "t1", T0)


def signals(*specs):
    return tuple(signal_from_fixture(s, i) for i, s in enumerate(specs))


def cases(*specs):
    return engine.run_window(signals(*specs), CATALOG, (), CFG)


LOGIN = _ev("login_activity", "gw1", CONTROL)
CPU = _ev("device_resource_anomaly", "gw1", TELEMETRY, 5)
VOLUME = _ev("if_metric_anomaly", PORT, TELEMETRY, 5)

STAYS_AN_EVENT = {
    "a login beside a small CPU rise": (LOGIN, CPU),
    "one spanning tree change": (stp(),),
    "spanning tree settling: many changes, nothing else": tuple(stp(t) for t in range(0, 300, 30)),
    "a spanning tree change while traffic moves": (stp(), VOLUME),
    "a gateway takes over": (fhrp(),),
    "both gateways report the takeover": (fhrp(), fhrp(1, "gw2")),
    "a gateway takes over while traffic moves": (fhrp(), _ev("if_metric_anomaly", "gw1:Gi0/1", TELEMETRY, 5)),
    "a gateway takes over beside a login and a CPU rise": (fhrp(), LOGIN, CPU),
    "a port with small error and discard rises only": (
        _ev("device_resource_anomaly", "acc-sw1", TELEMETRY), VOLUME),
    "two warnings on switches nothing joins": (stp(), _ev("mac_flap", "far-sw9", CONTROL)),
    "one vantage, one slow answer, traffic moves": (rtt("api"), VOLUME),
    "checks run for debugging only": (rtt("api", probe_authority="debug_only"),
                                      rtt("prober", 5, probe_authority="debug_only")),
}

OPENS = {
    "spanning tree changes with addresses moving": (
        (stp(), stp(60), _ev("mac_flap", "acc-sw1", CONTROL, 70)), "sig.ent.access.stp-topology-change"),
    "spanning tree changes with discards on the port": (
        (stp(), stp(60), _ev("if_discards", PORT, TELEMETRY, 70)), "sig.ent.access.stp-topology-change"),
    "a gateway change with discards on the gateway": (
        (fhrp(), _ev("if_discards", "gw1:Gi0/1", TELEMETRY, 10)), "sig.ent.access.fhrp-failover"),
    "two vantages see the same slow path": (
        (rtt("api"), rtt("prober", 5)), "sig.ent.middle-mile.dia-egress-latency"),
}


@pytest.mark.parametrize("name", STAYS_AN_EVENT)
def test_stays_an_event(name):
    assert cases(*STAYS_AN_EVENT[name]) == []


@pytest.mark.parametrize("name", OPENS)
def test_opens_under_watch_and_decides_nothing_else(name):
    specs, signature = OPENS[name]
    [case] = cases(*specs)
    assert case.ranking.top_hypothesis == signature
    assert (case.significance.current, case.significance.basis) == ("under_watch", "")
    assert {n.peak_severity for n in case.nodes} == {Severity.WARN}
    # The verdict is the one the same events had before this rule existed.
    [before] = engine.run_window(signals(*specs), builtin_catalog(significance=False), (),
                                 engine.EngineConfig(significance=False))
    assert case.ranking.verdict_tier is before.ranking.verdict_tier


def test_two_slow_answers_far_apart_are_no_measured_impact():
    """What lay between them is not known. A run of results is: test_lasting_checks.py."""
    [case] = cases(*(rtt(v, t) for v in ("api", "prober") for t in (0, 60, 130)))
    assert (case.significance.current, case.significance.basis) == ("under_watch", "")


HSRP = "Vlan10 Grp 1 state Standby -> Active"
DEVICE_LINES = {
    "a gateway takes over": ("%HSRP-5-STATECHANGE", HSRP, False),
    "a VRRP router becomes master": ("%VRRP-6-STATECHANGE", "Vlan20 Grp 2 state Backup -> Master", False),
    "spanning tree blocks a port while it settles": (
        "%SPANTREE-6-INTERFACE", "Interface Gi0/1 moved to discarding", False),
    "root guard blocks a port": (
        "%SPANTREE-2-ROOTGUARD_BLOCK", "Root guard blocking port GigabitEthernet1/0/1 on VLAN0010.", True),
}


@pytest.mark.parametrize("name", DEVICE_LINES)
def test_real_device_messages(name):
    """The parser rates a takeover and a blocked port high; a healthy network sends both."""
    tag, text, opens = DEVICE_LINES[name]
    s = syslog_signal(tag, text)
    assert s.severity is Severity.HIGH
    assert bool(engine.run_window((s,), CATALOG, (), CFG)) is opens


def test_a_takeover_with_both_gateways_and_traffic_stays_an_event():
    lines = (syslog_signal("%HSRP-5-STATECHANGE", HSRP, "gw2"),
             syslog_signal("%HSRP-5-STATECHANGE", "Vlan10 Grp 1 state Active -> Standby", "gw1"))
    assert engine.run_window(lines, CATALOG, (), CFG) == []


def _judge(**change):
    window = signals(*OPENS["spanning tree changes with discards on the port"][0])
    [case] = engine.run_window(window, CATALOG, (), CFG)
    top = replace(case.ranking.hypotheses[0], **change)
    ranking = replace(case.ranking, hypotheses=(top, *case.ranking.hypotheses[1:]))
    return engine._pattern_opens(ranking, CATALOG, case.nodes, case.edges)


def test_what_disqualifies_the_leading_signature():
    assert _judge()
    assert not _judge(contradicted=True)
    assert not _judge(context_story=True)
    assert not _judge(missing=("mac_flap",))


def test_without_an_observed_relationship_there_is_no_pattern():
    window = signals(*OPENS["spanning tree changes with discards on the port"][0])
    [case] = engine.run_window(window, CATALOG, (), CFG)
    assert not engine._pattern_opens(case.ranking, CATALOG, case.nodes, ())


def test_an_operators_shutdown_is_not_an_impairment():
    down = signal_from_fixture(_ev("link_state_change", PORT, CONTROL, attrs={"link_cause": "admin"}), 0)
    assert engine.impairment(down) is None
    assert engine.impairment(replace(down, attrs={})) is not None


def test_each_component_is_ranked_once(monkeypatch):
    calls = []
    real = engine.rank
    monkeypatch.setattr(engine, "rank", lambda *a: calls.append(1) or real(*a))
    cases(*OPENS["spanning tree changes with discards on the port"][0])
    assert len(calls) == 1
    calls.clear()
    cases(LOGIN, CPU)
    assert calls == []   # nothing is ranked for noise


def test_two_tenants_never_complete_one_pattern():
    a, b, c = signals(*OPENS["spanning tree changes with discards on the port"][0])
    with pytest.raises(ValueError):
        engine.run_window((a, b, replace(c, tenant_id="t2")), CATALOG, (), CFG)


def test_batches_give_the_same_cases_and_judge_an_untouched_one_once(monkeypatch):
    """A live epoch hands the window over in batches. A case that a batch does not touch comes
    from the memo, and is not judged again."""
    window = signals(*OPENS["spanning tree changes with discards on the port"][0],
                     _ev("bgp_adjacency_change", "far-r9", CONTROL, 20))
    nodes = engine.build_nodes(window)
    edges = engine.build_edges(nodes, (), CFG)[0]
    here = frozenset(n.key for n in nodes if "far-r9" not in n.key)
    there = frozenset(n.key for n in nodes) - here
    judged = []
    real = engine._pattern_opens
    monkeypatch.setattr(engine, "_pattern_opens", lambda *a: judged.append(1) or real(*a))
    memo = engine.ComponentMemo()
    for batch in (here, there):
        got = engine.run_window(window, CATALOG, (), CFG, cohort_keys=batch, carried_edges=edges, memo=memo)
    assert len(judged) == 1
    whole = engine.run_window(window, CATALOG, (), CFG)
    # The gap hints belong to the pass, not to the case (test_cohort_touch_gate_p1).
    assert [replace(c, gap_hints=()) for c in got] == [replace(c, gap_hints=()) for c in whole]


def _ranked(monkeypatch) -> list:
    seen: list = []
    real = engine.rank
    monkeypatch.setattr(engine, "rank", lambda *a, **k: seen.append(1) or real(*a, **k))
    return seen


def test_warnings_that_complete_no_pattern_are_not_ranked(monkeypatch):
    """Owner review 2026-12-27: 150 unrelated pairs cost 5 times the work of the build before,
    because each pair was ranked to learn that it opens nothing, again in every batch."""
    window = signals(_ev("tunnel_flap", "r1", CONTROL, 0), _ev("device_resource_anomaly", "r1", TELEMETRY, 5))
    nodes = engine.build_nodes(window)
    assert len(engine._components(nodes, engine.build_edges(nodes, (), CFG)[0])) == 1
    seen = _ranked(monkeypatch)
    assert engine.run_window(window, CATALOG, (), CFG) == [] and seen == []


def test_a_component_that_opened_nothing_is_judged_again_only_when_touched(monkeypatch):
    window = signals(_ev("tunnel_flap", "r1", CONTROL, 0), _ev("device_resource_anomaly", "r1", TELEMETRY, 5),
                     _ev("bgp_adjacency_change", "far-r9", CONTROL, 20))
    nodes = engine.build_nodes(window)
    edges = engine.build_edges(nodes, (), CFG)[0]
    here = frozenset(n.key for n in nodes if "far-r9" not in n.key)
    there = frozenset(n.key for n in nodes) - here
    judged: list = []
    real = engine.significance_decide
    monkeypatch.setattr(engine, "significance_decide", lambda comp, *a, **k: judged.append(len(comp)) or real(comp, *a, **k))
    memo = engine.ComponentMemo()

    def batch(keys):
        judged.clear()
        engine.run_window(window, CATALOG, (), CFG, cohort_keys=keys, carried_edges=edges, memo=memo)
        return judged.count(2)

    assert batch(here) >= 1
    assert batch(there) == 0, "nothing about the pair changed"
    assert batch(here) >= 1, "new evidence may complete it"


def test_a_doubt_that_appears_makes_the_engine_judge_again():
    memo, key, doubt = engine.ComponentMemo(), frozenset({"a", "b"}), ("a", "b", "p", "why")
    memo.judged(key, (), opens=False)
    assert memo.declined(key, ()) and not memo.declined(key, (doubt,))
    memo.judged(key, (), opens=True)
    assert not memo.declined(key, ()) and not memo.declined(frozenset({"a"}), ())
