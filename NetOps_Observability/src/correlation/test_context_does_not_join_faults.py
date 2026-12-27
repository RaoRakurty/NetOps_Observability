# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Routine activity and context never make two faults one incident (3.20.0).

A login, a traffic change or a controller's housekeeping on a device between two faults
relates neither of them to the other. It stays attached to one of the cases. A change, a
restart or a fault on that device can be a common cause, and still joins them.

Context does not name the case either: not its id, not its trigger, and not whether it is
the same incident as another case. Otherwise two cases that were kept apart merge one
engine cycle later.

And which events form a case must not depend on the order they arrived in: the links of
events that opened no case yet are kept for the next cohort.
"""
from __future__ import annotations

import asyncio
import random
import zlib
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

import engine
import main
from catalog import builtin_catalog
from signals import Severity
from significance import REGISTRY
from test_fixtures import T0, signal_from_fixture

CATALOG = builtin_catalog(significance=True)
CFG = engine.EngineConfig(significance=True)
LINKS = (("r1", "hub"), ("hub", "r2"))
TELEMETRY, MANAGEMENT = "device_telemetry", "management_plane"


def ev(kind, entity, modality="control_plane", at=0.0, severity="high"):
    spec = {"kind": kind, "entity_id": entity, "ts_offset_s": at, "modality": modality, "deviation": 5.0,
            "entity_type": "interface" if ":" in entity else "device", "observer_id": entity.split(":")[0]}
    return replace(signal_from_fixture(spec, zlib.crc32(f"{kind}|{entity}|{at}".encode()) % 10_000),
                   severity=Severity(severity))


def links(*pairs):
    return engine.TopologyAdjacency.from_links([{"a": a, "b": b} for a, b in pairs])


def run(*sigs, adjacency=None, cfg=CFG, seams=(), catalog=CATALOG):
    return engine.run_window(tuple(sigs), catalog, seams, cfg, adjacency or links(*LINKS))


def keys(case):
    return {n.key for n in case.nodes}


PORT_DOWN = ev("link_state_change", "r1:Gi1")
PEER_LOST = ev("bgp_adjacency_change", "r2", at=5)
PORT_KEY, PEER_KEY = "interface:r1:Gi1:link_state_change", "device:r2:bgp_adjacency_change"
LOGIN = ev("login_activity", "hub", at=2, severity="info")
TRAFFIC = ev("if_metric_anomaly", "hub:Gi9", TELEMETRY, 2, "warn")

BETWEEN = {
    "a login": LOGIN,
    "more traffic": TRAFFIC,
    "controller housekeeping": ev("controller_activity", "hub", MANAGEMENT, 2, "info"),
    "a transport address change": ev("tloc_change", "hub", MANAGEMENT, 2, "info"),
    "a neighbour table change": ev("lldp_neighbor_change", "hub:Gi9", at=2, severity="warn"),
}


@pytest.mark.parametrize("between", BETWEEN.values(), ids=BETWEEN.keys())
def test_context_between_two_faults_leaves_two_cases(between):
    cases = run(PORT_DOWN, PEER_LOST, between)
    assert len(cases) == 2, [sorted(keys(c)) for c in cases]
    assert not any({PORT_KEY, PEER_KEY} <= keys(c) for c in cases)
    # The context is still evidence of one case, and no link leaves its case.
    assert sum(any("hub" in k for k in keys(c)) for c in cases) == 1
    for c in cases:
        assert all({e.from_node, e.to_node} <= keys(c) for e in c.edges)


def test_a_login_between_two_faults_of_one_router_does_not_build_a_cause():
    """Link down at 0 s, a login at 250 s, BGP down at 500 s. Together they read as a complete
    match for a circuit fault that neither event shows alone."""
    faults = (ev("link_state_change", "r1:Gi7"), ev("bgp_adjacency_change", "r1", at=500))
    alone = [c.ranking.top_hypothesis for c in run(*faults)]
    beside = [c.ranking.top_hypothesis for c in run(*faults, ev("login_activity", "r1", at=250, severity="info"))]
    assert len(alone) == 2 and beside == alone


CAUSES = {
    "a configuration change": ev("device_config_change", "hub", at=-5, severity="info"),
    "a policy push": ev("controller_policy_change", "hub", MANAGEMENT, -5, "info"),
    "a restart": ev("device_restart", "hub", at=-5),
    "a fault": ev("link_state_change", "hub:Gi9", at=-5),
    "a small error rise": ev("if_errors", "hub:Gi9", TELEMETRY, -5, "warn"),
    "an alarm nobody has classified": ev("device_alarm", "hub", at=-5, severity="crit"),
}


@pytest.mark.parametrize("cause", CAUSES.values(), ids=CAUSES.keys())
def test_a_possible_common_cause_between_them_keeps_one_case(cause):
    assert [len(keys(c)) for c in run(PORT_DOWN, PEER_LOST, cause)] == [3]


def test_no_signature_needs_an_event_that_counts_as_context():
    """Such an event would have to join the others for its signature to match."""
    needed = {k for t in CATALOG.enabled_templates() for c in t.requires if not c.optional for k in c.kinds()}
    assert not needed & engine.CONTEXT_KINDS
    assert {"login_activity", "if_metric_anomaly", "flow_volume_anomaly"} <= engine.CONTEXT_KINDS <= REGISTRY.keys()


def test_context_goes_to_the_fault_it_is_related_to_most_strongly():
    cases = run(PORT_DOWN, ev("bgp_adjacency_change", "r2", at=200), LOGIN)
    assert {"device:hub:login_activity" in keys(c): PORT_KEY in keys(c) for c in cases} == {True: True, False: False}


def test_a_chain_of_context_does_not_join_them_either():
    cases = run(PORT_DOWN, PEER_LOST, LOGIN, ev("if_metric_anomaly", "hub2:Gi9", TELEMETRY, 3, "warn"),
                adjacency=links(("r1", "hub"), ("hub", "hub2"), ("hub2", "r2")))
    assert len(cases) == 2


def test_context_beside_related_faults_stays_in_their_case():
    cases = run(PORT_DOWN, PEER_LOST, LOGIN, adjacency=links(*LINKS, ("r1", "r2")))
    assert [len(keys(c)) for c in cases] == [3]


SEAM = engine.SeamView(seam_id="ckt-1", tenant_id="", seam_type="ISP_WAN", endpoints=(
    ("member_edge", "hub"), ("member_edge", "r2"), ("provider_resource", "r3")))


def test_context_on_a_circuit_does_not_fold_two_cases():
    """r2 and r3 are the ends of a circuit that failed. r1 is not on it: only the traffic on the
    hub, which is, was attached to r1's fault."""
    late = 250.0
    cases = run(PORT_DOWN, TRAFFIC, ev("bgp_adjacency_change", "r2", at=late), ev("link_state_change", "r3", at=late + 5),
                adjacency=links(("r1", "hub")), seams=(SEAM,))
    assert any(e.grounding.ref == "ckt-1" and e.grounding.authoritative for c in cases for e in c.edges)
    assert not any({PORT_KEY, PEER_KEY} <= keys(c) for c in cases), [sorted(keys(c)) for c in cases]


def test_a_case_stored_before_the_rule_replays_as_it_was():
    legacy = replace(CFG, significance=False)
    early = ev("login_activity", "hub", at=-9, severity="info")
    case, = run(PORT_DOWN, PEER_LOST, early, cfg=legacy, catalog=builtin_catalog(significance=False))
    assert len(keys(case)) == 3 and case.trigger_signal == str(early.signal_id)


# ── the case's identity ──────────────────────────────────────────────────────


def test_an_earlier_login_names_neither_the_case_nor_its_trigger():
    without, = run(PORT_DOWN)
    case, = run(ev("login_activity", "hub", at=-30, severity="info"), PORT_DOWN)
    assert len(case.nodes) == 2
    assert case.trigger_signal == str(PORT_DOWN.signal_id)
    assert case.correlation_id == without.correlation_id
    assert case.window_start < without.window_start  # the login is still part of what the case shows


def test_two_cases_that_share_only_context_are_two_incidents():
    """The same routine events were attached to the first case, and now to the second."""
    context = (LOGIN, TRAFFIC, ev("if_metric_anomaly", "hub:Gi8", TELEMETRY, 3, "warn"))
    first, = run(PORT_DOWN, *context)
    second, = run(PEER_LOST, *context)
    assert engine._entity_ids(first) == {"r1:Gi1"} and engine._entity_ids(second) == {"r2"}
    assert engine.find_continuation(second, [first]) == ""
    assert engine.find_merges([second], [first]) == []


def test_a_case_that_gains_and_loses_context_stays_the_same_incident():
    many = [ev("if_metric_anomaly", f"r1:Gi{i}", TELEMETRY, i, "warn") for i in range(2, 9)]
    calm, = run(PORT_DOWN)
    busy, = run(replace(PORT_DOWN, ts=PORT_DOWN.ts - timedelta(seconds=3)), *many)
    assert calm.correlation_id != busy.correlation_id and len(busy.nodes) == 8
    assert engine.find_continuation(busy, [calm]) == calm.correlation_id


@pytest.fixture
def engine_state(monkeypatch):
    """A clean engine with the hub between r1 and r2, and nothing stored anywhere."""
    class Store:
        async def insert(self, table, rows, **kw):
            return True

    def clear():
        for state in (main.WINDOW_BUFFER, main._BUFFERED_IDS, main._PROCESSED_IDS, main._TENANT_EDGES,
                      main._TENANT_EDGE_FILTERED, main._TENANT_EDGE_ADDED):
            state.clear()
    monkeypatch.setattr(main, "ch", Store())
    monkeypatch.setattr(main, "OPEN_OBJECTS", {})
    monkeypatch.setattr(main, "topology_links_by_tenant", lambda: {"": [{"a": a, "b": b} for a, b in LINKS]})
    clear()
    yield
    clear()


def cycle(*sigs):
    """One real engine cycle after these events arrived: the entities of each open case."""
    start = datetime.now(timezone.utc) - timedelta(seconds=120)
    for s in sigs:
        main.WINDOW_BUFFER.append(replace(s, ts=start + (s.ts - T0)))
    asyncio.run(main.engine_cycle())
    return {cid: engine._entity_ids(o["snapshot"]) for cid, o in main.OPEN_OBJECTS.items()}


def test_the_cases_stay_apart_over_several_engine_cycles(engine_state):
    """Routine events keep arriving on the hub. Cases kept apart in one cycle must not merge,
    adopt each other's id, or be made again under a new id in the next one."""
    first = cycle(ev("login_activity", "hub", at=-30, severity="info"), PORT_DOWN, TRAFFIC)
    assert list(first.values()) == [{"r1:Gi1"}]
    second = cycle(PEER_LOST, LOGIN)
    assert sorted(map(sorted, second.values())) == [["r1:Gi1"], ["r2"]] and first.items() <= second.items()
    for i in range(3):
        again = cycle(ev("if_metric_anomaly", f"hub:Gi{i}", TELEMETRY, 10 + i, "warn"),
                      ev("login_activity", "hub", at=20 + i, severity="info"))
        assert again == second


# ── arrival order ────────────────────────────────────────────────────────────


def arrive(cohorts, adjacency):
    """The engine cycle's own steps, one cohort after the other."""
    main._TENANT_EDGES.clear()
    seen, cases = [], []
    for cohort in cohorts:
        seen += cohort
        admitted: list[engine.Edge] = []
        cases = engine.run_window(
            tuple(seen), CATALOG, (), CFG, adjacency,
            cohort_keys=frozenset(main.live_node_keys(cohort)), edge_sink=admitted,
            carried_edges=main._carried_edges_for("t", main.live_node_keys(seen)))
        main._remember_edges("t", admitted)
    return sorted((c.correlation_id, sorted(keys(c)), sorted((e.from_node, e.to_node) for e in c.edges)) for c in cases)


def test_warnings_that_opened_no_case_join_the_fault_that_arrives_later(engine_state):
    """Two related warnings open nothing. The link that goes down next to them a minute later
    must find both, as it does when all three are read at once."""
    warnings = [ev("if_errors", "r1:Gi1", TELEMETRY, 0, "warn"), ev("if_discards", "hub:Gi2", TELEMETRY, 5, "warn")]
    down = ev("link_state_change", "r2:Gi3", at=60)
    assert cycle(*warnings) == {}
    assert list(cycle(down).values()) == [{"r1:Gi1", "hub:Gi2", "r2:Gi3"}]


KINDS = (("link_state_change", "control_plane", "high"), ("if_errors", TELEMETRY, "warn"),
         ("if_metric_anomaly", TELEMETRY, "warn"), ("login_activity", "control_plane", "info"),
         ("bgp_adjacency_change", "control_plane", "high"), ("device_config_change", "control_plane", "info"))


@pytest.mark.parametrize("seed", range(20))
def test_the_cases_do_not_depend_on_how_the_events_were_split(engine_state, seed):
    rng = random.Random(seed)
    devices = [f"d{i}" for i in range(7)]
    net = links(*[rng.sample(devices, 2) for _ in range(8)])
    events = {}
    for _ in range(16):
        kind, modality, severity = rng.choice(KINDS)
        dev = rng.choice(devices)
        entity = f"{dev}:Gi{rng.randrange(2)}" if kind.startswith(("if_", "link_")) else dev
        events[(kind, entity)] = ev(kind, entity, modality, rng.randrange(0, 240), severity)
    evs = list(events.values())
    rng.shuffle(evs)
    cut = sorted(rng.sample(range(1, len(evs)), 3))
    parts = [evs[a:b] for a, b in zip([0, *cut], [*cut, len(evs)])]
    whole = arrive([evs], net)
    assert whole and arrive(parts, net) == whole
