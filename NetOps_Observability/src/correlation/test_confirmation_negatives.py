# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Situations in which a failed check must NOT confirm the fault next to it
(owner request 2026-12-25). Events come from the real producers and run through the
whole engine. Each negative has the positive it must not be mistaken for.

A measured path relates a failed check to a fault. It never says what caused the fault.
"""
from __future__ import annotations

import zlib
from dataclasses import replace

import pytest

from engine import ComponentMemo, Edge, prepare_run_window, run_window
from episodes import EpisodeDetector
from path_graph import (
    Endpoint,
    PathDefinition,
    PathGraphView,
    PathHop,
    PathObservation,
    Provenance,
)
from producers import probe_signals, syslog_control_signal
from replay import StoredObject, replay
from signals import Signal
from test_group_a_events import CAT, at

APP, OTHER = "10.60.10.10", "10.61.1.1"
MANY = tuple(f"10.80.{i}.1" for i in range(1, 9))
PROV = Provenance(tenant_id="t1", producer_id="p", provenance_id="pv", data_class="live",
                  environment="prod", run_id="r")


def bgp_loss(s: float, device: str = "wan-r2", peer: str = "192.0.2.5") -> Signal:
    sig = syslog_control_signal({
        "hostname": device, "timestamp": at(s).isoformat(), "severity": "notice", "tenant_id": "",
        "appname": "%BGP-5-ADJCHANGE",
        "message": f"peer {peer} (AS 65001) old state Established event X new state Idle",
    }, "t1", at(s))
    assert sig is not None
    return sig


def failed(s: float, dst: str = APP, vantage: str = "prober-dal") -> Signal:
    """A trusted check from `vantage` that got no answer."""
    (sig,) = probe_signals({"kind": "icmp", "prober": vantage, "target": dst, "ok": False,
                            "loss_pct": 100.0, "ts": at(s).isoformat()}, EpisodeDetector(), "t1", at(s))
    return replace(sig, attrs={**sig.attrs, "probe_authority": "high"})


def trace(oid: str, s: float, *devices: str, dst: str = APP, vantage: str = "prober-dal",
          direction: str = "forward") -> PathObservation:
    """A stored trace. A device name is a hop in the inventory; "*" did not answer."""
    hops = [PathHop(i, "missing" if d == "*" else "responding",
                    "" if d == "*" else f"10.9.{zlib.crc32(d.encode()) % 250}.1",
                    "" if d == "*" else d, confidence="strong", evidence_ref=f"{oid}-{i}",
                    observed_at=at(s), tenant_id="t1") for i, d in enumerate(devices, 1)]
    hops.append(PathHop(len(hops) + 1, "responding", dst, "", confidence="strong", evidence_ref=f"{oid}-d",
                        observed_at=at(s), tenant_id="t1"))
    pid = f"pd-{vantage}-{dst}-{direction}"
    return PathObservation(
        observation_id=oid, path_id=pid, tenant_id="t1", observed_at=at(s), vantage_id=vantage, hops=tuple(hops),
        prov=PROV, definition=PathDefinition(path_id=pid, tenant_id="t1", dst_endpoint_ref=f"ep-{dst}",
                                             protocol="icmp", vantage_id=vantage, direction=direction))


def view(*traces: PathObservation) -> PathGraphView:
    dsts = sorted({t.definition.dst_endpoint_ref[3:] for t in traces if t.definition})
    return PathGraphView(observations=traces, endpoints=tuple(
        Endpoint.from_dict({"endpoint_id": f"ep-{d}", "tenant_id": "t1", "address": d}) for d in dsts))


def confirmed(signals, *traces) -> list[frozenset[str]]:
    """The objects of every confirmed case."""
    return [frozenset(n.entity_id for n in s.nodes) for s in run_window(signals, CAT, (), paths=view(*traces))
            if s.ranking.verdict_tier.value == "confirmed"]


R2 = trace("steady", -60, "edge", "wan-r2")
CASE = frozenset({"wan-r2", f"prober-dal->{APP}"})


def test_a_failed_check_on_a_steady_path_confirms_the_fault_on_it():
    snaps = run_window([bgp_loss(0), failed(20)], CAT, (), paths=view(R2))
    assert [s.ranking.verdict_tier.value for s in snaps] == ["confirmed"]
    assert snaps[0].check_doubts == () and "check_doubts" not in snaps[0].hypotheses_blob()


def test_the_measured_path_never_establishes_a_root_cause():
    """What is confirmed is the fault. The claim about its cause stays unproven."""
    (snap,) = run_window([bgp_loss(0), failed(20)], CAT, (), paths=view(R2))
    claim = snap.ranking.hypotheses[0].to_dict()
    assert "confirmed" not in str(claim.get("cause_claim", "")).lower()
    assert "root cause" not in str(claim).lower()


# ── ECMP and asymmetric routing ──────────────────────────────────────────────

@pytest.mark.parametrize("name,traces", [
    ("ECMP, the newest trace avoids the router", [trace("a", -120, "edge", "wan-r2"), trace("b", -60, "edge", "wan-r3")]),
    ("ECMP, the newest trace crosses the router", [trace("a", -120, "edge", "wan-r3"), trace("b", -60, "edge", "wan-r2")]),
    ("ECMP, only traces after the fault", [trace("a", 60, "edge", "wan-r2"), trace("b", 90, "edge", "wan-r3")]),
])
def test_a_check_that_may_have_taken_another_way_does_not_confirm(name, traces):
    (snap,) = run_window([bgp_loss(0), failed(20)], CAT, (), paths=view(*traces))
    assert snap.ranking.verdict_tier.value == "suspected", name
    assert any("may have taken another way" in m for m in snap.ranking.evidence_missing)


@pytest.mark.parametrize("name,second", [
    ("the same way", trace("b", -120, "edge", "wan-r2")),
    ("that hop did not answer once", trace("b", -120, "edge", "*")),
    ("traffic moved because of the fault", trace("b", 60, "edge", "wan-r3")),
    ("another way, long before", trace("b", -3000, "edge", "wan-r3")),
])
def test_a_second_trace_that_is_no_evidence_of_another_way_changes_nothing(name, second):
    assert confirmed([bgp_loss(0), failed(20)], R2, second) == [CASE], name


def test_a_router_only_on_the_return_path_does_not_confirm():
    """Forward and return differ. The trace shows the forward path only."""
    assert confirmed([bgp_loss(0), failed(20)], trace("f", -60, "edge", "wan-r3"),
                     trace("r", -60, "wan-r2", direction="reverse")) == []


# ── healthy alternate path, successful failover ──────────────────────────────

def test_a_fault_on_a_path_the_traffic_does_not_use_does_not_confirm():
    assert confirmed([bgp_loss(0), failed(20)], trace("a", -60, "edge", "wan-r3")) == []


def test_a_successful_failover_does_not_confirm():
    """The session is lost, traffic moves to the second router, no check fails."""
    assert confirmed([bgp_loss(0)], R2, trace("after", 30, "edge", "wan-r3")) == []


def test_a_later_failure_on_the_new_path_is_not_blamed_on_the_old_router():
    moved = [trace(f"m{s}", s, "edge", "wan-r3") for s in (60, 200, 350)]
    assert confirmed([bgp_loss(0), failed(400)], R2, *moved) == []


# ── unrelated failures, simultaneous faults, stale topology, shared devices ──

def test_a_failed_check_to_another_destination_does_not_confirm():
    assert confirmed([bgp_loss(0), failed(20, OTHER)], R2, trace("o", -60, "edge", "wan-r9", dst=OTHER)) == []


def test_two_faults_at_once_stay_two_cases_each_with_its_own_check():
    got = confirmed([bgp_loss(0), bgp_loss(5, "wan-r9", "192.0.2.9"), failed(20), failed(22, OTHER)],
                    R2, trace("o", -60, "edge", "wan-r9", dst=OTHER))
    assert sorted(got, key=sorted) == sorted([CASE, frozenset({"wan-r9", f"prober-dal->{OTHER}"})], key=sorted)


def test_an_old_trace_does_not_confirm():
    assert confirmed([bgp_loss(0), failed(20)], trace("old", -4000, "edge", "wan-r2")) == []


def test_two_failed_checks_that_share_a_device_do_not_make_it_faulty():
    snaps = run_window([failed(20), failed(22, OTHER)], CAT, (),
                       paths=view(R2, trace("o", -60, "edge", "wan-r9", dst=OTHER)))
    assert snaps and all(s.ranking.verdict_tier.value != "confirmed" for s in snaps)
    assert all("edge" not in {n.entity_id for n in s.nodes} for s in snaps)


# ── the monitoring system itself ─────────────────────────────────────────────

ELSEWHERE = [trace(f"m{d}", -60, "edge", f"r-{d}", dst=d) for d in MANY]


def test_a_checking_point_that_fails_everywhere_does_not_confirm():
    snaps = run_window([bgp_loss(0), failed(20), *(failed(21, d) for d in MANY)], CAT, (), paths=view(R2, *ELSEWHERE))
    assert all(s.ranking.verdict_tier.value != "confirmed" for s in snaps)
    (case,) = [s for s in snaps if any(n.entity_id == "wan-r2" for n in s.nodes)]
    assert any("8 destinations" in m and "checking point itself" in m for m in case.ranking.evidence_missing)


def test_a_second_checking_point_that_sees_the_fault_still_confirms_it():
    got = confirmed([bgp_loss(0), failed(20), *(failed(21, d) for d in MANY), failed(25, vantage="prober-nyc")],
                    R2, *ELSEWHERE, trace("n", -60, "nyc", "wan-r2", vantage="prober-nyc"))
    assert len(got) == 1 and f"prober-nyc->{APP}" in got[0]


def test_many_failures_behind_the_faulted_router_do_confirm():
    """The other half: every destination is lost because all paths cross the router."""
    behind = [trace(f"m{d}", -60, "edge", "wan-r2", dst=d) for d in MANY]
    got = confirmed([bgp_loss(0), failed(20), *(failed(21, d) for d in MANY)], R2, *behind)
    assert len(got) == 1 and "wan-r2" in got[0]


def test_failures_at_another_time_do_not_put_the_checking_point_in_doubt():
    assert CASE in confirmed([bgp_loss(0), failed(20), *(failed(-1500, d) for d in MANY)], R2, *ELSEWHERE)


# ── the doubt is recorded, replayed and judged again ─────────────────────────

@pytest.mark.parametrize("signals,traces", [
    ([bgp_loss(0), failed(20)], [R2, trace("b", -120, "edge", "wan-r3")]),
    ([bgp_loss(0), failed(20), *(failed(21, d) for d in MANY)], [R2, *ELSEWHERE]),
])
def test_a_replay_that_sees_only_the_case_gives_the_same_verdict(signals, traces):
    snaps = run_window(signals, CAT, (), paths=view(*traces))
    (snap,) = [s for s in snaps if any(n.entity_id == "wan-r2" for n in s.nodes)]
    stored = StoredObject.from_rows(snap.to_object_row(1), snap.to_edge_rows(1))
    report = replay(stored, [s for n in snap.nodes for s in n.signals], CAT)
    assert report.clean, report.differences


def test_a_doubt_that_arises_elsewhere_reaches_a_case_already_evaluated():
    """Same epoch: the case is evaluated, then the checks to other places fail too."""
    early, late = [bgp_loss(0), failed(20)], [failed(21, d) for d in MANY]
    paths, memo = view(R2, *ELSEWHERE), ComponentMemo()
    carried: list[Edge] = []
    first = run_window(early, CAT, (), paths=paths, memo=memo, edge_sink=carried)
    assert [s.ranking.verdict_tier.value for s in first] == ["confirmed"]
    prep = prepare_run_window([*early, *late], (), paths=paths)
    keys = frozenset(n.key for n in prep.nodes if n.entity_id != "wan-r2" and APP not in n.entity_id)
    again = run_window([*early, *late], CAT, (), paths=paths, memo=memo, cohort_keys=keys, carried_edges=tuple(carried))
    (case,) = [s for s in again if any(n.entity_id == "wan-r2" for n in s.nodes)]
    assert case.ranking.verdict_tier.value == "suspected"
    # The next cohort gets the links as measured, and judges them with what it then knows.
    measured: list[Edge] = []
    whole = run_window([*early, *late], CAT, (), paths=paths, edge_sink=measured)
    doubted = {(d[0], d[1]) for s in whole for d in s.check_doubts}
    assert doubted and doubted == {(e.from_node, e.to_node) for e in case.edges}
    assert all(e.grounding.authoritative for e in measured if (e.from_node, e.to_node) in doubted)


def test_another_tenants_checks_cast_no_doubt():
    theirs = [replace(t, tenant_id="t2") for t in ELSEWHERE]
    assert confirmed([bgp_loss(0), failed(20)], R2, *theirs, replace(trace("x", -90, "edge", "wan-r3"), tenant_id="t2")) == [CASE]
