# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""What may give a link between two events a direction, and what is said when nothing can.

Three states are kept apart (assessment 2026-12-27, F5 and F6): no source covers the two
devices, the sources contradict each other or themselves, and a direction.
"""
from __future__ import annotations

import pytest

from catalog import builtin_catalog
from directed_topology import DirectedTopology, RecordingOracle, Verdict, frozen_oracle
from engine import TopologyAdjacency, run_window
from path_direction import traceroute_direction_source
from routing_direction import routing_direction_source
from test_flow_direction import _dev_sig, _fabric_window

BOTH_WAYS = {("a", "b"), ("b", "a")}


def oracle(trace=(), routing=()):
    return DirectedTopology(sources=(("traceroute", traceroute_direction_source(set(trace))),
                                     ("routing", routing_direction_source(set(routing)))))


@pytest.mark.parametrize("trace, routing, verdict, source", [
    ([], [], Verdict.UNKNOWN, ""),                                       # no coverage
    ([("c", "d")], [("a", "b")], Verdict.A_UPSTREAM, "routing"),         # the trace is about other devices
    ([("a", "b")], [("a", "b")], Verdict.A_UPSTREAM, "traceroute"),
    ([("a", "b")], [("b", "a")], Verdict.AMBIGUOUS, "traceroute+routing"),
    (BOTH_WAYS, [("a", "b")], Verdict.AMBIGUOUS, "traceroute"),          # measured both ways: no fallback
    (BOTH_WAYS, [], Verdict.AMBIGUOUS, "traceroute"),
    # Routing has an answer for every destination, so both ways is normal for a transit link.
    # It says nothing against the path that was measured.
    ([("a", "b")], BOTH_WAYS, Verdict.A_UPSTREAM, "traceroute"),
    ([], BOTH_WAYS, Verdict.AMBIGUOUS, "routing"),
])
def test_no_coverage_a_contradiction_and_a_direction_are_three_answers(trace, routing, verdict, source):
    got = oracle(trace, routing).orient("a", "b")
    assert (got.verdict, got.source) == (verdict, source)


def test_a_contradiction_is_recorded_and_no_coverage_is_not():
    rec = RecordingOracle(oracle(BOTH_WAYS))
    rec.orient("a", "b")
    rec.orient("x", "y")
    assert {k: (o.verdict, o.source) for k, o in rec.calls.items()} == {("a", "b"): (Verdict.AMBIGUOUS, "traceroute")}


ADJ = TopologyAdjacency.from_links([{"a": "leaf1", "b": "spine1"}])
TWO_WAYS = {("leaf1", "spine1"), ("spine1", "leaf1")}


def test_a_case_says_that_the_paths_contradict_and_replays_the_same():
    [case] = run_window(_fabric_window(), builtin_catalog(), (), adjacency=ADJ, directed=oracle(TWO_WAYS, [("leaf1", "spine1")]))
    assert (case.edges[0].direction_conf, case.edges[0].direction_basis) == (0.0, "mixed")
    assert case.orientations == (("leaf1", "spine1", "ambiguous", "traceroute"),)
    [again] = run_window(_fabric_window(), builtin_catalog(), (), adjacency=ADJ, directed=frozen_oracle(case.orientations))
    assert again.content_hash() == case.content_hash() and again.orientations == case.orientations


def test_without_any_coverage_the_case_says_nothing_about_direction():
    [case] = run_window(_fabric_window(), builtin_catalog(), (), adjacency=ADJ, directed=oracle())
    assert (case.edges[0].direction_conf, case.edges[0].direction_basis, case.orientations) == (0.0, "none", ())


def test_a_contradicting_path_does_not_remove_a_direction_two_other_signs_agree_on():
    window = [_dev_sig("link_state_change", "leaf1", 0), _dev_sig("bgp_adjacency_change", "spine1", 20)]
    [case] = run_window(window, builtin_catalog(), (), adjacency=ADJ, directed=oracle(TWO_WAYS))
    assert case.edges[0].direction_basis == "onset_order+layer_prior"
