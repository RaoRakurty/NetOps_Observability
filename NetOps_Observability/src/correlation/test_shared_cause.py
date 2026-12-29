# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""The general step on invented networks. No case here is taken from a real one."""
from __future__ import annotations

import itertools
import random

import pytest

from shared_cause import MAX_FAILED, Need, Situation, shared_causes


def overlay(sites, transports, pairs=None):
    """Sites joined over every transport: tunnel -> transport at each end -> transport and device."""
    needs = {}
    for t in transports:
        for s in range(sites):
            needs[f"at:{t}@{s}"] = (Need((f"net:{t}",)), Need((f"dev:{s}",)))
        for a, b in pairs or itertools.combinations(range(sites), 2):
            needs[f"tun:{t}:{a}-{b}"] = (Need((f"at:{t}@{a}",)), Need((f"at:{t}@{b}",)))
    return needs


def tunnels(needs):
    return frozenset(o for o in needs if o.startswith("tun:"))


def broken(needs, *roots, lost_reports=0, healthy=False, watch=True):
    """The situation after these objects failed: only tunnels are seen."""
    down = set(roots)
    while True:
        more = {o for o, ns in needs.items() if o not in down and any(all(n in down for n in x.any_of) for x in ns)}
        if not more:
            break
        down |= more
    seen = tunnels(needs)
    failed = sorted(seen & down)
    return Situation(needs, frozenset(failed[lost_reports:]), (seen - down) if healthy else frozenset(), seen if watch else frozenset())


def found(s):
    return [c.object for c in shared_causes(s).causes]


@pytest.mark.parametrize("count", [1, 2, 3, 5])
@pytest.mark.parametrize("sites", [3, 4, 7, 20])
def test_one_transport_down_among_any_number(sites, count):
    names = [f"t{i}" for i in range(count)]
    for name in names:
        assert found(broken(overlay(sites, names), f"net:{name}")) == [f"net:{name}"]


@pytest.mark.parametrize("lost", [1, 3])
def test_a_few_missing_reports_do_not_hide_it(lost):
    assert found(broken(overlay(7, ["t0", "t1"]), "net:t0", lost_reports=lost)) == ["net:t0"]


@pytest.mark.parametrize("healthy", [True, False])
@pytest.mark.parametrize("down", [(2,), (2, 5), (1, 3, 5)])
def test_a_transport_lost_at_some_sites_is_named_at_those_sites(down, healthy):
    want = [f"at:t0@{s}" for s in down]
    assert sorted(found(broken(overlay(9, ["t0", "t1"]), *want, healthy=healthy))) == want


def test_every_transport_of_one_site_leads_to_what_they_share_there():
    assert found(broken(overlay(6, ["t0", "t1", "t2"]), "dev:4")) == ["dev:4"]


def test_two_transports_down_are_two_faults_unless_something_known_carries_both():
    needs = overlay(6, ["t0", "t1", "t2"])
    assert sorted(found(broken(needs, "net:t0", "net:t1"))) == ["net:t0", "net:t1"]
    needs["net:t0"] = needs["net:t1"] = (Need(("carrier:x",)),)
    assert found(broken(needs, "carrier:x")) == ["carrier:x"]


def test_a_star_does_not_tell_its_centre_from_the_whole_and_says_so():
    s = broken(overlay(6, ["t0"], pairs=[(0, i) for i in range(1, 6)]), "net:t0")
    (cause,) = shared_causes(s).causes
    assert {"net:t0", "at:t0@0"} <= {cause.object, *cause.instead}


def test_a_redundant_pair_fails_only_as_a_whole():
    needs = {"bundle": (Need(("m1", "m2")),), "app": (Need(("bundle",)),)}
    assert found(Situation(needs, frozenset({"m1"}), frozenset({"app"}))) == ["m1"]
    assert sorted(found(Situation(needs, frozenset({"m1", "m2", "bundle", "app"})))) == ["m1", "m2"]


def test_two_faults_that_share_nothing_known_are_two():
    needs = {"a": (Need(("x",)),), "b": (Need(("y",)),)}
    assert len(found(Situation(needs, frozenset({"a", "b"})))) == 2


def test_something_that_works_rules_the_shared_object_out():
    needs = {o: (Need(("s",)),) for o in "abc"}
    a = shared_causes(Situation(needs, frozenset("ab"), frozenset("c")))
    assert [c.object for c in a.causes] == ["a", "b"] and a.ruled_out == (("s", "c"),)


def test_an_answer_nothing_could_have_spoken_against_is_marked():
    needs = {o: (Need(("s",)),) for o in "abc"}
    assert [c.tested for c in shared_causes(Situation(needs, frozenset("abc"))).causes] == [False]
    assert [c.tested for c in shared_causes(Situation(needs, frozenset("abc"), watched=frozenset("abc"))).causes] == [True]


def test_a_circle_and_an_empty_case_end():
    assert shared_causes(Situation({}, frozenset())).causes == ()
    assert found(Situation({"a": (Need(("b",)),), "b": (Need(("a",)),)}, frozenset("ab")))


def test_too_large_a_case_gets_no_answer_and_says_so():
    a = shared_causes(Situation({}, frozenset(str(i) for i in range(MAX_FAILED + 1))))
    assert a.causes == () and a.note


def test_the_order_of_the_input_does_not_matter():
    needs = overlay(8, ["t0", "t1"])
    s = broken(needs, "at:t0@1", "at:t0@6")
    want = shared_causes(s)
    rng = random.Random(7)
    for _ in range(5):
        items = list(needs.items())
        rng.shuffle(items)
        assert shared_causes(Situation(dict(items), s.failed, s.healthy, s.watched)) == want
