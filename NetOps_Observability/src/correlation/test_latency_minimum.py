# SPDX-FileCopyrightText: 2026 The Correlix Authors
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""How large a rise in response time must be before it counts towards a case.

Like `test_lasting_checks.py`: every case starts from the records a collector sends and runs
through the producers, the detector and the engine.
"""
from __future__ import annotations

import random

import pytest

import engine
import latency_minimum as L
import main
from episodes import MIN_SAMPLES
from significance import SUSTAINED_ATTR
from test_lasting_checks import MINUTE, Checks


def path(usual, noise=0.1, minutes=MIN_SAMPLES + 40, seed=1, **ev):
    """A check with a past: `usual` ms, give or take `noise`."""
    r = random.Random(seed)
    c = Checks()
    for i in range(minutes, 0, -1):
        c.result(-i * MINUTE, rtt=usual + r.uniform(-noise, noise), **ev)
    return c


def run(c, answers, start=0, **ev):
    for i, rtt in enumerate(answers):
        if rtt is not None:                    # None = the check gave no result
            c.result(start + i * MINUTE, rtt=rtt, **ev)
    return c


def slow(c, attr):
    return [s for s in c.window if s.kind == "probe_rtt_anomaly" and attr in s.attrs]


# ── the calculation ───────────────────────────────────────────────────────────

@pytest.mark.parametrize("usual, profile, minimum", [
    (3.0, None, 2.0), (66.0, None, 2.0), (100.0, None, 3.0),          # 2 ms, from 66.7 ms on 3 %
    (3.0, "wan", 2.0), (100.0, "wan", 3.0),
    (0.4, "lan", 1.0), (20.0, "lan", 2.0),
    (40.0, "internet", 5.0), (200.0, "internet", 10.0),
])
def test_the_minimum_is_the_larger_of_a_time_and_a_share(usual, profile, minimum):
    j = L.judge(usual + 1, usual, profile)
    assert j.minimum_ms == pytest.approx(minimum)
    assert L.judge(usual + minimum, usual, profile).counts            # exactly the minimum counts
    assert not L.judge(usual + minimum - 0.001, usual, profile).counts


@pytest.mark.parametrize("stated", [None, "", "datacenter", 5, ["lan"], {"a": 1}])
def test_a_profile_that_is_not_in_the_table_is_the_standard_one(stated):
    assert L.profile_of(stated) == L.STANDARD


@pytest.mark.parametrize("stated", [None, 0, -5, True, "50", float("nan"), float("inf")])
def test_a_budget_that_is_no_positive_number_is_no_budget(stated):
    assert not L.judge(60.0, 59.0, None, stated).over_budget


def test_the_table_is_part_of_the_engine_version(monkeypatch):
    before = engine.EngineConfig(significance=True).config_hash()
    old = engine.EngineConfig(significance=False).config_hash()
    monkeypatch.setattr(engine, "LATENCY_MINIMUM_DIGEST", "another table")
    assert engine.EngineConfig(significance=True).config_hash() != before
    assert engine.EngineConfig(significance=False).config_hash() == old   # older cases replay as they were


# ── which rise opens a case ───────────────────────────────────────────────────

@pytest.mark.parametrize("usual, rise", [(3, 2.5), (3, 5), (3, 10), (30, 5), (30, 10), (90, 5), (90, 20), (250, 10)])
def test_a_lasting_rise_from_the_minimum_on_opens_a_case(usual, rise):
    c = run(path(usual), [usual + rise] * 2)
    assert c.cases() == []                                             # two results do not last
    assert len(run(c, [usual + rise], start=120).cases()) == 1


@pytest.mark.parametrize("usual, rise", [(3, 0.9), (3, 1.5), (30, 1.5), (90, 2.0), (250, 6)])
def test_a_smaller_rise_stays_an_event_that_says_why(usual, rise):
    c = run(path(usual), [usual + rise] * 8)
    assert c.cases() == []
    assert not slow(c, SUSTAINED_ATTR)
    [small] = slow(c, L.BELOW_ATTR)                                    # one record, not one a minute
    assert small.value == usual + rise and small.baseline == pytest.approx(usual, abs=0.1)
    assert small.attrs["rise_ms"] < small.attrs["minimum_rise_ms"]
    assert small.attrs["latency_profile"] == L.STANDARD
    assert small.attrs["latency_minimum_rev"] == L.LATENCY_MINIMUM_REV
    assert small.attrs["sustained_results"] == 3


def test_a_small_rise_that_lasts_differs_from_one_slow_answer():
    lasted, once = run(path(3), [4.5] * 5), run(path(3), [4.5, 3.0, 3.02, 3.0, 2.98])
    assert slow(lasted, L.BELOW_ATTR) and not slow(once, L.BELOW_ATTR)
    [event] = [s for s in once.window if s.kind == "probe_rtt_anomaly"]
    assert event.attrs["rise_ms"] == pytest.approx(1.5, abs=0.1)       # the one answer is kept too


@pytest.mark.parametrize("profile, usual, rise, opens", [
    ("lan", 0.4, 1.2, True), (None, 0.4, 1.2, False), ("wan", 0.4, 1.2, False),
    ("internet", 40, 4, False), (None, 40, 4, True), ("internet", 40, 6, True),
])
def test_the_profile_the_check_states_decides(profile, usual, rise, opens):
    ev = {"latency_profile": profile} if profile else {}
    c = run(path(usual, noise=0.05, **ev), [usual + rise] * 4, **ev)
    assert bool(c.cases()) is opens


def test_a_private_address_alone_does_not_make_a_check_local():
    ev = {"target": "10.20.30.40"}
    c = run(path(0.4, noise=0.05, **ev), [1.6] * 4, **ev)
    assert slow(c, L.BELOW_ATTR)[0].attrs["latency_profile"] == L.STANDARD


# ── persistence, recovery and missing results ─────────────────────────────────

def test_a_result_below_the_minimum_starts_the_count_again():
    c = run(path(3), [6, 6, 4.2, 6, 6])
    assert c.cases() == [] and slow(c, L.BELOW_ATTR)                   # it stayed slow, not by enough
    assert len(run(c, [6], start=5 * MINUTE).cases()) == 1


def test_a_missing_result_starts_the_count_again():
    c = run(path(3), [6, 6, None, 6, 6])
    assert c.cases() == []
    assert len(run(c, [6], start=5 * MINUTE).cases()) == 1


def test_a_path_that_gets_slower_step_by_step_opens_when_the_rise_is_large_enough():
    c = run(path(30), [30.8, 31.2, 31.6, 31.9])
    assert c.cases() == [] and slow(c, L.BELOW_ATTR)
    run(c, [32.6, 33.5, 34.5], start=4 * MINUTE)
    assert len(c.cases()) == 1
    assert slow(c, SUSTAINED_ATTR)[0].attrs["rise_ms"] >= 2.0


@pytest.mark.parametrize("answer", [6, 4.5])
def test_the_path_is_normal_again_by_the_old_rule_and_not_by_the_minimum(answer):
    c = run(path(3), [answer] * 4 + [3.4, 3.4, 3.4])                    # below the minimum, not yet normal
    assert "probe_rtt_anomaly_clear" not in c.kinds()
    run(c, [3.0, 3.02, 2.98], start=7 * MINUTE)
    assert c.kinds().count("probe_rtt_anomaly_clear") == 1


# ── what the minimum never touches ────────────────────────────────────────────

def test_an_answer_above_the_stated_budget_counts_however_small_the_rise():
    ev = {"latency_budget_ms": 31.0}
    c = run(path(30, **ev), [31.5] * 4, **ev)
    assert len(c.cases()) == 1
    assert slow(c, SUSTAINED_ATTR)[0].attrs["over_latency_budget"] == "yes"
    within = {"latency_budget_ms": 100.0}
    assert run(path(30, **within), [31.5] * 4, **within).cases() == []


@pytest.mark.parametrize("bad", [
    {"loss": 10}, {"loss": 100}, {"loss": 100, "fail_class": "timeout", "kind": "tcp"},
    {"loss": 100, "fail_class": "connect_refused", "kind": "tcp"}])
def test_loss_and_failed_checks_open_as_before(bad):
    c = path(3)
    for at in (0, 60, 120):
        c.result(at, rtt=3.0, **bad)
    assert len(c.cases()) >= 1
    assert all("minimum_rise_ms" not in s.attrs for s in c.window if "loss" in s.kind)


def test_a_small_rise_does_not_hide_the_loss_of_the_same_check():
    c = path(3)
    for at in (0, 60, 120):
        c.result(at, rtt=4.5, loss=10)
    [case] = c.cases()
    assert "probe_loss" in {n.kind for n in case.nodes}


def test_a_check_that_fails_while_all_others_are_a_little_slower_still_opens():
    """The checking machine is busy: every path is 1.5 ms slower, and one of them fails."""
    c = Checks()
    r = random.Random(3)
    for i in range(MIN_SAMPLES + 40, 0, -1):
        for n in range(5):
            c.result(-i * MINUTE, rtt=3 + r.uniform(-.1, .1), target=f"10.0.{n}.1")
    for at in (0, 60, 120, 180):
        for n in range(4):
            c.result(at, rtt=4.5, target=f"10.0.{n}.1")
        c.result(at, loss=100, target="10.0.4.1")
    [case] = c.cases()
    assert "site-a->10.0.4.1" in {n.entity_id for n in case.nodes}
    assert not any(f"10.0.{n}.1" in x.entity_id for n in range(4) for x in case.nodes)


def test_the_engine_counts_the_rises_it_kept_out(monkeypatch):
    import asyncio
    monkeypatch.setattr(main, "PROBE_RISES_BELOW_MINIMUM", 0)
    monkeypatch.setattr(main, "CORR_SIGNALS_ENABLED", True)
    monkeypatch.setattr(main, "ch", object())
    stored = []

    async def keep(row):
        stored.append(row)
    monkeypatch.setattr(main, "batch_signal", keep)
    monkeypatch.setattr(main, "buffer_signal", lambda s: None)
    small = slow(run(path(3), [4.5] * 5), L.BELOW_ATTR)
    monkeypatch.setattr(main, "check_signals", lambda *a: small)
    asyncio.run(main.handle_probe({"kind": "icmp", "prober": "site-a", "target": "app.example.net"}))
    assert main.PROBE_RISES_BELOW_MINIMUM == 1 and len(stored) == 1    # stored, counted, no case


def test_a_stored_event_is_read_by_its_own_numbers():
    assert L.reaches_minimum({"rise_ms": 2.0, "minimum_rise_ms": 2.0})
    assert not L.reaches_minimum({"rise_ms": 1.9, "minimum_rise_ms": 2.0})
    assert L.reaches_minimum({"rise_ms": 0.5, "minimum_rise_ms": 2.0, "over_latency_budget": "yes"})
    assert L.reaches_minimum({}) and L.reaches_minimum(None)            # an older engine's event
    assert not L.reaches_minimum({"rise_ms": "x", "minimum_rise_ms": 2.0})
