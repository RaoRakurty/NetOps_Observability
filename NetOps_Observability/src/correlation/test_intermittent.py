# SPDX-FileCopyrightText: 2026 The Correlix Authors
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""A path that is slow again and again, with normal answers in between. The rule is off by default.

Like `test_latency_minimum.py`: from the records a collector sends to the case.
"""
from __future__ import annotations

from datetime import timedelta

import pytest

import engine
import intermittent
from intermittent import Recent, Rule
from significance import INTERMITTENT_ATTR, SUSTAINED_ATTR
from test_lasting_checks import T0
from test_latency_minimum import path, run, slow

N, S = 30.0, 36.0                                   # the usual answer, and one well above the minimum


@pytest.fixture
def on(monkeypatch):
    monkeypatch.setattr(intermittent, "RULE", Rule(5, 10))


def told(c):
    return slow(c, INTERMITTENT_ATTR)


# ── the switch ────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("stated, rule", [
    ("", None), ("0", None), ("off", None), ("5/10", Rule(5, 10)), (" 4/7 ", Rule(4, 7)),
    ("yes", None), ("5", None), ("2/4", None), ("11/10", None), ("5/99", None), ("3/20", None), ("5/10/2", None),
])
def test_only_a_clear_rule_turns_it_on(stated, rule):
    assert intermittent.parse(stated) == rule


def test_it_is_off_by_default_and_part_of_the_engine_version(monkeypatch):
    assert intermittent.RULE is None
    c = run(path(N), [S, N] * 15)
    assert c.cases() == [] and told(c) == []
    before = engine.EngineConfig(significance=True).config_hash()
    monkeypatch.setattr(intermittent, "RULE", Rule(5, 10))
    assert engine.EngineConfig(significance=True).config_hash() != before


# ── what opens a case ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("pattern", [[S, N], [S, S, N, N], [S, S, N, S, N]])
def test_a_path_that_is_slow_half_of_the_time_opens_one_case(on, pattern):
    c = run(path(N), (pattern * 15)[:30])
    assert len(told(c)) == 1 and len(c.cases()) == 1
    s = told(c)[0]
    assert s.attrs["slow_results"] >= 5 and s.attrs["results_judged"] == 10
    assert SUSTAINED_ATTR not in s.attrs            # it never lasted, and the record does not say so
    assert s.value > s.baseline


@pytest.mark.parametrize("answers, why", [
    ([90.0] + [N] * 29, "one slow answer"),
    ([90.0, N, N, N, N] * 6, "a spike every fifth result"),
    ([S, N, N] * 10, "a third is below the rule"),
    ([31.0, N] * 15, "a rise below the minimum"),
])
def test_what_is_no_pattern(on, answers, why):
    c = run(path(N), answers)
    assert told(c) == [] and c.cases() == [], why


def test_a_slowness_that_lasts_is_told_once_and_its_end_is_no_second_finding(on):
    c = run(path(N), [S] * 12 + [N, S, N, S] + [N] * 6)
    assert len(slow(c, SUSTAINED_ATTR)) >= 1 and told(c) == []


def test_a_pattern_that_comes_back_after_a_normal_time_is_told_again(on):
    c = run(path(N), [S, N] * 8 + [N] * 12 + [S, N] * 8)
    assert len(told(c)) == 2


def test_an_answer_above_the_stated_budget_counts_however_small_the_rise(on):
    c = run(path(N, latency_budget_ms=31.0), [31.6, N] * 15, latency_budget_ms=31.0)
    assert len(told(c)) == 1 and len(c.cases()) == 1


@pytest.mark.parametrize("answers", [[31.6, N], [31.6]], ids=["again and again", "all the time"])
def test_a_stated_budget_is_a_limit_on_a_noisy_path_too(on, answers):
    """There the rise is only three or four times the usual variation, so its severity is
    warning. The severity says how unusual the answer is; the budget was stated by a person."""
    def case(**ev):
        return run(path(N, noise=1.0, **ev), answers * 15, **ev).cases()
    assert case() == []
    assert len(case(latency_budget_ms=31.2)) == 1


# ── missing, repeated and late results ────────────────────────────────────────

FIVE_OF_TEN = Rule(5, 10)


def feed(results, interval=60.0, rule=FIVE_OF_TEN):
    """[(minute, slow)] → (findings, how often too many were missing)"""
    r, found, thin = Recent(), [], 0
    for minute, is_slow in results:
        f = r.add(rule, T0 + timedelta(minutes=minute), is_slow, interval)
        thin += r.thin
        if f:
            found.append((minute, f))
    return found, thin


EVERY_OTHER = [(m, m % 2 == 0) for m in range(30)]


def test_a_missing_result_is_neither_healthy_nor_slow():
    kept = [x for x in EVERY_OTHER if x[0] % 5 != 4]             # one in five is missing
    found, thin = feed(kept)
    assert len(found) == 1 and thin == 0
    assert found[0][1].of == 10                                  # ten results that arrived


def test_with_too_many_missing_it_says_nothing_and_counts_that():
    found, thin = feed([x for x in EVERY_OTHER if x[0] % 4 in (0, 1)])       # half is missing
    assert found == [] and thin > 0


def test_a_repeated_result_adds_nothing():
    twice = [x for x in EVERY_OTHER for _ in (0, 1)]
    assert [m for m, _ in feed(twice)[0]] == [m for m, _ in feed(EVERY_OTHER)[0]]
    assert feed([(0, True)] * 5 + [(m, False) for m in range(1, 6)])[0] == []


def test_a_late_result_is_placed_by_its_own_time_and_completes_nothing_by_itself():
    slow_minutes = [0, 2, 4, 6]
    rows = [(m, m in slow_minutes) for m in range(10) if m != 5]
    assert feed([*rows, (5, True)])[0] == []                     # the fifth slow one, but late
    assert len(feed([*rows, (5, True), (10, True)])[0]) == 1     # the next slow one completes it


@pytest.mark.parametrize("interval, of", [(10, 13), (5, 25), (30, 10), (300, 10)])
def test_a_fast_check_needs_the_same_share_over_at_least_two_minutes(interval, of):
    need = Rule(5, 10).for_interval(interval)
    assert need.of == of and need.slow * 2 >= need.of
    found, _ = feed([(i * interval / 60, i % 2 == 0) for i in range(60)], interval)
    assert len(found) == 1
    assert (found[0][0] * 60) >= 120


def test_the_state_stays_bounded():
    r = Recent()
    for i in range(5000):
        r.add(Rule(5, 10), T0 + timedelta(minutes=i), False, 60.0)
    assert len(r.results) == 10
    assert Recent().add(Rule(5, 10), T0, True, 0.1) is None      # a check every 0.1 s: too many to keep
