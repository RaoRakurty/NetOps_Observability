# SPDX-FileCopyrightText: 2026 The Correlix Authors
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""What a set of tunnel checks may say, and what it may not (owner review 2026-12-27).

One checking point pings a control address next to it and seven addresses behind tunnels.
Every record here has the shape a collector or a device sends. A failed check locates no
fault: these tests hold the engine to that.
"""
from __future__ import annotations

from datetime import timedelta

import pytest

from controller_events import controller_event_to_signal
from test_lasting_checks import MINUTE, T0, Checks
from verdicts import VerdictTier

CONTROL = "10.20.30.104"
REMOTE = tuple(f"10.20.30.{n}" for n in (101, 102, 103, 105, 106, 107, 108))
CHECKING_SIDE = "sig.ent.access.checking-side"
#: Words that would place the fault in a part no event reported.
PARTS = ("tunnel", "ipsec", "dia", "saas", "provider", "optic", "circuit")


def healthy(targets=(CONTROL, *REMOTE), tenant="acme", **kw):
    c = Checks(tenant)
    for t in targets:
        c.normal(target=t, **kw)
    return c


def rounds(c, failing, minutes=5, first=0, targets=(CONTROL, *REMOTE), **kw):
    for m in range(first, first + minutes):
        for i, t in enumerate(targets):
            c.result(m * MINUTE + i, target=t, **({"loss": 100, "fail_class": "timeout", **kw} if t in failing else kw))
    return c


def paths(case):
    return {n.entity_id.split("->")[1] for n in case.nodes if "->" in n.entity_id}


def names_no_part(case):
    r = case.ranking
    assert r.verdict_tier is not VerdictTier.CONFIRMED
    assert not any(w in r.top_hypothesis for w in PARTS), r.top_hypothesis


def test_all_fail_with_the_control_is_one_case_on_the_checking_side():
    [case] = rounds(healthy(), (CONTROL, *REMOTE)).cases()
    assert paths(case) == {CONTROL, *REMOTE}
    assert (case.ranking.top_hypothesis, case.ranking.verdict_tier) == (CHECKING_SIDE, VerdictTier.SUSPECTED)


def test_one_that_still_answers_rules_the_shared_failure_out():
    cases = rounds(healthy(), REMOTE).cases()
    assert {frozenset(paths(c)) for c in cases} == {frozenset({t}) for t in REMOTE}
    for c in cases:
        names_no_part(c)
        assert c.ranking.top_hypothesis != CHECKING_SIDE


def test_failures_at_different_times_are_not_one_failure():
    c = healthy()
    for i, t in enumerate((CONTROL, *REMOTE)):
        for m in range(i * 6, 48):
            c.result(m * MINUTE, target=t, loss=100, fail_class="timeout")
    assert not any(s.attrs.get("all_checks_failed") for s in c.window)


def test_two_checks_are_too_few_to_blame_the_checking_side():
    pair = REMOTE[:2]
    c = rounds(healthy(pair), pair, targets=pair)
    assert len(c.cases()) == 2 and not any(s.attrs.get("all_checks_failed") for s in c.window)


def test_a_check_that_no_longer_runs_does_not_hide_a_shared_failure():
    """It passed when it last ran, an hour ago. That is no evidence about now."""
    old = Checks()
    for i in range(3):
        old.result(-3600 + i * MINUTE, target="10.20.30.200")
    for t in (CONTROL, *REMOTE):
        old.normal(target=t)
    [case] = rounds(old, (CONTROL, *REMOTE)).cases()
    assert case.ranking.top_hypothesis == CHECKING_SIDE


def test_the_failure_ends_check_by_check():
    c = rounds(healthy(), (CONTROL, *REMOTE))
    c.result(6 * MINUTE, target=CONTROL)
    before = len(c.window)
    c.result(6 * MINUTE + 1, target=REMOTE[0], loss=100, fail_class="timeout")
    assert not any(s.attrs.get("all_checks_failed") for s in c.window[before:])


# ── one remote check fails ────────────────────────────────────────────────────

def test_a_remote_failure_with_a_healthy_control_is_one_case_with_no_cause():
    [case] = rounds(healthy(), REMOTE[:1]).cases()
    assert paths(case) == {REMOTE[0]}
    names_no_part(case)
    assert case.ranking.top_hypothesis == "undetermined"


def test_tunnel_sessions_that_are_up_do_not_overrule_the_failed_check():
    """The controller says the sessions are up. The traffic still does not arrive."""
    c = healthy()
    up = controller_event_to_signal({
        "tenant_id": "acme", "source_system": "vmanage", "integration_id": "sdwan-1", "device_id": "edge-a",
        "normalized_event_type": "controller_tunnel_state_clear", "tunnel_id": "edge-a:mpls-edge-b:mpls",
        "severity": "info", "event_time": T0.isoformat()}, T0)
    assert up is not None
    c.window.append(up)
    [case] = [x for x in rounds(c, REMOTE[:1]).cases() if paths(x)]
    names_no_part(case)


@pytest.mark.parametrize("kind, fail, open_question", [
    ("icmp", "timeout", "a filter, the tunnel or the destination: a ping cannot tell"),
    ("tcp", "connect_refused", "the destination answered, and refused"),
])
def test_a_filter_or_a_dead_destination_is_not_a_tunnel_failure(kind, fail, open_question):
    [case] = rounds(healthy(kind=kind), REMOTE[:1], kind=kind, fail_class=fail).cases()
    assert not any(w in case.ranking.top_hypothesis for w in ("tunnel", "dia", "provider")), open_question
    assert case.ranking.verdict_tier is not VerdictTier.CONFIRMED


# ── no result ─────────────────────────────────────────────────────────────────

def test_no_result_is_unknown_and_never_a_failure():
    """The check did not run, or its result was lost on the way: the engine cannot tell the
    two apart, says so, and opens nothing."""
    c = healthy()
    assert c.cases() == [] and c.recovery.silent(lambda _t: T0 + timedelta(hours=2)) == []


def test_a_failing_check_that_goes_quiet_is_neither_recovered_nor_worse():
    c = rounds(healthy(), REMOTE[:1])
    opened = c.cases()
    [said] = c.recovery.silent(lambda _t: T0 + timedelta(hours=1))
    assert (said.kind, said.attrs["state"]) == ("probe_monitoring_status", "unavailable")
    assert "stopped" not in str(said.attrs).lower()
    assert [x.correlation_id for x in c.cases()] == [x.correlation_id for x in opened]
    assert not any(s.kind == "probe_loss_clear" and s.ts >= T0 for s in c.window)


# ── failover ──────────────────────────────────────────────────────────────────

def test_a_check_that_moved_to_the_other_tunnel_is_still_the_same_check():
    """The egress changed while the check failed. Its recovery says so and claims no repair
    of the first tunnel."""
    c = Checks()
    c.normal(target=REMOTE[0], source_egress="mpls")
    for m in range(3):
        c.result(m * MINUTE, target=REMOTE[0], loss=100, fail_class="timeout", source_egress="mpls")
    for m in range(3, 8):
        c.result(m * MINUTE, target=REMOTE[0], source_egress="biz-internet")
    [clear] = [s for s in c.window if s.kind == "probe_loss_clear" and s.ts >= T0]
    assert clear.attrs["failed_egress"] == "mpls"
