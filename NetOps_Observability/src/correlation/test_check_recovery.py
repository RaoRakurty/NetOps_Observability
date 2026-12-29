# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""A check that failed says when it passed again, and only then (engine 3.18.0)."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from check_recovery import MONITORING_STATUS, CheckRecovery
from engine import build_nodes
from episodes import EpisodeDetector
from producers import EMITTED_KINDS, probe_signals
from signals import Severity

T0 = datetime(2026, 12, 26, 14, 0, tzinfo=timezone.utc)
STEP = 60


class Feed:
    """Results of checks, in the order the engine receives them."""

    def __init__(self, need: int = 3) -> None:
        self.rec, self.det, self.out = CheckRecovery(need), EpisodeDetector(), []

    def __call__(self, minute: float, loss: float = 0.0, **ev):
        tenant = ev.pop("tenant", "t-a")
        event = {"kind": "tcp", "prober": "dal", "target": "10.60.10.10:443", "ok": loss < 100, "loss_pct": loss,
                 "ts": (T0 + timedelta(minutes=minute)).isoformat(), "interval_s": STEP, **ev}
        got = probe_signals({k: v for k, v in event.items() if v is not None}, self.det, tenant, T0, self.rec)
        self.out += got
        return [s for s in got if s.kind == "probe_loss_clear"]

    def silent(self, minute: float):
        return self.rec.silent(lambda _t: T0 + timedelta(minutes=minute))


def fail_then(feed: Feed, minutes, **ev):
    feed(0, 100, **ev)
    return [c for m in minutes for c in feed(m, **ev)]


def test_three_healthy_intervals_in_a_row_are_a_recovery_and_are_said_once():
    f = Feed()
    clear, = fail_then(f, [1, 2, 3, 4, 5])
    assert clear.ts == T0 + timedelta(minutes=3)
    assert (clear.severity, clear.tenant_id, clear.entity_id) == (Severity.INFO, "t-a", "dal->10.60.10.10")
    a = clear.attrs
    assert (a["target"], a["dst_port"], a["probe_kind"], a["healthy_intervals"], a["prior_state"]) == (
        "10.60.10.10:443", 443, "tcp", 3, "failing")
    assert a["healthy_since"] == (T0 + timedelta(minutes=1)).isoformat()
    assert a["failed_since"] == a["failed_last"] == T0.isoformat()
    assert "flapping" not in a and "no_result_from" not in a
    json.dumps(a)


@pytest.mark.parametrize("minutes", [[1], [1, 2]])
def test_fewer_healthy_intervals_are_no_recovery(minutes):
    assert fail_then(Feed(), minutes) == []


def test_the_number_of_intervals_is_configurable():
    assert len(fail_then(Feed(need=1), [1])) == 1
    assert fail_then(Feed(need=5), [1, 2, 3, 4]) == []


def test_loss_below_the_alarm_level_is_healthy_and_above_it_is_not():
    f = Feed()
    f(0, 40)
    assert [c for m, loss in ((1, 2), (2, 6), (3, 0), (4, 1)) for c in f(m, loss)] == []
    assert len(f(5, 4)) == 1


def test_a_missing_measurement_is_no_healthy_one():
    f = Feed()
    assert fail_then(f, [1, 2, 4, 5]) == [], "the result of minute 3 is missing"
    clear, = f(6)
    assert clear.attrs["healthy_since"] == (T0 + timedelta(minutes=4)).isoformat()


def test_silence_is_never_a_recovery_and_is_said_as_silence():
    f = Feed()
    f(0, 100)
    assert f.silent(2) == [], "one late result is not silence"
    lost, = f.silent(10)
    assert (lost.kind, lost.attrs["state"], lost.severity) == (MONITORING_STATUS, "unavailable", Severity.INFO)
    assert lost.attrs["last_result"] == T0.isoformat() and lost.tenant_id == "t-a"
    assert f.silent(20) == [], "said once"
    f(30)
    back = [s for s in f.out if s.kind == MONITORING_STATUS]
    assert [s.attrs["state"] for s in back] == ["available"], "monitoring is back; the service is not yet known to be"
    assert not [s for s in f.out if s.kind == "probe_loss_clear"]
    f(31)
    clear, = f(32)
    assert clear.attrs["no_result_from"] == T0.isoformat()
    assert clear.attrs["no_result_to"] == (T0 + timedelta(minutes=30)).isoformat()


def test_a_healthy_check_that_stops_reporting_says_nothing():
    f = Feed()
    for m in range(4):
        f(m)
    assert f.silent(60) == []


def test_repeated_delivery_counts_once():
    f = Feed()
    assert fail_then(f, [1, 1, 1, 2, 2]) == []
    assert f.rec.late_or_repeated == 3


def test_a_retry_inside_one_interval_is_not_a_second_interval():
    assert fail_then(Feed(), [1, 1.1, 1.2, 2]) == []


def test_results_out_of_order_are_placed_by_their_own_time():
    f = Feed()
    clear, = fail_then(f, [3, 1, 2])
    assert clear.ts == T0 + timedelta(minutes=3)


def test_a_healthy_result_from_before_the_failure_proves_nothing():
    f = Feed()
    f(5, 100)
    assert [c for m in (1, 2, 3, 4, 6, 7) for c in f(m)] == []
    assert len(f(8)) == 1


def test_a_late_failure_inside_the_healthy_run_breaks_it():
    f = Feed()
    first, = fail_then(f, [1, 2, 3])
    assert f(2.5, 100) == []
    assert f(4) == [] and len(f(5)) == 1
    last = [s for s in f.out if s.kind == "probe_loss_clear"][-1]
    assert last.attrs["healthy_since"] > (T0 + timedelta(minutes=2.5)).isoformat() > first.attrs["healthy_since"]


def test_a_late_failure_from_before_the_recovery_reopens_nothing():
    f = Feed()
    fail_then(f, [1, 2, 3])
    f(0.5, 100)
    assert f.rec.health()["failing"] == 0


def test_a_failure_after_the_recovery_is_a_new_one_with_its_own_recovery():
    f = Feed()
    fail_then(f, [1, 2, 3])
    f(10, 100)
    second, = [c for m in (11, 12, 13) for c in f(m)]
    assert second.attrs["failed_since"] == (T0 + timedelta(minutes=10)).isoformat()
    assert "flapping" not in second.attrs


def test_three_failures_in_the_window_are_flapping():
    f = Feed()
    clears = [c for start in (0, 5, 10) for m in range(4) for c in f(start + m, 100 if m == 0 else 0)]
    assert ["flapping" in c.attrs for c in clears] == [False, False, True]
    assert clears[-1].attrs["failures"] == 3


@pytest.mark.parametrize("other", [
    {"tenant": "t-b"}, {"prober": "nyc"}, {"site_id": "s2"}, {"target": "10.60.10.10:8443"},
    {"target": "10.60.10.11:443"}, {"kind": "icmp", "target": "10.60.10.10"}, {"target_id": "cat-2"},
    {"schedule_id": "other"}, {"seam_id": "seam-2"}, {"signal_purpose": "validation"},
])
def test_another_check_never_recovers_this_one(other):
    f = Feed()
    f(0, 100)
    for m in (1, 2, 3, 4):
        assert not [c for c in f(m, **other) if c.attrs["prior_state"] == "failing"]
    assert f.rec.health()["failing"] == 1


def test_a_check_that_passes_over_another_egress_is_back_and_says_so():
    f = Feed()
    f(0, 100, source_egress="isp-a")
    clear, = [c for m in (1, 2, 3) for c in f(m, source_egress="isp-b")]
    assert clear.attrs["failed_egress"] == "isp-a"


def test_after_a_restart_the_first_healthy_run_answers_the_stored_failure_once():
    f = Feed()
    clear, = [c for m in range(10, 20) for c in f(m)]
    assert clear.attrs["prior_state"] == "unknown" and "failed_since" not in clear.attrs


def test_without_a_declared_interval_the_spacing_of_the_results_is_used():
    f = Feed()
    f(-1, 100, interval_s=None)
    assert fail_then(f, [1, 2], interval_s=None) == []
    assert f(6, interval_s=None) == [], "four minutes without a result"
    assert f(7, interval_s=None) == [] and len(f(8, interval_s=None)) == 1


@pytest.mark.parametrize("bad", ["60", True, -5, float("nan"), 1e9])
def test_an_unusable_interval_is_not_believed(bad):
    assert len(fail_then(Feed(), [1, 2, 3], interval_s=bad)) == 1


def test_the_number_of_checks_held_is_bounded():
    f = Feed()
    f.rec = CheckRecovery(3, max_checks=2)
    for i in range(5):
        f(0, 100, target=f"10.0.0.{i}:443")
    h = f.rec.health()
    assert (h["checks"], h["failing"], h["evicted"]) == (2, 2, 3)
    assert len(f.silent(60)) == 2


def test_a_recovery_is_no_evidence_of_a_fault():
    f = Feed()
    fail_then(f, [1, 2, 3])
    assert {n.kind for n in build_nodes(tuple(f.out))} == {"probe_loss"}
    assert "probe_loss_clear" in EMITTED_KINDS and MONITORING_STATUS not in EMITTED_KINDS


def test_the_counters_are_exported():
    f = Feed()
    fail_then(f, [1, 2, 3])
    assert "corr_check_recovery_recovered_total 1" in f.rec.metric_lines()


# ── two checks of one address (lab pilot 2026-12-26, fix D) ──────────────────

PAY, GUEST = {"vrf": "VRF-PAYMENTS"}, {"vrf": "VRF-GUEST"}


@pytest.mark.parametrize("a,b", [
    (PAY, GUEST), ({"network_context": "n1"}, {"network_context": "n2"}), ({"schedule_id": "s1"}, {"schedule_id": "s2"}),
    ({"dns_server": "10.0.0.53"}, {"dns_server": "10.0.0.54"}), ({"seam_id": "a"}, {"seam_id": "b"}),
    ({"signal_purpose": "wan"}, {"signal_purpose": "app"}), ({"target_id": "t1"}, {"target_id": "t2"}),
    ({"site_id": "dal"}, {"site_id": "aus"}), (PAY, {}),
])
@pytest.mark.parametrize("turn", [0, 1])
@pytest.mark.parametrize("order", [1, -1])
def test_two_checks_of_one_address_fail_and_recover_apart(a, b, turn, order):
    back, stays = (a, b)[::-1] if turn else (a, b)
    f = Feed()
    for who in (back, stays)[::order]:
        f(0, 100, **who)
    lost = [s for s in f.out if s.kind == "probe_loss"]
    assert len({s.signal_id for s in lost}) == 2, "two failures at one moment are two records"
    clears = []
    for m in (1, 2, 3, 4):
        for who in (back, stays)[::order]:
            clears += f(m, 100 if who is stays else 0, **who)
    assert len(clears) == 1
    assert f.rec.health()["failing"] == 1
    # The stored recovery and the stored failure name the same check, and not the other one.
    who = ("network_context", "schedule_id", "dns_server", "seam_id", "signal_purpose", "target_id", "site_id")
    named = [{k: s.attrs.get(k, "") for k in who} for s in lost]
    mine = {k: clears[0].attrs.get(k, "") for k in who}
    assert named.count(mine) == 1


def test_a_check_that_names_no_context_is_stored_as_before():
    f = Feed()
    f(0, 100)
    loss, = f.out
    assert not {"network_context", "schedule_id", "dns_server", "seam_id", "signal_purpose"} & set(loss.attrs)
    assert loss.native_id == f"dal|10.60.10.10:443|tcp|loss|{int(T0.timestamp() * 1000)}"


def test_the_speed_of_two_networks_is_two_series():
    """One address answers at its own speed in each VRF, so the clear of one is not the other's."""
    f = Feed()
    keys = set()
    seen = f.det.observe
    f.det.observe = lambda *a, **k: (keys.add(k.get("index")), seen(*a, **k))[1]
    f(0, 0, rtt_ms=5.0, **PAY)
    f(0, 0, rtt_ms=90.0, **GUEST)
    assert len(keys) == 2
