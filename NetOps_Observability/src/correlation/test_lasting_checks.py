# SPDX-FileCopyrightText: 2026 The Correlix Authors
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""What one check has to show before it opens a case by itself.

Every case here starts from the records a collector sends, one per check result, and runs
through the producers, the detector and the engine. Nothing is a hand-made signal.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

import engine
import main
import significance as S
from catalog import builtin_catalog
from check_recovery import CheckRecovery
from episodes import MIN_SAMPLES, EpisodeDetector
from signals import ModalityClass

T0 = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)
CATALOG = builtin_catalog(significance=True)
CFG = engine.EngineConfig(significance=True)
MINUTE = 60.0


class Checks:
    """One engine process that reads the results of the checks in the order they arrive."""

    def __init__(self, tenant="acme"):
        self.tenant = tenant
        self.detector, self.recovery, self.window = EpisodeDetector(), CheckRecovery(), []

    def result(self, at, loss=0.0, rtt=30.0, prober="site-a", kind="icmp", **ev):
        ts = T0 + timedelta(seconds=at)
        event = {"kind": kind, "prober": prober, "target": "app.example.net", "ok": loss < 100,
                 "loss_pct": loss, "rtt_ms": rtt if loss < 100 else 0, "ts": ts.isoformat(),
                 "interval_s": MINUTE, "source": "synthetic", **ev}
        for s in main.check_signals(event, self.tenant, ts, self.detector, self.recovery):
            self.window.append(s)
        return self

    def normal(self, minutes=MIN_SAMPLES + 5, step=0.5, **kw):
        """Enough healthy results before T0 for a baseline. They vary a little, as real ones do."""
        for i in range(minutes, 0, -1):
            self.result(-i * MINUTE, rtt=30.0 + (i % 3) * step, **kw)
        return self

    def cases(self):
        failed = engine.significance_errors_total()
        out = engine.run_window(tuple(self.window), CATALOG, (), CFG)
        # An opening rule that raises opens everything, by design. No test may pass on that.
        assert engine.significance_errors_total() == failed
        return out

    def kinds(self):
        return [s.kind for s in self.window]


# ── loss below the high mark ──────────────────────────────────────────────────

def test_a_lossy_path_seen_from_one_place_opens_once_it_lasts():
    c = Checks().normal()
    for at in (0, 60):
        c.result(at, loss=10)
    assert c.cases() == []                       # two results are not a lasting fault
    [case] = c.result(120, loss=10).cases()
    assert (case.significance.current, case.significance.basis) == ("problem", "measured_impact")
    assert case.significance.first_impact_at == T0
    assert case.ranking.verdict_tier.value != "confirmed"   # it opens a case and proves no cause


@pytest.mark.parametrize("results, why", [
    ([(0, 10), (60, 0), (120, 10), (180, 0), (240, 10)], "it passed in between each time"),
    ([(0, 10), (60, 10), (120, 0), (180, 10), (240, 10)], "it recovered and failed again"),
    ([(0, 10), (300, 10), (600, 10)], "four results are missing between two of them"),
    ([(0, 10), (60, 10), (180, 10)], "one result is missing"),
    ([(0, 10), (0, 10), (5, 10), (130, 10)], "repeats of one result are one result"),
    ([(0, 10), (120, 10), (60, 0)], "a healthy result arrived late"),
    ([(0, 10), (60, 10)], "it stopped reporting"),
])
def test_what_does_not_show_a_lasting_fault(results, why):
    c = Checks().normal()
    for at, loss in results:
        c.result(at, loss=loss)
    assert c.cases() == [], why


def test_a_late_healthy_result_ends_the_run_before_it():
    c = Checks().normal()
    for at, loss in ((0, 10), (100, 10), (50, 0), (160, 10)):
        c.result(at, loss=loss)
    assert c.cases() == []
    assert len(c.result(220, loss=10).cases()) == 1   # 100, 160, 220 follow one another


def test_a_restarted_engine_counts_again_and_claims_nothing_it_did_not_see():
    c = Checks().normal()
    c.result(0, loss=10).result(60, loss=10)
    c.recovery = CheckRecovery()                      # the process restarted
    assert c.result(120, loss=10).cases() == []
    assert len(c.result(180, loss=10).result(240, loss=10).cases()) == 1


def test_a_debug_check_never_opens_a_case():
    c = Checks()
    for at in (0, 60, 120, 180):
        c.result(at, loss=10, signal_purpose="debug")
    assert c.cases() == []


def test_a_slow_web_answer_over_its_declared_limit_opens_once_it_lasts():
    c = Checks()
    slow = {"kind": "http", "target": "https://app.example.net/", "status_code": 200, "total_ms": 4200}
    for at in (0, 60):
        c.result(at, rtt=4200, **slow)
    assert c.cases() == []
    assert len(c.result(120, rtt=4200, **slow).cases()) == 1


# ── response time against the check's own history ──────────────────────────────

def test_one_slow_answer_is_no_case_however_unusual():
    c = Checks().normal().result(0, rtt=90)
    assert "probe_rtt_anomaly" in c.kinds()          # it stays an event
    assert c.cases() == []


def test_a_much_slower_path_opens_once_it_lasts():
    c = Checks().normal()
    for at in (0, 60, 120):
        c.result(at, rtt=90)
    [case] = c.cases()
    assert case.significance.basis == "measured_impact"
    assert case.ranking.verdict_tier.value != "confirmed"
    held = [s for s in c.window if s.kind == "probe_rtt_anomaly"]
    assert len(held) == 2 and held[1].attrs["sustained_since"] == T0.isoformat()
    c.result(180, rtt=90).result(240, rtt=90)
    assert c.kinds().count("probe_rtt_anomaly") == 2   # said once for each run


def test_a_slightly_slower_path_from_one_place_stays_an_event():
    """Its size was never judged against anything: nobody declared a limit for this check."""
    c = Checks().normal(step=1.0)          # 30 to 32 ms, so 34 is more than usual and not very unusual
    for i in range(6):
        c.result(i * MINUTE, rtt=34.0)
    held = [s for s in c.window if S.sustained_since(s)]
    assert held and held[0].severity.value == "warn"
    assert c.cases() == []


def test_a_second_copy_of_a_result_is_no_second_measurement():
    """The collector repeats a delivery that got no answer; the bus delivers at least once."""
    once, twice = Checks().normal(), Checks().normal()
    for at, rtt in ((0, 31.9), (60, 32.1), (120, 32.0), (180, 31.9), (240, 32.2)):
        once.result(at, rtt=rtt)
        twice.result(at, rtt=rtt).result(at, rtt=rtt)
    assert once.kinds() == twice.kinds() and "probe_rtt_anomaly" in once.kinds()
    assert [(s.ts, s.value, s.attrs) for s in once.window] == [(s.ts, s.value, s.attrs) for s in twice.window]


@pytest.mark.parametrize("target, cause", [
    ("203.0.113.9", "sig.ent.middle-mile.dia-egress-latency"),   # an internet address
    ("app.example.net", "sig.ent.middle-mile.dia-egress-latency"),  # a name does not say
    ("10.20.0.5", "undetermined"), ("172.16.9.9:443", "undetermined"), ("192.168.1.1", "undetermined"),
    ("[fd00::5]:443", "undetermined"),
])
def test_a_check_of_a_private_address_does_not_blame_the_internet_provider(target, cause):
    c = Checks().normal(target=target)
    for at in (0, 60, 120, 180):
        c.result(at, loss=40, target=target)
    [case] = c.cases()
    assert case.ranking.top_hypothesis == cause


def test_a_lost_ping_names_no_application():
    c = Checks().normal(target="10.20.0.5", app="payroll")
    for at in (0, 60, 120):
        c.result(at, loss=100, target="10.20.0.5", app="payroll")
    [case] = c.cases()
    assert case.ranking.top_hypothesis == "undetermined"
    web = Checks()
    for at in (0, 60, 120):
        web.result(at, loss=100, kind="http", target="https://payroll.example.net/", app="payroll", status_code=503)
    [case] = web.cases()
    assert case.ranking.top_hypothesis == "sig.ent.app.saas-experience-degraded"


def test_a_failed_check_alone_suggests_no_cause():
    """Every cause that stops traffic fits a failed check. Its own event has to name it."""
    c = Checks().normal(target="10.20.0.5")
    for at in (0, 60, 120):
        c.result(at, loss=100, target="10.20.0.5")
    [case] = c.cases()
    assert case.ranking.top_hypothesis == "undetermined"
    assert not any(h.template_id != "undetermined" for h in case.ranking.hypotheses)


def test_a_path_that_became_faster_is_no_fault():
    c = Checks().normal()
    for i in range(30):
        c.result(i * MINUTE, rtt=12.0 + (i % 3) * 0.5)
    assert "probe_rtt_anomaly" not in c.kinds() and c.cases() == []
    # And the next real slowdown is still seen, against what is normal now.
    for i in range(30, 36):
        c.result(i * MINUTE, rtt=60)
    assert "probe_rtt_anomaly" in c.kinds() and len(c.cases()) == 1


def test_a_slow_answer_followed_by_faster_ones_is_over():
    """Measured in a lab: one slow answer, then answers faster than usual. The faster ones were
    far from the usual value too, so the slowness stayed open and was reported as lasting."""
    c = Checks().normal()
    c.result(0, rtt=60)
    for i in range(1, 6):
        c.result(i * MINUTE, rtt=24.0)
    slow, back = [s for s in c.window if s.kind.startswith("probe_rtt_anomaly")]
    assert (slow.attrs["phase"], back.attrs["phase"]) == ("onset", "clear")
    assert back.attrs["clear_ts"] == (T0 + timedelta(minutes=1)).isoformat()
    assert not any(S.sustained_since(s) for s in c.window)
    assert c.cases() == []
    # Slow again right after: a new episode, against the usual value, and it can still last.
    for i in range(6, 12):
        c.result(i * MINUTE, rtt=60)
    assert len(c.cases()) == 1


def test_a_fast_answer_does_not_make_a_slow_episode_worse():
    d, t = EpisodeDetector(), T0
    for i in range(40):
        t += timedelta(seconds=MINUTE)
        d.observe("t", "p", "probe_rtt_ms[icmp]", t, 30.0 + (i % 3) * 0.5)
    onset = d.observe("t", "p", "probe_rtt_ms[icmp]", t + timedelta(seconds=MINUTE), 34.0)
    assert onset is not None and onset.phase == "onset"
    assert d.observe("t", "p", "probe_rtt_ms[icmp]", t + timedelta(seconds=2 * MINUTE), 2.0) is None
    held = d.held("t", "p", "probe_rtt_ms[icmp]", 2.0)
    assert held is None                                  # that answer was not slow
    d.observe("t", "p", "probe_rtt_ms[icmp]", t + timedelta(seconds=3 * MINUTE), 34.0)
    held = d.held("t", "p", "probe_rtt_ms[icmp]", 34.0)
    assert held is not None and held.peak_deviation == pytest.approx(onset.peak_deviation)


@pytest.mark.parametrize("metric, ends", [
    ("device_if_in_errors", True), ("device_cpu_percent", True), ("probe_rtt_ms[tcp]", True),
    ("device_if_in_octets", False),
])
def test_a_rise_that_falls_below_the_usual_value_has_ended(metric, ends):
    d, t, out = EpisodeDetector(), T0, []
    big = 1_000_000.0 if "octets" in metric else 50.0
    for v in [big + (i % 3) * 0.02 * big for i in range(40)] + [big * 3] * 3 + [big / 50] * 4:
        t += timedelta(seconds=MINUTE)
        out.append(d.observe("t", "r1", metric, t, v))
    phases = [e.phase for e in out if e is not None]
    assert phases == (["onset", "clear"] if ends else ["onset"])


@pytest.mark.parametrize("metric, falls", [
    ("device_if_in_errors", True), ("device_if_out_discards", True), ("device_if_fcs_errors", True),
    ("device_cpu_percent", True), ("device_mem_percent", True), ("device_temp_celsius", True),
    ("probe_rtt_ms[tcp]", True), ("device_if_in_octets", False), ("device_bgp_peer_state", False),
])
def test_a_fall_is_an_anomaly_only_where_it_can_be_a_fault(metric, falls):
    """Errors that stop are good news. Traffic or a session state that falls may not be."""
    def onsets(before, after):
        d, t, out = EpisodeDetector(), T0, []
        for v in [before + (i % 3) * 0.02 * before for i in range(40)] + [after] * 5:
            t += timedelta(seconds=MINUTE)
            out.append(d.observe("t", "r1", metric, t, v))
        return [e for e in out if e is not None and e.phase == "onset"]

    big = 1_000_000.0 if "octets" in metric else 50.0
    assert bool(onsets(big, big / 50)) is not falls
    assert onsets(big / 50, big)


# ── two checking points ───────────────────────────────────────────────────────

def _two_places(rtt=34.0, other=34.0, **second):
    c = Checks().normal(step=1.0).normal(step=1.0, prober="site-b")
    for at in (0, 60, 120, 180, 240):
        c.result(at, rtt=rtt).result(at + 5, rtt=other, prober="site-b", **second)
    return c


def test_two_independent_places_that_see_the_same_slow_path_open_a_case():
    [case] = _two_places().cases()
    assert (case.significance.current, case.significance.basis) == ("problem", "measured_impact")
    assert case.ranking.verdict_tier.value != "confirmed"


def test_two_places_that_see_the_same_rise_below_the_minimum_open_no_case():
    c = _two_places(rtt=32.8, other=32.8)                 # 1.8 ms more than usual, the minimum is 2
    assert c.cases() == [] and c.kinds().count("probe_rtt_anomaly") >= 2


def test_a_small_rise_at_a_second_place_supports_a_large_one():
    assert len(_two_places(other=32.8).cases()) == 1


@pytest.mark.parametrize("shared", [
    {"agent_host": "site-a"}, {"source_egress": "192.0.2.10"},
])
def test_two_names_on_one_machine_or_one_exit_are_one_place(shared):
    c = Checks().normal(step=1.0, source_egress="192.0.2.10").normal(step=1.0, prober="site-b", **shared)
    for at in (0, 60, 120, 180, 240):
        c.result(at, rtt=34.0, source_egress="192.0.2.10").result(at + 5, rtt=34.0, prober="site-b", **shared)
    assert c.cases() == []


def test_the_class_of_a_measurement_is_not_the_machine_it_ran_on():
    """`source` says "synthetic" for every check. Read as a host name it made all places one."""
    [s] = Checks().result(0, loss=100).window[:1]
    assert s.attrs["agent_host"] == "site-a"


def test_two_findings_of_one_check_do_not_support_each_other():
    c = Checks().normal()
    c.result(0, loss=10, rtt=33)
    warns = [(s, S.read_signal(s)) for s in c.window if s.modality_class is ModalityClass.ACTIVE_PROBE
             and s.kind in ("probe_loss", "probe_rtt_anomaly")]
    assert {s.kind for s, _ in warns} == {"probe_loss", "probe_rtt_anomaly"}
    assert not engine._corroborated(warns)
