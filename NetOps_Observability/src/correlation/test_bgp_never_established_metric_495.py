# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Tracker 495: the metric lane obeys the BGP rule the trap and controller lanes do.

Owner rule (tracker 387): only an ESTABLISHED session going down is a session
failure. Lab fact (2026-11-25, re-checked 2026-11-29): cEdge-81's neighbour
192.168.200.34 has never come up — `device_bgp_peer_state` max 3 (active) over the
whole retention — yet its FSM-state series moved idle(1) <-> active(3), CUSUM read
each move as a change, and its `bgp_state_anomaly` episodes sat in 62 objects in 7
days, 34 topped by `bgp-peer-flap`. Stage [1] now: a peer whose state has never
shown established is not scored, and is counted.
"""
from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import main
from bgp_session_admission import BgpSessionAdmission
from counter_rate import CounterRates
from episodes import EpisodeEvent

DEVICE = "cedge-81-dde8d64d"
PEER = "192.168.200.34"
ENTITY = f"{DEVICE}:{PEER}"


# ── the admission itself ─────────────────────────────────────────────────────

def test_a_peer_that_never_established_is_not_scored():
    a = BgpSessionAdmission()
    # The lab neighbour: idle <-> active, never 6.
    assert [a.admit("t1", ENTITY, "device_bgp_peer_state", v) for v in (1, 3, 1, 3, 1)] == [False] * 5
    assert a.not_established == 5


def test_its_counters_are_not_scored_either_once_state_is_known():
    a = BgpSessionAdmission()
    a.admit("t1", ENTITY, "device_bgp_peer_state", 3)
    assert a.admit("t1", ENTITY, "device_bgp_fsm_transitions", 412) is False


def test_an_established_session_that_drops_is_scored():
    a = BgpSessionAdmission()
    # Up, then down: the drop from 6 IS the session failure the rule counts.
    assert [a.admit("t1", ENTITY, "device_bgp_peer_state", v) for v in (6, 6, 1, 3, 1)] == [True] * 5
    assert a.not_established == 0


def test_a_peer_that_comes_up_late_is_scored_from_then_on():
    a = BgpSessionAdmission()
    assert [a.admit("t1", ENTITY, "device_bgp_peer_state", v) for v in (1, 3, 5, 6, 1)] == \
        [False, False, False, True, True]


def test_no_state_evidence_leaves_the_reading_as_it_was():
    """A source that sends counters only: fail-open, the trap lane's 'unknown'."""
    a = BgpSessionAdmission()
    assert a.admit("t1", ENTITY, "device_bgp_fsm_transitions", 3) is True
    assert a.not_established == 0


def test_two_tenants_same_peer_never_share_the_memory():
    """§3a: tenant B's established session does not admit tenant A's dead one."""
    a = BgpSessionAdmission()
    assert a.admit("tenant-b", ENTITY, "device_bgp_peer_state", 6) is True
    assert a.admit("tenant-a", ENTITY, "device_bgp_peer_state", 3) is False


def test_the_memory_is_bounded():
    a = BgpSessionAdmission(max_peers=2)
    for i in range(5):
        a.admit("t1", f"{DEVICE}:10.0.0.{i}", "device_bgp_peer_state", 6)
    assert a.health()["peers"] == 2 and a.evicted == 3


# ── the metric lane end to end ───────────────────────────────────────────────

class _FakeCH:
    def __init__(self) -> None:
        self.rows: list[dict] = []

    async def insert(self, table: str, rows, dedup_token="") -> None:
        for r in rows:
            self.rows.append({"_table": table, **r})


def _bgp(metric: str, value: float, ts: datetime, device: str = DEVICE) -> dict:
    return {"observer_type": "device", "modality_class": "device_telemetry",
            "collection_path": "snmp_poll", "device": device, "peer": PEER,
            "signal_family": "bgp", "metric": metric, "value": value,
            "vendor": "cisco", "ts": ts.isoformat()}


class MetricLaneTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.ch = _FakeCH()
        self.fed: list[tuple[str, float]] = []
        self._saved = (main.ch, main.CORR_SIGNALS_ENABLED, main.COUNTER_RATES,
                       main.BGP_SESSION_ADMISSION, main.DETECTOR.observe)
        main.ch = self.ch
        main.CORR_SIGNALS_ENABLED = True
        main.COUNTER_RATES = CounterRates()
        main.BGP_SESSION_ADMISSION = BgpSessionAdmission()
        main.DETECTOR.observe = self._fake_observe

    def tearDown(self):
        (main.ch, main.CORR_SIGNALS_ENABLED, main.COUNTER_RATES,
         main.BGP_SESSION_ADMISSION, main.DETECTOR.observe) = self._saved

    def _fake_observe(self, tenant, entity_id, metric, ts, value, clock_quality="unknown", **_kw):
        self.fed.append((metric, value))
        return EpisodeEvent(phase="onset", key=(tenant, entity_id, metric), onset_ts=ts,
                            onset_uncertainty_s=30.0, value=value, baseline=1.0,
                            deviation=9.0, peak_deviation=9.0, integral=50.0)

    async def _feed(self, values) -> list[dict]:
        now = datetime.now(timezone.utc)
        for i, v in enumerate(values):
            await main.handle_metric(_bgp("device_bgp_peer_state", v,
                                          now - timedelta(seconds=60 * (len(values) - i))))
        await main.SIGNAL_BATCH.flush()
        return [r for r in self.ch.rows if r["_table"] == "netops.corr_signals"]

    async def test_the_lab_neighbour_opens_no_bgp_state_anomaly(self):
        rows = await self._feed([1, 3, 1, 3, 1, 3])
        assert self.fed == []
        assert [r for r in rows if r["kind"].startswith("bgp_state_anomaly")] == []
        assert main.BGP_SESSION_ADMISSION.not_established == 6

    async def test_an_established_session_going_down_still_reaches_the_detector(self):
        rows = await self._feed([6, 6, 1])
        assert [v for _m, v in self.fed] == [6, 6, 1]
        assert any(r["kind"] == "bgp_state_anomaly" for r in rows)

    async def test_metrics_and_healthz_count_it(self):
        await self._feed([1, 3])
        assert "corr_metric_bgp_not_established_total 2" in main._metrics_text().splitlines()
        src = Path(main.__file__).read_text(encoding="utf-8")
        assert '"metrics_bgp_not_established": BGP_SESSION_ADMISSION.not_established' in src
