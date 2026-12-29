# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Tracker 522 (coverage audit D6): multi-index resource metrics are one series per row.

Stage [2] keyed every metric series (tenant, entity, metric). For a family with
several rows per device — per-core CPU, per-sensor temperature, per-pool memory —
the rows of one poll arrived as samples of ONE series, interleaved: the CUSUM
baselined on the mix of cores, so a real spike on one core was masked by the
spread between cores, and a core whose samples stopped (a FRU pulled, a poll that
dropped a row) shifted the shared mean and opened a false episode on the rest.

Now a `device_resource` sample whose wire `index` names a row keys its series by
the row too (`episodes.series_index`). The ENTITY is still the device; only the
series state, the episode's native_id and `attrs.series_index` carry the row. A
single-index series (an SNMP scalar, the SD-WAN `system` scalars, any other
family) keys exactly as before, byte for byte.
"""
from __future__ import annotations

import json
import unittest
from datetime import datetime, timedelta, timezone

import main
from counter_rate import CounterRates
from episodes import (
    MAX_INDEX_LEN,
    SERIES_INDEX_ATTR,
    EpisodeDetector,
    EpisodeEvent,
    series_index,
)
from proactive import ProactiveMonitor
from producers import episode_signal
from signals import EntityType, ModalityClass, Observer, ObserverType, Source

T0 = datetime(2026, 12, 6, 10, 0, tzinfo=timezone.utc)
TENANT = "t1"
DEVICE = "r1"
CPU = "device_cpu_percent"


def _noise(i: int) -> float:
    """Deterministic ±1 jitter (no RNG: the engine contract is replayable)."""
    return ((i * 7) % 5 - 2) * 0.5


def _poll(det: EpisodeDetector, i: int, cores: dict[str, float], *, keyed: bool) -> list[EpisodeEvent]:
    """One SNMP poll: every core's row stamped with the poll's single timestamp."""
    ts = T0 + timedelta(seconds=60 * i)
    out = []
    for core, v in cores.items():
        ev = det.observe(TENANT, DEVICE, CPU, ts, v + _noise(i), index=core if keyed else "")
        if ev is not None:
            out.append(ev)
    return out


# ── series_index: which samples are multi-index ─────────────────────────────

def test_only_a_device_resource_row_is_an_index():
    assert series_index("device_resource", "196608") == "196608"
    assert series_index("device_resource", "CPU0") == "CPU0"
    assert series_index("device_resource", 7) == "7"
    # interface / bgp / igp already fold the row into entity_id; a cloud
    # resource's index IS its entity.
    for fam in ("interface", "bgp", "igp", "cloud_resource", ""):
        assert series_index(fam, "3") == ""


def test_whole_device_labels_stay_single_index():
    for idx in ("", "system", "  ", None):
        assert series_index("device_resource", idx) == ""


def test_the_device_supplied_index_is_bounded_and_printable():
    assert series_index("device_resource", "core\x00\n1") == "core1"
    assert len(series_index("device_resource", "x" * 500)) == MAX_INDEX_LEN
    for hostile in ({"a": 1}, ["1"], True, 1.5):
        assert series_index("device_resource", hostile) == ""


# ── the detector: interleaved cores, before and after ───────────────────────

def test_a_real_spike_on_one_core_is_masked_when_cores_interleave_and_seen_per_core():
    """core0 idles at 10 %, core1 at 80 %. Then core0 alone goes to 40 %."""
    for keyed, expect_onset in ((False, False), (True, True)):
        det = EpisodeDetector(sigma_floor=True)
        events: list[EpisodeEvent] = []
        for i in range(40):
            events += _poll(det, i, {"1": 10.0, "2": 80.0}, keyed=keyed)
        assert events == []
        for i in range(40, 46):
            events += _poll(det, i, {"1": 40.0, "2": 80.0}, keyed=keyed)
        onsets = [e for e in events if e.phase == "onset"]
        if expect_onset:
            assert [e.index for e in onsets] == ["1"], onsets
            assert onsets[0].key == (TENANT, DEVICE, CPU)
            assert onsets[0].onset_ts == T0 + timedelta(seconds=60 * 40)
        else:
            # The interleaved baseline (mean ≈ 45, σ ≈ 35) reads 40 % as normal.
            assert onsets == [], onsets


def test_a_row_that_stops_reporting_opens_no_false_episode_per_core():
    """core0's row disappears (a FRU pulled / a row the walk dropped). Interleaved,
    core1's ordinary 80 % now reads ~1σ above the shared mean on every sample and
    CUSUM opens a false episode; per core, nothing moved. (Until 3.20.0 the other core
    stopped: its neighbour then read BELOW the mean, which no longer opens an episode.)"""
    for keyed, expect_false_onset in ((False, True), (True, False)):
        det = EpisodeDetector(sigma_floor=True)
        events: list[EpisodeEvent] = []
        for i in range(40):
            events += _poll(det, i, {"1": 10.0, "2": 80.0}, keyed=keyed)
        for i in range(40, 60):
            events += _poll(det, i, {"2": 80.0}, keyed=keyed)
        assert bool([e for e in events if e.phase == "onset"]) is expect_false_onset, events


def test_each_row_keeps_its_own_state_and_the_store_stays_bounded():
    det = EpisodeDetector(max_series=3)
    for i in range(5):
        _poll(det, i, {"1": 10.0, "2": 20.0}, keyed=True)
    assert set(det._state) == {(TENANT, DEVICE, CPU, "1"), (TENANT, DEVICE, CPU, "2")}
    det.observe(TENANT, DEVICE, CPU, T0, 5.0)   # the device's single-index series
    det.observe(TENANT, DEVICE, CPU, T0, 5.0, index="3")
    assert len(det._state) == 3 and det.evicted == 1


def test_two_tenants_same_device_same_core_never_share_a_series():
    det = EpisodeDetector()
    det.observe("tenant-a", DEVICE, CPU, T0, 10.0, index="1")
    det.observe("tenant-b", DEVICE, CPU, T0, 90.0, index="1")
    assert set(det._state) == {("tenant-a", DEVICE, CPU, "1"), ("tenant-b", DEVICE, CPU, "1")}


# ── single-index: byte-identical ────────────────────────────────────────────

def _stream() -> list[tuple[datetime, float]]:
    return [(T0 + timedelta(seconds=60 * i), 30.0 + _noise(i) + (25.0 if 30 <= i < 40 else 0.0))
            for i in range(60)]


def test_a_single_index_series_is_byte_identical():
    legacy, now = EpisodeDetector(), EpisodeDetector()
    got_legacy = [legacy.observe(TENANT, DEVICE, CPU, ts, v) for ts, v in _stream()]
    got_now = [now.observe(TENANT, DEVICE, CPU, ts, v, index="") for ts, v in _stream()]
    assert got_legacy == got_now
    assert [e.phase for e in got_now if e] == ["onset", "clear"]
    assert list(now._state) == [(TENANT, DEVICE, CPU)]


def _sig(ev: EpisodeEvent):
    return episode_signal(
        ev, Observer(observer_id=DEVICE, observer_type=ObserverType.DEVICE,
                     collection_path="snmp_poll", clock_quality="unknown"),
        source=Source.METRIC, modality=ModalityClass.DEVICE_TELEMETRY,
        entity_type=EntityType.DEVICE, kind_prefix="device_resource_anomaly",
        entity_tokens=(DEVICE,))


def _onset(index: str = "") -> EpisodeEvent:
    return EpisodeEvent(phase="onset", key=(TENANT, DEVICE, CPU), onset_ts=T0,
                        onset_uncertainty_s=62.0, value=40.0, baseline=10.0,
                        deviation=15.0, peak_deviation=15.0, integral=900.0, index=index)


def test_a_single_index_signal_keeps_its_identity_and_attrs():
    sig = _sig(_onset())
    onset_ms = int(T0.timestamp() * 1000)
    assert sig.native_id == f"{TENANT}|{DEVICE}|{CPU}|onset|{onset_ms}"
    assert SERIES_INDEX_ATTR not in sig.attrs
    assert sig.attrs == {"phase": "onset", "onset_uncertainty_s": 62.0,
                         "peak_deviation": 15.0, "integral": 900.0}


def test_two_cores_opening_on_one_poll_are_two_signals_on_the_same_device():
    a, b = _sig(_onset("1")), _sig(_onset("2"))
    assert a.signal_id != b.signal_id
    assert a.entity_id == b.entity_id == DEVICE, "the entity stays the device"
    assert a.kind == b.kind == "device_resource_anomaly"
    assert a.attrs[SERIES_INDEX_ATTR] == "1" and b.attrs[SERIES_INDEX_ATTR] == "2"
    assert a.native_id == f"{TENANT}|{DEVICE}|{CPU}[1]|onset|{int(T0.timestamp() * 1000)}"


# ── A4 watch: one core's good sample no longer resets another's dwell ────────

def test_the_sustained_cpu_watch_is_per_row_and_reports_the_device():
    mon = ProactiveMonitor()
    for i in range(30):
        ts = T0 + timedelta(seconds=60 * i)
        for core, v in (("1", 99.0), ("2", 5.0)):
            mon.observe_metric(tenant=TENANT, entity_id=DEVICE, metric=CPU, value=v,
                               ts=ts, observer_id=DEVICE, tokens=(DEVICE,), index=core)
    w1 = mon._watches[(TENANT, f"{DEVICE}[1]", "proactive.device.cpu_sustained_high")]
    w2 = mon._watches[(TENANT, f"{DEVICE}[2]", "proactive.device.cpu_sustained_high")]
    assert w1.fired and not w2.fired, "core 1 held 99 % for 29 min: its own dwell expired"
    assert w1.entity_id == DEVICE


# ── the metric lane end to end ──────────────────────────────────────────────

class _FakeCH:
    def __init__(self) -> None:
        self.rows: list[dict] = []

    async def insert(self, table: str, rows, dedup_token="") -> None:
        for r in rows:
            self.rows.append({"_table": table, **r})


def _ev(metric: str, value: float, ts: datetime, *, family: str = "device_resource",
        index: str | None = None, **extra) -> dict:
    ev = {"observer_type": "device", "modality_class": "device_telemetry",
          "collection_path": "snmp_poll", "device": DEVICE, "signal_family": family,
          "metric": metric, "value": value, "vendor": "cisco", "ts": ts.isoformat(), **extra}
    if index is not None:
        ev["index"] = index
    return ev


class MetricLaneTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.ch = _FakeCH()
        self.z_keys: list[str] = []
        self._saved = (main.ch, main.CORR_SIGNALS_ENABLED, main.COUNTER_RATES,
                       main.DETECTOR, main.PROACTIVE, main.score, main.verified_tenant)
        main.ch = self.ch
        main.CORR_SIGNALS_ENABLED = True
        main.COUNTER_RATES = CounterRates()
        main.DETECTOR = EpisodeDetector()
        main.PROACTIVE = ProactiveMonitor()
        main.verified_tenant = lambda claim, *_a, **_k: TENANT

        def fake_score(tenant, entity, metric, value):
            self.z_keys.append(entity)
        main.score = fake_score

    def tearDown(self):
        (main.ch, main.CORR_SIGNALS_ENABLED, main.COUNTER_RATES,
         main.DETECTOR, main.PROACTIVE, main.score, main.verified_tenant) = self._saved

    async def test_rows_of_a_resource_metric_get_their_own_series(self):
        now = datetime.now(timezone.utc)
        for idx in ("1", "2"):
            await main.handle_metric(_ev(CPU, 10.0, now, index=idx))
        await main.handle_metric(_ev("device_temp_celsius", 40.0, now, index="9.1.0.0"))
        assert set(main.DETECTOR._state) == {
            (TENANT, DEVICE, CPU, "1"), (TENANT, DEVICE, CPU, "2"),
            (TENANT, DEVICE, "device_temp_celsius", "9.1.0.0")}
        assert self.z_keys == [f"{DEVICE}[1]", f"{DEVICE}[2]", f"{DEVICE}[9.1.0.0]"]
        assert (TENANT, f"{DEVICE}[1]", "proactive.device.cpu_sustained_high") in main.PROACTIVE._watches

    async def test_single_index_samples_keep_the_legacy_keys(self):
        now = datetime.now(timezone.utc)
        await main.handle_metric(_ev(CPU, 10.0, now))                 # SNMP scalar
        await main.handle_metric(_ev("device_mem_percent", 50.0, now, index="system"))  # SD-WAN
        await main.handle_metric(_ev("device_if_oper_status", 1.0, now, family="interface",
                                     index="3", if_name="Gi1"))
        assert set(main.DETECTOR._state) == {
            (TENANT, DEVICE, CPU), (TENANT, DEVICE, "device_mem_percent"),
            (TENANT, f"{DEVICE}:Gi1", "device_if_oper_status")}
        assert self.z_keys == [DEVICE, DEVICE, f"{DEVICE}:Gi1"]
        assert (TENANT, DEVICE, "proactive.device.cpu_sustained_high") in main.PROACTIVE._watches

    async def test_a_core_episode_reaches_corr_signals_on_the_device(self):
        now = datetime.now(timezone.utc)
        start = now - timedelta(minutes=30)
        for i in range(25):
            ts = start + timedelta(seconds=60 * i)
            await main.handle_metric(_ev(CPU, 10.0 + _noise(i), ts, index="1"))
            await main.handle_metric(_ev(CPU, 80.0 + _noise(i), ts, index="2"))
        ts = start + timedelta(seconds=60 * 25)
        await main.handle_metric(_ev(CPU, 60.0, ts, index="1"))
        await main.handle_metric(_ev(CPU, 80.0, ts, index="2"))
        await main.SIGNAL_BATCH.flush()
        rows = [r for r in self.ch.rows if r["_table"] == "netops.corr_signals"
                and r["kind"].startswith("device_")]
        assert len(rows) == 1, rows
        assert rows[0]["entity_id"] == DEVICE
        assert json.loads(rows[0]["attrs"])[SERIES_INDEX_ATTR] == "1"
