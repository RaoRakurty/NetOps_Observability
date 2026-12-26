# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Significance PR 5b — D4 standing re-assert, D5 restart grace, and the promotion of
the OSPF polled check (`proactive.ospf.nbr_state_not_full`).

Stage: the A4 dwell side-plane beside stage [2] (`proactive.py`), whose output is a
stage [1] signal; the flag-on catalog (stage [6], `catalog.SIGNIFICANCE_TEMPLATES`);
and stage [5]'s `first_fault_at` for a sustained row (`significance.decide`).

WHAT THIS FILE PINS (plan /var/tmp/correlix-sig-pr5-plan.md §5 "5a"/"5b", owner
decisions D4/D5 2026-12-06):

  1. C21. OSPF 2-Way (4) is never bad: it neither opens nor holds a run. EXSTART held
     for the dwell fires.
  2. D5. The check fires only after its dwell AND 600 s since the last
     `device_restart` seen for (tenant, canonical device) — fed from
     `main.buffer_signal` through the tenant's own resolver. Bounded memory.
  3. D4. On the polled lane a fired watch re-emits `standing` every 300 s while bad,
     each on a fresh bad sample, and stops on the clear. The adjacency lane never
     re-asserts. A standing repeat moves no `material_hash` leaf and opens no second
     object while one is open; without it (REASSERT_S=0) the object closes while the
     condition still holds (C16).
  4. Fixture 3b driven end to end through the monitor into `run_window`; the flag-on
     template is never CONFIRMED (capped); both catalogs classify the kind.
  5. §3a. Tenant A's restart never delays tenant B's same-named device; two tenants
     with the same entity get independent standing series, objects and peaks.
"""
from __future__ import annotations

import asyncio
import json
from collections import OrderedDict
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

import engine
import main
import proactive as P
import signals
import significance
import significance_offparity as O
from bgp_session_admission import BgpSessionAdmission
from catalog import (
    BUILTIN_TEMPLATES,
    SIGNIFICANCE_TEMPLATES,
    builtin_catalog,
    load_catalog,
)
from counter_rate import CounterRates
from coverage import classify_kind
from engine import EngineConfig, run_window
from episodes import EpisodeDetector
from resource_dwell import ResourceDwell
from signals import (
    EntityType,
    ModalityClass,
    Observer,
    ObserverType,
    Severity,
    Signal,
    Source,
)
from trap_collapse import TransitionCollapser
from verdicts import VerdictTier

OSPF = "proactive.ospf.nbr_state_not_full"
OSPF_ADJ = "proactive.ospf.adjacency_not_full"
KIND = "ospf_adjacency_not_full"
METRIC = "device_ospf_nbr_state"
TWO_WAY, EXSTART, FULL = 4.0, 5.0, 8.0
T0 = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
DWELL = P.DEFAULT_DWELL_S
GRACE = P.DEFAULT_RESTART_GRACE_S
REASSERT = P.REASSERT_S
OSPF_FLAP = "sig.ent.access.ospf-adjacency-flap"
OSPF_STUCK = "sig.ent.access.ospf-adjacency-stuck"
EXSTART_STEP = ("If the peer stays in EXSTART or EXCHANGE, compare the IP MTU on both ends. A difference stops OSPF from "
                "completing; if they match, look for loss of large packets.")


def _at(seconds: float, base: datetime = T0) -> datetime:
    return base + timedelta(seconds=seconds)


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    P.reset_counters()
    monkeypatch.setattr(P, "_LIVE_REQUEST", P.parse_live_request(""))
    monkeypatch.setattr(signals, "_SIGNIFICANCE", False)
    yield
    P.reset_counters()


def _live(monkeypatch, *ids: str, significance_on: bool = True) -> None:
    """The production switch with the SHIPPED PROMOTABLE: request `ids`, flag on."""
    monkeypatch.setattr(P, "_LIVE_REQUEST", P.parse_live_request(",".join(ids)))
    monkeypatch.setattr(signals, "_SIGNIFICANCE", bool(significance_on))


def _poll(mon: P.ProactiveMonitor, t: float, value: float, *, tenant: str = "t1",
          entity: str = "edge-1:10.0.0.9", device: str = "", base: datetime = T0):
    return mon.observe_metric(tenant=tenant, entity_id=entity, metric=METRIC, value=value,
                              ts=_at(t, base), observer_id=entity.split(":")[0],
                              tokens=(entity.split(":")[0],), device=device)


def _run(mon: P.ProactiveMonitor, values: dict[float, float], **kw) -> list[P.ProactiveEvent]:
    out: list[P.ProactiveEvent] = []
    for t in sorted(values):
        out += _poll(mon, t, values[t], **kw)
    return out


def _every(start: float, stop: float, value: float, step: float = 60.0) -> dict[float, float]:
    out: dict[float, float] = {}
    t = start
    while t <= stop:
        out[t] = value
        t += step
    return out


# ── 0. what 5b ships ─────────────────────────────────────────────────────────

def test_the_ospf_polled_check_is_promotable():
    """5b promoted the OSPF polled check; 5c added the BGP polled check beside it
    (test_proactive_promotion_pr5c.py), so the sets now hold both — and only those."""
    bgp = "proactive.bgp.not_established"
    assert P.PROMOTABLE == frozenset({OSPF, bgp})
    assert P.PROMOTABLE_KINDS == frozenset({KIND, "bgp_session_not_established"})
    c = P.CHECK_BY_ID[OSPF]
    assert c.ok_values == (TWO_WAY,) and c.restart_grace_s == GRACE == 600.0
    assert REASSERT == 300.0
    assert P.GRACE_TRIGGERS == frozenset({METRIC, "device_bgp_peer_state"})
    # The grace is set on the two polled checks 5b and 5c promoted, nowhere else.
    assert [x.check_id for x in P.CHECKS if x.restart_grace_s > 0] == [bgp, OSPF]
    assert significance.SIGNIFICANCE_RULES_REV == 5          # 5b: 4
    assert engine.ENGINE_SEMVER == "3.18.0"


# 3.14.0 (related pair), 3.15.0 (one fault), 3.16.0 (check doubt), 3.17.0 (check identity), ── 1. C21: 2-Way never bad; EXSTART held 300 s fires ────────────────────────

def test_two_way_never_opens_a_run(monkeypatch):
    _live(monkeypatch, OSPF)
    mon = P.ProactiveMonitor()
    out = _run(mon, _every(0, DWELL * 4, TWO_WAY))
    assert out == [] and mon.open_watches() == 0
    assert P.SHADOW_HITS[OSPF] == P.LIVE_HITS[OSPF] == 0


def test_two_way_never_holds_a_run(monkeypatch):
    """EXSTART for 240 s, one 2-Way sample, EXSTART again: the 2-Way sample ENDS the
    run, so nothing fires at 300 s; the new run fires a full dwell after it restarted."""
    _live(monkeypatch, OSPF)
    mon = P.ProactiveMonitor()
    values = {**_every(0, 240, EXSTART), 270: TWO_WAY, **_every(300, 660, EXSTART)}
    out = _run(mon, values)
    assert [(e.phase, e.onset_ts, e.fired_ts) for e in out] == [
        ("onset", _at(300), _at(600))]


def test_exstart_held_for_the_dwell_fires_once(monkeypatch):
    _live(monkeypatch, OSPF)
    mon = P.ProactiveMonitor()
    out = _run(mon, _every(0, 540, EXSTART))
    assert [e.phase for e in out] == ["onset"]
    (ev,) = out
    assert ev.fired_ts == _at(DWELL) and ev.onset_ts == _at(0)
    sig = P.proactive_signal(ev)
    assert (sig.kind, sig.source, sig.modality_class, sig.severity) == (
        KIND, Source.METRIC, ModalityClass.DEVICE_TELEMETRY, Severity.HIGH)
    assert sig.ts == _at(DWELL) and sig.attrs["dwell_onset"] == _at(0).isoformat()
    assert sig.entity_id == "edge-1:10.0.0.9"


def test_the_shadow_check_still_counts_exstart_and_ignores_two_way():
    """Not requested: shadow. EXSTART counts one hit, 2-Way none — the shadow reading
    is the live reading."""
    mon = P.ProactiveMonitor()
    assert _run(mon, _every(0, 600, EXSTART)) == []
    assert _run(mon, _every(660, 1500, TWO_WAY)) == []
    assert P.SHADOW_HITS[OSPF] == 2           # the onset and the clear
    assert sum(P.LIVE_HITS.values()) == 0


# ── 2. D5: restart grace ─────────────────────────────────────────────────────

def test_grace_holds_the_onset_and_releases_it(monkeypatch):
    _live(monkeypatch, OSPF)
    mon = P.ProactiveMonitor()
    mon.note_restart(tenant="t1", device="edge-1", ts=_at(-100))
    out = _run(mon, _every(0, 1200, EXSTART))
    # Dwell satisfied at 300, grace until 500 → the first sample at or past 500.
    assert [(e.phase, e.fired_ts) for e in out][:1] == [("onset", _at(540))]
    assert out[0].onset_ts == _at(0) and out[0].held_s == 540.0
    assert mon.grace_held == 4                # samples at 300, 360, 420, 480


def test_grace_after_the_run_began_still_holds(monkeypatch):
    """The restart arrives while the neighbour is already bad: no fire until 600 s
    after the restart, whatever the dwell says."""
    _live(monkeypatch, OSPF)
    mon = P.ProactiveMonitor()
    out = _run(mon, _every(0, 240, EXSTART))
    mon.note_restart(tenant="t1", device="edge-1", ts=_at(250))
    out += _run(mon, _every(300, 900, EXSTART))
    assert [(e.phase, e.fired_ts) for e in out][:1] == [("onset", _at(900))]


def test_no_restart_no_grace_and_a_check_without_grace_ignores_restarts(monkeypatch):
    _live(monkeypatch, OSPF)
    mon = P.ProactiveMonitor()
    assert [e.fired_ts for e in _run(mon, _every(0, 300, EXSTART))] == [_at(300)]
    # The IS-IS polled check carries no grace (0): a restart changes nothing for it.
    monkeypatch.setattr(P, "PROMOTABLE", P.PROMOTABLE | {"proactive.isis.adj_state_not_up"})
    _live(monkeypatch, OSPF, "proactive.isis.adj_state_not_up")
    mon2 = P.ProactiveMonitor()
    mon2.note_restart(tenant="t1", device="spine-1", ts=_at(-10))
    out = []
    for t in range(0, 301, 60):
        out += mon2.observe_metric(tenant="t1", entity_id="spine-1:0000.0000.0001",
                                   metric="device_isis_adj_state", value=1.0, ts=_at(t),
                                   observer_id="spine-1")
    assert [e.fired_ts for e in out] == [_at(300)]


def test_grace_also_holds_a_sweep_fire_on_both_clocks(monkeypatch):
    """A polled watch can be fired by the sweep when samples stop. The grace holds it
    on the sweep's clock AND the device's last sample: neither alone ends it early."""
    _live(monkeypatch, OSPF)
    mon = P.ProactiveMonitor()
    _run(mon, {0.0: EXSTART, 60.0: EXSTART})
    mon.note_restart(tenant="t1", device="edge-1", ts=_at(30))
    assert mon.sweep(_at(70)) == ()                     # arms
    # Dwell from armed_at satisfied at 370 on the sweep clock; the sweep clock is past
    # the grace at 700, but the device's last sample (60) is still inside it.
    assert mon.sweep(_at(800)) == ()
    out = _run(mon, {660.0: EXSTART})                   # a fresh sample past the grace
    assert [(e.phase, e.fired_ts) for e in out] == [("onset", _at(660))]


def test_restart_memory_keeps_the_latest_and_is_bounded():
    mon = P.ProactiveMonitor(max_restarts=3)
    mon.note_restart(tenant="t1", device="edge-1", ts=_at(100))
    mon.note_restart(tenant="t1", device="edge-1", ts=_at(50))      # older: ignored
    assert mon.last_restart("t1", "edge-1") == _at(100)
    mon.note_restart(tenant="t1", device="edge-1", ts=_at(200))
    assert mon.last_restart("t1", "edge-1") == _at(200)
    mon.note_restart(tenant="t1", device="", ts=_at(1))              # no device: ignored
    mon.note_restart(tenant="t1", device="naive",
                     ts=datetime(2026, 1, 1))  # noqa: DTZ001 — a naive ts is ignored
    for i in range(5):
        mon.note_restart(tenant="t1", device=f"d{i}", ts=_at(i))
    assert mon.restarts_held() == 3 and mon.restarts_evicted == 3
    assert mon.last_restart("t1", "edge-1") is None
    mon.reset()
    assert mon.restarts_held() == 0 and mon.restarts_evicted == 0


class _Resolver:
    """A tenant-scoped resolver stub: canonical_device per tenant, like
    entity_resolver.identity_resolver_for (never tenant ∪ global)."""

    def __init__(self, names: dict[str, str]) -> None:
        self.names = names

    def canonical_device(self, token):
        return self.names.get(str(token or "").lower())

    def model_of(self, _device):
        return ""


def _restart_signal(tenant: str, host: str, ts: datetime) -> Signal:
    return Signal(tenant_id=tenant, ts=ts, source=Source.SYSLOG, kind="device_restart",
                  observer=Observer(observer_id=host, observer_type=ObserverType.DEVICE,
                                    collection_path="direct"),
                  modality_class=ModalityClass.CONTROL_PLANE, entity_type=EntityType.DEVICE,
                  entity_id=host, severity=Severity.WARN,
                  native_id=f"restart|{tenant}|{host}|{ts.isoformat()}",
                  entity_tokens=(host,))


def test_buffer_signal_feeds_the_restart_memory_through_the_tenant_resolver(monkeypatch):
    """main.buffer_signal: a device_restart is remembered under (tenant, the device
    its OWN tenant's resolver names). §3a: tenant B's resolver does not know A's
    spelling, and B's memory stays empty."""
    mon = P.ProactiveMonitor()
    resolvers = {"tA": _Resolver({"edge-1.lab": "edge-1"}), "tB": _Resolver({})}
    monkeypatch.setattr(main, "PROACTIVE", mon)
    monkeypatch.setattr(main, "cached_identity_resolver_for", lambda t: resolvers[t])
    now = datetime.now(timezone.utc).replace(microsecond=0)
    try:
        main.buffer_signal(_restart_signal("tA", "EDGE-1.lab", now))
        assert mon.last_restart("tA", "edge-1") == now
        assert mon.last_restart("tB", "edge-1") is None
        # A spelling the tenant's inventory does not know is kept verbatim.
        main.buffer_signal(_restart_signal("tB", "core-9", now))
        assert mon.last_restart("tB", "core-9") == now
    finally:
        _clear_window()


# ── 3. D4: standing re-assert ────────────────────────────────────────────────

def test_reassert_cadence_each_on_a_fresh_sample(monkeypatch):
    _live(monkeypatch, OSPF)
    mon = P.ProactiveMonitor()
    out = _run(mon, _every(0, 1500, EXSTART))
    assert [(e.phase, e.fired_ts) for e in out] == [
        ("onset", _at(300)), ("standing", _at(600)), ("standing", _at(900)),
        ("standing", _at(1200)), ("standing", _at(1500))]
    assert {e.onset_ts for e in out} == {_at(0)}
    assert [e.held_s for e in out] == [300.0, 600.0, 900.0, 1200.0, 1500.0]
    assert P.LIVE_HITS[OSPF] == 1 and P.REASSERTS[OSPF] == 4
    sigs = [P.proactive_signal(e) for e in out]
    assert len({s.native_id for s in sigs}) == len({s.signal_id for s in sigs}) == 5
    assert all(s.kind == KIND and s.ts == e.fired_ts for s, e in zip(sigs, out, strict=True))
    assert [s.attrs["phase"] for s in sigs] == ["onset"] + ["standing"] * 4


def test_reassert_needs_a_fresh_sample_and_stops_on_clear(monkeypatch):
    _live(monkeypatch, OSPF)
    mon = P.ProactiveMonitor()
    out = _run(mon, _every(0, 660, EXSTART))           # onset 300, standing 600
    # Samples stop: no sweep ever re-asserts (nothing fresh to stand on).
    assert mon.sweep(_at(700)) == () and mon.sweep(_at(1100)) == ()
    out += _run(mon, {1300.0: EXSTART})                # fresh, ≥300 s after 600
    out += _run(mon, {1400.0: EXSTART})                # fresh, but only 100 s after 1300
    out += _run(mon, {1460.0: FULL})                   # the clear
    out += _run(mon, _every(1520, 1760, EXSTART))      # a new run, inside its dwell
    assert [(e.phase, e.fired_ts) for e in out] == [
        ("onset", _at(300)), ("standing", _at(600)), ("standing", _at(1300)),
        ("clear", _at(1460))]


def test_a_redelivered_sample_is_no_second_standing(monkeypatch):
    _live(monkeypatch, OSPF)
    mon = P.ProactiveMonitor()
    out = _run(mon, _every(0, 600, EXSTART))
    assert [e.phase for e in out] == ["onset", "standing"]
    assert _poll(mon, 600, EXSTART) == ()              # the same sample again
    assert _poll(mon, 540, EXSTART) == ()              # an older one
    # ...and the same event rebuilt is the same signal (redelivery is idempotent).
    assert P.proactive_signal(out[1]).signal_id == P.proactive_signal(out[1]).signal_id


def test_a_shadow_check_never_counts_a_standing_repeat():
    mon = P.ProactiveMonitor()
    assert _run(mon, _every(0, 1500, EXSTART)) == []
    assert P.SHADOW_HITS[OSPF] == 1 and P.REASSERTS[OSPF] == 0
    assert [h.phase for h in mon.drain_shadow_fired()] == ["onset"]


def test_the_adjacency_lane_never_reasserts(monkeypatch):
    """Even with the syslog twin made live (test-only: it is not promotable), a held
    'down' fires once from the sweep and never again — more down lines and sweeps
    re-assert nothing."""
    monkeypatch.setattr(P, "PROMOTABLE", P.PROMOTABLE | {OSPF_ADJ})
    _live(monkeypatch, OSPF_ADJ)
    mon = P.ProactiveMonitor()
    kw = {"tenant": "t1", "entity_id": "edge-1", "kind": "ospf_adjacency_change",
          "observer_id": "edge-1", "peer": "10.0.0.9"}
    out = list(mon.observe_signal(state="down", ts=_at(0), **kw))
    out += mon.sweep(_at(10))                          # arms
    out += mon.sweep(_at(400))                         # fires
    for t in (800, 1200, 1600):
        out += mon.observe_signal(state="down", ts=_at(t), **kw)
        out += mon.sweep(_at(t + 5))
    assert [e.phase for e in out] == ["onset"]
    assert P.REASSERTS[OSPF_ADJ] == 0


def test_reassert_zero_restores_the_one_shot(monkeypatch):
    _live(monkeypatch, OSPF)
    monkeypatch.setattr(P, "REASSERT_S", 0.0)
    out = _run(P.ProactiveMonitor(), _every(0, 1500, EXSTART))
    assert [e.phase for e in out] == ["onset"]


# ── 3b. no re-version, no second object ──────────────────────────────────────

def _signals(values: dict[float, float], *, tenant: str = "t1",
             entity: str = "edge-1:10.0.0.9", base: datetime = O.T0) -> list[Signal]:
    mon = P.ProactiveMonitor()
    return [P.proactive_signal(e) for e in _run(mon, values, tenant=tenant, entity=entity,
                                                base=base)]


ON = EngineConfig(significance=True)


def _on(window) -> list:
    return run_window(tuple(window), builtin_catalog(significance=True), (), ON)


def test_a_standing_repeat_moves_no_material_hash(monkeypatch):
    _live(monkeypatch, OSPF)
    onset, s1, s2 = _signals(_every(-300, 600, EXSTART))[:3]
    assert [s.attrs["phase"] for s in (onset, s1, s2)] == ["onset", "standing", "standing"]
    (a,) = _on([onset])
    (b,) = _on([onset, s1])
    (c,) = _on([s1, s2])                               # the onset aged out
    assert a.correlation_id == b.correlation_id
    assert a.material_hash() == b.material_hash() == c.material_hash()
    assert a.content_hash() != b.content_hash()        # new instances, same evidence
    for snap in (a, b, c):
        assert snap.significance is not None
        assert (snap.significance.current, snap.significance.basis) == (
            "problem", "sustained_degradation")
        # PR 5b: the fault began at the dwell onset; the Problem at the first fire
        # in the window.
        assert snap.significance.first_fault_at == O.T0 - timedelta(seconds=300)
    assert a.significance.problem_since == O.T0
    assert c.significance.problem_since == O.T0 + timedelta(seconds=300)


# Process level: the real handlers, the engine cycle, a recording ClickHouse.

class _RecordingCH:
    def __init__(self) -> None:
        self.inserts: list[tuple[str, list[dict], str]] = []

    async def insert(self, table: str, rows: list, dedup_token: str = "") -> None:
        self.inserts.append((table, [dict(r) for r in rows], dedup_token))

    def rows(self, table: str = "netops.corr_signals") -> list[dict]:
        return [r for t, rows, _tok in self.inserts if t == table for r in rows]


def _clear_window() -> None:
    main.WINDOW_BUFFER.clear()
    main._BUFFERED_IDS.clear()
    main._BUFFERED_ID_ORDER.clear()
    main.TENANT_WATERMARK.clear()
    main._PROCESSED_IDS.clear()
    main._TENANT_EDGES.clear()


def _sample(ts: datetime, value: float, tenant: str, device: str = "edge-9",
            nbr: str = "10.0.0.9") -> dict:
    return {"observer_type": "device", "modality_class": "device_telemetry",
            "collection_path": "snmp_poll", "device": device, "signal_family": "igp",
            "metric": METRIC, "neighbor": nbr, "value": value, "vendor": "cisco",
            "ts": ts.isoformat(), "tenant_id": tenant}


def _background(tenant: str, ts: datetime) -> Signal:
    return Signal(tenant_id=tenant, ts=ts, source=Source.SYSLOG, kind="device_config_change",
                  observer=Observer(observer_id="core-77", observer_type=ObserverType.DEVICE,
                                    collection_path="direct"),
                  modality_class=ModalityClass.CONTROL_PLANE, entity_type=EntityType.DEVICE,
                  entity_id="core-77", severity=Severity.INFO,
                  native_id=f"bg|{tenant}|{ts.isoformat()}", entity_tokens=("core-77",))


async def _drive(base: datetime, streams: dict[str, dict[float, float]],
                 restarts: tuple[tuple[str, str, float], ...] = (),
                 cycle_every: float = 300.0) -> None:
    for tenant, host, t in restarts:
        main.buffer_signal(_restart_signal(tenant, host, base + timedelta(seconds=t)))
    times = sorted({t for s in streams.values() for t in s})
    for t in times:
        for tenant, values in streams.items():
            # Background traffic on another device of the tenant: a below-floor
            # config line every poll, so the tenant's stream watermark (and with it
            # the 516.5 s horizon) advances as it does on any live estate.
            main.buffer_signal(_background(tenant, base + timedelta(seconds=t)))
            if t in values:
                await main.handle_metric(_sample(base + timedelta(seconds=t), values[t], tenant))
        if t > 0 and t % cycle_every == 0:
            await main.SIGNAL_BATCH.flush()
            await main.engine_cycle()
    await main.SIGNAL_BATCH.flush()
    await main.engine_cycle()


def _process(monkeypatch, base: datetime, streams, restarts=(), resolvers=None,
             quiesce_s: float | None = 0.0):
    """One hermetic run. `quiesce_s` 0 (the default here): an open object that a
    cycle does not see is closed AT ONCE — the wall clock of a test is
    milliseconds, so this is how "unseen for 900 s of stream" is asserted."""
    stub = _RecordingCH()

    async def _emit(**_kw):
        return None

    with monkeypatch.context() as m:
        m.setattr(main, "ch", stub)
        m.setattr(main, "CORR_SIGNALS_ENABLED", True)
        m.setattr(main, "SIGNAL_BATCH", main.CHBatcher())
        m.setattr(main, "COUNTER_RATES", CounterRates())
        m.setattr(main, "DETECTOR", EpisodeDetector())
        m.setattr(main, "BGP_SESSION_ADMISSION", BgpSessionAdmission())
        m.setattr(main, "TRAP_TRANSITIONS", TransitionCollapser())
        m.setattr(main, "RESOURCE_DWELL", ResourceDwell())
        m.setattr(main, "SERIES", OrderedDict())
        m.setattr(main, "PROACTIVE", P.ProactiveMonitor())
        m.setattr(main, "PROACTIVE_SIGNALS", 0)
        m.setattr(main, "OPEN_OBJECTS", {})
        m.setattr(main, "_ARCHIVE_SLICE_HASH", {})
        m.setattr(main, "emit", _emit)
        m.setattr(main, "ENGINE_CFG", EngineConfig(significance=True))
        m.setattr(main, "CATALOG", builtin_catalog(significance=True))
        m.setattr(main, "verified_tenant", lambda claim, *_a, **_k: claim or "t1")
        if resolvers is not None:
            m.setattr(main, "cached_identity_resolver_for", lambda t: resolvers[t])
        if quiesce_s is not None:
            m.setattr(main, "CORR_QUIESCE_S", quiesce_s)
        _clear_window()
        try:
            asyncio.run(_drive(base, streams, restarts))
        finally:
            _clear_window()
    return stub


def _a4_objects(stub: _RecordingCH) -> list[dict]:
    """corr_objects rows of A4 objects — not the storm-mode noise aggregate this
    harness's back-dated stream trips (a below-floor device_restart lands there)."""
    return [o for o in stub.rows("netops.corr_objects")
            if '"storm_aggregate"' not in o["hypotheses"]]


def _a4_rows(stub: _RecordingCH, tenant: str | None = None) -> list[dict]:
    return [r for r in stub.rows() if r.get("collection_path") == "proactive_check"
            and (tenant is None or r["tenant_id"] == tenant)]


def _phase(r: dict) -> str:
    return json.loads(r["attrs"])["phase"]


@pytest.fixture
def base() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=1700)


def test_process_standing_keeps_one_object_open_with_no_re_version(monkeypatch, base):
    """Through handle_metric → A4 → corr_signals → the window → engine_cycle: a
    neighbour held in EXSTART for 26 minutes is ONE object, written once (no
    re-version from the four standing repeats) and never closed while it holds —
    even with quiescence at zero, because every cycle sees it again."""
    _live(monkeypatch, OSPF)
    stub = _process(monkeypatch, base, {"t1": _every(0, 1560, EXSTART)})
    rows = _a4_rows(stub)
    assert [_phase(r) for r in rows] == ["onset"] + ["standing"] * 4
    objs = _a4_objects(stub)
    assert len({o["correlation_id"] for o in objs}) == 1, objs
    assert [(o["version"], o["state"]) for o in objs] == [(1, "open")]
    (obj,) = objs
    assert obj["significance_current"] == obj["significance_peak"] == "problem"
    assert obj["problem_basis"] == "sustained_degradation"


def test_process_without_reassert_the_object_closes_while_it_still_holds(monkeypatch, base):
    """The contrast that is C16: with the 5a one-shot (REASSERT_S=0) the lone onset
    ages out and the object is closed by quiescence although the neighbour is still
    in EXSTART — what D4 fixes."""
    _live(monkeypatch, OSPF)
    monkeypatch.setattr(P, "REASSERT_S", 0.0)
    stub = _process(monkeypatch, base, {"t1": _every(0, 1560, EXSTART)})
    assert [_phase(r) for r in _a4_rows(stub)] == ["onset"]
    states = [o["state"] for o in _a4_objects(stub)]
    assert states == ["open", "closed"], states


def test_process_flag_off_emits_nothing_whatever_the_allowlist(monkeypatch, base):
    _live(monkeypatch, OSPF, significance_on=False)
    stub = _process(monkeypatch, base, {"t1": _every(0, 1560, EXSTART)})
    assert _a4_rows(stub) == []
    # The only objects are the background's storm aggregate; none carries A4 evidence.
    assert _a4_objects(stub) == []
    assert all(KIND not in o["hypotheses"] and "edge-9" not in o["affected"]
               for o in stub.rows("netops.corr_objects"))


def test_process_grace_after_a_restart_then_release(monkeypatch, base):
    _live(monkeypatch, OSPF)
    resolvers = {"t1": _Resolver({"edge-9.lab": "edge-9"})}
    stub = _process(monkeypatch, base, {"t1": _every(0, 900, EXSTART)},
                    restarts=(("t1", "EDGE-9.lab", 0.0),), resolvers=resolvers)
    rows = _a4_rows(stub)
    assert [(_phase(r), r["ts"]) for r in rows][:1] == [
        ("onset", _row_ts(base + timedelta(seconds=GRACE)))]


def _row_ts(ts: datetime):
    """The corr_signals ts column as Signal.to_ch_row writes it."""
    return _restart_signal("t1", "x", ts).to_ch_row()["ts"]


# ── 4. fixture 3b end to end, the cap, both catalogs ─────────────────────────

def test_fixture_3b_through_the_monitor_into_run_window(monkeypatch):
    """Fixture 3b with its hand-written `ospf_adjacency_not_full` replaced by the one
    the A4 plane really produces: EXSTART polled from t=-240, fired at t=60 (the
    fixture's time). Flag on: the flap still heads, its EXSTART/MTU step is there
    because the A4 kind is, the stuck template is ranked and capped, and the fault
    began at the dwell onset."""
    _live(monkeypatch, OSPF)
    specs = [s for s in O.load_fixture("03-ospf-stuck-exstart")["windows"]["b"]
             if s["kind"] != KIND]
    a4 = _signals(_every(-240, 60, EXSTART))
    assert len(a4) == 1 and a4[0].ts == O.T0 + timedelta(seconds=60)
    (snap,) = _on([*O.expand(specs), *a4])
    assert snap.ranking.top_hypothesis == OSPF_FLAP
    flap = next(h for h in snap.ranking.hypotheses if h.template_id == OSPF_FLAP)
    assert EXSTART_STEP in flap.first_steps
    stuck = [h for h in snap.ranking.hypotheses if h.template_id == OSPF_STUCK]
    assert stuck and stuck[0].verdict_gate.tier is not VerdictTier.CONFIRMED
    assert snap.significance is not None
    assert snap.significance.first_fault_at == O.T0 - timedelta(seconds=240)
    # ...and without the A4 signal the step is withheld (fixture 3a's reading).
    (bare,) = _on(O.expand(specs))
    flap_bare = next(h for h in bare.ranking.hypotheses if h.template_id == OSPF_FLAP)
    assert EXSTART_STEP not in flap_bare.first_steps


def _confirmable_window() -> list[Signal]:
    """The strongest evidence the stuck template can see: the polled A4 reading
    (device_telemetry) plus the same box's syslog twin (control_plane) under a
    different observer string — two modalities, two observers, the very pair that
    would confirm while CORR_ORIGIN_OBSERVER is off."""
    (a4,) = _signals(_every(-300, 0, EXSTART))
    syslog = O.signal_from_spec({"entity": "edge-1:10.0.0.9", "kind": KIND, "source": "syslog",
                                 "observer": "EDGE-1-syslog", "t": 5})
    return [a4, syslog]


def test_the_stuck_template_is_never_confirmed(monkeypatch):
    _live(monkeypatch, OSPF)
    window = _confirmable_window()
    (snap,) = _on(window)
    assert snap.ranking.top_hypothesis == OSPF_STUCK
    stuck = next(h for h in snap.ranking.hypotheses if h.template_id == OSPF_STUCK)
    assert stuck.verdict_gate.tier is VerdictTier.SUSPECTED
    assert snap.ranking.verdict_tier is not VerdictTier.CONFIRMED
    assert any("allow_root_cause_confirmed=false" in r for r in stuck.verdict_gate.reasons)
    # The cap is what holds it: the same template uncapped WOULD confirm.
    raw = [dict(t, allow_root_cause_confirmed=True) if t["id"] == OSPF_STUCK else t
           for t in builtin_catalog_raw()]
    from catalog import Catalog
    uncapped = Catalog(templates=load_catalog(raw).templates, significance=True)
    (u,) = run_window(tuple(window), uncapped, (), ON)
    hu = next(h for h in u.ranking.hypotheses if h.template_id == OSPF_STUCK)
    assert hu.verdict_gate.tier is VerdictTier.CONFIRMED


def builtin_catalog_raw() -> list[dict]:
    from catalog import apply_significance_catalog
    return apply_significance_catalog(list(BUILTIN_TEMPLATES))


def test_the_template_lives_in_the_flag_on_catalog_only():
    assert [t["id"] for t in SIGNIFICANCE_TEMPLATES] == [OSPF_STUCK]
    on_ids = {t.id for t in builtin_catalog(significance=True).templates}
    off_ids = {t.id for t in builtin_catalog(significance=False).templates}
    assert OSPF_STUCK in on_ids and OSPF_STUCK not in off_ids
    assert OSPF_STUCK not in {t["id"] for t in BUILTIN_TEMPLATES}
    assert OSPF_STUCK not in {t["id"] for t in P.PROACTIVE_TEMPLATES}
    tpl = next(t for t in builtin_catalog(significance=True).templates if t.id == OSPF_STUCK)
    assert tpl.allow_root_cause_confirmed is False and tpl.confirm_cap_reason
    assert builtin_catalog(significance=False).version_hash() == "cat-9f3e10546a91"


def test_both_catalogs_classify_the_kind():
    assert classify_kind(KIND, builtin_catalog(significance=False)) == "intentional_blind"
    assert classify_kind(KIND, builtin_catalog(significance=True)) == "fully_connected"
    assert classify_kind(f"{KIND}_clear", builtin_catalog(significance=True)) == (
        "intentional_blind")


def test_a_sustained_row_reads_the_fault_time_from_its_dwell_onset(monkeypatch):
    """significance.decide (stage [5], flag on): first_fault_at of a sustained row is
    attrs.dwell_onset; a malformed, naive or future onset is not believed."""
    _live(monkeypatch, OSPF)
    (sig,) = _signals(_every(-300, 0, EXSTART))
    st = _on([sig])[0].significance
    assert st.first_fault_at == O.T0 - timedelta(seconds=300) and st.problem_since == O.T0
    for bad in ("not-a-time", "2026-12-06T11:55:00", (O.T0 + timedelta(hours=1)).isoformat(),
                "x" * 200):
        forged = replace(sig, attrs={**sig.attrs, "dwell_onset": bad})
        assert _on([forged])[0].significance.first_fault_at == O.T0, bad


# ── 5. §3a ───────────────────────────────────────────────────────────────────

def test_a_restart_for_tenant_a_never_delays_tenant_b(monkeypatch):
    _live(monkeypatch, OSPF)
    mon = P.ProactiveMonitor()
    mon.note_restart(tenant="tA", device="edge-1", ts=_at(-10))
    a = _run(mon, _every(0, 600, EXSTART), tenant="tA")
    b = _run(mon, _every(0, 600, EXSTART), tenant="tB")
    assert [e.fired_ts for e in b if e.phase == "onset"] == [_at(300)]
    assert [e.fired_ts for e in a if e.phase == "onset"] == [_at(600)]
    assert {e.tenant_id for e in a} == {"tA"} and {e.tenant_id for e in b} == {"tB"}


def test_two_tenants_same_entity_get_independent_standing_series(monkeypatch):
    _live(monkeypatch, OSPF)
    mon = P.ProactiveMonitor()
    a = _run(mon, _every(0, 1200, EXSTART), tenant="tA")
    b = _run(mon, {**_every(0, 120, FULL), **_every(180, 1200, EXSTART)}, tenant="tB")
    assert [e.fired_ts for e in a] == [_at(t) for t in (300, 600, 900, 1200)]
    assert [e.fired_ts for e in b] == [_at(t) for t in (480, 780, 1080)]
    ids_a = {P.proactive_signal(e).native_id for e in a}
    ids_b = {P.proactive_signal(e).native_id for e in b}
    assert ids_a.isdisjoint(ids_b)
    assert all(i.startswith("tA|") for i in ids_a) and all(i.startswith("tB|") for i in ids_b)
    # tA clears; tB's series is untouched.
    assert [e.phase for e in _run(mon, {1260.0: FULL}, tenant="tA")] == ["clear"]
    assert [e.phase for e in _run(mon, {1380.0: EXSTART}, tenant="tB")] == ["standing"]


def test_process_two_tenants_get_independent_objects_and_peaks(monkeypatch, base):
    """§3a at the process level: one entity name, two tenants, staggered. Each tenant
    has its own A4 series, exactly one object, and its own peak and minima; tenant B
    is in a restart grace its own resolver attributed, tenant A is not delayed by it."""
    _live(monkeypatch, OSPF)
    resolvers = {"tA": _Resolver({}), "tB": _Resolver({"edge-9.lab": "edge-9"})}
    stub = _process(monkeypatch, base,
                    {"tA": _every(0, 1560, EXSTART), "tB": _every(0, 1560, EXSTART)},
                    restarts=(("tB", "EDGE-9.lab", 0.0),), resolvers=resolvers)
    ra, rb = _a4_rows(stub, "tA"), _a4_rows(stub, "tB")
    assert [_phase(r) for r in ra] == ["onset"] + ["standing"] * 4
    assert [_phase(r) for r in rb] == ["onset"] + ["standing"] * 3
    assert ra[0]["ts"] == _row_ts(base + timedelta(seconds=300))
    assert rb[0]["ts"] == _row_ts(base + timedelta(seconds=GRACE))
    objs = _a4_objects(stub)
    by_tenant: dict[str, set[str]] = {}
    for o in objs:
        by_tenant.setdefault(o["tenant_id"], set()).add(o["correlation_id"])
    assert {t: len(c) for t, c in by_tenant.items()} == {"tA": 1, "tB": 1}
    assert by_tenant["tA"].isdisjoint(by_tenant["tB"])
    peak = {o["tenant_id"]: (o["significance_peak"], o["problem_since"]) for o in objs}
    assert peak["tA"][0] == peak["tB"][0] == "problem"
    assert peak["tA"][1] != peak["tB"][1], "each tenant's Problem began at its own fire"
