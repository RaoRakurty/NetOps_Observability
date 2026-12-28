# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Significance PR 5c — the BGP polled A4 check (`proactive.bgp.not_established`)
made promotable, with the restart grace (D5) and the admin-status gate (D8).

Stage: the A4 dwell side-plane beside stage [2] (`proactive.py`), whose output is a
stage [1] signal; stage [1]'s new input memory (`bgp_peer_admin.py`, fed by
`main.handle_metric` after the timestamp and tenant gates). No stage [6] change: the
kind has NO template in either catalog (owner decision 4).

WHAT THIS FILE PINS (plan /var/tmp/correlix-sig-pr5-plan.md §5 "5c", owner decisions
4 / D5 / D8 and the owner rule 2026-11-10):

  1. Fixture 1a driven through the monitor into `run_window`: a never-established
     peer is ONE Problem (sustained_degradation) headlined undetermined — never an
     RCA cause — whose fault began at the dwell onset.
  2. One case per peer, never one per flap: a peer cycling Idle <-> Active every few
     minutes is ONE run — exactly one onset, then the D4 re-asserts, never a second
     onset — and one object at the process level.
  3. D5: a device_restart followed by 500 s not established gives nothing; the onset
     comes 600 s after the restart.
  4. An established session lost fires at 300 s (beside the hard fault the state
     series' own transition is).
  5. D8: an admin-shut peer opens nothing; a fired run clears when the device reports
     the stop; no / stale / unreadable admin statement = fail-open.
  6. `attrs.never_established` on the open signals (from the tracker-495 memory),
     never a clause key.
  7. §3a: the admin memory and the A4 series are per tenant.
  8. Pins: rules rev 5, digest moved, flag-off hash and BOTH catalogs unchanged.
"""
from __future__ import annotations

import asyncio
import json
from collections import OrderedDict
from datetime import datetime, timedelta, timezone

import pytest

import engine
import main
import proactive as P
import signals
import significance
import significance_offparity as O
from bgp_peer_admin import ADMIN_START, ADMIN_STOP, BgpPeerAdmin
from bgp_session_admission import BgpSessionAdmission
from catalog import builtin_catalog
from counter_rate import CounterRates
from coverage import classify_kind, consumed_kinds
from engine import EngineConfig, run_window
from episodes import EpisodeDetector
from resource_dwell import ResourceDwell
from signals import CLAUSE_ATTR_KEYS, ModalityClass, Severity, Source
from test_proactive_promotion_pr5b import (
    _background,
    _clear_window,
    _RecordingCH,
    _Resolver,
    _restart_signal,
    _row_ts,
)
from trap_collapse import TransitionCollapser

BGP = "proactive.bgp.not_established"
BGP_ADJ = "proactive.bgp.adjacency_down_persisting"
KIND = "bgp_session_not_established"
METRIC = "device_bgp_peer_state"
ADMIN = "device_bgp_peer_admin_status"
IDLE, CONNECT, ACTIVE, OPENSENT, ESTABLISHED = 1.0, 2.0, 3.0, 4.0, 6.0
PEER = "10.0.0.2"
ENTITY = f"edge-1:{PEER}"
T0 = O.T0
DWELL = P.DEFAULT_DWELL_S
GRACE = P.DEFAULT_RESTART_GRACE_S
STUCK_TEMPLATE = "sig.ent.wan-edge.bgp-session-stuck"
ON = EngineConfig(significance=True)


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
          entity: str = ENTITY, admin_stopped: bool = False, base: datetime = T0):
    dev = entity.split(":")[0]
    return mon.observe_metric(tenant=tenant, entity_id=entity, metric=METRIC, value=value,
                              ts=_at(t, base), observer_id=dev, tokens=(dev, PEER),
                              peer=PEER, device=dev, admin_stopped=admin_stopped)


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


def _idle_active(start: float, stop: float, period: float = 120.0) -> dict[float, float]:
    """A never-established peer's polled state: Idle and Active alternating every
    `period` seconds (the lab's cEdge-81 -> 192.168.200.34), with a Connect and an
    OpenSent sample now and then — every one of them below ESTABLISHED."""
    out: dict[float, float] = {}
    t = start
    while t <= stop:
        phase = int((t - start) // period) % 2
        out[t] = IDLE if phase == 0 else ACTIVE
        if int(t) % 900 == 0:
            out[t] = CONNECT
        if int(t) % 1380 == 0:
            out[t] = OPENSENT
        t += 60.0
    return out


def _phases(evs) -> list[tuple[str, float]]:
    return [(e.phase, (e.fired_ts - T0).total_seconds()) for e in evs]


def _on(window) -> list:
    return run_window(tuple(window), builtin_catalog(significance=True), (), ON)


# ── 0. what 5c ships ─────────────────────────────────────────────────────────

def test_the_bgp_polled_check_is_promotable_with_grace_and_admin_gate():
    assert BGP in P.PROMOTABLE
    assert P.PROMOTABLE == frozenset({BGP, "proactive.ospf.nbr_state_not_full"})
    assert BGP_ADJ not in P.PROMOTABLE, "D7: the syslog twin stays shadow"
    c = P.CHECK_BY_ID[BGP]
    assert (c.kind, c.trigger, c.lane, c.severity) == (KIND, METRIC, "metric", Severity.HIGH)
    assert c.restart_grace_s == GRACE == 600.0
    assert c.admin_gated is True and c.ok_values == ()
    assert [x.check_id for x in P.CHECKS if x.admin_gated] == [BGP]
    assert METRIC in P.GRACE_TRIGGERS
    assert KIND in P.PROMOTABLE_KINDS


def test_admin_gated_is_validated_at_construction():
    with pytest.raises(ValueError):
        P.ProactiveCheck(**{**P.CHECK_BY_ID[BGP_ADJ].__dict__, "admin_gated": True})


def test_the_kind_is_registered_and_read_by_no_catalog():
    """Owner decision 4: a stuck peer is a Problem and a configuration ticket, never
    an RCA document. The kind is emitted (registered), and NO catalog reads it."""
    from confirmability import KIND_MODALITY
    from producers import EMITTED_KINDS
    for k in (KIND, f"{KIND}_clear"):
        assert k in EMITTED_KINDS
        assert KIND_MODALITY[k] is ModalityClass.DEVICE_TELEMETRY
    for sig in (True, False):
        cat = builtin_catalog(significance=sig)
        assert KIND not in consumed_kinds(cat)
        assert STUCK_TEMPLATE not in {t.id for t in cat.templates}
        assert classify_kind(KIND, cat) == "intentional_blind"
        assert classify_kind(f"{KIND}_clear", cat) == "intentional_blind"
    assert STUCK_TEMPLATE in {t["id"] for t in P.PROACTIVE_TEMPLATES}, "authored, uninstalled"
    row = significance.read(KIND, {})
    assert row.rca is significance.RcaRole.NONE and row.sustained_state


def test_pins():
    """Flag-off hash, BOTH catalogs and ENGINE_SEMVER do not move; 5c moves the rules
    revision (4 -> 5) and the registry digest (the BGP row), hence the flag-on hash."""
    assert engine.EngineConfig(significance=False).config_hash() == "d92aacb66561"
    assert builtin_catalog(significance=False).version_hash() == "cat-8c2343d1eb5e"
    assert builtin_catalog(significance=True).version_hash() == "cat-f2ad802da0ed"
    assert engine.ENGINE_SEMVER == "3.22.0"
    assert significance.SIGNIFICANCE_RULES_REV == 7
    assert significance.REGISTRY_DIGEST == (
        "cfd73383ba39396596cdd99c1d23ebb3160b578c53840069ba4333d417ba1a34")
    assert EngineConfig(significance=True).config_hash() == "1bd498b678f5"


# ── 1. fixture 1a at monitor level ───────────────────────────────────────────

def _signals(values: dict[float, float], *, tenant: str = "t1", entity: str = ENTITY,
             **kw) -> list:
    mon = P.ProactiveMonitor()
    return [P.proactive_signal(e) for e in _run(mon, values, tenant=tenant, entity=entity,
                                                **kw)]


def test_fixture_1a_through_the_monitor_is_one_undetermined_problem(monkeypatch):
    """Fixture 1a's hand-written signal replaced by the one the A4 plane produces: a
    peer polled Idle/Active from t=-300, fired at t=0. Flag on: ONE object, a Problem
    on the sustained basis, headlined undetermined (no template reads the kind), the
    fault dated at the dwell onset and the Problem at the fire."""
    _live(monkeypatch, BGP)
    spec = O.load_fixture("01-bgp-never-established-vs-peer-failing")["windows"]["a"]
    assert [s["kind"] for s in spec] == [KIND]
    (sig,) = _signals(_idle_active(-300, 0))
    assert (sig.kind, sig.source, sig.modality_class, sig.severity) == (
        KIND, Source.METRIC, ModalityClass.DEVICE_TELEMETRY, Severity.HIGH)
    assert sig.entity_id == spec[0]["entity"] and sig.ts == T0
    (snap,) = _on([sig])
    st = snap.significance
    assert (st.current, st.basis) == ("problem", "sustained_degradation")
    assert snap.ranking.top_hypothesis == "undetermined"
    assert all(h.template_id != STUCK_TEMPLATE for h in snap.ranking.hypotheses)
    assert st.first_fault_at == _at(-300) and st.problem_since == T0


def test_the_same_window_flag_off_is_untouched(monkeypatch):
    """Flag off the check never emits (three-way gate), and the flag-off engine over
    a hand-built A4 signal is exactly the 3.12.0 reading: no significance state."""
    _live(monkeypatch, BGP, significance_on=False)
    assert _signals(_idle_active(-300, 0)) == []
    assert P.SHADOW_HITS[BGP] == 1
    monkeypatch.setattr(signals, "_SIGNIFICANCE", True)
    (sig,) = _signals(_idle_active(-300, 0))
    (off,) = run_window((sig,), builtin_catalog(significance=False), (), EngineConfig(significance=False))
    assert off.significance is None


# ── 2. one case per peer, never one per flap ─────────────────────────────────

def test_idle_active_cycling_is_one_onset_and_never_a_re_fire(monkeypatch):
    """Owner rule 2026-11-10 + D4: a never-established peer cycling Idle <-> Active
    every two minutes (with Connect / OpenSent in between) for 40 minutes is ONE run:
    exactly one onset, then a standing re-assert every 300 s, never a second onset."""
    _live(monkeypatch, BGP)
    mon = P.ProactiveMonitor()
    out = _run(mon, _idle_active(0, 2400))
    assert _phases(out) == [("onset", 300.0)] + [("standing", float(t))
                                                 for t in range(600, 2401, 300)]
    assert {e.onset_ts for e in out} == {T0}
    assert P.LIVE_HITS[BGP] == 1 and P.REASSERTS[BGP] == 7
    assert mon.open_watches() == 1


def test_the_shadow_check_counts_the_cycling_peer_once():
    mon = P.ProactiveMonitor()
    assert _run(mon, _idle_active(0, 2400)) == []
    assert P.SHADOW_HITS[BGP] == 1
    (hit,) = mon.drain_shadow_fired()
    assert (hit.check_id, hit.phase, hit.entity_id) == (BGP, "onset", ENTITY)


def test_only_established_ends_the_run(monkeypatch):
    """Established clears; a new failure afterwards is a NEW run (its own onset)."""
    _live(monkeypatch, BGP)
    mon = P.ProactiveMonitor()
    values = {**_idle_active(0, 600), 660: ESTABLISHED, 720: ESTABLISHED,
              **_every(780, 1080, IDLE)}
    assert _phases(_run(mon, values)) == [
        ("onset", 300.0), ("standing", 600.0), ("clear", 660.0), ("onset", 1080.0)]


# ── 3. D5: restart grace ─────────────────────────────────────────────────────

def test_a_restart_then_500s_not_established_gives_nothing(monkeypatch):
    _live(monkeypatch, BGP)
    mon = P.ProactiveMonitor()
    mon.note_restart(tenant="t1", device="edge-1", ts=_at(0))
    assert _run(mon, _idle_active(0, 500)) == []
    assert mon.grace_held >= 1 and P.SHADOW_HITS[BGP] == 0


def test_the_grace_releases_600s_after_the_restart(monkeypatch):
    _live(monkeypatch, BGP)
    mon = P.ProactiveMonitor()
    mon.note_restart(tenant="t1", device="edge-1", ts=_at(0))
    out = _run(mon, _idle_active(0, 1200))
    assert _phases(out)[:1] == [("onset", GRACE)]
    assert out[0].onset_ts == T0 and out[0].held_s == GRACE


def test_a_sysuptime_reload_holds_the_bgp_onset_too(monkeypatch):
    """PR 5b.1's uptime basis is per device, not per check: it holds this check's
    onset as it holds the OSPF one."""
    _live(monkeypatch, BGP)
    mon = P.ProactiveMonitor()
    assert mon.observe_uptime(tenant="t1", device="edge-1", ticks=100 * 100, ts=_at(0))
    out = _run(mon, _idle_active(0, 900))
    assert _phases(out)[:1] == [("onset", 540.0)]       # boot at -100 → grace to 500


# ── 4. an established session lost fires at 300 s ────────────────────────────

def test_established_then_lost_fires_at_300s(monkeypatch):
    _live(monkeypatch, BGP)
    mon = P.ProactiveMonitor()
    out = _run(mon, {**_every(-600, -60, ESTABLISHED), **_every(0, 600, IDLE)})
    assert _phases(out) == [("onset", 300.0), ("standing", 600.0)]
    assert out[0].onset_ts == T0


def test_lost_session_beside_the_hard_fault_is_one_object(monkeypatch):
    """The A4 signal beside fixture 1b's session down (a hard fault on the same
    peer): one object, the hard fault is the Problem basis, the A4 signal is in it."""
    _live(monkeypatch, BGP)
    sigs = _signals({**_every(-600, -360, ESTABLISHED), **_every(-300, 0, IDLE)})
    assert [s.attrs["phase"] for s in sigs] == ["onset"]
    down = O.expand([dict(s, t=-300) for s in O.load_fixture(
        "01-bgp-never-established-vs-peer-failing")["windows"]["b"]])
    (snap,) = _on([*down, *sigs])
    st = snap.significance
    assert (st.current, st.basis) == ("problem", "hard_fault")
    assert st.first_fault_at == _at(-300)
    assert {n.kind for n in snap.nodes} == {KIND, "bgp_adjacency_change"}
    # The flap template reads the transition; the A4 kind adds no headline of its own.
    assert snap.ranking.top_hypothesis == "sig.ent.wan-edge.bgp-peer-flap"


# ── 5. D8: the admin gate ────────────────────────────────────────────────────

def test_an_admin_shut_peer_gives_nothing(monkeypatch):
    _live(monkeypatch, BGP)
    mon = P.ProactiveMonitor()
    assert _run(mon, _every(0, 1800, IDLE), admin_stopped=True) == []
    assert mon.open_watches() == 0 and mon.admin_held == 31
    assert P.SHADOW_HITS[BGP] == P.LIVE_HITS[BGP] == 0
    mon.sweep(_at(1900))
    assert mon.sweep(_at(2500)) == ()


def test_an_admin_stop_clears_a_fired_run_and_a_start_rearms_it(monkeypatch):
    _live(monkeypatch, BGP)
    mon = P.ProactiveMonitor()
    out = _run(mon, _every(0, 360, IDLE))
    out += _run(mon, _every(420, 900, IDLE), admin_stopped=True)
    out += _run(mon, _every(960, 1260, IDLE))
    assert _phases(out) == [("onset", 300.0), ("clear", 420.0), ("onset", 1260.0)]


def test_the_admin_gate_touches_only_the_admin_gated_check(monkeypatch):
    """The OSPF polled check carries no admin gate: the flag changes nothing for it."""
    _live(monkeypatch, "proactive.ospf.nbr_state_not_full")
    mon = P.ProactiveMonitor()
    out = []
    for t in range(0, 301, 60):
        out += mon.observe_metric(tenant="t1", entity_id="leaf-1:10.0.0.9",
                                  metric="device_ospf_nbr_state", value=5.0, ts=_at(t),
                                  observer_id="leaf-1", admin_stopped=True)
    assert [e.phase for e in out] == ["onset"] and mon.admin_held == 0


def test_the_admin_memory_is_fail_open():
    adm = BgpPeerAdmin(ttl_s=900)
    assert adm.stopped("t1", ENTITY, T0) is False                     # no series
    assert adm.observe("t1", ENTITY, ADMIN_STOP, T0)
    assert adm.stopped("t1", ENTITY, _at(30)) is True
    assert adm.stopped("t1", ENTITY, _at(901)) is False               # stale
    assert adm.observe("t1", ENTITY, ADMIN_START, _at(60))
    assert adm.stopped("t1", ENTITY, _at(90)) is False
    assert adm.observe("t1", ENTITY, ADMIN_STOP, _at(30)) is False    # older: ignored
    assert adm.status("t1", ENTITY)[0] == ADMIN_START
    for bad in (0, 3, 1.5, float("nan"), True, "1", None):
        assert adm.observe("t1", ENTITY, bad, _at(120)) is False
    assert adm.status("t1", ENTITY) is None, "an unreadable statement forgets the peer"
    assert adm.observe("t1", ENTITY, ADMIN_STOP, datetime(2026, 1, 1)) is False  # noqa: DTZ001
    assert adm.observe("t1", "", ADMIN_STOP, T0) is False
    assert adm.reads == {"stopped": 1, "started": 1, "unknown": 1, "stale": 1}
    assert adm.rejected == 9


def test_the_admin_memory_is_bounded():
    adm = BgpPeerAdmin(max_peers=3)
    for i in range(5):
        adm.observe("t1", f"edge-{i}:{PEER}", ADMIN_STOP, _at(i))
    assert len(adm) == 3 and adm.evicted == 2
    assert adm.status("t1", f"edge-0:{PEER}") is None
    assert adm.counts()["tracked"] == 3


def test_the_admin_memory_is_tenant_keyed():
    """§3a: tenant A's stop never silences tenant B's same-named peer."""
    adm = BgpPeerAdmin()
    adm.observe("tA", ENTITY, ADMIN_STOP, T0)
    assert adm.stopped("tA", ENTITY, T0) is True
    assert adm.stopped("tB", ENTITY, T0) is False
    assert adm.stopped("global", ENTITY, T0) is False


# ── 6. process level: handle_metric → admin memory → A4 → corr_signals → objects ─

def _state(ts: datetime, value: float, tenant: str, device: str = "edge-9",
           peer: str = PEER) -> dict:
    return {"observer_type": "device", "modality_class": "device_telemetry",
            "collection_path": "snmp_poll", "device": device, "signal_family": "bgp",
            "metric": METRIC, "peer": peer, "value": value, "unit": "state",
            "vendor": "cisco", "ts": ts.isoformat(), "tenant_id": tenant}


def _admin(ts: datetime, value: float, tenant: str, device: str = "edge-9") -> dict:
    return {**_state(ts, value, tenant, device), "metric": ADMIN}


async def _drive(base: datetime, streams: dict[str, dict[float, float]],
                 admin: dict[str, dict[float, float]] | None = None,
                 restarts: tuple[tuple[str, str, float], ...] = (),
                 cycle_every: float = 300.0) -> None:
    for tenant, host, t in restarts:
        main.buffer_signal(_restart_signal(tenant, host, base + timedelta(seconds=t)))
    times = sorted({t for s in streams.values() for t in s})
    for t in times:
        for tenant, values in streams.items():
            main.buffer_signal(_background(tenant, base + timedelta(seconds=t)))
            ts = base + timedelta(seconds=t)
            # The poll's walk order: admin status before the state (collectors/profiles.go).
            if admin and t in admin.get(tenant, {}):
                await main.handle_metric(_admin(ts, admin[tenant][t], tenant))
            if t in values:
                await main.handle_metric(_state(ts, values[t], tenant))
        if t > 0 and t % cycle_every == 0:
            await main.SIGNAL_BATCH.flush()
            await main.engine_cycle()
    await main.SIGNAL_BATCH.flush()
    await main.engine_cycle()


def _process(monkeypatch, base: datetime, streams, admin=None, restarts=(),
             resolvers=None):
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
        m.setattr(main, "BGP_PEER_ADMIN", BgpPeerAdmin())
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
        m.setattr(main, "CORR_QUIESCE_S", 0.0)
        _clear_window()
        try:
            asyncio.run(_drive(base, streams, admin, restarts))
        finally:
            _clear_window()
    return stub


def _a4_rows(stub, tenant: str | None = None) -> list[dict]:
    return [r for r in stub.rows() if r.get("collection_path") == "proactive_check"
            and (tenant is None or r["tenant_id"] == tenant)]


def _a4_objects(stub) -> list[dict]:
    return [o for o in stub.rows("netops.corr_objects")
            if '"storm_aggregate"' not in o["hypotheses"]]


def _attrs(r: dict) -> dict:
    return json.loads(r["attrs"])


@pytest.fixture
def base() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=1700)


def test_process_a_cycling_never_established_peer_is_one_case(monkeypatch, base):
    """Through handle_metric: one onset, standing repeats, ONE object that stays open
    and is never re-versioned; every open signal says never_established."""
    _live(monkeypatch, BGP)
    stub = _process(monkeypatch, base, {"t1": _idle_active(0, 1560)})
    rows = _a4_rows(stub)
    assert [_attrs(r)["phase"] for r in rows] == ["onset"] + ["standing"] * 4
    assert {r["kind"] for r in rows} == {KIND}
    assert all(_attrs(r)["never_established"] is True for r in rows)
    assert rows[0]["ts"] == _row_ts(base + timedelta(seconds=DWELL))
    objs = _a4_objects(stub)
    assert len({o["correlation_id"] for o in objs}) == 1, objs
    assert [(o["version"], o["state"]) for o in objs] == [(1, "open")]
    (obj,) = objs
    assert obj["significance_current"] == "problem"
    assert obj["problem_basis"] == "sustained_degradation"
    assert obj["top_hypothesis"] == "undetermined"


def test_process_admin_stopped_peer_gives_nothing(monkeypatch, base):
    """The admin sample precedes the state sample in each poll: a peer the device
    reports stopped never fires, and no A4 object exists."""
    _live(monkeypatch, BGP)
    stub = _process(monkeypatch, base, {"t1": _every(0, 1560, IDLE)},
                    admin={"t1": _every(0, 1560, ADMIN_STOP)})
    assert _a4_rows(stub) == [] and _a4_objects(stub) == []
    assert not [r for r in stub.rows() if r.get("metric_name") == ADMIN]


def test_process_without_admin_series_is_fail_open(monkeypatch, base):
    """An older collector (no admin series) or start(2): the check fires as before."""
    _live(monkeypatch, BGP)
    for admin in (None, {"t1": _every(0, 1560, ADMIN_START)}):
        stub = _process(monkeypatch, base, {"t1": _every(0, 1560, IDLE)}, admin=admin)
        assert [_attrs(r)["phase"] for r in _a4_rows(stub)][:1] == ["onset"]


def test_process_established_then_lost_is_not_never_established(monkeypatch, base):
    _live(monkeypatch, BGP)
    stub = _process(monkeypatch, base,
                    {"t1": {**_every(0, 540, ESTABLISHED), **_every(600, 1560, IDLE)}})
    rows = _a4_rows(stub)
    assert [_attrs(r)["phase"] for r in rows][:1] == ["onset"]
    assert rows[0]["ts"] == _row_ts(base + timedelta(seconds=900))
    assert all(_attrs(r)["never_established"] is False for r in rows)


def test_process_clear_carries_no_annotation(monkeypatch, base):
    _live(monkeypatch, BGP)
    stub = _process(monkeypatch, base,
                    {"t1": {**_every(0, 600, IDLE), **_every(660, 900, ESTABLISHED)}})
    rows = _a4_rows(stub)
    assert [_attrs(r)["phase"] for r in rows] == ["onset", "standing", "clear"]
    assert rows[-1]["kind"] == f"{KIND}_clear"
    assert "never_established" not in _attrs(rows[-1])


def test_never_established_is_not_a_clause_key():
    assert "never_established" not in CLAUSE_ATTR_KEYS


def test_process_grace_after_a_restart(monkeypatch, base):
    _live(monkeypatch, BGP)
    resolvers = {"t1": _Resolver({"edge-9.lab": "edge-9"})}
    stub = _process(monkeypatch, base, {"t1": _idle_active(0, 900)},
                    restarts=(("t1", "EDGE-9.lab", 0.0),), resolvers=resolvers)
    rows = _a4_rows(stub)
    assert rows and rows[0]["ts"] == _row_ts(base + timedelta(seconds=GRACE))


def test_process_flag_off_emits_nothing_whatever_the_allowlist(monkeypatch, base):
    _live(monkeypatch, BGP, significance_on=False)
    stub = _process(monkeypatch, base, {"t1": _idle_active(0, 1560)},
                    admin={"t1": _every(0, 1560, ADMIN_START)})
    assert _a4_rows(stub) == [] and _a4_objects(stub) == []


# ── 7. §3a ───────────────────────────────────────────────────────────────────

def test_process_admin_stop_for_tenant_a_never_silences_tenant_b(monkeypatch, base):
    """One peer name, two tenants. A's device reports the peer stopped; B's does not
    report admin status at all. A gets nothing; B gets its own case."""
    _live(monkeypatch, BGP)
    stub = _process(monkeypatch, base,
                    {"tA": _every(0, 1560, IDLE), "tB": _every(0, 1560, IDLE)},
                    admin={"tA": _every(0, 1560, ADMIN_STOP)})
    assert _a4_rows(stub, "tA") == []
    rb = _a4_rows(stub, "tB")
    assert [_attrs(r)["phase"] for r in rb] == ["onset"] + ["standing"] * 4
    assert {o["tenant_id"] for o in _a4_objects(stub)} == {"tB"}


def test_two_tenants_same_peer_get_independent_series(monkeypatch):
    _live(monkeypatch, BGP)
    mon = P.ProactiveMonitor()
    a = _run(mon, _every(0, 900, IDLE), tenant="tA")
    b = _run(mon, _every(0, 900, IDLE), tenant="tB", admin_stopped=True)
    assert _phases(a) == [("onset", 300.0), ("standing", 600.0), ("standing", 900.0)]
    assert b == []
    assert {e.tenant_id for e in a} == {"tA"}
