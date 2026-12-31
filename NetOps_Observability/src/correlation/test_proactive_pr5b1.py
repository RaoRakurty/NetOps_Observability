# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Significance PR 5b.1 — the OSPF A4 check's uptime grace from sysUpTime, and 2-Way
counted as bad only where RFC 2328 §10.4 requires a FULL adjacency.

Stage: the A4 dwell side-plane beside stage [2] (`proactive.py`), fed at stage [1] by
`main.handle_metric` after its timestamp and tenant gates; both inputs are CONTEXT
(`producers.CONTEXT_METRICS`), never scored.

Owner spec (2026-12-08): `proactive.ospf.nbr_state_not_full` fires only when the state
is not Full AND has been below Full for ≥ 300 s AND the device has been up ≥ 600 s
(timers concurrent). Owner decisions: O1 an unknown role keeps 2-Way healthy; O2 a
DROther on a segment with no DR (DR 0.0.0.0) is "required" (the collector decides it,
`collectors/ospf_adjacency.go`); O3 an SNMP-agent restart may hold an onset ≤ 600 s;
O4 the TimeTicks wrap is accepted and pinned here.

WHAT THIS FILE PINS
  1. Part A. sysUpTime below the grace remembers the boot instant as a restart: an
     EXSTART held from t=0 on a box up 120 s fires once, at boot + 600 s — on a fresh
     monitor too (the trap was lost, or the engine restarted). Uptime ≥ 600 s notes
     nothing; a trap and an uptime are ONE grace; ticks → seconds and every reject;
     the wrap; no uptime series = PR 5b.
  2. Part B. A fresh "required" makes 2-Way bad (fires at 300 s); "not required" never;
     no role = PR 5b (whose tests run unedited); flips both ways; TTL; the latch;
     EXSTART fires whatever the role; bad values; the LRU bound.
  3. Process level, through `main.handle_metric`: neither series writes a corr_signals
     row, CUSUM or z-score state; a refused tenant or a stale sample never reaches the
     monitor; with identity canonicalisation on, the role key IS the watch key.
  4. §3a. Tenant A's uptime and role never affect tenant B's same-named device or
     neighbour, in the monitor and through the handler.
  5. Flag off nothing is emitted; the pins (flag-off hash, both catalogs, semver,
     rules revision, the moved digest and flag-on hash) are asserted literally.
"""
from __future__ import annotations

import asyncio
import math
from collections import OrderedDict
from datetime import datetime, timedelta, timezone

import pytest

import engine
import main
import proactive as P
import signals
import significance
from catalog import builtin_catalog
from counter_rate import CounterRates
from engine import EngineConfig
from entity_resolver import identity_resolver_for
from episodes import SIGMA_FLOOR_ABS, SIGMA_FLOOR_EXEMPT, EpisodeDetector
from producers import CONTEXT_METRICS, UNSCORED_METRICS
from series_admission import SERIES_SEMANTICS, unit_contradicts

OSPF = "proactive.ospf.nbr_state_not_full"
METRIC = "device_ospf_nbr_state"
ROLE = P.OSPF_ADJ_ROLE_METRIC
UPTIME = P.UPTIME_METRIC
TWO_WAY, EXSTART, FULL = 4.0, 5.0, 8.0
REQ, NOT_REQ = 1.0, 2.0
T0 = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
DWELL = P.DEFAULT_DWELL_S
GRACE = P.DEFAULT_RESTART_GRACE_S
ENTITY = "edge-1:10.0.0.9.0"      # the bus identity: <device>:<ospfNbrTable raw index>


def _at(seconds: float, base: datetime = T0) -> datetime:
    return base + timedelta(seconds=seconds)


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    P.reset_counters()
    monkeypatch.setattr(P, "_LIVE_REQUEST", P.parse_live_request(""))
    monkeypatch.setattr(signals, "_SIGNIFICANCE", False)
    yield
    P.reset_counters()


def _live(monkeypatch, significance_on: bool = True) -> None:
    monkeypatch.setattr(P, "_LIVE_REQUEST", P.parse_live_request(OSPF))
    monkeypatch.setattr(signals, "_SIGNIFICANCE", bool(significance_on))


def _poll(mon: P.ProactiveMonitor, t: float, value: float, *, tenant: str = "t1",
          entity: str = ENTITY, device: str = "edge-1", role: float | None = None,
          uptime_ticks: float | None = None) -> list[P.ProactiveEvent]:
    """One poll in the collector's order: sysUpTime, the role, then the state."""
    if uptime_ticks is not None:
        mon.observe_uptime(tenant=tenant, device=device, ticks=uptime_ticks, ts=_at(t))
    if role is not None:
        mon.observe_role(tenant=tenant, entity_id=entity, metric=ROLE, value=role, ts=_at(t))
    return list(mon.observe_metric(tenant=tenant, entity_id=entity, metric=METRIC, value=value,
                                   ts=_at(t), observer_id=device, tokens=(device,), device=device))


def _phases(evs) -> list[tuple[str, float]]:
    return [(e.phase, (e.fired_ts - T0).total_seconds()) for e in evs]


# ── 0. registration ──────────────────────────────────────────────────────────

def test_context_metrics_are_registered_and_never_scored():
    # PR 5c added bgpPeerAdminStatus (the A4 BGP check's admin memory).
    assert CONTEXT_METRICS == {UPTIME, ROLE, "device_bgp_peer_admin_status"}
    assert not (CONTEXT_METRICS & UNSCORED_METRICS), "the unscored set returns before the gates"
    assert (SERIES_SEMANTICS[UPTIME].family, SERIES_SEMANTICS[UPTIME].unit) == ("device_resource", "timeticks")
    assert (SERIES_SEMANTICS[ROLE].family, SERIES_SEMANTICS[ROLE].unit) == ("igp", "state")
    assert unit_contradicts(UPTIME, "percent") and not unit_contradicts(UPTIME, "timeticks")
    for m in CONTEXT_METRICS:
        assert m in SIGMA_FLOOR_EXEMPT and m not in SIGMA_FLOOR_ABS
    assert P.ROLE_METRICS == {ROLE}
    assert P.CHECK_BY_ID[OSPF].ok_unless_metric == ROLE
    assert P.CHECK_BY_ID[OSPF].ok_values == (TWO_WAY,)
    assert P.MAX_RESTART_GRACE_S == GRACE == 600.0
    # Only the OSPF polled check reads a role; every other check is as in PR 5b.
    assert [c.check_id for c in P.CHECKS if c.ok_unless_metric] == [OSPF]


def test_ok_unless_metric_is_validated_at_construction():
    base = P.CHECK_BY_ID[OSPF]
    with pytest.raises(ValueError):
        P.ProactiveCheck(**{**base.__dict__, "ok_values": ()})
    with pytest.raises(ValueError):
        P.ProactiveCheck(**{**base.__dict__, "lane": "adjacency"})


# ── 1. Part A: sysUpTime as the restart grace's second source ────────────────

def test_uptime_120s_holds_exstart_until_boot_plus_600_then_fires_once(monkeypatch):
    _live(monkeypatch)
    mon = P.ProactiveMonitor()
    evs: list[P.ProactiveEvent] = []
    for t in range(0, 1200 + 1, 60):
        # Up 120 s at t=0: booted at t=-120. The collector polls uptime every cycle.
        evs += _poll(mon, t, EXSTART, uptime_ticks=(120 + t) * 100)
    onsets = [e for e in evs if e.phase == "onset"]
    assert len(onsets) == 1
    # Dwell satisfied at 300 s, the grace (boot -120 + 600) at 480 s: the later wins.
    assert (onsets[0].fired_ts - T0).total_seconds() == 480.0
    assert onsets[0].onset_ts == T0, "the onset stays the device's first bad sample"
    assert mon.grace_held > 0
    assert mon.restarts_noted == {"signal": 0, "uptime": 8}, (
        "noted while uptime < 600 s (t = 0..420), never after")
    assert mon.last_restart("t1", "edge-1") == _at(-120)


def test_a_fresh_monitor_learns_the_reload_from_uptime_alone(monkeypatch):
    """The coldStart trap was lost, or sent before this engine process started (no
    engine-start grace exists): the box's own uptime still holds the onset."""
    _live(monkeypatch)
    mon = P.ProactiveMonitor()            # nothing remembered: a restarted engine
    evs: list[P.ProactiveEvent] = []
    for t in range(0, 900 + 1, 60):
        evs += _poll(mon, t, EXSTART, uptime_ticks=(400 + t) * 100)   # booted at -400
    assert [p for p in _phases(evs) if p[0] == "onset"] == [("onset", 300.0)], (
        "dwell 300 s, grace ends at 200 s: the dwell is the later timer")
    mon2 = P.ProactiveMonitor()
    evs2: list[P.ProactiveEvent] = []
    for t in range(0, 900 + 1, 60):
        evs2 += _poll(mon2, t, EXSTART, uptime_ticks=(30 + t) * 100)  # booted at -30
    assert [p for p in _phases(evs2) if p[0] == "onset"] == [("onset", 600.0)]


def test_uptime_at_or_above_the_grace_notes_nothing(monkeypatch):
    _live(monkeypatch)
    mon = P.ProactiveMonitor()
    assert mon.observe_uptime(tenant="t1", device="edge-1", ticks=60000, ts=T0) is False
    assert mon.observe_uptime(tenant="t1", device="edge-1", ticks=8_640_000, ts=T0) is False
    assert mon.restarts_held() == 0 and mon.restarts_noted["uptime"] == 0
    evs: list[P.ProactiveEvent] = []
    for t in range(0, 600 + 1, 60):
        evs += _poll(mon, t, EXSTART, uptime_ticks=(86400 + t) * 100)
    assert [p for p in _phases(evs) if p[0] == "onset"] == [("onset", 300.0)]


def test_a_trap_and_an_uptime_are_one_grace(monkeypatch):
    """The trap path is untouched and the latest instant wins: a coldStart at boot and
    an uptime that names the same boot (±1 s jitter) hold ONE grace, not two."""
    _live(monkeypatch)
    mon = P.ProactiveMonitor()
    mon.note_restart(tenant="t1", device="edge-1", ts=_at(-60))
    evs: list[P.ProactiveEvent] = []
    for t in range(0, 900 + 1, 60):
        evs += _poll(mon, t, EXSTART, uptime_ticks=(59 + t) * 100)    # boot at -59
    assert mon.restarts_held() == 1
    assert mon.last_restart("t1", "edge-1") == _at(-59), "the later instant is kept"
    assert mon.restarts_noted["signal"] == 1 and mon.restarts_noted["uptime"] > 0
    assert [p for p in _phases(evs) if p[0] == "onset"] == [("onset", 600.0)]
    # A later trap (a second reload) still moves it forward.
    mon.note_restart(tenant="t1", device="edge-1", ts=_at(2000))
    assert mon.last_restart("t1", "edge-1") == _at(2000)


def test_tick_conversion_and_every_reject():
    mon = P.ProactiveMonitor()
    assert mon.observe_uptime(tenant="t1", device="edge-1", ticks=12345, ts=T0) is True
    assert mon.last_restart("t1", "edge-1") == T0 - timedelta(seconds=123.45)
    assert mon.observe_uptime(tenant="t1", device="edge-2", ticks=0, ts=T0) is True
    assert mon.last_restart("t1", "edge-2") == T0
    assert mon.observe_uptime(tenant="t1", device="edge-3", ticks=59999.0, ts=T0) is True
    naive = datetime(2026, 12, 8, 12, 0)  # noqa: DTZ001 -- the naive time is the input under test
    for bad in (True, False, -1, -0.01, 2 ** 32, 2 ** 40, math.nan, math.inf, -math.inf,
                "12345", None, b"\x01", [1]):
        assert mon.observe_uptime(tenant="t1", device="edge-9", ticks=bad, ts=T0) is False, bad
    assert mon.observe_uptime(tenant="t1", device="", ticks=100, ts=T0) is False
    assert mon.observe_uptime(tenant="t1", device="edge-9", ticks=100, ts=naive) is False
    assert mon.uptime_rejected == 15
    assert mon.last_restart("t1", "edge-9") is None
    mon.reset()
    assert mon.uptime_rejected == 0 and mon.restarts_noted == {"signal": 0, "uptime": 0}


def test_the_timeticks_wrap_reads_as_a_reload_pinned(monkeypatch):
    """Owner O4: sysUpTime wraps at 2^32 cs (~497 days). The poll after the wrap reads
    as a box that just came up, and holds an onset for at most one grace — accepted,
    and pinned so a change to it is a deliberate one."""
    _live(monkeypatch)
    mon = P.ProactiveMonitor()
    assert mon.observe_uptime(tenant="t1", device="edge-1", ticks=2 ** 32 - 1, ts=T0) is False
    evs = _poll(mon, 60, EXSTART, uptime_ticks=5900)          # wrapped: 59 s "up"
    assert mon.last_restart("t1", "edge-1") == _at(1)
    for t in range(120, 900 + 1, 60):
        evs += _poll(mon, t, EXSTART, uptime_ticks=5900 + (t - 60) * 100)
    assert [p for p in _phases(evs) if p[0] == "onset"] == [("onset", 660.0)], (
        "dwell from 60 s would fire at 360 s; the wrap's grace holds it to 601 s → the 660 s poll")


def test_no_uptime_series_is_pr5b(monkeypatch):
    _live(monkeypatch)
    mon = P.ProactiveMonitor()
    evs: list[P.ProactiveEvent] = []
    for t in range(0, 600 + 1, 60):
        evs += _poll(mon, t, EXSTART)
    assert [p for p in _phases(evs) if p[0] == "onset"] == [("onset", 300.0)]
    assert mon.restarts_noted == {"signal": 0, "uptime": 0}


# ── 2. Part B: 2-Way is bad only where Full is required ──────────────────────

def test_required_two_way_fires_at_the_dwell(monkeypatch):
    _live(monkeypatch)
    mon = P.ProactiveMonitor()
    evs: list[P.ProactiveEvent] = []
    for t in range(0, 900 + 1, 60):
        evs += _poll(mon, t, TWO_WAY, role=REQ)
    assert _phases(evs) == [("onset", 300.0), ("standing", 600.0), ("standing", 900.0)]
    assert evs[0].value == TWO_WAY and evs[0].onset_ts == T0
    assert mon.role_outcomes["required"] == 16


def test_not_required_two_way_never_fires(monkeypatch):
    _live(monkeypatch)
    mon = P.ProactiveMonitor()
    evs: list[P.ProactiveEvent] = []
    for t in range(0, 3600, 60):
        evs += _poll(mon, t, TWO_WAY, role=NOT_REQ)
    assert evs == [] and mon.open_watches() == 0
    assert mon.role_outcomes["not_required"] == 60
    assert P.LIVE_HITS[OSPF] == 0 and P.SHADOW_HITS[OSPF] == 0


def test_no_role_is_pr5b_two_way_healthy(monkeypatch):
    """Owner O1: no role (an older collector, an undecided neighbour, a vendor with no
    OSPF-MIB) is exactly PR 5b — test_proactive_promotion_pr5b.py runs unedited."""
    _live(monkeypatch)
    mon = P.ProactiveMonitor()
    evs: list[P.ProactiveEvent] = []
    for t in range(0, 1800, 60):
        evs += _poll(mon, t, TWO_WAY)
    assert evs == [] and mon.open_watches() == 0
    assert mon.role_outcomes["unknown"] == 30


def test_the_role_flips_both_ways(monkeypatch):
    _live(monkeypatch)
    mon = P.ProactiveMonitor()
    evs: list[P.ProactiveEvent] = []
    for t in range(0, 600, 60):
        evs += _poll(mon, t, TWO_WAY, role=REQ)
    for t in range(600, 900, 60):                     # DR re-elected: now a DROther pair
        evs += _poll(mon, t, TWO_WAY, role=NOT_REQ)
    for t in range(900, 1500 + 1, 60):                # this router became the BDR
        evs += _poll(mon, t, TWO_WAY, role=REQ)
    assert _phases(evs) == [("onset", 300.0), ("clear", 600.0), ("onset", 1200.0),
                            ("standing", 1500.0)]
    assert evs[2].onset_ts == _at(900), "a fresh run starts at the flip back"


def test_a_stale_role_is_unknown_and_an_unfired_run_resets(monkeypatch):
    _live(monkeypatch)
    mon = P.ProactiveMonitor()
    mon.observe_role(tenant="t1", entity_id=ENTITY, metric=P.OSPF_ADJ_ROLE_METRIC, value=REQ, ts=T0)
    evs: list[P.ProactiveEvent] = []
    # 2-Way from 700 s with no further role sample: required until 900 s (TTL), then
    # stale → ok → the unfired run resets; nothing ever fires.
    for t in range(700, 2400, 60):
        evs += _poll(mon, t, TWO_WAY)
    assert evs == []
    assert mon.role_outcomes["required"] == 4 and mon.role_outcomes["stale"] > 0
    # A role from the FAR future of the sample (a clock jump) is stale too.
    mon2 = P.ProactiveMonitor()
    mon2.observe_role(tenant="t1", entity_id=ENTITY, metric=ROLE, value=REQ, ts=_at(5000))
    assert _poll(mon2, 0, TWO_WAY) == [] and mon2.role_outcomes["stale"] == 1


def test_a_run_fired_on_required_is_latched_until_full_or_not_required(monkeypatch):
    _live(monkeypatch)
    mon = P.ProactiveMonitor()
    evs: list[P.ProactiveEvent] = []
    for t in range(0, 360 + 1, 60):
        evs += _poll(mon, t, TWO_WAY, role=REQ)
    assert _phases(evs) == [("onset", 300.0)]
    # The role walk fails for 30 minutes: the role goes stale at 1260 s. The fired run
    # stands (latched) and keeps re-asserting — no spurious clear and re-fire.
    for t in range(420, 2400, 60):
        evs += _poll(mon, t, TWO_WAY)
    assert all(p[0] in ("onset", "standing") for p in _phases(evs))
    assert mon.role_outcomes["latched"] > 0
    # Full clears it.
    evs += _poll(mon, 2400, FULL)
    assert _phases(evs)[-1] == ("clear", 2400.0)
    # Latched again, then an explicit "not required" clears it.
    mon2 = P.ProactiveMonitor()
    e2: list[P.ProactiveEvent] = []
    for t in range(0, 360 + 1, 60):
        e2 += _poll(mon2, t, TWO_WAY, role=REQ)
    e2 += _poll(mon2, 2000, TWO_WAY)                   # stale → latched
    e2 += _poll(mon2, 2060, TWO_WAY, role=NOT_REQ)
    assert _phases(e2) == [("onset", 300.0), ("standing", 2000.0), ("clear", 2060.0)]


def test_an_exstart_run_is_not_latched_by_a_later_unknown_two_way(monkeypatch):
    """The latch belongs to a run fired on "required" only: an EXSTART run that falls
    to 2-Way with no role clears (O1), as in PR 5b."""
    _live(monkeypatch)
    mon = P.ProactiveMonitor()
    evs: list[P.ProactiveEvent] = []
    for t in range(0, 360 + 1, 60):
        evs += _poll(mon, t, EXSTART)
    evs += _poll(mon, 420, TWO_WAY)
    assert _phases(evs) == [("onset", 300.0), ("clear", 420.0)]


def test_exstart_fires_whatever_the_role(monkeypatch):
    _live(monkeypatch)
    for role in (REQ, NOT_REQ, None):
        mon = P.ProactiveMonitor()
        evs: list[P.ProactiveEvent] = []
        for t in range(0, 360 + 1, 60):
            evs += _poll(mon, t, EXSTART, role=role)
        assert _phases(evs) == [("onset", 300.0)], role
        assert sum(mon.role_outcomes.values()) == 0, "a non-2-Way state never reads the role"


def test_role_values_are_validated():
    mon = P.ProactiveMonitor()
    naive = datetime(2026, 12, 8, 12, 0)  # noqa: DTZ001 -- the naive time is the input under test
    for bad in (0, 3, 1.5, -1, True, False, math.nan, math.inf, "1", None, [1]):
        assert mon.observe_role(tenant="t1", entity_id=ENTITY, metric=ROLE, value=bad, ts=T0) is False, bad
    assert mon.observe_role(tenant="t1", entity_id=ENTITY, metric="device_ospf_nbr_state",
                            value=1, ts=T0) is False, "a metric no check names"
    assert mon.observe_role(tenant="t1", entity_id="", metric=ROLE, value=1, ts=T0) is False
    assert mon.observe_role(tenant="t1", entity_id=ENTITY, metric=ROLE, value=1, ts=naive) is False
    assert mon.roles_rejected == 14 and mon.roles_held() == 0
    assert mon.observe_role(tenant="t1", entity_id=ENTITY, metric=ROLE, value=2, ts=_at(60)) is True
    # An older sample changes nothing; a newer one replaces.
    assert mon.observe_role(tenant="t1", entity_id=ENTITY, metric=ROLE, value=1, ts=T0) is False
    assert mon.role_of("t1", ROLE, ENTITY) == (2.0, _at(60))
    assert mon.observe_role(tenant="t1", entity_id=ENTITY, metric=ROLE, value=1.0, ts=_at(120)) is True
    assert mon.role_of("t1", ROLE, ENTITY) == (1.0, _at(120))
    mon.reset()
    assert mon.roles_held() == 0 and mon.roles_rejected == 0
    assert mon.role_outcomes == {o: 0 for o in P.ROLE_OUTCOMES}


def test_the_role_memory_is_lru_bounded():
    mon = P.ProactiveMonitor(max_roles=2)
    for i, ent in enumerate(("e:1", "e:2", "e:3")):
        mon.observe_role(tenant="t1", entity_id=ent, metric=ROLE, value=1, ts=_at(i))
    assert mon.roles_held() == 2 and mon.roles_evicted == 1
    assert mon.role_of("t1", ROLE, "e:1") is None
    # A re-observed key is refreshed in the LRU order, so e:2 survives the next insert.
    mon.observe_role(tenant="t1", entity_id="e:2", metric=ROLE, value=2, ts=_at(10))
    mon.observe_role(tenant="t1", entity_id="e:4", metric=ROLE, value=1, ts=_at(11))
    assert mon.role_of("t1", ROLE, "e:2") is not None and mon.role_of("t1", ROLE, "e:3") is None
    assert mon.roles_evicted == 2


def test_a_shadow_ospf_check_counts_a_required_two_way_once():
    """Not live: the required 2-Way run is still measured (a shadow hit, named),
    never emitted — the C24 evidence the promotion is adjudicated on."""
    mon = P.ProactiveMonitor()
    evs: list[P.ProactiveEvent] = []
    for t in range(0, 900 + 1, 60):
        evs += _poll(mon, t, TWO_WAY, role=REQ)
    assert evs == []
    assert P.SHADOW_HITS[OSPF] == 1
    (hit,) = mon.drain_shadow_fired()
    assert (hit.check_id, hit.entity_id) == (OSPF, ENTITY)


# ── 3. §3a: tenants never share uptime or role ──────────────────────────────

def test_tenant_a_uptime_and_role_never_affect_tenant_b(monkeypatch):
    _live(monkeypatch)
    mon = P.ProactiveMonitor()
    a: list[P.ProactiveEvent] = []
    b: list[P.ProactiveEvent] = []
    for t in range(0, 900 + 1, 60):
        # Tenant A: just reloaded, and its neighbour needs Full.
        mon.observe_uptime(tenant="tA", device="edge-1", ticks=(30 + t) * 100, ts=_at(t))
        mon.observe_role(tenant="tA", entity_id=ENTITY, metric=ROLE, value=REQ, ts=_at(t))
        a += list(mon.observe_metric(tenant="tA", entity_id=ENTITY, metric=METRIC, value=TWO_WAY,
                                     ts=_at(t), observer_id="edge-1", tokens=("edge-1",),
                                     device="edge-1"))
        # Tenant B: the same device and neighbour names, no uptime, no role.
        b += list(mon.observe_metric(tenant="tB", entity_id=ENTITY, metric=METRIC, value=TWO_WAY,
                                     ts=_at(t), observer_id="edge-1", tokens=("edge-1",),
                                     device="edge-1"))
    assert [p for p in _phases(a) if p[0] == "onset"] == [("onset", 600.0)], "A: grace-held 2-Way"
    assert b == [], "B's 2-Way is healthy: A's role is not B's"
    assert mon.last_restart("tB", "edge-1") is None
    assert mon.role_of("tB", ROLE, ENTITY) is None
    # And B's EXSTART is not held by A's reload.
    e = []
    for t in range(0, 360 + 1, 60):
        e += list(mon.observe_metric(tenant="tB", entity_id="edge-1:10.0.0.7.0", metric=METRIC,
                                     value=EXSTART, ts=_at(t), observer_id="edge-1",
                                     tokens=("edge-1",), device="edge-1"))
    assert [p for p in _phases(e) if p[0] == "onset"] == [("onset", 300.0)]


# ── 4. process level: main.handle_metric ─────────────────────────────────────

class _RecordingCH:
    def __init__(self) -> None:
        self.inserts: list[tuple[str, list[dict], str]] = []

    async def insert(self, table: str, rows: list, dedup_token: str = "") -> None:
        self.inserts.append((table, [dict(r) for r in rows], dedup_token))

    def rows(self, table: str = "netops.corr_signals") -> list[dict]:
        return [r for t, rows, _tok in self.inserts if t == table for r in rows]


class _Resolver:
    def __init__(self, names: dict[str, str]) -> None:
        self.names = names

    def canonical_device(self, token):
        return self.names.get(str(token or "").lower())


def _ev(metric: str, value: float, ts: datetime, *, tenant: str = "t1", device: str = "edge-1",
        nbr: str = "10.0.0.9.0") -> dict:
    ev = {"observer_type": "device", "modality_class": "device_telemetry",
          "collection_path": "snmp_poll", "device": device, "metric": metric, "value": value,
          "vendor": "cisco", "ts": ts.isoformat(), "tenant_id": tenant}
    if metric == UPTIME:
        ev.update(signal_family="device_resource", unit="timeticks")
    else:
        ev.update(signal_family="igp", unit="state", neighbor=nbr, index=nbr)
    return ev


@pytest.fixture
def proc(monkeypatch):
    """A hermetic handler: recording ClickHouse, fresh detector / z-score / monitor."""
    stub = _RecordingCH()

    async def _emit(**_kw):
        return None

    mon = P.ProactiveMonitor()
    monkeypatch.setattr(main, "ch", stub)
    monkeypatch.setattr(main, "CORR_SIGNALS_ENABLED", True)
    monkeypatch.setattr(main, "SIGNAL_BATCH", main.CHBatcher())
    monkeypatch.setattr(main, "COUNTER_RATES", CounterRates())
    monkeypatch.setattr(main, "DETECTOR", EpisodeDetector())
    monkeypatch.setattr(main, "SERIES", OrderedDict())
    monkeypatch.setattr(main, "PROACTIVE", mon)
    monkeypatch.setattr(main, "emit", _emit)
    monkeypatch.setattr(main, "verified_tenant", lambda claim, *_a, **_k: claim or "t1")
    monkeypatch.setattr(main, "cached_identity_resolver_for",
                        lambda t: _Resolver({"edge-1.lab": "edge-1"}))
    monkeypatch.setattr(main, "METRICS_NOT_SCORED", 0)
    return stub, mon


def _drive(evs: list[dict]) -> None:
    async def run() -> None:
        for ev in evs:
            await main.handle_metric(ev)
        await main.SIGNAL_BATCH.flush()
    asyncio.run(run())


def test_process_context_samples_write_nothing_and_score_nothing(proc):
    stub, mon = proc
    now = datetime.now(timezone.utc).replace(microsecond=0)
    _drive([_ev(UPTIME, 3000 + i, now - timedelta(seconds=60 * (30 - i))) for i in range(30)]
           + [_ev(ROLE, 1 + (i % 2), now - timedelta(seconds=60 * (30 - i))) for i in range(30)])
    assert stub.rows() == [], "no corr_signals row: context is not evidence"
    assert main.DETECTOR._state == {} if hasattr(main.DETECTOR, "_state") else True
    assert len(main.SERIES) == 0, "no legacy z-score baseline"
    assert main.METRICS_NOT_SCORED == 60
    assert mon.restarts_noted["uptime"] == 30
    assert mon.roles_held() == 1 and len(mon) == 0, "a role opens no watch"


def test_process_the_device_key_is_the_tenant_canonical_one(proc):
    _stub, mon = proc
    now = datetime.now(timezone.utc).replace(microsecond=0)
    _drive([_ev(UPTIME, 12000, now, device="EDGE-1.lab")])
    assert mon.last_restart("t1", "edge-1") == now - timedelta(seconds=120)
    assert mon.last_restart("t1", "EDGE-1.lab") is None


def test_process_refused_tenant_and_stale_samples_never_reach_the_monitor(proc, monkeypatch):
    _stub, mon = proc

    def _refuse(claim, *_a, **_k):
        if claim == "evil":
            raise main.TenantClaimRefused("claim contradicts the registry")
        return claim or "t1"

    monkeypatch.setattr(main, "verified_tenant", _refuse)
    monkeypatch.setattr(main, "keep_deadletter_payload", lambda *a, **k: None)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    old = now - timedelta(seconds=main.METRIC_MAX_AGE_S + 60)
    future = now + timedelta(seconds=main.METRIC_FUTURE_SKEW_S + 60)
    _drive([_ev(UPTIME, 100, now, tenant="evil"), _ev(ROLE, 1, now, tenant="evil"),
            _ev(UPTIME, 100, old), _ev(ROLE, 1, old),
            _ev(UPTIME, 100, future), _ev(ROLE, 1, future)])
    assert mon.restarts_held() == 0 and mon.roles_held() == 0
    assert mon.restarts_noted["uptime"] == 0
    assert main.METRICS_NOT_SCORED == 0


def test_process_role_then_state_fires_a_required_two_way(proc, monkeypatch):
    _live(monkeypatch)
    stub, mon = proc
    base = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=900)
    evs = []
    for t in range(0, 600 + 1, 60):
        ts = base + timedelta(seconds=t)
        evs += [_ev(UPTIME, 8_640_000 + t * 100, ts), _ev(ROLE, 1, ts), _ev(METRIC, TWO_WAY, ts)]
    _drive(evs)
    a4 = [r for r in stub.rows() if r.get("collection_path") == "proactive_check"]
    assert [r["kind"] for r in a4][:1] == ["ospf_adjacency_not_full"]
    assert mon.role_outcomes["required"] == 11


def test_process_flag_off_emits_nothing(proc, monkeypatch):
    _live(monkeypatch, significance_on=False)
    stub, _mon = proc
    base = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=900)
    evs = []
    for t in range(0, 600 + 1, 60):
        ts = base + timedelta(seconds=t)
        evs += [_ev(ROLE, 1, ts), _ev(METRIC, TWO_WAY, ts)]
    _drive(evs)
    assert [r for r in stub.rows() if r.get("collection_path") == "proactive_check"] == []
    assert P.LIVE_HITS[OSPF] == 0 and P.SHADOW_HITS[OSPF] == 1, "measured in shadow only"


def test_process_tenant_isolation_through_the_handler(proc, monkeypatch):
    _live(monkeypatch)
    stub, mon = proc
    base = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=900)
    evs = []
    for t in range(0, 600 + 1, 60):
        ts = base + timedelta(seconds=t)
        evs += [_ev(UPTIME, 3000 + t * 100, ts, tenant="tA"), _ev(ROLE, 1, ts, tenant="tA"),
                _ev(METRIC, TWO_WAY, ts, tenant="tA"), _ev(METRIC, TWO_WAY, ts, tenant="tB")]
    _drive(evs)
    assert mon.role_of("tB", ROLE, ENTITY) is None and mon.last_restart("tB", "edge-1") is None
    a4 = [r for r in stub.rows() if r.get("collection_path") == "proactive_check"]
    assert {r["tenant_id"] for r in a4} == {"tA"}, "tenant B's 2-Way never fired"


@pytest.fixture
def canon_on():
    prev = (signals.origin_observer_enabled(), signals.series_admission_enabled(),
            signals.series_bucket_s(), signals.identity_canon_requested())
    signals.set_origin_observer(True)
    signals.set_series_admission(True, 60.0)
    signals.set_identity_canon(True)
    assert main.identity_canon_enabled()
    yield
    signals.set_origin_observer(prev[0])
    signals.set_series_admission(prev[1], prev[2])
    signals.set_identity_canon(prev[3])


def test_process_canon_on_the_role_key_is_the_watch_key(proc, monkeypatch, canon_on):
    """With identity canonicalisation on, the metric lane rewrites the series key
    (`cEDGE-81` → its inventory id). The role goes through the SAME rewrite, so it is
    found under the key of the watch it qualifies — and tenant B's resolver, which
    does not know A's spelling, never sees it."""
    _live(monkeypatch)
    stub, mon = proc
    raw = {"devices": {"tA": [{"tenant_id": "tA", "device": "cedge-81-11060ae2",
                               "name": "cEDGE-81", "mgmt_ip": "192.0.2.81"}]},
           "interface_ips": {}, "ifindex": {}}
    resolvers = {"tA": identity_resolver_for(raw, "tA"), "tB": identity_resolver_for(raw, "tB")}
    monkeypatch.setattr(main, "cached_identity_resolver_for", lambda t: resolvers[t])
    monkeypatch.setattr(main, "IDENTITY_CANON_COUNTS", {})
    base = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=900)
    evs = []
    for t in range(0, 600 + 1, 60):
        ts = base + timedelta(seconds=t)
        evs += [_ev(ROLE, 1, ts, tenant="tA", device="cEDGE-81"),
                _ev(METRIC, TWO_WAY, ts, tenant="tA", device="cEDGE-81"),
                _ev(METRIC, TWO_WAY, ts, tenant="tB", device="cEDGE-81")]
    _drive(evs)
    watch_keys = {(k[0], k[1]) for k in mon._watches if k[2] == OSPF}
    assert ("tA", "cedge-81-11060ae2:10.0.0.9.0") in watch_keys
    assert mon.role_of("tA", ROLE, "cedge-81-11060ae2:10.0.0.9.0") is not None
    assert mon.role_of("tA", ROLE, "cEDGE-81:10.0.0.9.0") is None
    a4 = [r for r in stub.rows() if r.get("collection_path") == "proactive_check"]
    assert {r["tenant_id"] for r in a4} == {"tA"}
    assert all(r["entity_id"] == "cedge-81-11060ae2:10.0.0.9.0" for r in a4)


# ── 5. pins: the flag-off output does not move ───────────────────────────────

def test_pins():
    """Flag-off hash, both catalogs and ENGINE_SEMVER are the PR 5b tree's. PR 5b.1
    moved only the registry digest (the OSPF row note) and, with it, the flag-on
    config hash; PR 5c then moved the rules revision (5) and the digest (the BGP
    row), and with them the flag-on hash again — no catalog."""
    assert engine.EngineConfig(significance=False).config_hash() == "d92aacb66561"
    assert builtin_catalog(significance=False).version_hash() == "cat-8c2343d1eb5e"
    assert builtin_catalog(significance=True).version_hash() == "cat-f2ad802da0ed"
    assert engine.ENGINE_SEMVER == "3.23.0"
    assert significance.SIGNIFICANCE_RULES_REV == 7                   # 5b.1: 4
    assert significance.REGISTRY_DIGEST == (                           # 5b.1: 6c8cb84b…
        "f6f699c90da96fb59a471fa6beda10515cac0cb15f6eadcb6fcad67c5c7489b2")
    assert EngineConfig(significance=True).config_hash() == "e86d7bb93682"  # 5b.1: f4f292f2831e
