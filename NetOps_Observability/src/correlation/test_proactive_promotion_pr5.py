# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Significance PR 5a — the A4 promotion MECHANISM, with nothing promoted.

Stage: the A4 dwell side-plane beside stage [2] (`proactive.py`), whose output is
a stage [1] signal, plus one stage [1] ordering change in `main.handle_metric`.

WHAT THIS FILE PINS (plan /var/tmp/correlix-sig-pr5-plan.md §3, §5 "5a"):

  1. THE SWITCH (D1). A check is live only when its id is in `PROMOTABLE` (code,
     empty in 5a), in `CORR_PROACTIVE_LIVE` (env, closed vocabulary) AND
     `CORR_SIGNIFICANCE` is on. Unknown and not-promotable ids are refused,
     logged at start-up and counted on a gauge. The live set is NOT in the
     engine config hash and moves no version.
  2. FLAG-OFF PROOF (plan §3 items 2-4). Monitor level: flag off with every id
     requested and every id promotable, a scripted sequence over all eight
     checks returns nothing and counts exactly what the pre-change tree counted.
     Process level: through the real handlers and a stub ClickHouse, flag off
     writes zero `collection_path="proactive_check"` rows and the same rows and
     dedup tokens as a null monitor. Flag on with an empty allowlist is the same.
  3. FIRE-TIME STAMP (D3). `ts` is when the dwell was satisfied; the onset is in
     `attrs.dwell_onset`; `native_id` is unchanged.
  4. C14. A never-established BGP peer reaches A4 while the episode detector
     still does not score it.
  5. C24. Shadow hits are NAMED in a bounded log main drains after the sweep.
  6. §3a. Two tenants with the same entity never share a dwell timer (also
     `test_proactive_checks_a4.py`), and their shadow-hit records stay
     tenant-attributed.
"""
from __future__ import annotations

import asyncio
import logging
from collections import OrderedDict
from datetime import datetime, timedelta, timezone

import pytest

import engine
import main
import proactive as P
import signals
import significance
from bgp_session_admission import BgpSessionAdmission
from catalog import builtin_catalog
from counter_rate import CounterRates
from episodes import EpisodeDetector, EpisodeEvent
from resource_dwell import ResourceDwell
from trap_collapse import TransitionCollapser

T0 = datetime(2026, 9, 2, 12, 0, 0, tzinfo=timezone.utc)
DWELL = P.DEFAULT_DWELL_S
ALL_IDS = tuple(c.check_id for c in P.CHECKS)


def _at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    """Counters are module-level by design; the switch is module state read from
    the env at import. Every test starts from the shipped state and is restored."""
    P.reset_counters()
    monkeypatch.setattr(P, "_LIVE_REQUEST", P.parse_live_request(""))
    monkeypatch.setattr(signals, "_SIGNIFICANCE", False)
    yield
    P.reset_counters()


def _switch(monkeypatch, *, promotable=(), requested=(), significance_on=False) -> None:
    monkeypatch.setattr(P, "PROMOTABLE", frozenset(promotable))
    monkeypatch.setattr(P, "_LIVE_REQUEST", P.parse_live_request(",".join(requested)))
    monkeypatch.setattr(signals, "_SIGNIFICANCE", bool(significance_on))


# ── 1. the switch ────────────────────────────────────────────────────────────

@pytest.mark.parametrize("promotable", [False, True])
@pytest.mark.parametrize("requested", [False, True])
@pytest.mark.parametrize("significance_on", [False, True])
def test_a_check_is_live_only_when_all_three_hold(monkeypatch, promotable, requested,
                                                  significance_on):
    cid = "proactive.ospf.nbr_state_not_full"
    _switch(monkeypatch, promotable=(cid,) if promotable else (),
            requested=(cid,) if requested else (), significance_on=significance_on)
    want = promotable and requested and significance_on
    assert P.is_live(cid) is want
    assert P.live_checks() == ((cid,) if want else ())
    # ...and the one gate really is the monitor's: it emits iff live.
    mon = P.ProactiveMonitor()
    out = []
    for t in range(0, int(DWELL) + 61, 60):
        out += mon.observe_metric(tenant="t1", entity_id="leaf-1:10.0.0.2",
                                  metric="device_ospf_nbr_state", value=5.0, ts=_at(t),
                                  observer_id="leaf-1")
    assert len(out) == (1 if want else 0)
    assert P.SHADOW_HITS[cid] == (0 if want else 1)
    assert P.LIVE_HITS[cid] == (1 if want else 0)


def test_5a_ships_nothing_promotable_so_every_request_is_refused(monkeypatch):
    """The shipped code with every real id requested and the flag on: only what a
    promotion PR made promotable goes live (5b: the OSPF polled check; 5c: the BGP
    polled check), and every other id is refused as not_promotable — never
    silently honoured. (5a shipped PROMOTABLE empty; 5b is the first promotion.)"""
    promoted = ("proactive.bgp.not_established", "proactive.ospf.nbr_state_not_full")
    _switch(monkeypatch, promotable=P.PROMOTABLE, requested=ALL_IDS, significance_on=True)
    assert P.PROMOTABLE == frozenset(promoted)
    assert P.live_checks() == promoted
    assert P.live_refusals() == tuple((c, P.REFUSED_NOT_PROMOTABLE) for c in ALL_IDS
                                      if c not in promoted)
    assert P.live_refusal_counts() == {"unknown": 0, "not_promotable": 6,
                                       "significance_off": 0}


def test_an_unknown_id_is_refused_and_made_printable(monkeypatch):
    _switch(monkeypatch, requested=("proactive.bgp.not_establishd", 'evil="x"\nlog'),
            significance_on=True)
    req = P.live_request()
    assert req.requested == ()
    # Whitespace (the newline too) separates tokens; each is made printable.
    assert req.unknown == ("proactive.bgp.not_establishd", "evil__x_", "log")
    assert {r for _t, r in P.live_refusals()} == {P.REFUSED_UNKNOWN}
    assert P.live_refusal_counts()["unknown"] == 3
    assert P.live_checks() == ()


def test_a_promotable_requested_id_is_held_back_while_significance_is_off(monkeypatch):
    cid = "proactive.ospf.nbr_state_not_full"
    _switch(monkeypatch, promotable=(cid,), requested=(cid,), significance_on=False)
    assert P.live_checks() == ()
    assert P.live_refusals() == ((cid, P.REFUSED_SIGNIFICANCE_OFF),)


def test_the_request_is_parsed_deduplicated_and_bounded():
    req = P.parse_live_request(" proactive.device.cpu_sustained_high,,"
                               "proactive.bgp.not_established proactive.bgp.not_established\t")
    # Table order, de-duplicated, any separator.
    assert req.requested == ("proactive.bgp.not_established",
                             "proactive.device.cpu_sustained_high")
    assert req.unknown == () and req.overflow == 0
    many = ",".join(f"x{i}" for i in range(200))
    big = P.parse_live_request(many)
    assert len(big.unknown) == 64 and big.overflow == 136
    assert all(len(t) <= 96 for t in P.parse_live_request("y" * 500).unknown)
    assert P.parse_live_request("") == P.LiveRequest()


def test_the_set_live_request_hook_reads_like_the_env(monkeypatch):
    got = P.set_live_request(["proactive.bgp.not_established", "nope"])
    assert got.requested == ("proactive.bgp.not_established",)
    assert got.unknown == ("nope",)


def test_start_up_names_every_refusal(monkeypatch, caplog):
    _switch(monkeypatch, requested=("proactive.bgp.not_established", "bogus"),
            significance_on=False)
    with caplog.at_level(logging.INFO, logger="correlation"):
        status = main.log_proactive_live_switch()
    errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert any("CORR_PROACTIVE_LIVE names bogus" in m and "unknown" in m for m in errors)
    assert any("proactive.bgp.not_established" in m and "not_promotable" in m for m in errors)
    infos = [r.getMessage() for r in caplog.records if r.levelno == logging.INFO]
    assert any(m.startswith("A4 proactive checks: live=none promotable=none") for m in infos)
    assert status["live"] == []


def test_metrics_expose_the_live_gauge_and_the_refusals(monkeypatch):
    _switch(monkeypatch, requested=("proactive.bgp.not_established", "bogus"))
    lines = main._metrics_text().splitlines()
    for cid in ALL_IDS:
        assert f'corr_proactive_check_live{{check_id="{cid}"}} 0' in lines
    assert 'corr_proactive_live_refused{reason="unknown"} 1' in lines
    assert 'corr_proactive_live_refused{reason="not_promotable"} 1' in lines
    assert 'corr_proactive_live_refused{reason="significance_off"} 0' in lines
    assert "corr_proactive_shadow_fired_dropped_total 0" in lines
    # The label space is the fixed table and the closed reasons, never the env.
    assert not any("bogus" in ln for ln in lines)


def test_metrics_say_live_when_the_switch_holds(monkeypatch):
    cid = "proactive.ospf.nbr_state_not_full"
    _switch(monkeypatch, promotable=(cid,), requested=(cid,), significance_on=True)
    assert f'corr_proactive_check_live{{check_id="{cid}"}} 1' in main._metrics_text().splitlines()


def test_healthz_carries_the_switch(monkeypatch):
    _switch(monkeypatch, requested=("proactive.bgp.not_established",))
    block = main._health_payload()["proactive"]
    sw = block["live_switch"]
    assert sw["env"] == "CORR_PROACTIVE_LIVE"
    assert sw["promotable"] == [] and sw["live"] == []
    assert sw["requested"] == ["proactive.bgp.not_established"]
    assert sw["refused"] == [{"check_id": "proactive.bgp.not_established",
                              "reason": "not_promotable"}]
    assert sw["significance_enabled"] is False
    assert block["shadow_fired_dropped"] == 0
    assert "shadow_fired_pending" in block


@pytest.mark.usefixtures("legacy_rules")
def test_the_live_set_moves_no_hash_and_no_version(monkeypatch):
    """The live set is input production, not engine function: it is not in the
    config hash, and moves neither ENGINE_SEMVER, the rules revision, the
    registry digest nor either catalog version. The flag-OFF literals are the PR
    4d tree's (bdf80d12d) and never move. The flag-ON literals moved with PR 5b's
    promotion (rules rev 4, the OSPF row note, the flag-on template), with PR
    5b.1 (the OSPF row note again: digest only, rules rev and catalogs unchanged)
    and with PR 5c (rules rev 5, the BGP row: no template, so both catalogs stay)
    — NOT with the live set, which this loop still varies."""
    on, off = engine.EngineConfig(significance=True), engine.EngineConfig(significance=False)
    for live in ((), ALL_IDS):
        _switch(monkeypatch, promotable=live, requested=live, significance_on=True)
        assert on.config_hash() == "1bd498b678f5"  # 5b.1: f4f292f2831e, 5b: 86b5c16734b5, 4d: 9a4b4d903a7b
        assert off.config_hash() == "d92aacb66561"
        assert builtin_catalog(significance=True).version_hash() == "cat-f2ad802da0ed"
        assert builtin_catalog(significance=False).version_hash() == "cat-8c2343d1eb5e"
    assert engine.ENGINE_SEMVER == "3.22.0"
    assert significance.SIGNIFICANCE_RULES_REV == 7
    assert significance.REGISTRY_DIGEST == (
        "cfd73383ba39396596cdd99c1d23ebb3160b578c53840069ba4333d417ba1a34")
    # Structural: the engine core cannot read the switch at all.
    assert "proactive" not in engine.__dict__
    assert not any(f.name in ("proactive_live", "live_checks")
                   for f in engine.EngineConfig.__dataclass_fields__.values())


# ── 2. flag-off proof, monitor level (plan §3 item 2) ────────────────────────

#: OSPF runs use EXSTART (5): since PR 5b 2-Way (4) is never bad (C21), so the
#: 5a inputs' 4.0 would no longer open a run. The pre-change tree counts EXSTART
#: exactly as it counted 2-Way (both < FULL), so the literal below is unchanged.
METRIC_RUNS = (
    ("device_bgp_peer_state", "wan-r1:198.51.100.7", 3.0, 6.0, "198.51.100.7"),
    ("device_ospf_nbr_state", "leaf-1:10.0.0.2", 5.0, 8.0, ""),
    ("device_isis_adj_state", "spine-1:1921.6800.1001", 1.0, 3.0, ""),
    ("device_cpu_percent", "core-1", 97.0, 20.0, ""),
    ("device_mem_percent", "core-2", 95.0, 40.0, ""),
)
ADJ_RUNS = (
    ("bgp_adjacency_change", "wan-r2", "198.51.100.9"),
    ("ospf_adjacency_change", "leaf-2", "10.0.0.6"),
    ("isis_adjacency_change", "spine-2", "1921.6800.1002"),
)

#: What the scripted sequence counted on the PRE-change tree (bdf80d12d, PR 4d),
#: recorded before this change: per check, an onset and a clear for each of two
#: tenants. The flap shorter than the dwell counts nothing.
PRE_CHANGE_SHADOW_HITS = {cid: 4 for cid in ALL_IDS}


def _scripted(mon: P.ProactiveMonitor) -> list[tuple[P.ProactiveEvent, ...]]:
    """Every check, two tenants: a flap shorter than the dwell, a run past it, a
    clear; the adjacency lane through the sweep (arm, fire), then its clear."""
    out: list[tuple[P.ProactiveEvent, ...]] = []
    for tenant in ("t1", "t2"):
        for metric, ent, bad, good, peer in METRIC_RUNS:
            kw = {"tenant": tenant, "entity_id": ent, "metric": metric,
                  "observer_id": ent.split(":")[0], "peer": peer}
            out.append(mon.observe_metric(value=bad, ts=_at(0), **kw))
            out.append(mon.observe_metric(value=good, ts=_at(120), **kw))
            for t in range(180, 180 + 420, 60):
                out.append(mon.observe_metric(value=bad, ts=_at(t), **kw))
            out.append(mon.observe_metric(value=good, ts=_at(660), **kw))
        for kind, dev, peer in ADJ_RUNS:
            akw = {"tenant": tenant, "entity_id": dev, "kind": kind, "observer_id": dev,
                   "peer": peer}
            out.append(mon.observe_signal(state="down", ts=_at(0), **akw))
            out.append(mon.observe_signal(state="up", ts=_at(60), **akw))
            out.append(mon.observe_signal(state="down", ts=_at(100), **akw))
    out.append(mon.sweep(_at(700)))
    out.append(mon.sweep(_at(1100)))
    for tenant in ("t1", "t2"):
        for kind, dev, peer in ADJ_RUNS:
            out.append(mon.observe_signal(tenant=tenant, entity_id=dev, kind=kind, state="up",
                                          ts=_at(1200), observer_id=dev, peer=peer))
    out.append(mon.sweep(_at(1300)))
    return out


def test_flag_off_every_id_requested_and_promotable_emits_nothing(monkeypatch):
    _switch(monkeypatch, promotable=ALL_IDS, requested=ALL_IDS, significance_on=False)
    assert P.live_checks() == ()
    mon = P.ProactiveMonitor()
    out = _scripted(mon)
    assert all(o == () for o in out)
    assert P.SHADOW_HITS == PRE_CHANGE_SHADOW_HITS
    assert sum(P.LIVE_HITS.values()) == 0
    assert (len(mon), mon.open_watches()) == (16, 0)


def test_flag_on_with_an_empty_allowlist_is_the_same(monkeypatch):
    _switch(monkeypatch, promotable=ALL_IDS, requested=(), significance_on=True)
    out = _scripted(P.ProactiveMonitor())
    assert all(o == () for o in out)
    assert P.SHADOW_HITS == PRE_CHANGE_SHADOW_HITS


def test_the_scripted_sequence_really_fires_every_check_when_live(monkeypatch):
    """Positive control: the sequence the two proofs above run is one that DOES
    fire every check — so their silence is the switch, not a dead script."""
    _switch(monkeypatch, promotable=ALL_IDS, requested=ALL_IDS, significance_on=True)
    events = [e for o in _scripted(P.ProactiveMonitor()) for e in o]
    assert P.LIVE_HITS == PRE_CHANGE_SHADOW_HITS
    assert sum(P.SHADOW_HITS.values()) == 0
    assert {e.check_id for e in events} == set(ALL_IDS)
    assert sorted({e.tenant_id for e in events}) == ["t1", "t2"]


# ── 3. flag-off proof, process level (plan §3 items 3 and 4) ─────────────────

DEVICE = "edge-7"
BGP_PEER = "192.0.2.34"


class _RecordingCH:
    """The stub ClickHouse of test_heartbeat_touch_p3.py, also keeping the batch
    dedup token of every insert."""

    def __init__(self) -> None:
        self.inserts: list[tuple[str, list[dict], str]] = []

    async def insert(self, table: str, rows: list, dedup_token: str = "") -> None:
        self.inserts.append((table, [dict(r) for r in rows], dedup_token))

    def rows(self, table: str = "netops.corr_signals") -> list[dict]:
        return [r for t, rows, _tok in self.inserts if t == table for r in rows]


class _NullMonitor(P.ProactiveMonitor):
    """No A4 plane at all: observes nothing, fires nothing."""

    def observe_metric(self, **_kw):
        return ()

    def observe_signal(self, **_kw):
        return ()

    def sweep(self, now):
        return ()


def _metric(metric: str, value: float, ts: datetime, family: str, **extra) -> dict:
    return {"observer_type": "device", "modality_class": "device_telemetry",
            "collection_path": "snmp_poll", "device": DEVICE, "signal_family": family,
            "metric": metric, "value": value, "vendor": "cisco", "ts": ts.isoformat(),
            **extra}


#: (metric, family, extra, bad value, good value or None to stay bad). OSPF bad
#: is EXSTART (5), not 2-Way (4): see METRIC_RUNS.
METRIC_LANE = (
    ("device_bgp_peer_state", "bgp", {"peer": BGP_PEER}, 3.0, None),   # never established
    ("device_ospf_nbr_state", "igp", {"neighbor": "10.0.0.2"}, 5.0, 8.0),
    ("device_isis_adj_state", "igp", {"neighbor": "1921.6800.1001"}, 1.0, 3.0),
    ("device_cpu_percent", "device_resource", {}, 97.0, 20.0),
    ("device_mem_percent", "device_resource", {}, 95.0, 40.0),
)


def _trap(ts: datetime, **over) -> dict:
    ev = {"_signal": "snmptrap", "timestamp": ts.isoformat(), "device": DEVICE,
          "host": "198.51.100.77", "snmp_version": "2c", "authenticated": False,
          "severity": "warning", "varbinds": []}
    ev.update(over)
    return ev


def _traps(ts: datetime) -> list[dict]:
    return [
        _trap(ts, trap_oid="1.3.6.1.2.1.14.16.2.2", trap_name="ospfNbrStateChange",
              event_type="ospf_nbr_state_change",
              varbinds=[{"oid": "1.3.6.1.2.1.14.10.1.1.10.0.0.12.0",
                         "name": "ospfNbrIpAddr", "value": "10.0.0.12"},
                        {"oid": "1.3.6.1.2.1.14.10.1.6.10.0.0.12.0",
                         "name": "ospfNbrState", "value": "down(1)"}]),
        _trap(ts, trap_oid="1.3.6.1.2.1.138.0.17", trap_name="isisAdjacencyChange",
              event_type="isis_adjacency_change",
              varbinds=[{"oid": "1.3.6.1.2.1.138.1.6.1.1.6.1.1",
                         "name": "isisISAdjNeighSysID", "value": "1921.6800.1009"},
                        {"oid": "1.3.6.1.2.1.138.1.10.1.12.0",
                         "name": "isisAdjState", "value": "down(1)"}]),
        _trap(ts, trap_oid="1.3.6.1.4.1.9.9.187.0.8", trap_name="cbgpPeer2BackwardTransition",
              varbinds=[{"oid": "1.3.6.1.4.1.9.9.187.1.2.5.1.3.10.0.0.7",
                         "name": "cbgpPeer2State", "value": "idle(1)"},
                        {"oid": "1.3.6.1.4.1.9.9.187.1.2.5.1.29.10.0.0.7",
                         "name": "cbgpPeer2PrevState", "value": "established(6)"}]),
    ]


def _syslogs(ts: datetime) -> list[dict]:
    lines = (
        "%BGP-5-ADJCHANGE: neighbor 10.0.0.9 Down BGP Notification sent",
        ("%OSPF-5-ADJCHG: Process 1, Nbr 10.0.0.6 on GigabitEthernet2 from FULL to DOWN, "
         "Neighbor Down: Dead timer expired"),
    )
    return [{"hostname": DEVICE, "appname": ln.split(":", 1)[0], "facility": "local7",
             "severity": "notice", "message": ln, "timestamp": ts.isoformat()}
            for ln in lines]


async def _drive(base: datetime) -> None:
    """Every lane that feeds A4, past the dwell, then two engine-loop sweeps."""
    for t in range(0, 421, 60):
        ts = base + timedelta(seconds=t)
        for metric, family, extra, bad, good in METRIC_LANE:
            value = good if (t == 420 and good is not None) else bad
            await main.handle_metric(_metric(metric, value, ts, family, **extra))
    events_at = base + timedelta(seconds=390)
    for ev in _traps(events_at):
        await main.handle_snmptrap(ev)
    # Five seconds apart from the traps: the adjacency lane's native_id names the
    # device, not the peer, so two neighbours of one device going down in the
    # same second would collide on one signal id (reported, not changed in 5a).
    for ev in _syslogs(events_at + timedelta(seconds=5)):
        await main.handle_syslog(ev)
    await main.proactive_sweep(base + timedelta(seconds=400))
    await main.proactive_sweep(base + timedelta(seconds=400 + DWELL + 1))
    await main.SIGNAL_BATCH.flush()
    # ...and one engine cycle over the window, so the objects (corr_objects,
    # corr_current, edges, evidence, archive) are part of the comparison.
    await main.engine_cycle()


def _run_process(monkeypatch, base: datetime, monitor: P.ProactiveMonitor):
    """One hermetic run of the real handlers: fresh lane state, a recording
    ClickHouse, a recording finding emitter. Returns (ch, emitted findings)."""
    stub = _RecordingCH()
    found: list[dict] = []

    async def _emit(**kw):
        found.append(dict(kw))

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
        m.setattr(main, "SYSLOG_BUCKET", {})
        m.setattr(main, "_CLOCK_SKEW_LAST", {})
        m.setattr(main, "PROACTIVE", monitor)
        m.setattr(main, "PROACTIVE_SIGNALS", 0)
        m.setattr(main, "OPEN_OBJECTS", {})
        m.setattr(main, "_ARCHIVE_SLICE_HASH", {})
        m.setattr(main, "emit", _emit)
        m.setattr(main, "verified_tenant", lambda claim, *_a, **_k: "t1")
        _clear_window()
        asyncio.run(_drive(base))
        signals_emitted = main.PROACTIVE_SIGNALS
        _clear_window()
    return stub, found, signals_emitted


def _clear_window() -> None:
    """The window-scoped module state conftest clears around every test, cleared
    around each RUN here too: two runs in one test must not share a stream."""
    main.WINDOW_BUFFER.clear()
    main._BUFFERED_IDS.clear()
    main._BUFFERED_ID_ORDER.clear()
    main.TENANT_WATERMARK.clear()
    main._PROCESSED_IDS.clear()
    main._TENANT_EDGES.clear()


def _proactive_rows(stub: _RecordingCH) -> list[dict]:
    return [r for r in stub.rows() if r.get("collection_path") == "proactive_check"]


@pytest.fixture
def base() -> datetime:
    # Recent enough that no lane reads it as clock skew, fixed for both runs.
    return datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=450)


def test_flag_off_the_process_writes_what_a_null_monitor_writes(monkeypatch, base):
    """Plan §3 item 3. Flag off with every id requested and every id promotable:
    zero proactive rows, zero proactive signals, and the same corr_signals rows,
    batch dedup tokens and findings as a run with no A4 plane at all."""
    _switch(monkeypatch, promotable=ALL_IDS, requested=ALL_IDS, significance_on=False)
    real = P.ProactiveMonitor()
    got, found, n = _run_process(monkeypatch, base, real)
    ref, ref_found, ref_n = _run_process(monkeypatch, base, _NullMonitor())
    assert _proactive_rows(got) == []
    assert n == ref_n == 0
    assert got.inserts == ref.inserts, "rows or dedup tokens moved"
    assert found == ref_found
    assert got.rows(), "premise: the drive wrote evidence at all"
    assert got.rows("netops.corr_objects"), "premise: the cycle opened objects"
    # ...and the drive reached every check: each one fired in shadow.
    assert all(P.SHADOW_HITS[cid] >= 1 for cid in ALL_IDS), P.SHADOW_HITS
    assert sum(P.LIVE_HITS.values()) == 0


def test_flag_on_with_an_empty_allowlist_the_process_is_unchanged(monkeypatch, base):
    """Plan §3 item 4: flag on, nothing requested — PR 4d's flag-on output. The
    engine cycle runs under the flag-on config and catalog, as a deployment with
    CORR_SIGNIFICANCE=1 builds them at import."""
    _switch(monkeypatch, promotable=ALL_IDS, requested=(), significance_on=True)
    monkeypatch.setattr(main, "ENGINE_CFG", engine.EngineConfig(significance=True))
    monkeypatch.setattr(main, "CATALOG", builtin_catalog(significance=True))
    got, found, n = _run_process(monkeypatch, base, P.ProactiveMonitor())
    ref, ref_found, _ = _run_process(monkeypatch, base, _NullMonitor())
    assert _proactive_rows(got) == [] and n == 0
    assert got.inserts == ref.inserts
    assert found == ref_found
    # PR 5b moved the flag-on hash (rules rev 4 + digest), PR 5b.1 (digest) and PR 5c
    # (rules rev 5 + digest) — never the allowlist.
    assert main.ENGINE_CFG.config_hash() == "1bd498b678f5"
    objs = got.rows("netops.corr_objects")
    assert objs and all(r["engine_version"] == "3.22.0+cfg.1bd498b678f5" for r in objs)


def test_the_process_drive_does_emit_when_every_check_is_live(monkeypatch, base):
    """Positive control for the two proofs above: the same drive, every check
    live, writes proactive rows for every check — so the silence there is the
    switch, not a drive that never reached the plane."""
    _switch(monkeypatch, promotable=ALL_IDS, requested=ALL_IDS, significance_on=True)
    got, _found, n = _run_process(monkeypatch, base, P.ProactiveMonitor())
    rows = _proactive_rows(got)
    assert n == len(rows) > 0
    import json
    assert {json.loads(r["attrs"])["check_id"] for r in rows} == set(ALL_IDS)


# ── 4. the fire-time stamp (D3) ──────────────────────────────────────────────

def test_a_metric_fire_is_stamped_at_the_fire_time_with_its_onset_named(monkeypatch):
    cid = "proactive.ospf.nbr_state_not_full"
    _switch(monkeypatch, promotable=(cid,), requested=(cid,), significance_on=True)
    mon = P.ProactiveMonitor()
    fired = []
    for t in range(0, 421, 60):
        fired += mon.observe_metric(tenant="t1", entity_id="leaf-1:10.0.0.2",
                                    metric="device_ospf_nbr_state", value=5.0, ts=_at(t),
                                    observer_id="leaf-1", tokens=("leaf-1",))
    (ev,) = fired
    assert ev.onset_ts == T0
    assert ev.fired_ts == _at(DWELL)           # the first sample past the dwell
    sig = P.proactive_signal(ev)
    assert sig.ts == _at(DWELL)
    assert sig.attrs["dwell_onset"] == T0.isoformat()
    # native_id is the onset's, unchanged by the stamp: a redelivered firing of
    # the same held state is the same signal.
    assert sig.native_id == f"t1|leaf-1:10.0.0.2|{cid}|onset|{int(T0.timestamp() * 1000)}"
    assert P.proactive_signal(ev).signal_id == sig.signal_id


def test_a_fire_lands_inside_the_window_horizon():
    """C15: stamped at the onset, a signal that waited out the dwell arrived with
    516.5 s - 300 s of horizon left; stamped at the fire it arrives with all of it."""
    horizon = main.RETENTION_REQUIRED_S          # the per-tenant horizon (~516.5 s)
    assert horizon - DWELL < DWELL, "premise: an onset stamp spends most of it"
    ev = P.ProactiveEvent(phase="onset", check_id="proactive.device.cpu_sustained_high",
                          kind="device_resource_saturation", tenant_id="t1",
                          entity_id="core-1", entity_tokens=("core-1",), onset_ts=T0,
                          held_s=DWELL, value=97.0, observer_id="core-1",
                          metric_name="device_cpu_percent", fired_ts=_at(DWELL))
    sig = P.proactive_signal(ev)
    watermark = _at(DWELL)                       # the stream when it fires
    assert (watermark - sig.ts).total_seconds() == 0 < horizon
    assert (watermark - T0).total_seconds() == DWELL


def test_a_sweep_fire_is_stamped_at_the_sweep(monkeypatch):
    cid = "proactive.ospf.adjacency_not_full"
    _switch(monkeypatch, promotable=(cid,), requested=(cid,), significance_on=True)
    mon = P.ProactiveMonitor()
    mon.observe_signal(tenant="t1", entity_id="leaf-9", kind="ospf_adjacency_change",
                       state="down", ts=T0, observer_id="leaf-9", peer="10.0.0.9")
    assert mon.sweep(_at(10)) == ()
    (ev,) = mon.sweep(_at(10 + DWELL))
    assert ev.fired_ts == _at(10 + DWELL) and ev.onset_ts == T0
    sig = P.proactive_signal(ev)
    assert sig.ts == _at(10 + DWELL)
    assert sig.attrs["dwell_onset"] == T0.isoformat()


def test_a_clear_is_stamped_at_the_clear(monkeypatch):
    cid = "proactive.device.cpu_sustained_high"
    _switch(monkeypatch, promotable=(cid,), requested=(cid,), significance_on=True)
    mon = P.ProactiveMonitor()
    for t in range(0, 361, 60):
        mon.observe_metric(tenant="t1", entity_id="core-1", metric="device_cpu_percent",
                           value=99.0, ts=_at(t), observer_id="core-1", tokens=("core-1",))
    (clr,) = mon.observe_metric(tenant="t1", entity_id="core-1", metric="device_cpu_percent",
                                value=5.0, ts=_at(420), observer_id="core-1",
                                tokens=("core-1",))
    sig = P.proactive_signal(clr)
    assert clr.phase == "clear" and sig.kind == "device_resource_saturation_clear"
    assert sig.ts == _at(420) and clr.fired_ts == _at(420)
    assert sig.attrs["dwell_onset"] == T0.isoformat()


def test_a_hand_built_event_without_a_fire_time_keeps_the_onset_stamp():
    ev = P.ProactiveEvent(phase="onset", check_id="proactive.device.cpu_sustained_high",
                          kind="device_resource_saturation", tenant_id="t1",
                          entity_id="core-1", entity_tokens=("core-1",), onset_ts=T0,
                          held_s=DWELL, value=97.0, observer_id="core-1",
                          metric_name="device_cpu_percent")
    assert P.proactive_signal(ev).ts == T0


# ── 5. C14: a never-established peer reaches A4, not CUSUM ───────────────────

class _MetricLane:
    """handle_metric with a recording detector, a recording ClickHouse and a
    fresh admission memory and monitor."""

    def __init__(self, monkeypatch) -> None:
        self.ch = _RecordingCH()
        self.fed: list[tuple[str, float]] = []
        monkeypatch.setattr(main, "ch", self.ch)
        monkeypatch.setattr(main, "CORR_SIGNALS_ENABLED", True)
        monkeypatch.setattr(main, "SIGNAL_BATCH", main.CHBatcher())
        monkeypatch.setattr(main, "COUNTER_RATES", CounterRates())
        monkeypatch.setattr(main, "BGP_SESSION_ADMISSION", BgpSessionAdmission())
        monkeypatch.setattr(main, "PROACTIVE", P.ProactiveMonitor())
        monkeypatch.setattr(main, "PROACTIVE_SIGNALS", 0)
        monkeypatch.setattr(main, "verified_tenant", lambda claim, *_a, **_k: "t1")
        monkeypatch.setattr(main.DETECTOR, "observe", self._observe)

    def _observe(self, tenant, entity_id, metric, ts, value, clock_quality="unknown", **_kw):
        self.fed.append((metric, value))
        return EpisodeEvent(phase="onset", key=(tenant, entity_id, metric), onset_ts=ts,
                            onset_uncertainty_s=30.0, value=value, baseline=1.0,
                            deviation=9.0, peak_deviation=9.0, integral=50.0)

    async def feed(self, values, base: datetime) -> None:
        for i, v in enumerate(values):
            await main.handle_metric(_metric("device_bgp_peer_state", v,
                                             base + timedelta(seconds=60 * i), "bgp",
                                             peer=BGP_PEER))
        await main.SIGNAL_BATCH.flush()


def test_a_never_established_peer_reaches_a4_while_cusum_still_does_not_score_it(
        monkeypatch, base):
    lane = _MetricLane(monkeypatch)
    asyncio.run(lane.feed([1, 3, 1, 3, 1, 3, 1, 3], base))   # idle <-> active, 420 s
    assert lane.fed == [], "the tracker-495 admission still keeps it from CUSUM"
    assert main.BGP_SESSION_ADMISSION.not_established == 8
    assert P.SHADOW_HITS["proactive.bgp.not_established"] == 1, "...but A4 now sees it"
    (hit,) = main.PROACTIVE.drain_shadow_fired()
    assert (hit.check_id, hit.tenant_id, hit.entity_id) == (
        "proactive.bgp.not_established", "t1", f"{DEVICE}:{BGP_PEER}")
    assert [r for r in lane.ch.rows() if r["kind"].startswith("bgp_state_anomaly")] == []


def test_the_reorder_feeds_a4_once_per_sample(monkeypatch, base):
    """An established peer passes the admission; the later A4 call must not see
    the same sample a second time (that would double a watch's observations)."""
    lane = _MetricLane(monkeypatch)
    asyncio.run(lane.feed([6, 6, 6], base))
    assert [v for _m, v in lane.fed] == [6, 6, 6]
    (w,) = main.PROACTIVE._watches.values()
    assert w.obs == 3


def test_with_the_check_live_the_stuck_peer_is_one_signal_and_no_flap(monkeypatch, base):
    cid = "proactive.bgp.not_established"
    _switch(monkeypatch, promotable=(cid,), requested=(cid,), significance_on=True)
    lane = _MetricLane(monkeypatch)
    asyncio.run(lane.feed([1, 3, 1, 3, 1, 3, 1, 3], base))
    rows = lane.ch.rows()
    assert [r["kind"] for r in rows] == ["bgp_session_not_established"]
    assert rows[0]["entity_id"] == f"{DEVICE}:{BGP_PEER}"
    assert lane.fed == []


# ── 6. C24: named shadow hits, drained and bounded ───────────────────────────

def test_a_shadow_hit_is_named_and_drained():
    mon = P.ProactiveMonitor()
    for t in range(0, int(DWELL) + 61, 60):
        mon.observe_metric(tenant="t1", entity_id="core-1", metric="device_cpu_percent",
                           value=99.0, ts=_at(t), observer_id="core-1")
    mon.observe_metric(tenant="t1", entity_id="core-1", metric="device_cpu_percent",
                       value=5.0, ts=_at(DWELL + 120), observer_id="core-1")
    hits = mon.drain_shadow_fired()
    assert [(h.check_id, h.phase, h.tenant_id, h.entity_id) for h in hits] == [
        ("proactive.device.cpu_sustained_high", "onset", "t1", "core-1"),
        ("proactive.device.cpu_sustained_high", "clear", "t1", "core-1")]
    assert hits[0].held_s == DWELL
    assert mon.drain_shadow_fired() == ()


def test_the_shadow_hit_log_is_bounded_and_counts_what_it_drops():
    mon = P.ProactiveMonitor()
    for i in range(100):
        for t in (0, DWELL):
            mon.observe_metric(tenant="t1", entity_id=f"dev-{i}", metric="device_cpu_percent",
                               value=99.0, ts=_at(t), observer_id=f"dev-{i}")
    assert len(mon.shadow_fired) == P.SHADOW_FIRED_MAX == 64
    assert mon.shadow_fired_dropped == 36
    hits = mon.drain_shadow_fired()
    assert hits[0].entity_id == "dev-36" and hits[-1].entity_id == "dev-99", "newest kept"
    assert P.SHADOW_HITS["proactive.device.cpu_sustained_high"] == 100, "counted, all"
    mon.reset()
    assert mon.shadow_fired_dropped == 0 and len(mon.shadow_fired) == 0


def test_a_hostile_entity_is_logged_safely():
    mon = P.ProactiveMonitor()
    evil = 'core-1 tenant=t9\n"x"'
    for t in (0, DWELL):
        mon.observe_metric(tenant="t 1", entity_id=evil, metric="device_cpu_percent",
                           value=99.0, ts=_at(t), observer_id="core-1")
    (hit,) = mon.drain_shadow_fired()
    assert hit.entity_id == "core-1_tenant_t9__x_"
    assert hit.tenant_id == "t_1"
    assert len(P.log_safe("a" * 1000)) == 160
    assert P.log_safe("2001:db8::1") == "2001:db8::1"
    assert P.log_safe("edge-1:192.0.2.1[2]") == "edge-1:192.0.2.1[2]"


def test_main_logs_every_drained_hit_after_the_sweep(monkeypatch, caplog):
    monkeypatch.setattr(main, "PROACTIVE", P.ProactiveMonitor())
    monkeypatch.setattr(main, "ch", None)        # nothing is emitted anyway
    for t in (0, DWELL):
        main.PROACTIVE.observe_metric(tenant="t1", entity_id="core-1",
                                      metric="device_cpu_percent", value=99.0, ts=_at(t),
                                      observer_id="core-1")
    main.PROACTIVE.observe_signal(tenant="", entity_id="leaf-9", kind="ospf_adjacency_change",
                                  state="down", ts=_at(0), observer_id="leaf-9", peer="p")
    with caplog.at_level(logging.INFO, logger="correlation"):
        asyncio.run(main.proactive_sweep(_at(10)))
        assert asyncio.run(main.proactive_sweep(_at(10 + DWELL))) == 1
    lines = [r.getMessage() for r in caplog.records
             if r.getMessage().startswith("proactive shadow hit:")]
    assert lines == [
        ("proactive shadow hit: check_id=proactive.device.cpu_sustained_high phase=onset "
         "tenant=t1 entity=core-1 held_s=300"),
        ("proactive shadow hit: check_id=proactive.ospf.adjacency_not_full phase=onset "
         "tenant=- entity=leaf-9 held_s=300"),
    ]
    assert main.PROACTIVE.drain_shadow_fired() == ()


# ── 7. §3a ───────────────────────────────────────────────────────────────────

def test_two_tenants_shadow_hits_stay_tenant_attributed():
    """The same device name in two tenants: two watches, two hits, each naming
    its own tenant — one tenant's recovery never clears the other's record."""
    mon = P.ProactiveMonitor()
    for tenant in ("tenant-a", "tenant-b"):
        for t in range(0, int(DWELL) + 1, 60):
            mon.observe_metric(tenant=tenant, entity_id="edge-1", metric="device_cpu_percent",
                               value=99.0, ts=_at(t), observer_id="edge-1")
    mon.observe_metric(tenant="tenant-b", entity_id="edge-1", metric="device_cpu_percent",
                       value=5.0, ts=_at(DWELL + 60), observer_id="edge-1")
    hits = [(h.tenant_id, h.phase) for h in mon.drain_shadow_fired()]
    assert hits == [("tenant-a", "onset"), ("tenant-b", "onset"), ("tenant-b", "clear")]
    assert [k[0] for k, w in mon._watches.items() if w.since is not None] == ["tenant-a"]


def test_two_tenants_live_events_stay_tenant_stamped(monkeypatch):
    cid = "proactive.device.cpu_sustained_high"
    _switch(monkeypatch, promotable=(cid,), requested=(cid,), significance_on=True)
    mon = P.ProactiveMonitor()
    events = []
    for tenant in ("tenant-a", "tenant-b"):
        for t in range(0, int(DWELL) + 1, 60):
            events += mon.observe_metric(tenant=tenant, entity_id="edge-1",
                                         metric="device_cpu_percent", value=99.0,
                                         ts=_at(t + (30 if tenant == "tenant-b" else 0)),
                                         observer_id="edge-1", tokens=("edge-1",))
    sigs = [P.proactive_signal(e) for e in events]
    assert [s.tenant_id for s in sigs] == ["tenant-a", "tenant-b"]
    assert sigs[0].signal_id != sigs[1].signal_id
    assert [s.attrs["dwell_onset"] for s in sigs] == [T0.isoformat(), _at(30).isoformat()]
