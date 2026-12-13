# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Syslog burst EPISODES (syslog_burst.py, main.handle_syslog, main.sweep_syslog_bursts).

Before 2026-12-12 the detector had an absolute threshold and no memory: any
device logging one informational line every two seconds wrote a warning finding
for ever (lab: ~41,000 a day from four healthy vEdges). These tests drive the
real handler and the real sweep on a simulated clock, with the sweep running
every 30 s exactly as `syslog_burst_loop` does.
"""
from __future__ import annotations

import asyncio
import itertools
import re
from pathlib import Path

import pytest
import yaml

import main
import syslog_burst as sb

T0 = 1_800_000_000.0
PACKS = Path(__file__).resolve().parents[2] / "telemetry-catalog" / "vendor-packs"
VECTOR = Path(__file__).resolve().parents[2] / "deployment" / "docker" / "vector" / "vector.yaml"


class FakeCH:
    def __init__(self):
        self.rows: list[dict] = []
        self.fail = False

    async def insert(self, table, rows, dedup_token=""):
        if self.fail:
            raise RuntimeError("clickhouse down")
        self.rows.extend({"_table": table, "_token": dedup_token, **r} for r in rows)
        return True


class Sim:
    """The handler and the sweep on one fake clock."""

    def __init__(self, ch: FakeCH, monkeypatch):
        self.ch, self.now, self.next_sweep = ch, T0, T0 + 30.0
        monkeypatch.setattr(main.time, "time", lambda: self.now)

    async def to(self, when: float) -> None:
        while self.next_sweep <= when:
            self.now = self.next_sweep
            while await main.sweep_syslog_bursts(self.now):
                pass
            self.next_sweep += 30.0
        self.now = when

    async def stream(self, per_s: float, seconds: float, severity: str = "info",
                     host: str = "r1", tenant: str = "t1", **fields) -> None:
        start, step = self.now, 1.0 / per_s
        for i in range(round(per_s * seconds)):
            await self.to(start + i * step)
            await main.handle_syslog({"hostname": host, "severity": severity,
                                      "tenant_id": tenant, **fields})
        await self.to(start + seconds)

    async def silence(self, seconds: float) -> None:
        await self.to(self.now + seconds)

    def found(self, **match) -> list[dict]:
        return [r for r in self.ch.rows if all(r.get(k) == v for k, v in match.items())]

    def phases(self, **match) -> list[str]:
        return [r["labels"]["phase"] for r in self.found(**match)]


@pytest.fixture()
def sim(monkeypatch):
    ch = FakeCH()
    monkeypatch.setattr(main, "ch", ch)
    monkeypatch.setattr(main, "CORR_SIGNALS_ENABLED", False)
    monkeypatch.setattr(main, "verified_tenant",
                        lambda claimed, identity, lane, **kw: claimed)
    monkeypatch.setattr(main, "SYSLOG_BUCKET", {})
    monkeypatch.setattr(main, "_SYSLOG_JUDGE_FROM", 0.0)
    monkeypatch.setattr(main, "SYSLOG_BURST_FINDINGS", dict.fromkeys(sb.PHASES, 0))
    return Sim(ch, monkeypatch)


# ── (c) episodes ─────────────────────────────────────────────────────────────

def test_steady_chatter_for_an_hour_is_one_episode(sim):
    """4 info/s used to fire every 7.5 s: 480 findings in this hour."""
    asyncio.run(sim.stream(4, 3600))
    assert sim.phases().count("open") == 1
    assert len(sim.found()) <= 2, "one open and at most one hourly row"


def test_steady_chatter_becomes_the_usual_level_and_never_reopens(sim):
    asyncio.run(sim.stream(1, 6 * 3600))
    phases = sim.phases()
    assert phases == ["open", "continuing", "continuing", "closed"]
    last = sim.found()[-1]
    assert last["labels"]["close_reason"] == sb.REASON_USUAL
    assert "usual level" in last["summary"]
    opened_to_closed = int(last["labels"]["duration_s"])
    assert 2 * 3600 < opened_to_closed < 3 * 3600


def test_ten_minute_critical_burst_is_one_open_and_one_close(sim):
    async def scenario():
        await sim.stream(1, 600, "crit", host="fw1")
        await sim.silence(3600)

    asyncio.run(scenario())
    assert sim.phases() == ["open", "closed"]
    opened, closed = sim.found()
    assert opened["severity"] == "warning" and closed["severity"] == "info"
    assert opened["score"] >= main.SYSLOG_THRESHOLD
    lab = closed["labels"]
    assert lab["message_count"] == "600"
    assert lab["peak_per_minute"] == "60"
    assert closed["score"] == 360.0
    assert abs(int(lab["duration_s"]) - 599) <= 1
    assert lab["close_reason"] == sb.REASON_QUIET
    assert lab["worst_severity"] == "critical"
    assert lab["episode_id"] == opened["labels"]["episode_id"]
    assert closed["summary"] == "Syslog burst on fw1 ended after 10 minutes: 600 messages"
    for row in (opened, closed):     # the shape every reader of findings knows
        assert (row["kind"], row["component"], row["device"]) == ("correlation", "syslog", "fw1")
        assert row["summary"].startswith("Syslog burst on fw1")
        assert row["labels"]["host"] == "fw1"


def test_close_fires_on_total_silence_without_another_line(sim):
    async def scenario():
        await sim.stream(2, 30, "crit")
        assert sim.phases() == ["open"]
        await sim.silence(sb.QUIET_S)
        assert sim.phases() == ["open"], "the quiet period starts when the window drains"
        await sim.silence(120)

    asyncio.run(scenario())
    assert sim.phases() == ["open", "closed"]


def test_a_short_pause_is_the_same_episode(sim):
    async def scenario():
        for _ in range(6):
            await sim.stream(1, 120, "crit")
            await sim.silence(300)
        await sim.silence(1200)

    asyncio.run(scenario())
    assert sim.phases() == ["open", "closed"]


def test_no_flapping_around_the_open_level(sim):
    """A rate that crosses the open level again and again for two hours."""
    async def scenario():
        for _ in range(24):
            await sim.stream(0.6, 150)   # 36 points a minute
            await sim.stream(0.4, 150)   # 24 points a minute

    asyncio.run(scenario())
    assert sim.phases().count("open") <= 1
    assert sim.phases().count("closed") <= 1


def test_continuing_rows_are_capped_at_one_an_hour(sim):
    async def scenario():
        # The rate doubles every 30 min, so it never settles into a usual level.
        for step in range(8):
            await sim.stream(0.1 * 2 ** step, 1800, "crit")

    asyncio.run(scenario())
    rows = sim.found()
    cont = [r for r in rows if r["labels"]["phase"] == "continuing"]
    assert 2 <= len(cont) <= 4
    times = [int(r["labels"]["duration_s"]) for r in cont]
    assert all(b - a >= 3600 for a, b in itertools.pairwise(times))
    assert "is still going after 1 hour" in cont[0]["summary"]


def test_findings_never_reach_the_correlation_spine(sim, monkeypatch):
    def _never(*a, **k):
        raise AssertionError("a burst must never become a signal")

    monkeypatch.setattr(main, "buffer_signal", _never)
    monkeypatch.setattr(main, "batch_signal", _never)

    async def scenario():
        await sim.stream(1, 120, "crit")
        await sim.silence(900)

    asyncio.run(scenario())
    assert {r["_table"] for r in sim.found()} == {"netops.findings"}


# ── (b) relative to the device ───────────────────────────────────────────────

def test_a_warm_host_opens_only_well_above_its_usual_level(sim):
    async def scenario():
        await sim.stream(0.4, 3600)                 # usual: 24 points
        assert sim.found() == []
        await sim.stream(0.9, 1800)                 # 54 < 3 x 24: busier, not a burst
        assert sim.found() == []
        await sim.stream(1, 300, "crit")            # 360 points
        await sim.stream(0.4, 1800)                 # back to usual, never silent

    asyncio.run(scenario())
    assert sim.phases() == ["open", "closed"]
    opened, closed = sim.found()
    assert "usually reaches about" in opened["description"]
    assert closed["labels"]["close_reason"] == sb.REASON_QUIET
    assert 300 <= int(closed["labels"]["duration_s"]) <= 420


async def _spiky(sim, cycles: int) -> None:
    """A vEdge as the lab recorded it on 2026-12-13: a poll every 5 minutes makes
    it write 24 errors in 24 s, and 3 informational lines a minute in between."""
    for _ in range(cycles):
        await sim.stream(1, 24, "err")
        await sim.stream(0.05, 276)


def test_a_device_that_logs_in_spikes_settles_and_never_reopens(sim):
    """Judged against its mean it crossed the close level at every poll, so the
    episode never ended: an hourly row for ever on each of four devices."""
    asyncio.run(_spiky(sim, 12 * 12))               # 12 hours
    phases = sim.phases()
    assert phases.count("open") == 1
    assert phases[-1] == "closed"
    assert phases.count("continuing") <= 3
    assert len(main.SYSLOG_BUCKET[("t1", "r1")].peaks) <= sb.PEAK_S / sb.WINDOW_S + 1


def test_a_real_storm_on_a_spiky_device_still_opens(sim):
    async def scenario():
        await _spiky(sim, 12 * 6)
        settled = len(sim.found())
        await sim.stream(2, 120, "crit")
        assert sim.phases()[settled:] == ["open"]

    asyncio.run(scenario())


def test_the_open_burst_does_not_teach_itself_normal(sim):
    """An hour at 360 points must still be open: closing it would hide a real one."""
    asyncio.run(sim.stream(1, 3600, "crit"))
    assert "closed" not in sim.phases()
    state = main.SYSLOG_BUCKET[("t1", "r1")]
    assert state.episode is not None
    assert sb.close_level(state, main.SYSLOG_THRESHOLD) < 360


@pytest.mark.parametrize("quiet_s", [0, 45, 61, 70, 120, 600])
def test_a_storm_opens_whenever_it_starts(sim, quiet_s):
    """Including the minutes after a host is first seen, when its usual level is
    young: a running mean that counted each early sample as one step learned the
    storm's own ramp and never opened."""
    async def scenario():
        if quiet_s:
            await sim.stream(0.2, quiet_s)
        await sim.stream(1, 90, "crit")

    asyncio.run(scenario())
    assert sim.phases() == ["open"]


def test_cold_start_catches_a_critical_burst_at_the_fifth_line(sim):
    asyncio.run(sim.stream(1, 5, "crit"))
    assert sim.phases() == ["open"]
    assert "not yet learned" in sim.found()[0]["description"]


def test_restart_mid_burst_adds_at_most_one_open(sim):
    async def scenario():
        await sim.stream(1, 600, "crit")
        main.SYSLOG_BUCKET.clear()                  # what a restart loses
        await sim.stream(1, 600, "crit")
        await sim.silence(1200)

    asyncio.run(scenario())
    assert sim.phases() == ["open", "open", "closed"]


# ── (a) management activity ──────────────────────────────────────────────────

def _categories() -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for path in PACKS.glob("*.yaml"):
        for g in yaml.safe_load(path.read_text()).get("grammars") or []:
            if g.get("category"):
                out.setdefault(g["category"], set()).add(g["id"])
    return out


@pytest.mark.parametrize("severity", ["info", "informational", "notice"])
def test_routine_management_activity_scores_nothing(sim, severity):
    asyncio.run(sim.stream(4, 600, severity, event_category="management_audit",
                           parser_id="standard_mgmt_audit.v1"))
    assert sim.found() == []
    assert main.SYSLOG_BUCKET == {}, "a line that is not weighed holds no state"


def test_a_management_record_above_notice_keeps_its_weight(sim):
    asyncio.run(sim.stream(1, 30, "warning", event_category="management_audit"))
    assert sim.phases() == ["open"]


def test_a_worse_severity_in_the_text_is_not_routine():
    ev = {"severity": "info", "event_category": "management_audit"}
    assert sb.burst_weight(ev, main.SEVERITY_WEIGHT) == 0
    assert sb.burst_weight({**ev, "normalized_severity": "info"}, main.SEVERITY_WEIGHT) == 0
    assert sb.burst_weight({**ev, "normalized_severity": "warning"}, main.SEVERITY_WEIGHT) == 1


def test_an_authentication_failure_storm_still_bursts(sim):
    """ConfD and Comware write refusals at INFO. The packs file them
    security_audit, so severity alone would have silenced them and the category
    does not."""
    refusals = _categories()["security_audit"]
    assert "confd_snmp_auth_failed" in refusals
    asyncio.run(sim.stream(1, 60, "info", event_category="security_audit",
                           event_type="snmp_auth_failed_community"))
    assert sim.phases() == ["open"]


def test_no_pack_files_a_refusal_as_routine():
    """The exclusion is only safe while this holds for every vendor."""
    bad = re.compile(r"fail|denied|refus|reject|invalid", re.IGNORECASE)
    for gid in _categories()[sb.ROUTINE_CATEGORY]:
        assert not bad.search(gid), f"{gid} is a refusal filed as routine management activity"


def test_the_category_is_on_the_bus_record():
    """`burst_weight` reads a field Vector stamps. Nothing between the stamp and
    the netops.syslog sink may remove it."""
    cfg = yaml.safe_load(VECTOR.read_text())
    assert ".event_category = cx_pk_cat" in cfg["transforms"]["syslog_normalized"]["source"]
    stamp = cfg["transforms"]["syslog_admission_stamp"]
    assert stamp["inputs"] == ["syslog_normalized"]
    assert "del(" not in stamp["source"]
    sink = next(s for s in cfg["sinks"].values() if s.get("topic") == "netops.syslog")
    assert sink["inputs"] == ["syslog_admission_stamp"]
    assert sink["encoding"] == {"codec": "json", "except_fields": ["__key"]}


# ── bounds ───────────────────────────────────────────────────────────────────

def test_one_host_holds_a_fixed_number_of_bins(sim):
    asyncio.run(sim.stream(200, 120, "crit"))
    state = main.SYSLOG_BUCKET[("t1", "r1")]
    assert len(state.bins) <= sb.WINDOW_S / sb.BIN_S + 1


def test_the_cap_bounds_hosts_levels_and_episodes(sim, monkeypatch):
    monkeypatch.setattr(main, "SYSLOG_BUCKET_MAX", 10)
    evicted0 = main.SYSLOG_BURST_EVICTED

    async def scenario():
        await sim.stream(1, 10, "crit", host="victim")
        for i in range(500):
            await main.handle_syslog({"hostname": f"spoof-{i}", "severity": "info",
                                      "tenant_id": "t1"})
            assert len(main.SYSLOG_BUCKET) <= 10

    asyncio.run(scenario())
    assert main.SYSLOG_BURST_EVICTED - evicted0 == 491
    # The evicted open episode is closed honestly, and only it produced a row.
    assert sim.phases() == ["open", "closed"]
    assert set(main.SYSLOG_BUCKET) == {("t1", f"spoof-{i}") for i in range(490, 500)}
    closed = sim.found()[-1]
    assert closed["device"] == "victim"
    assert closed["labels"]["close_reason"] == sb.REASON_EVICTED


def test_the_most_recently_active_host_is_evicted_last(sim, monkeypatch):
    monkeypatch.setattr(main, "SYSLOG_BUCKET_MAX", 2)

    async def scenario():
        for host in ("a", "b", "a", "c"):
            await main.handle_syslog({"hostname": host, "severity": "info", "tenant_id": "t1"})

    asyncio.run(scenario())
    assert set(main.SYSLOG_BUCKET) == {("t1", "a"), ("t1", "c")}


def test_idle_hosts_are_forgotten(sim):
    async def scenario():
        for i in range(50):
            await main.handle_syslog({"hostname": f"h{i}", "severity": "err", "tenant_id": "t1"})
        assert len(main.SYSLOG_BUCKET) == 50
        await sim.silence(120)

    asyncio.run(scenario())
    assert main.SYSLOG_BUCKET == {}


def test_a_sweep_pass_is_bounded_and_the_rest_follows(sim, monkeypatch):
    monkeypatch.setattr(main, "SYSLOG_SWEEP_MAX_EMITS", 10)

    async def scenario():
        for i in range(25):
            for _ in range(5):
                await main.handle_syslog({"hostname": f"h{i}", "severity": "crit",
                                          "tenant_id": "t1"})
        sim.now += 900
        more = []
        for _ in range(3):
            before = len(sim.ch.rows)
            more.append(await main.sweep_syslog_bursts(sim.now))
            assert len(sim.ch.rows) - before <= 10
        return more

    assert asyncio.run(scenario()) == [True, True, False]
    assert sim.phases().count("closed") == 25


# ── failure paths ────────────────────────────────────────────────────────────

def test_an_opening_finding_that_cannot_be_written_is_tried_again(sim, monkeypatch):
    monkeypatch.setattr(main, "CORR_CH_RETRY_ATTEMPTS", 1)

    async def scenario():
        await sim.stream(1, 4, "crit")
        sim.ch.fail = True
        with pytest.raises(RuntimeError):
            await main.handle_syslog({"hostname": "r1", "severity": "crit", "tenant_id": "t1"})
        sim.ch.fail = False
        await sim.stream(1, 2, "crit")

    asyncio.run(scenario())
    assert sim.phases() == ["open"]


def test_one_failed_write_does_not_stop_the_sweep(sim, monkeypatch):
    real, failures0 = main.emit, main.SYSLOG_BURST_EMIT_FAILURES

    async def _emit(**kw):
        if kw["device"] == "h0" and kw["labels"]["phase"] == "closed":
            raise RuntimeError("clickhouse down")
        await real(**kw)

    monkeypatch.setattr(main, "emit", _emit)

    async def scenario():
        for host in ("h0", "h1"):
            for _ in range(5):
                await main.handle_syslog({"hostname": host, "severity": "crit", "tenant_id": "t1"})
        await sim.silence(900)

    asyncio.run(scenario())
    assert sim.phases(device="h1") == ["open", "closed"]
    assert main.SYSLOG_BURST_EMIT_FAILURES - failures0 == 1


def test_the_sweep_never_touches_the_consumers_dedup_coordinate(sim):
    """`_dedup_coord` is a module global. A sweep that read it would advance the
    sequence of the record in hand, and that record's redelivery would duplicate."""
    async def scenario():
        await sim.stream(1, 5, "crit")
        main.set_dedup_coord("netops.metrics", 3, 77)
        before = main._dedup_seq
        await sim.silence(900)
        return before, main._dedup_seq

    try:
        before, after = asyncio.run(scenario())
    finally:
        main.set_dedup_coord("", 0, 0)
        main._dedup_coord = ""
    assert before == after
    closed = sim.found()[-1]
    assert closed["labels"]["phase"] == "closed"
    assert "netops.metrics" not in closed["_token"]
    assert closed["labels"]["episode_id"] in closed["_token"]


def test_silence_is_not_judged_while_the_lane_is_unread(sim, monkeypatch):
    """A consumer that is down or far behind makes every host look silent."""
    monkeypatch.setattr(main, "CONSUMER_LAG_TOTAL", None)
    monkeypatch.setattr(main, "CONSUMER_RUNNING", False)
    assert not main._syslog_lane_readable()
    monkeypatch.setattr(main, "CONSUMER_RUNNING", True)
    assert main._syslog_lane_readable()
    monkeypatch.setattr(main, "CONSUMER_LAG_TOTAL", main.CORR_INGEST_PRIORITY_LAG + 1)
    assert not main._syslog_lane_readable()

    async def scenario():
        await sim.stream(1, 60, "crit")
        sim.now += 7200                              # two hours nobody was reading
        monkeypatch.setattr(main, "_SYSLOG_JUDGE_FROM", sim.now)
        await main.sweep_syslog_bursts(sim.now)
        assert sim.phases() == ["open"]
        await main.sweep_syslog_bursts(sim.now + sb.QUIET_S + 1)

    asyncio.run(scenario())
    assert sim.phases() == ["open", "closed"]


def test_the_loop_waits_for_a_readable_lane_then_sweeps(monkeypatch):
    swept: list[float] = []
    ticks = 0

    async def _sleep(_s):
        nonlocal ticks
        ticks += 1
        if ticks == 3:
            monkeypatch.setattr(main, "CONSUMER_RUNNING", True)
        if ticks == 6:
            raise asyncio.CancelledError

    async def _sweep(now):
        swept.append(now)
        if len(swept) == 1:
            raise RuntimeError("one bad pass")
        return False

    monkeypatch.setattr(main, "CONSUMER_RUNNING", False)
    monkeypatch.setattr(main, "CONSUMER_LAG_TOTAL", None)
    monkeypatch.setattr(main, "_SYSLOG_JUDGE_FROM", 0.0)
    monkeypatch.setattr(main.asyncio, "sleep", _sleep)
    monkeypatch.setattr(main, "sweep_syslog_bursts", _sweep)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(main.syslog_burst_loop())
    assert len(swept) == 3, "unread lane skipped; a failed pass does not end the loop"
    assert main._SYSLOG_JUDGE_FROM > 0


def test_the_lifespan_starts_the_loop():
    import inspect
    assert "syslog_burst_loop()" in inspect.getsource(main.lifespan)


# ── §3a ──────────────────────────────────────────────────────────────────────

def test_two_tenants_with_one_hostname_keep_separate_episodes(sim):
    async def scenario():
        await sim.stream(1, 60, "crit", host="core-sw1", tenant="t_a")
        assert sim.found(tenant_id="t_b") == []
        await sim.stream(1, 30, "err", host="core-sw1", tenant="t_b")
        await sim.silence(1200)

    asyncio.run(scenario())
    for tenant, count, worst in (("t_a", "60", "critical"), ("t_b", "30", "error")):
        rows = sim.found(tenant_id=tenant)
        assert [r["labels"]["phase"] for r in rows] == ["open", "closed"]
        assert rows[-1]["labels"]["message_count"] == count
        assert rows[-1]["labels"]["worst_severity"] == worst
    ids = {r["tenant_id"]: r["labels"]["episode_id"] for r in sim.found()}
    assert ids["t_a"] != ids["t_b"]
    assert {r["tenant_id"] for r in sim.found()} == {"t_a", "t_b"}


def test_a_tenant_that_moved_to_another_replica_is_dropped_silently(sim, monkeypatch):
    monkeypatch.setattr(main, "owns_tenant", lambda tenant, *, topic: tenant != "t_gone")

    async def scenario():
        await sim.stream(1, 10, "crit", tenant="t_gone")
        await sim.stream(1, 10, "crit", tenant="t_kept")
        await sim.silence(1200)

    asyncio.run(scenario())
    assert sim.phases(tenant_id="t_gone") == ["open"], "its new owner reports the end"
    assert sim.phases(tenant_id="t_kept") == ["open", "closed"]


# ── wording ──────────────────────────────────────────────────────────────────

@pytest.mark.parametrize(("seconds", "text"), [
    (0, "1 second"), (45, "45 seconds"), (60, "1 minute"), (599, "10 minutes"),
    (3599, "1 hour"), (3600, "1 hour"), (8520, "2 hours 22 minutes"),
])
def test_durations_read_like_a_person_wrote_them(seconds, text):
    assert sb.duration_text(seconds) == text


def test_metrics_expose_the_episode_counters(sim):
    asyncio.run(sim.stream(1, 10, "crit"))
    text = main._metrics_text()
    assert 'corr_syslog_burst_findings_total{phase="open"} 1' in text
    assert "corr_syslog_burst_hosts 1" in text
