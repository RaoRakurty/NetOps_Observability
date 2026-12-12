# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""D1 (owner 2026-12-12): the Kafka intake PROGRESS DEADLINE.

run with: python3 -m pytest test_intake_deadline.py

What is pinned, in the order the owner's acceptance named it:
  * an IDLE-but-healthy intake (successful empty polls, no records) never trips;
  * a WEDGED intake trips — a fetcher that stopped fetching, a handler that
    never returns (even while other partitions keep polling), a wedged loop;
  * a Kafka outage behaves as documented: the supervisor's start() -> backoff
    loop is progress and never trips; a running consumer whose broker refuses
    TCP is DEFERRED, never exited; a broker that answers TCP while our intake
    stays stuck is the wedge -> exit 75;
  * the exit itself is bounded and loud; /healthz stays 200 throughout (D2).
The decision path runs under a FAKE clock (no sleeps, no threads); a smaller
set drives the REAL `main.consume()` + the real monitor thread with tiny bounds.
"""
from __future__ import annotations

import asyncio
import threading
import time
from typing import ClassVar

import pytest

import intake_deadline as idl
import main

DEADLINE = 300.0
TICK = 10.0


class FakeClock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


class PollingConsumer:
    """aiokafka stand-in for the deadline thread's reads: `assignment()` and
    `last_poll_timestamp(tp)`. `poll()` simulates one completed fetch round
    (aiokafka stamps every NoError response, empty or not)."""

    def __init__(self, tps=("netops.metrics/0",)) -> None:
        self.tps = set(tps)
        self.ts_ms = 1_700_000_000_000

    def assignment(self):
        return set(self.tps)

    def last_poll_timestamp(self, tp):
        assert tp in self.tps, "Partition is not assigned"
        return self.ts_ms

    def poll(self) -> None:
        self.ts_ms += 500


def _monitor(progress, clock, *, reachable=True, idle=False, shutting=False,
             trips=None, deadline=DEADLINE):
    trips = [] if trips is None else trips
    state = {"reachable": reachable, "idle": idle, "shutting": shutting}
    mon = idl.DeadlineMonitor(
        progress, deadline_s=deadline, check_s=TICK,
        sample_fetch=idl.sample_fetch_mark,
        idle_check=lambda: state["idle"],
        shutting_down=lambda: state["shutting"],
        probe_broker=lambda: state["reachable"],
        on_trip=trips.append, clock=clock)
    return mon, trips, state


def _run_ticks(mon, clock, seconds, between=None):
    for _ in range(int(seconds / TICK)):
        clock.t += TICK
        if between is not None:
            between()
        mon.tick()


# ── the pure judge ──────────────────────────────────────────────────────────


def test_judge_states():
    j = idl.judge
    assert j(now=10, deadline_s=0, progress_at=0, handling_since=None,
             idle_replica=False, shutting_down=False).state == idl.DISABLED
    assert j(now=10, deadline_s=300, progress_at=0, handling_since=None,
             idle_replica=False, shutting_down=True).state == idl.SHUTTING_DOWN
    assert j(now=10, deadline_s=300, progress_at=None, handling_since=None,
             idle_replica=False, shutting_down=False).state == idl.NOT_SUPERVISING
    assert j(now=999, deadline_s=300, progress_at=0, handling_since=None,
             idle_replica=True, shutting_down=False).state == idl.IDLE_REPLICA
    v = j(now=299.9, deadline_s=300, progress_at=0, handling_since=None,
          idle_replica=False, shutting_down=False)
    assert v.state == idl.PROGRESSING and v.since_progress_s == pytest.approx(299.9)
    assert j(now=300, deadline_s=300, progress_at=0, handling_since=None,
             idle_replica=False, shutting_down=False).state == idl.STALLED


def test_judge_a_record_in_hand_overrides_fresher_fetch_progress():
    """Fetch rounds on other partitions stamp progress AFTER the stuck record
    began; the anchor is the record, not the fetch."""
    v = idl.judge(now=400, deadline_s=300, progress_at=390, handling_since=50,
                  idle_replica=False, shutting_down=False)
    assert v.state == idl.STALLED and v.since_progress_s == pytest.approx(350)
    # ... and an idle-replica flag cannot excuse a record in hand either.
    v = idl.judge(now=400, deadline_s=300, progress_at=390, handling_since=50,
                  idle_replica=True, shutting_down=False)
    assert v.state == idl.STALLED


# ── idle but healthy: never trips ───────────────────────────────────────────


def test_idle_topic_with_successful_empty_polls_never_trips():
    clock, p = FakeClock(), idl.IntakeProgress()
    c = PollingConsumer()
    p.note_progress(clock())
    p.set_consumer(c)
    mon, trips, _ = _monitor(p, clock)
    _run_ticks(mon, clock, 3600, between=c.poll)   # an hour, zero records
    assert trips == []
    assert p.state == idl.PROGRESSING
    assert p.since_progress_s <= TICK


def test_steady_record_flow_never_trips_even_without_fetch_samples():
    clock, p = FakeClock(), idl.IntakeProgress()
    p.note_progress(clock())
    mon, trips, _ = _monitor(p, clock)

    def one_record():
        p.begin_record(clock())
        p.end_record(clock())
    _run_ticks(mon, clock, 3600, between=one_record)
    assert trips == []


def test_idle_replica_with_no_partitions_never_trips_and_restarts_its_clock():
    clock, p = FakeClock(), idl.IntakeProgress()
    c = PollingConsumer(tps=())
    p.note_progress(clock())
    p.set_consumer(c)
    mon, trips, state = _monitor(p, clock, idle=True)
    _run_ticks(mon, clock, 3600)
    assert trips == [] and p.state == idl.IDLE_REPLICA
    # Given a partition (a rebalance) that never polls: the clock starts NOW,
    # not an hour ago.
    state["idle"] = False
    c.tps = {"netops.metrics/0"}
    _run_ticks(mon, clock, DEADLINE - 2 * TICK)
    assert trips == []
    _run_ticks(mon, clock, 3 * TICK)
    assert len(trips) == 1


# ── wedged: trips ───────────────────────────────────────────────────────────


def test_fetcher_that_stopped_fetching_trips_once_at_the_deadline():
    clock, p = FakeClock(), idl.IntakeProgress()
    c = PollingConsumer()
    p.note_progress(clock())
    p.set_consumer(c)
    mon, trips, _ = _monitor(p, clock)
    _run_ticks(mon, clock, 60, between=c.poll)       # healthy for a minute
    _run_ticks(mon, clock, DEADLINE - 2 * TICK)      # then nothing moves
    assert trips == [], "must not trip before the deadline"
    _run_ticks(mon, clock, 2 * TICK)
    assert len(trips) == 1
    assert trips[0].state == idl.STALLED
    assert trips[0].since_progress_s >= DEADLINE
    assert p.trips == 1


def test_stale_first_sample_is_a_baseline_not_progress():
    """A consumer whose partitions report one frozen stamp forever: the first
    sample must not read as a fetch round."""
    clock, p = FakeClock(), idl.IntakeProgress()
    c = PollingConsumer()
    p.note_progress(clock())
    p.set_consumer(c)
    mon, trips, _ = _monitor(p, clock)
    _run_ticks(mon, clock, DEADLINE + TICK)
    assert len(trips) == 1


def test_stuck_handler_trips_although_other_partitions_keep_polling():
    clock, p = FakeClock(), idl.IntakeProgress()
    c = PollingConsumer(tps=("netops.metrics/0", "netops.syslog/0"))
    p.note_progress(clock())
    p.set_consumer(c)
    mon, trips, _ = _monitor(p, clock)
    p.begin_record(clock())                          # never ends
    _run_ticks(mon, clock, DEADLINE + TICK, between=c.poll)
    assert len(trips) == 1, "fetch rounds on idle partitions masked a stuck handler"


def test_wall_clock_step_backwards_is_still_a_fetch_round():
    clock, p = FakeClock(), idl.IntakeProgress()
    c = PollingConsumer()
    p.note_progress(clock())
    p.set_consumer(c)
    mon, trips, _ = _monitor(p, clock)

    def poll_backwards():
        c.ts_ms -= 1000      # NTP stepped the clock back: still a NEW response
    _run_ticks(mon, clock, 3600, between=poll_backwards)
    assert trips == []


# ── Kafka outage: behaves as documented ─────────────────────────────────────


def test_kafka_outage_supervisor_restart_loop_never_trips():
    """Consumer never starts; the supervisor stamps a round at least every
    supervision_round_bound_s (here the production worst case)."""
    clock, p = FakeClock(), idl.IntakeProgress()
    p.note_progress(clock())
    mon, trips, _ = _monitor(p, clock, reachable=False)
    bound = main.supervision_round_bound_s()
    assert bound < DEADLINE
    next_round = clock() + bound

    def supervisor():
        nonlocal next_round
        if clock() >= next_round:
            p.note_progress(clock())
            next_round = clock() + bound
    _run_ticks(mon, clock, 6 * 3600, between=supervisor)
    assert trips == []
    assert p.deferred_total == 0


def test_running_consumer_whose_broker_refuses_tcp_is_deferred_not_exited():
    clock, p = FakeClock(), idl.IntakeProgress()
    c = PollingConsumer()
    p.note_progress(clock())
    p.set_consumer(c)
    mon, trips, state = _monitor(p, clock, reachable=False)
    _run_ticks(mon, clock, DEADLINE + 30 * TICK)     # broker gone, ~5 min over
    assert trips == []
    assert p.state == idl.DEFERRED
    assert p.deferred_total >= 30
    # The broker returns and aiokafka resumes fetching: progressing again.
    state["reachable"] = True
    _run_ticks(mon, clock, 2 * TICK, between=c.poll)
    assert p.state == idl.PROGRESSING and trips == []
    # The broker answers TCP but our intake is stuck again: THE wedge -> trip.
    _run_ticks(mon, clock, DEADLINE + TICK)
    assert len(trips) == 1


def test_production_defaults_keep_a_failing_round_under_the_deadline():
    """The invariant the outage behaviour rests on (defaults, no env)."""
    assert main.CORR_INTAKE_DEADLINE_S == idl.DEFAULT_DEADLINE_S == 300.0
    assert main.supervision_round_bound_s() < main.CORR_INTAKE_DEADLINE_S, (
        "a broker outage's start()->backoff round is no longer shorter than the "
        "deadline: it would restart-loop the engine during every Kafka outage")


# ── never acts while shutting down / disabled ───────────────────────────────


def test_shutdown_and_disabled_never_trip():
    clock, p = FakeClock(), idl.IntakeProgress()
    p.note_progress(clock())
    mon, trips, _ = _monitor(p, clock, shutting=True)
    _run_ticks(mon, clock, 3600)
    assert trips == [] and p.state == idl.SHUTTING_DOWN
    clock2, p2 = FakeClock(), idl.IntakeProgress()
    p2.note_progress(clock2())
    mon2, trips2, _ = _monitor(p2, clock2, deadline=0)
    _run_ticks(mon2, clock2, 3600)
    assert trips2 == [] and p2.state == idl.DISABLED


def test_a_shutdown_that_begins_during_the_probe_does_not_exit():
    clock, p = FakeClock(), idl.IntakeProgress()
    p.note_progress(clock())
    state = {"shutting": False}

    def probe():
        state["shutting"] = True   # lifespan teardown started meanwhile
        return True
    trips: list = []
    mon = idl.DeadlineMonitor(p, deadline_s=DEADLINE, check_s=TICK,
                              sample_fetch=idl.sample_fetch_mark,
                              idle_check=lambda: False,
                              shutting_down=lambda: state["shutting"],
                              probe_broker=probe, on_trip=trips.append, clock=clock)
    _run_ticks(mon, clock, DEADLINE + TICK)
    assert trips == []


# ── foreign-thread reads and the broker probe ───────────────────────────────


def test_sample_fetch_mark_guards_every_read():
    class Raising:
        def assignment(self):
            raise RuntimeError("Set changed size during iteration")
    assert idl.sample_fetch_mark(Raising()) == (None, -1)

    class HalfAssigned(PollingConsumer):
        def last_poll_timestamp(self, tp):
            if tp.endswith("/1"):
                raise AssertionError("Partition is not assigned")
            return None if tp.endswith("/2") else 5
    mark, n = idl.sample_fetch_mark(HalfAssigned(tps=("t/0", "t/1", "t/2")))
    assert (mark, n) == (5, 3)


def test_parse_bootstrap():
    assert idl.parse_bootstrap("kafka:9092") == [("kafka", 9092)]
    assert idl.parse_bootstrap(" a:1 , [::1]:9094,PLAINTEXT://b:2,nope,c:x") == [
        ("a", 1), ("::1", 9094), ("b", 2)]


def test_broker_reachable_is_bounded_and_independent():
    calls: list = []

    class Sock:
        def close(self):
            calls.append("close")

    def refuse(addr, timeout):
        calls.append((addr, timeout))
        raise ConnectionRefusedError()

    assert idl.broker_reachable("a:1,b:2", 0.5, connect=refuse) is False
    assert calls == [(("a", 1), 0.5), (("b", 2), 0.5)]

    def second_ok(addr, timeout):
        if addr[0] == "a":
            raise TimeoutError()
        return Sock()
    calls.clear()
    assert idl.broker_reachable("a:1,b:2", 0.5, connect=second_ok) is True
    assert calls == ["close"]
    # Unknowable broker: never an excuse to suppress the exit forever.
    assert idl.broker_reachable("", 0.5, connect=refuse) is True
    # At most MAX_PROBE_SERVERS attempts, each bounded.
    calls.clear()
    idl.broker_reachable(",".join(f"h{i}:1" for i in range(10)), 0.1, connect=refuse)
    assert len(calls) == idl.MAX_PROBE_SERVERS


def test_a_failing_tick_never_kills_the_monitor_thread(caplog):
    p = idl.IntakeProgress()
    p.note_progress(time.monotonic())
    ticked = threading.Event()

    def boom():
        ticked.set()
        raise RuntimeError("probe exploded")
    mon = idl.DeadlineMonitor(p, deadline_s=0.01, check_s=0.05,
                              sample_fetch=idl.sample_fetch_mark,
                              idle_check=lambda: False, shutting_down=lambda: False,
                              probe_broker=boom, on_trip=lambda v: None)
    with caplog.at_level("ERROR", logger="correlation.intake_deadline"):
        mon.start()
        try:
            assert ticked.wait(2.0)
            deadline = time.monotonic() + 2.0
            while p.tick_failures < 2 and time.monotonic() < deadline:
                time.sleep(0.02)
        finally:
            mon.stop()
    assert p.tick_failures >= 2, "the thread must keep ticking after a failure"
    assert "intake_deadline_tick_failed" in caplog.text


# ── the exit: loud, bounded, hard ───────────────────────────────────────────


def _exit_recorders(monkeypatch):
    exits: list[int] = []
    dumps: list[bool] = []
    monkeypatch.setattr(main.os, "_exit", exits.append)
    monkeypatch.setattr(main.faulthandler, "dump_traceback",
                        lambda all_threads=False, **_: dumps.append(all_threads))
    return exits, dumps


def test_trip_logs_dumps_and_exits_75_with_a_turning_loop(monkeypatch, caplog):
    exits, dumps = _exit_recorders(monkeypatch)
    verdict = idl.Verdict(idl.STALLED, 312.0)

    async def scenario():
        loop = asyncio.get_running_loop()
        await asyncio.to_thread(main._intake_deadline_trip, verdict, loop)

    with caplog.at_level("WARNING", logger=main.log.name):
        asyncio.run(scenario())
    assert exits == [75] and main.INTAKE_DEADLINE_EXIT_CODE == 75
    assert dumps == [True]
    text = caplog.text
    assert "event=intake_progress_deadline since_progress_s=312" in text
    assert "exit_code=75" in text
    assert "SIGUSR1 forensics" in text, "the asyncio await chains are dumped too"


def test_trip_with_a_wedged_loop_is_still_bounded(monkeypatch, caplog):
    exits, dumps = _exit_recorders(monkeypatch)
    monkeypatch.setattr(main, "INTAKE_TRIP_ASYNCIO_DUMP_WAIT_S", 0.1)
    loop = asyncio.new_event_loop()      # never runs: the "wedged" loop
    try:
        t0 = time.monotonic()
        with caplog.at_level("CRITICAL", logger=main.log.name):
            main._intake_deadline_trip(idl.Verdict(idl.STALLED, 400.0), loop)
        assert time.monotonic() - t0 < 2.0
    finally:
        loop.close()
    assert exits == [75] and dumps == [True]
    assert "asyncio_dump=skipped" in caplog.text


# ── D2: /healthz stays 200 whatever the deadline says ───────────────────────


def test_healthz_stays_200_and_carries_the_intake_block(monkeypatch):
    main.INTAKE.since_progress_s = 1234.0
    main.INTAKE.state = idl.DEFERRED
    main.INTAKE.deferred_total = 7
    body = main._health_payload()
    assert body["intake"] == {"since_progress_s": 1234.0,
                              "deadline_s": main.CORR_INTAKE_DEADLINE_S,
                              "state": idl.DEFERRED, "deferred_total": 7}
    monkeypatch.setattr(main, "_HEALTH_SNAPSHOT", None)
    main._publish_health_snapshot()
    status, _, raw = main._sidecar_response("/healthz")
    assert status == 200, "tracker 174 / D2: the deadline acts by exiting, never by the probe"
    assert b'"intake"' in raw
    text = main._metrics_text()
    assert "corr_intake_since_progress_seconds 1234.0" in text
    assert "corr_intake_deadline_seconds 300" in text
    assert 'corr_intake_deadline_state{state="deferred_broker_unreachable"} 1' in text
    assert 'corr_intake_deadline_state{state="progressing"} 0' in text
    assert "corr_intake_deadline_deferred_total 7" in text


# ── the REAL consume() + the REAL monitor thread, tiny bounds ───────────────


class _Msg:
    topic, partition, offset = "netops.metrics", 0, 0
    value: ClassVar[bytes] = b'{"k": 1}'


def _fake_consumer_cls(*, msgs: int, polls: bool, start_fails: bool = False):
    class Fake:
        created: ClassVar[list] = []

        def __init__(self, *a, **k):
            self.created.append(self)
            self.sent = 0
            self.t0 = time.time()

        def subscribe(self, topics=(), pattern=None, listener=None):
            return None

        def partitions_for_topic(self, topic):
            return {0}

        async def start(self):
            if start_fails:
                raise ConnectionError("broker down")

        async def stop(self):
            return None

        async def commit(self, offsets=None):
            return None

        def assignment(self):
            return {main.TopicPartition("netops.metrics", 0)}

        def last_poll_timestamp(self, tp):
            # A live fetcher stamps every response; a dead one froze at t0.
            return int((time.time() if polls else self.t0) * 1000)

        def __aiter__(self):
            return self

        async def __anext__(self):
            if self.sent < msgs:
                self.sent += 1
                m = _Msg()
                m.offset = self.sent
                return m
            await asyncio.sleep(3600)
    return Fake


def _real_run(monkeypatch, fake_cls, *, run_s: float, reachable: bool = True,
              handle=None):
    trips: list = []
    monkeypatch.setattr(main, "CORR_INTAKE_DEADLINE_S", 0.6)
    monkeypatch.setattr(main, "CORR_INTAKE_CHECK_S", 0.05)
    monkeypatch.setattr(main, "CONSUMER_START_TIMEOUT_S", 0.2)
    monkeypatch.setattr(main, "CONSUMER_STOP_TIMEOUT_S", 0.1)
    monkeypatch.setattr(main, "CORR_TOPIC_PROBE_TIMEOUT_S", 0.05)
    monkeypatch.setattr(main, "CONSUMER_BACKOFF_INITIAL_S", 0.05)
    monkeypatch.setattr(main, "CONSUMER_BACKOFF_MAX_S", 0.1)
    monkeypatch.setattr(main, "AIOKafkaConsumer", fake_cls)
    monkeypatch.setattr(idl, "broker_reachable", lambda *a, **k: reachable)
    monkeypatch.setattr(main, "_intake_deadline_trip",
                        lambda verdict, loop=None: trips.append(verdict))

    async def _noop(*a, **k):
        return None
    monkeypatch.setattr(main.SIGNAL_BATCH, "flush", _noop)
    monkeypatch.setattr(main, "handle", handle or _noop)

    async def scenario():
        mon = main.build_intake_deadline_monitor(asyncio.get_running_loop())
        mon.start()
        task = asyncio.create_task(main.consume())
        try:
            await asyncio.sleep(run_s)
        finally:
            mon.stop()
            task.cancel()
            try:
                await asyncio.wait_for(task, timeout=2.0)
            except (asyncio.CancelledError, asyncio.TimeoutError):
                pass
    asyncio.run(scenario())
    return trips


def test_real_consume_idle_but_polling_never_trips(monkeypatch):
    trips = _real_run(monkeypatch, _fake_consumer_cls(msgs=3, polls=True), run_s=2.0)
    assert trips == []
    assert main.INTAKE.state == idl.PROGRESSING


def test_real_consume_dead_fetcher_trips(monkeypatch):
    trips = _real_run(monkeypatch, _fake_consumer_cls(msgs=0, polls=False), run_s=2.0)
    assert trips and trips[0].state == idl.STALLED


def test_real_consume_stuck_handler_trips(monkeypatch):
    async def stuck(topic, event):
        await asyncio.sleep(3600)
    trips = _real_run(monkeypatch, _fake_consumer_cls(msgs=1, polls=True),
                      run_s=2.0, handle=stuck)
    assert trips, "a handler that never returns must trip although the fetcher polls"


def test_real_consume_kafka_outage_restart_loop_never_trips(monkeypatch):
    fake = _fake_consumer_cls(msgs=0, polls=False, start_fails=True)
    trips = _real_run(monkeypatch, fake, run_s=2.0)
    assert trips == []
    assert main.CONSUMER_START_FAILURES >= 5, "the supervisor kept retrying"


def test_real_consume_running_with_broker_unreachable_defers(monkeypatch):
    trips = _real_run(monkeypatch, _fake_consumer_cls(msgs=0, polls=False),
                      run_s=2.0, reachable=False)
    assert trips == []
    assert main.INTAKE.state == idl.DEFERRED
    assert main.INTAKE.deferred_total >= 1
