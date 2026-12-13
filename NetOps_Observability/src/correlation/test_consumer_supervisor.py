# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Consumer-supervisor resilience (§10) — run with: python3 -m pytest test_consumer_supervisor.py

Pins the 2026-07-14 live incident: the supervisor logged "restarting in 1s"
and then awaited consumer.stop() UNBOUNDED against a crash-looping broker —
stop() hung forever and the engine consumed nothing for 5.5 hours while the
process looked healthy. The guarantee under test: no broker-facing await can
wedge the supervisor; a hung stop() or start() is abandoned on a bounded
timeout and a FRESH consumer always follows.
"""
import asyncio
from typing import ClassVar

import main


class FakeConsumer:
    """Scriptable AIOKafkaConsumer stand-in. Behavior keyed by instance index."""

    def __init__(self, *topics, **kwargs):
        self.created.append(self)
        self.index = len(self.created)
        self.subscribed: tuple = ()

    def subscribe(self, topics=(), pattern=None, listener=None):
        # Scale P0: build_consumer() subscribes with a rebalance listener
        # instead of passing topics to the constructor.
        self.subscribed = (tuple(topics), listener)

    def partitions_for_topic(self, topic):
        return {0}

    async def start(self):
        return None

    async def stop(self):
        return None

    def __aiter__(self):
        return self

    async def __anext__(self):
        await asyncio.sleep(3600)  # healthy consumer idles; test cancels


async def _run_until(event: asyncio.Event, timeout: float) -> bool:
    task = asyncio.create_task(main.consume())
    try:
        await asyncio.wait_for(event.wait(), timeout=timeout)
        return True
    except asyncio.TimeoutError:
        return False
    finally:
        task.cancel()
        try:
            await asyncio.wait_for(task, timeout=1.0)
        except (asyncio.CancelledError, asyncio.TimeoutError):
            pass


def test_hung_stop_never_wedges_the_supervisor(monkeypatch):
    """First consumer's handler dies AND its stop() hangs forever — the exact
    live wedge. A second consumer must still come up."""
    monkeypatch.setattr(main, "CONSUMER_STOP_TIMEOUT_S", 0.1)
    monkeypatch.setattr(main, "CONSUMER_START_TIMEOUT_S", 0.3)

    async def scenario() -> bool:
        reached_second = asyncio.Event()

        class Scripted(FakeConsumer):
            created: ClassVar[list] = []

            async def start(self):
                if self.index == 2:
                    reached_second.set()

            async def stop(self):
                if self.index == 1:
                    await asyncio.sleep(3600)  # the hang

            async def __anext__(self):
                if self.index == 1:
                    raise RuntimeError("handler blew up (CH insert failed)")
                await asyncio.sleep(3600)

        monkeypatch.setattr(main, "AIOKafkaConsumer", Scripted)
        return await _run_until(reached_second, timeout=5.0)

    assert asyncio.run(scenario()), "supervisor wedged on hung consumer.stop()"


def test_hung_start_never_wedges_the_supervisor(monkeypatch):
    """start() against a wedged broker must time out and retry, not block forever."""
    monkeypatch.setattr(main, "CONSUMER_STOP_TIMEOUT_S", 0.1)
    monkeypatch.setattr(main, "CONSUMER_START_TIMEOUT_S", 0.3)

    async def scenario() -> bool:
        reached_second = asyncio.Event()

        class Scripted(FakeConsumer):
            created: ClassVar[list] = []

            async def start(self):
                if self.index == 1:
                    await asyncio.sleep(3600)  # broker never answers
                reached_second.set()

        monkeypatch.setattr(main, "AIOKafkaConsumer", Scripted)
        return await _run_until(reached_second, timeout=5.0)

    assert asyncio.run(scenario()), "supervisor wedged on hung consumer.start()"


def test_offsets_commit_only_after_handling(monkeypatch):
    """Tracker #126 (write-integrity criterion 8): offsets advance ONLY behind
    the handler. A handled message commits (batched); a message whose handler
    dies before returning is NEVER committed past — the restart replays it.

    The death is a CancelledError nobody requested (incident 2026-12-09): it is
    neither quarantined (not the payload's fault) nor an exit any more — the
    round fails, a fresh consumer follows, and message 3 is not acknowledged."""
    monkeypatch.setattr(main, "CONSUMER_STOP_TIMEOUT_S", 0.2)
    monkeypatch.setattr(main, "CONSUMER_START_TIMEOUT_S", 0.3)
    monkeypatch.setattr(main, "CORR_COMMIT_EVERY_N", 1)   # commit every message
    monkeypatch.setattr(main, "CORR_COMMIT_EVERY_S", 0.0)
    monkeypatch.setattr(main, "CORR_QUARANTINE_BURST_MAX", 10_000)

    class Msg:
        topic, partition, offset = "netops.metrics", 0, 0
        # RAW wire bytes: the consumer is built with NO value_deserializer so a
        # malformed payload fails inside the per-event try, not above it.
        value: ClassVar[bytes] = b'{"k": 1}'

    commits: list[tuple[int, int]] = []
    handled: list[int] = []
    quarantined: list[str] = []
    monkeypatch.setattr(main, "quarantine_event",
                        lambda topic, payload, exc: quarantined.append(topic))

    async def fake_handle(topic, event):
        handled.append(1)
        if len(handled) == 3:
            # Death BEFORE the outcome is durable — this message's offset must
            # not be committed.
            raise asyncio.CancelledError()

    monkeypatch.setattr(main, "handle", fake_handle)

    async def scenario() -> bool:
        second_idle = asyncio.Event()

        class Scripted(FakeConsumer):
            created: ClassVar[list] = []

            def __init__(self, *topics, **kwargs):
                super().__init__(*topics, **kwargs)
                assert kwargs.get("enable_auto_commit") is False, (
                    "#126: auto-commit must be OFF")
                self.sent = 0

            async def commit(self):
                commits.append((self.index, len(handled)))

            async def __anext__(self):
                if self.index > 1:
                    second_idle.set()
                    await asyncio.sleep(3600)
                self.sent += 1
                return Msg()

        monkeypatch.setattr(main, "AIOKafkaConsumer", Scripted)
        return await _run_until(second_idle, timeout=5.0)

    assert asyncio.run(scenario()), "a stray cancel in handle() must restart the round"
    # Messages 1 and 2 were handled and committed by consumer 1; message 3's
    # handler died mid-flight, so no commit may reflect it as handled.
    assert commits == [(1, 1), (1, 2)], (
        f"an unhandled message's offset leaked into a commit: {commits}")
    assert quarantined == [], "a stray cancel is not the payload's fault"
    assert main.CONSUMER_STRAY_CANCELS["handle"] == 1
    assert main.CONSUMER_RESTARTS == 1


# ── incident 2026-12-09: a stray CancelledError is a failure, not a shutdown ──
#
# aiokafka 0.11.0 Fetcher.close() re-raises its own fetch-task cancel into
# consumer.stop(). The supervisor used to treat every CancelledError as the
# shutdown and ended silently. A CancelledError nobody requested of the consume
# task must now be counted, logged and retried, at every site it can surface.


def _scripted(**overrides):
    """A FakeConsumer subclass with per-instance-index behaviour overrides."""
    class Scripted(FakeConsumer):
        created: ClassVar[list] = []
        stops: ClassVar[list] = []
    for name, fn in overrides.items():
        setattr(Scripted, name, fn)
    return Scripted


LAST_ERROR_BEFORE_RETRY: list[str] = []


def _fast(monkeypatch):
    monkeypatch.setattr(main, "CONSUMER_STOP_TIMEOUT_S", 1.0)
    monkeypatch.setattr(main, "CONSUMER_START_TIMEOUT_S", 1.0)


async def _until_second_consumer(monkeypatch, scripted, timeout: float = 5.0):
    """Run consume() until a SECOND consumer has started; return (reached,
    task_was_alive_at_that_moment). The supervisor's last error as it stood
    just before that start (a successful start clears it) is kept in
    `LAST_ERROR_BEFORE_RETRY`."""
    reached = asyncio.Event()
    orig_start = scripted.start
    LAST_ERROR_BEFORE_RETRY.clear()

    async def start(self):
        if self.index >= 2 and not LAST_ERROR_BEFORE_RETRY:
            LAST_ERROR_BEFORE_RETRY.append(main.CONSUMER_LAST_ERROR)
        await orig_start(self)
        if self.index >= 2:
            reached.set()

    scripted.start = start
    monkeypatch.setattr(main, "AIOKafkaConsumer", scripted)
    task = asyncio.create_task(main.consume())
    try:
        await asyncio.wait_for(reached.wait(), timeout=timeout)
        alive = not task.done()
        return True, alive
    except asyncio.TimeoutError:
        return False, not task.done()
    finally:
        task.cancel()
        try:
            await asyncio.wait_for(task, timeout=2.0)
        except (asyncio.CancelledError, asyncio.TimeoutError):
            pass


def test_stray_cancel_from_stop_rebuilds_the_consumer(monkeypatch):
    """THE incident: the round fails, and the post-round stop() raises a stray
    CancelledError. A second consumer must be built and started."""
    _fast(monkeypatch)

    async def stop(self):
        type(self).stops.append(self.index)
        if self.index == 1:
            raise asyncio.CancelledError()   # what Fetcher.close() let escape

    async def anext(self):
        if self.index == 1:
            raise RuntimeError("broker hiccup ends the round")
        await asyncio.sleep(3600)

    scripted = _scripted(stop=stop, __anext__=anext)
    reached, alive = asyncio.run(_until_second_consumer(monkeypatch, scripted))
    assert reached, "supervisor died on a stray CancelledError out of stop()"
    assert alive
    assert main.CONSUMER_STRAY_CANCELS["stop"] == 1
    assert len(scripted.created) >= 2


def test_stray_cancel_from_start_retries(monkeypatch):
    _fast(monkeypatch)

    async def start(self):
        if self.index == 1:
            raise asyncio.CancelledError()

    scripted = _scripted(start=start)
    reached, alive = asyncio.run(_until_second_consumer(monkeypatch, scripted))
    assert reached, "a stray CancelledError out of start() must retry"
    assert alive
    assert main.CONSUMER_STRAY_CANCELS["start"] == 1
    assert main.CONSUMER_START_FAILURES == 1
    assert LAST_ERROR_BEFORE_RETRY == ["StrayCancelledError: stray_cancel@start"]


def test_stray_cancel_from_commit_restarts(monkeypatch):
    _fast(monkeypatch)
    monkeypatch.setattr(main, "CORR_COMMIT_EVERY_N", 1)
    monkeypatch.setattr(main, "CORR_COMMIT_EVERY_S", 0.0)

    async def fake_handle(topic, event):
        return None

    monkeypatch.setattr(main, "handle", fake_handle)

    class Msg:
        topic, partition, offset = "netops.metrics", 0, 7
        value: ClassVar[bytes] = b'{"k": 1}'

    async def commit(self):
        if self.index == 1:
            raise asyncio.CancelledError()

    async def anext(self):
        if self.index == 1:
            return Msg()
        await asyncio.sleep(3600)

    scripted = _scripted(commit=commit, __anext__=anext)
    reached, alive = asyncio.run(_until_second_consumer(monkeypatch, scripted))
    assert reached, "a stray CancelledError out of commit() must restart the round"
    assert alive
    assert main.CONSUMER_STRAY_CANCELS["commit"] == 1
    assert main.CONSUMER_RESTARTS == 1
    assert LAST_ERROR_BEFORE_RETRY == ["StrayCancelledError: stray_cancel@commit"]


def test_stray_cancel_from_the_iterator_restarts(monkeypatch):
    """A stray from an unwrapped site (the fetch iterator) is classified by the
    round's own handler."""
    _fast(monkeypatch)

    async def anext(self):
        if self.index == 1:
            raise asyncio.CancelledError()
        await asyncio.sleep(3600)

    scripted = _scripted(__anext__=anext)
    reached, alive = asyncio.run(_until_second_consumer(monkeypatch, scripted))
    assert reached
    assert alive
    assert main.CONSUMER_STRAY_CANCELS["round"] == 1
    assert main.CONSUMER_RESTARTS == 1


def test_real_cancel_still_shuts_down_cleanly(monkeypatch):
    """A REQUESTED cancellation is still the shutdown: the task ends cancelled,
    stop() runs exactly once, no restart, nothing counted as stray."""
    _fast(monkeypatch)
    exits: list[int] = []
    monkeypatch.setattr(main.os, "_exit", exits.append)

    async def stop(self):
        type(self).stops.append(self.index)

    scripted = _scripted(stop=stop)
    monkeypatch.setattr(main, "AIOKafkaConsumer", scripted)

    async def scenario() -> asyncio.Task:
        task = asyncio.create_task(main.consume())
        for _ in range(100):
            if main.CONSUMER_RUNNING:
                break
            await asyncio.sleep(0.01)
        assert main.CONSUMER_RUNNING
        task.cancel()
        try:
            await asyncio.wait_for(task, timeout=2.0)
        except asyncio.CancelledError:
            pass
        return task

    task = asyncio.run(scenario())
    assert task.cancelled()
    assert scripted.stops == [1], scripted.stops
    assert len(scripted.created) == 1
    assert sum(main.CONSUMER_STRAY_CANCELS.values()) == 0
    assert main.CONSUMER_RESTARTS == 0
    assert exits == []


def test_real_cancel_during_backoff_ends_the_supervisor(monkeypatch):
    """The post-round block now sits inside a try: a REQUESTED cancel during the
    backoff sleep must still leave the loop (and build no second consumer)."""
    _fast(monkeypatch)

    async def stop(self):
        type(self).stops.append(self.index)

    async def anext(self):
        raise RuntimeError("round fails")

    scripted = _scripted(stop=stop, __anext__=anext)
    monkeypatch.setattr(main, "AIOKafkaConsumer", scripted)

    async def scenario() -> asyncio.Task:
        task = asyncio.create_task(main.consume())
        for _ in range(100):
            if scripted.stops:
                break
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.05)            # now inside the 1 s backoff sleep
        task.cancel()
        try:
            await asyncio.wait_for(task, timeout=2.0)
        except asyncio.CancelledError:
            pass
        return task

    task = asyncio.run(scenario())
    assert task.cancelled()
    assert scripted.stops == [1]
    assert len(scripted.created) == 1
    assert sum(main.CONSUMER_STRAY_CANCELS.values()) == 0


def test_stop_bounded_reraises_only_a_requested_cancel():
    class Stray:
        async def stop(self):
            raise asyncio.CancelledError()

    class Hangs:
        async def stop(self):
            await asyncio.sleep(3600)

    async def scenario():
        await main._stop_bounded(Stray())              # absorbed: no raise
        t = asyncio.create_task(main._stop_bounded(Hangs()))
        await asyncio.sleep(0.01)
        t.cancel()
        try:
            await t
        except asyncio.CancelledError:
            return True
        return False

    assert asyncio.run(scenario()), "a requested cancel must propagate"
    assert main.CONSUMER_STRAY_CANCELS["stop"] == 1


def test_pinned_real_aiokafka_fetcher_close_stray_cancel(monkeypatch):
    """Regression pin on the REAL library path (aiokafka 0.11.0
    `Fetcher.close()` -> `x.cancel(); await x` while the fetch task sleeps out
    its retry backoff in `except KafkaError`). stop() drives that exact code.

    On 0.11.0 the stray MUST be observed at `stop` (proving the repro still
    reproduces) and the supervisor must survive it. A future aiokafka that fixes
    this upstream (0.16.0: "unexpected CancelledError during consumer shutdown
    after connection failures") raises nothing there; the survival assertion
    still holds and only the stray-count assertion is version-gated."""
    import types

    import aiokafka
    import aiokafka.errors as kafka_errors
    from aiokafka.consumer.fetcher import Fetcher

    monkeypatch.setattr(main, "CONSUMER_STOP_TIMEOUT_S", 2.0)
    monkeypatch.setattr(main, "CONSUMER_START_TIMEOUT_S", 1.0)

    class FailingClient:
        async def send(self, node_id, request):
            await asyncio.sleep(0)
            raise kafka_errors.RequestTimedOutError()

    async def stop(self):
        if self.index != 1:
            return
        fetcher_state = types.SimpleNamespace(_client=FailingClient(), _retry_backoff=5.0)
        pending = asyncio.ensure_future(
            Fetcher._proc_fetch_request(fetcher_state, None, 1, None))
        await asyncio.sleep(0.05)   # the fetch failed: now in the retry-backoff sleep
        idle = asyncio.ensure_future(asyncio.sleep(3600))
        fake = types.SimpleNamespace(
            _closed=False, _fetch_task=idle, _fetch_waiters=set(),
            _pending_tasks={pending}, _notify=lambda w: None)
        await Fetcher.close(fake)

    async def anext(self):
        if self.index == 1:
            raise RuntimeError("connection failure ends the round")
        await asyncio.sleep(3600)

    scripted = _scripted(stop=stop, __anext__=anext)
    reached, alive = asyncio.run(_until_second_consumer(monkeypatch, scripted))
    assert reached, "supervisor died on the real aiokafka Fetcher.close stray cancel"
    assert alive
    if aiokafka.__version__ == "0.11.0":
        assert main.CONSUMER_STRAY_CANCELS["stop"] == 1, (
            "aiokafka 0.11.0's Fetcher.close no longer raised the stray cancel — "
            "the regression pin no longer exercises the incident path")


def test_aiokafka_pin_is_deliberate():
    """D5 (owner 2026-12-12): stay on aiokafka 0.11.0. This is a TRIPWIRE, not
    a version check for its own sake: whoever bumps the pin lands here and must
    (1) confirm the new version still drives the incident path through
    `test_pinned_real_aiokafka_fetcher_close_stray_cancel` (or carries the
    upstream fix, released only as 0.16.0 — unreleased at the time of writing),
    (2) re-run this file and test_intake_deadline.py, then (3) update EXPECTED.
    Both the human-edited pin and the hash-locked file must agree, and the pin
    must keep its reason next to it."""
    import os
    import re

    import aiokafka

    expected = "0.11.0"
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "requirements.in"), encoding="utf-8") as fh:
        req_in = fh.read()
    with open(os.path.join(here, "requirements.txt"), encoding="utf-8") as fh:
        req_txt = fh.read()
    pins_in = re.findall(r"^aiokafka==(\S+)", req_in, re.MULTILINE)
    pins_txt = re.findall(r"^aiokafka==(\S+)", req_txt, re.MULTILINE)
    assert pins_in == [expected] and pins_txt == [expected], (
        f"aiokafka pin moved ({pins_in} / {pins_txt}); see this test's docstring "
        "before bumping (incident 2026-12-09, owner decision D5)")
    # The comment block directly above the pin (consecutive `#` lines).
    lines = req_in[:req_in.index("aiokafka==")].splitlines()
    block: list[str] = []
    while lines and lines[-1].startswith("#"):
        block.insert(0, lines.pop())
    reason = "\n".join(block)
    assert all(k in reason for k in ("D5", "0.16.0", "2026-12-09")), (
        "the pin lost the comment that says why it must not be bumped blindly")
    assert aiokafka.__version__ == expected, (
        f"the test environment runs aiokafka {aiokafka.__version__}, not the "
        f"pinned {expected}: the pinned-path regression test is not testing "
        "what ships")


# ── lifespan tasks: death outside shutdown is fatal and loud ─────────────────


def _exit_recorders(monkeypatch):
    exits: list[int] = []
    dumps: list[bool] = []
    monkeypatch.setattr(main.os, "_exit", exits.append)
    monkeypatch.setattr(main.faulthandler, "dump_traceback",
                        lambda all_threads=False, **_: dumps.append(all_threads))
    return exits, dumps


def test_lifespan_task_death_outside_shutdown_exits_70(monkeypatch, caplog):
    exits, dumps = _exit_recorders(monkeypatch)

    async def boom():
        raise RuntimeError("loop task blew up")

    async def idle():
        await asyncio.sleep(3600)

    async def scenario():
        dead = asyncio.create_task(boom(), name="consume")
        dead.add_done_callback(main._lifespan_task_done)
        cancelled = asyncio.create_task(idle(), name="engine_loop")
        cancelled.add_done_callback(main._lifespan_task_done)
        await asyncio.sleep(0.01)
        cancelled.cancel()
        await asyncio.sleep(0.01)

    with caplog.at_level("CRITICAL", logger=main.log.name):
        asyncio.run(scenario())
    assert exits == [70, 70], "an exception AND a cancel outside shutdown are fatal"
    assert dumps == [True, True], "every thread's stack is dumped before the exit"
    text = caplog.text
    assert "lifespan task consume ENDED" in text and "RuntimeError" in text
    assert "lifespan task engine_loop ENDED" in text and "cancelled" in text


def test_lifespan_task_return_and_shutdown_are_not_fatal(monkeypatch):
    exits, dumps = _exit_recorders(monkeypatch)

    async def returns():
        return None   # engine_loop / cloud_log_tailer switched off

    async def boom():
        raise RuntimeError("dies during teardown")

    async def scenario():
        t = asyncio.create_task(returns(), name="cloud_log_tailer")
        t.add_done_callback(main._lifespan_task_done)
        await asyncio.sleep(0.01)
        main.LIFESPAN_SHUTTING_DOWN = True
        t2 = asyncio.create_task(boom(), name="batch_flush_loop")
        t2.add_done_callback(main._lifespan_task_done)
        await asyncio.sleep(0.01)
        t2.exception()   # retrieved: no "exception never retrieved" noise

    asyncio.run(scenario())
    assert exits == [] and dumps == []


def _stub_lifespan(monkeypatch, tasks: dict):
    """Drive the REAL `main.lifespan` with the loop tasks replaced; `tasks`
    maps a task function name to its replacement coroutine function."""
    class _CH:
        async def close(self):
            return None

    stub = _CH()
    monkeypatch.setattr(main, "ch", stub)
    monkeypatch.setattr(main, "CH", lambda *a, **k: stub)
    monkeypatch.setattr(main, "dlq_startup_check", lambda: None)
    monkeypatch.setattr(main, "gc_tune_startup", lambda: None)
    monkeypatch.setattr(main.diagnostics, "start", lambda: None)
    monkeypatch.setattr(main.diagnostics, "enabled", lambda: False)
    monkeypatch.setattr(main, "_start_health_sidecar", lambda: None)
    monkeypatch.setattr(main, "_evidence_ensure_consumer", lambda: None)

    async def idle():
        await asyncio.Event().wait()

    async def nothing(*a, **k):
        return {}

    for name in ("consume", "engine_loop", "cloud_log_tailer", "batch_flush_loop",
                 "loop_lag_watchdog", "health_snapshot_loop"):
        monkeypatch.setattr(main, name, tasks.get(name, idle))
    monkeypatch.setattr(main, "_evidence_stop", nothing)
    monkeypatch.setattr(main, "_shutdown_handoff_flush", nothing)
    monkeypatch.setattr(main.SIGNAL_BATCH, "flush", nothing)
    monkeypatch.setattr(main, "offload_stop", nothing)


def _run_real_lifespan(body_s: float = 0.05):
    async def enter():
        async with main.lifespan(None):
            await asyncio.sleep(body_s)
    asyncio.run(enter())


def test_real_lifespan_normal_shutdown_never_exits(monkeypatch):
    exits, _ = _exit_recorders(monkeypatch)
    _stub_lifespan(monkeypatch, {})
    _run_real_lifespan()
    assert exits == [], "the cancellations of a normal shutdown are not a fault"
    assert main.LIFESPAN_SHUTTING_DOWN is True


def test_real_lifespan_consume_death_exits(monkeypatch, caplog):
    """The incident shape end to end: `consume` ends cancelled while the process
    is serving. Before the fix nothing noticed for two hours."""
    exits, dumps = _exit_recorders(monkeypatch)

    async def consume_dies():
        await asyncio.sleep(0.01)
        raise asyncio.CancelledError()

    _stub_lifespan(monkeypatch, {"consume": consume_dies})
    with caplog.at_level("CRITICAL", logger=main.log.name):
        _run_real_lifespan(body_s=0.1)
    assert exits == [70]
    assert dumps == [True]
    assert "lifespan task consume ENDED outside shutdown (cancelled)" in caplog.text


# ── SIGUSR1 forensics ────────────────────────────────────────────────────────


def test_sigusr1_dumps_asyncio_tasks_and_process_survives(caplog):
    import os
    import signal

    async def parked_somewhere_specific():
        await asyncio.sleep(3600)

    async def scenario():
        loop = asyncio.get_running_loop()
        parked = asyncio.create_task(parked_somewhere_specific(), name="parked-task")
        installed = main._install_sigusr1_forensics(loop)
        try:
            assert installed, "main thread + running loop: the asyncio half installs"
            os.kill(os.getpid(), signal.SIGUSR1)
            for _ in range(100):
                if "SIGUSR1 forensics" in caplog.text:
                    break
                await asyncio.sleep(0.01)
        finally:
            main._uninstall_sigusr1_forensics(loop, installed)
            parked.cancel()

    with caplog.at_level("WARNING", logger=main.log.name):
        asyncio.run(scenario())
    text = caplog.text
    assert "SIGUSR1 forensics" in text
    assert "--- task parked-task" in text
    # The await chain reaches the line that is actually parked, not just the
    # outermost frame Task.print_stack would show.
    assert "parked_somewhere_specific" in text


# ── exported: counters, gauge, /healthz ──────────────────────────────────────


def test_stray_counter_and_down_gauge_are_exported(monkeypatch):
    main.CONSUMER_STRAY_CANCELS["stop"] = 2
    main.CONSUMER_RUNNING = False
    main.CONSUMER_STARTS = 1
    main.CONSUMER_DOWN_SINCE = main.time.monotonic() - 42.0
    text = main._metrics_text()
    assert '# TYPE corr_consumer_stray_cancel_total counter' in text
    assert 'corr_consumer_stray_cancel_total{site="stop"} 2' in text
    for site in main.CONSUMER_STRAY_CANCEL_SITES:
        assert f'corr_consumer_stray_cancel_total{{site="{site}"}}' in text
    line = next(ln for ln in text.splitlines()
                if ln.startswith("corr_consumer_down_seconds "))
    assert 41.0 <= float(line.split()[1]) <= 60.0, line

    body = main._health_payload()
    assert 41.0 <= body["consumer_down_s"] <= 60.0
    # Tracker 174: the sidecar still answers 200, degradation rides in the body.
    monkeypatch.setattr(main, "_HEALTH_SNAPSHOT", None)   # restored after the test
    main._publish_health_snapshot()
    status, _, raw = main._sidecar_response("/healthz")
    assert status == 200
    assert b'"consumer_down_s"' in raw


def test_consumer_down_s_is_zero_while_running_and_before_supervision():
    assert main._health_payload()["consumer_down_s"] == 0.0     # never supervised
    main.CONSUMER_DOWN_SINCE = main.time.monotonic() - 10.0
    main.CONSUMER_RUNNING = True
    assert main.consumer_down_seconds() == 0.0
    assert main._health_payload()["consumer_down_s"] == 0.0


def test_consumer_down_since_tracks_rounds(monkeypatch):
    """Stamped when consume() begins, cleared on a successful start, re-stamped
    when the round ends."""
    _fast(monkeypatch)

    async def anext(self):
        if self.index == 1:
            raise RuntimeError("round fails")
        await asyncio.sleep(3600)

    scripted = _scripted(__anext__=anext)
    seen: list = []

    async def scenario():
        monkeypatch.setattr(main, "AIOKafkaConsumer", scripted)
        task = asyncio.create_task(main.consume())
        await asyncio.sleep(0)
        seen.append(("boot", main.CONSUMER_DOWN_SINCE is not None))
        for _ in range(100):
            if main.CONSUMER_RESTARTS:
                break
            await asyncio.sleep(0.01)
        seen.append(("after_fail", main.consumer_down_seconds() >= 0.0
                     and main.CONSUMER_DOWN_SINCE is not None))
        for _ in range(300):
            if main.CONSUMER_RUNNING:
                break
            await asyncio.sleep(0.01)
        seen.append(("running", main.CONSUMER_DOWN_SINCE is None
                     and main.consumer_down_seconds() == 0.0))
        task.cancel()
        try:
            await asyncio.wait_for(task, timeout=2.0)
        except asyncio.CancelledError:
            pass
        seen.append(("stopped", main.CONSUMER_DOWN_SINCE is not None))

    asyncio.run(scenario())
    assert seen == [("boot", True), ("after_fail", True), ("running", True),
                    ("stopped", True)], seen
