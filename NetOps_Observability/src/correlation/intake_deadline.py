# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Kafka intake PROGRESS DEADLINE (owner decision D1, 2026-12-12).

WHY. On 2026-12-09 the engine's Kafka intake stopped for two hours while the
process, its event loop and its health sidecar all kept running: Docker read the
container `healthy` (by design, tracker 174) and nothing inside the process
asked the one question that mattered — *is the intake still moving?* The
specific crash path (aiokafka 0.11.0's stray CancelledError) is fixed, and a
loop task that ENDS is now fatal (`main._lifespan_task_done`). What remained is
the class that does not end: an intake that is still "running" but WEDGED — a
handler await that never returns, an aiokafka fetcher that stopped fetching, a
rejoin that never completes, an event loop that stopped turning.

This module is the deadline for that class. If the intake makes no progress for
`deadline_s` (default 300 s) while it should be running, the process logs one
structured CRITICAL line, dumps every thread (and, when the loop still turns,
every asyncio task's await chain) and exits non-zero, so the container's restart
policy brings a fresh engine back (replay from the last commit; dedup absorbs
it). A restart is the remedy a wedged PROCESS needs; it is not a remedy for an
absent broker, so a broker that refuses TCP connections defers the exit.

PROGRESS, precisely. The intake made progress at time t when ANY of:

  * a record was handled — the handler returned and the offset entered the
    commit ledger (`end_record`);
  * a FETCH ROUND completed for the assignment: the highest
    `AIOKafkaConsumer.last_poll_timestamp(tp)` over the assigned partitions
    changed. aiokafka stamps it on every successful fetch RESPONSE, including an
    EMPTY one (fetcher `_proc_fetch_request`: `tp_state.timestamp = now_ms` for
    every NoError partition), so an idle topic whose polls succeed IS progress,
    and a fetcher that stopped fetching is not. Compared with `!=`, not `>`, so a
    wall-clock step backwards is still a change;
  * a supervision round began (`note_progress` at every consumer.start()
    attempt). While the broker is unreachable the supervisor cycles start() ->
    backoff (each step bounded: start <= CONSUMER_START_TIMEOUT_S, stop <=
    CONSUMER_STOP_TIMEOUT_S, backoff <= 60 s), so a Kafka outage restart-loop
    storm is progress of the SUPERVISOR and never trips the deadline — the
    in-process retry loop is the right remedy there, and an exit would only
    throw the engine's window away to land in the same loop.

and, overriding all three, a record whose handling began at T and has not
finished means NO progress since T (`handling_since`): fetch rounds on other,
idle partitions keep completing while one handler is stuck, and they must not
mask it.

WHY 300 s. It equals the consumer's `max_poll_interval` (CORR_MAX_POLL_INTERVAL_MS,
300000): the engine already treats a gap between polls longer than that as a
real wedge (the member leaves the group), worst legitimate handler + commit gap
~90 s. The deadline only adds the remedy the group protocol cannot give: a
fresh process.

NOT ARMED while: the deadline is 0 (disabled); the process is shutting down;
supervision has not begun; or this replica holds ZERO partitions after a
completed assignment ("idle" replica beyond BUS_PARTITIONS — legitimately idle
forever; `CorrelationReplicaIdle` owns it).

WHERE IT RUNS. On its own daemon THREAD, not as an asyncio task: an in-loop
watchdog cannot run while the loop is wedged, which is exactly when it is
needed (the lesson of `diagnostics.py` and of the 2026-09-02 / 2026-12-09
monitors that died with the thing they monitored). The thread reads plain
scalars the loop writes (atomic under the GIL), samples the consumer's fetch
timestamps (attribute reads, guarded), probes the broker with a bounded
blocking TCP connect, and exits with `os._exit` — none of which needs the loop.

BROKER OUTAGE BEHAVIOUR, end to end:
  1. consumer NOT running (start() failing): supervisor rounds stamp progress
     every <= ~3 min -> never trips, however long the outage.
  2. consumer running when the broker vanishes: fetch rounds stop, the clock
     runs; at the deadline the thread probes the bootstrap servers. Refused /
     timed out -> DEFERRED (counted, logged once per transition), re-checked
     every tick. When the broker returns, aiokafka resumes fetching -> progress.
     If the broker accepts TCP but our intake still does not move -> the wedge
     this exists for -> exit; the restarted engine is then in case 1.
  So a broker outage costs at most ONE restart, and only when the broker
  answers TCP while our client stays stuck.
"""
from __future__ import annotations

import logging
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

log = logging.getLogger("correlation.intake_deadline")

DEFAULT_DEADLINE_S = 300.0
DEFAULT_CHECK_S = 10.0
DEFAULT_PROBE_TIMEOUT_S = 5.0
# EX_TEMPFAIL (sysexits.h): "temporary failure, retry" — the same convention
# vector-router's cx-lane-watch.sh uses for its own wedged-consumer self-restart.
# Distinct from main.LIFESPAN_TASK_EXIT_CODE (70, a loop task ENDED) so `docker
# inspect` alone tells the two apart.
EXIT_CODE = 75
# How many bootstrap servers one probe tries (each bounded by the probe timeout).
MAX_PROBE_SERVERS = 3

# The closed set of states the gauge/healthz report.
DISABLED = "disabled"
SHUTTING_DOWN = "shutting_down"
NOT_SUPERVISING = "not_supervising"
IDLE_REPLICA = "idle_replica"
PROGRESSING = "progressing"
STALLED = "stalled"
DEFERRED = "deferred_broker_unreachable"
STATES: tuple[str, ...] = (DISABLED, SHUTTING_DOWN, NOT_SUPERVISING, IDLE_REPLICA,
                           PROGRESSING, STALLED, DEFERRED)


class IntakeProgress:
    """Progress stamps shared between the event loop (writer) and the deadline
    thread (reader). Plain scalars only: a read or a write of one is atomic under
    the GIL, so the hot path takes no lock. Monotonic seconds throughout, except
    `fetch_mark_ms`, which is aiokafka's own wall-clock millisecond stamp and is
    only ever compared for CHANGE."""

    def __init__(self) -> None:
        self.progress_at: float | None = None
        self.handling_since: float | None = None
        self.fetch_mark_ms: int | None = None
        self.consumer: object | None = None
        self.since_progress_s: float = 0.0
        self.state: str = NOT_SUPERVISING
        self.deferred_total: int = 0
        self.trips: int = 0
        self.tick_failures: int = 0

    def reset(self) -> None:
        """Back to the never-supervised state (tests; one instance per process)."""
        self.progress_at = None
        self.handling_since = None
        self.fetch_mark_ms = None
        self.consumer = None
        self.since_progress_s = 0.0
        self.state = NOT_SUPERVISING
        self.deferred_total = 0
        self.trips = 0
        self.tick_failures = 0

    # ── writers (event loop) ────────────────────────────────────────────────
    def note_progress(self, now: float) -> None:
        """A supervision round began (or supervision itself did)."""
        self.progress_at = now

    def set_consumer(self, consumer: object | None) -> None:
        """The consumer whose fetch rounds count. A new consumer's partition
        state starts empty, so the previous mark means nothing to it."""
        self.consumer = consumer
        self.fetch_mark_ms = None

    def begin_record(self, now: float) -> None:
        self.handling_since = now

    def end_record(self, now: float) -> None:
        self.progress_at = now
        self.handling_since = None

    def abandon_record(self) -> None:
        """The round ended mid-record (it failed); the next round's start is
        the next progress."""
        self.handling_since = None

    # ── reader side (deadline thread) ───────────────────────────────────────
    def note_fetch(self, mark_ms: int | None, now: float) -> bool:
        """Record a fetch-round sample; True when it proves a new round."""
        if mark_ms is None or mark_ms == self.fetch_mark_ms:
            return False
        first = self.fetch_mark_ms is None
        self.fetch_mark_ms = mark_ms
        if first:
            # The first sample of a consumer only establishes the baseline: a
            # stale stamp from before a wedge must not read as fresh progress.
            # Its round start already stamped progress.
            return False
        self.progress_at = now
        return True


@dataclass(frozen=True)
class Verdict:
    state: str
    since_progress_s: float


def judge(*, now: float, deadline_s: float, progress_at: float | None,
          handling_since: float | None, idle_replica: bool,
          shutting_down: bool) -> Verdict:
    """PURE: is the intake past its progress deadline? (see module doc)."""
    if deadline_s <= 0:
        return Verdict(DISABLED, 0.0)
    if shutting_down:
        return Verdict(SHUTTING_DOWN, 0.0)
    if progress_at is None:
        return Verdict(NOT_SUPERVISING, 0.0)
    if idle_replica and handling_since is None:
        return Verdict(IDLE_REPLICA, 0.0)
    anchor = progress_at if handling_since is None else min(progress_at, handling_since)
    since = max(0.0, now - anchor)
    return Verdict(STALLED if since >= deadline_s else PROGRESSING, since)


def sample_fetch_mark(consumer: object) -> tuple[int | None, int]:
    """(highest last_poll_timestamp over the assigned partitions, number of
    assigned partitions). Read from a foreign thread, so every access is
    guarded: a rebalance mid-read (`assert is_assigned`, a set resized while
    iterated) yields "no sample" (None, -1), never an exception and never a
    fake progress."""
    try:
        tps = list(consumer.assignment())  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 — a foreign-thread read; absence is the answer
        return None, -1
    best: int | None = None
    for tp in tps:
        try:
            ts = consumer.last_poll_timestamp(tp)  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001, S112 — unassigned mid-read: skip this partition
            continue
        if isinstance(ts, int) and (best is None or ts > best):
            best = ts
    return best, len(tps)


def parse_bootstrap(servers: str) -> list[tuple[str, int]]:
    """'kafka:9092,[::1]:9094' -> [('kafka', 9092), ('::1', 9094)]. Entries
    without a usable port are skipped (never guessed)."""
    out: list[tuple[str, int]] = []
    for raw in servers.split(","):
        item = raw.strip()
        if "://" in item:
            item = item.split("://", 1)[1]
        host, sep, port = item.rpartition(":")
        if not sep or not host or not port.isdigit():
            continue
        host = host.strip("[]")
        out.append((host, int(port)))
    return out


def broker_reachable(servers: str, timeout: float,
                     connect: Callable[..., socket.socket] = socket.create_connection,
                     ) -> bool:
    """True when ANY of the first MAX_PROBE_SERVERS bootstrap servers accepts a
    TCP connection inside `timeout` (§9: bounded). Deliberately independent of
    the consumer's own (possibly wedged) client: it asks whether the BROKER is
    there, not whether our client can talk to it. No bytes are sent, so it
    works the same on the TLS listener. No parseable server -> True: an
    unknowable broker must not suppress the exit forever."""
    targets = parse_bootstrap(servers)[:MAX_PROBE_SERVERS]
    if not targets:
        return True
    for host, port in targets:
        try:
            conn = connect((host, port), timeout=timeout)
        except OSError:
            continue
        try:
            conn.close()
        except OSError:
            log.debug("closing the broker probe socket failed; it is discarded")
        return True
    return False


class DeadlineMonitor:
    """The deadline thread. Every dependency is injected so the whole decision
    path runs under a fake clock in tests with no thread, broker or exit."""

    def __init__(self, progress: IntakeProgress, *, deadline_s: float,
                 check_s: float,
                 sample_fetch: Callable[[object], tuple[int | None, int]],
                 idle_check: Callable[[], bool],
                 shutting_down: Callable[[], bool],
                 probe_broker: Callable[[], bool],
                 on_trip: Callable[[Verdict], None],
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.progress = progress
        self.deadline_s = deadline_s
        self.check_s = max(0.05, check_s)
        self._sample_fetch = sample_fetch
        self._idle_check = idle_check
        self._shutting_down = shutting_down
        self._probe_broker = probe_broker
        self._on_trip = on_trip
        self._clock = clock
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._tripped = False

    def tick(self) -> Verdict:
        p = self.progress
        if self._tripped:
            # on_trip exits the process in production; if it ever returns
            # (tests), act once only.
            return Verdict(STALLED, p.since_progress_s)
        now = self._clock()
        idle = False
        consumer = p.consumer
        if consumer is not None:
            mark, assigned = self._sample_fetch(consumer)
            p.note_fetch(mark, now)
            if assigned == 0 and self._idle_check():
                idle = True
        verdict = judge(now=now, deadline_s=self.deadline_s,
                        progress_at=p.progress_at, handling_since=p.handling_since,
                        idle_replica=idle, shutting_down=self._shutting_down())
        if verdict.state == IDLE_REPLICA:
            # A replica that holds nothing restarts its clock when it is given
            # a partition, not from whenever it last held one.
            p.note_progress(now)
        p.since_progress_s = verdict.since_progress_s
        prior = p.state
        if verdict.state != STALLED:
            p.state = verdict.state
            if prior == DEFERRED and verdict.state == PROGRESSING:
                log.warning("event=intake_deadline_recovered state=progressing — the "
                            "Kafka intake moved again after a deferred (broker "
                            "unreachable) stall; no restart was needed")
            return verdict
        if not self._probe_broker():
            p.deferred_total += 1
            p.state = DEFERRED
            if prior != DEFERRED:
                log.error("event=intake_deadline_deferred since_progress_s=%.0f "
                          "deadline_s=%.0f reason=broker_unreachable — the Kafka "
                          "intake has not moved past its deadline, but no "
                          "bootstrap server accepts a TCP connection; a restart "
                          "cannot cure an absent broker, so the engine stays up "
                          "and re-checks every %.0fs",
                          verdict.since_progress_s, self.deadline_s, self.check_s)
            return Verdict(DEFERRED, verdict.since_progress_s)
        if self._shutting_down() or self._stop.is_set():
            # The probe can take seconds; a shutdown that began meanwhile is
            # not a wedge, and a stopped monitor never acts.
            return Verdict(SHUTTING_DOWN, 0.0)
        p.state = STALLED
        p.trips += 1
        self._tripped = True
        self._on_trip(verdict)
        return verdict

    def _run(self) -> None:
        while not self._stop.wait(self.check_s):
            try:
                self.tick()
            except Exception:  # the monitor must outlive its own bugs (logged below)
                self.progress.tick_failures += 1
                # First failure and then once a minute-ish: loud, never a flood.
                if self.progress.tick_failures == 1 or \
                        self.progress.tick_failures % max(1, int(60 / self.check_s)) == 0:
                    log.exception("event=intake_deadline_tick_failed failures=%d — "
                                  "the intake progress deadline could not evaluate "
                                  "this tick", self.progress.tick_failures)

    def start(self) -> None:
        if self.deadline_s <= 0 or self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="intake-deadline",
                                        daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop.set()
        t = self._thread
        if t is not None:
            t.join(timeout)
        self._thread = None
