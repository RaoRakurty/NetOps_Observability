# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Shared test fixtures for the correlation suite.

The consume-loop ClickHouse writes are BATCHED (main.SIGNAL_BATCH, perf defect
#2): a handler no longer awaits its own insert, so rows a test produced but
never flushed would otherwise linger in the module-level batcher and surface in
a LATER test's fake ClickHouse — cross-test contamination. This autouse fixture
makes every test hermetic: pending rows are dropped on entry and on exit.
Tests that assert rows LANDED flush explicitly (``main.SIGNAL_BATCH.flush()``)
after driving the handler, exactly as the consume loop does before an offset
commit.
"""
from __future__ import annotations

import json
import os
import platform
import sys
import time
from pathlib import Path

import pytest

import catalog
import main
import signals

_ran: list[str] = []  # the tests of this run, in order: a failure can depend on its predecessors


def pytest_runtest_logreport(report):
    """With TEST_FAILURE_LOG set, a failure leaves a record that lets someone repeat it.

    An intermittent failure of 2026-12 could not be investigated because only its
    count survived. The record holds the name, the seed, the versions, the load, the
    tests that ran before it, and its output; TEST_FAILURE_RETRY=1 marks a rerun, whose
    passes are recorded as well.
    """
    if report.when == "setup":
        _ran.append(report.nodeid)
    retry = os.environ.get("TEST_FAILURE_RETRY") == "1"
    out = os.environ.get("TEST_FAILURE_LOG")
    if not out or not (report.failed or (retry and report.when == "call")):
        return
    record = {
        "test": report.nodeid, "phase": report.when, "outcome": report.outcome, "retry": retry,
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "duration_s": round(report.duration, 3),
        "hash_seed": os.environ.get("PYTHONHASHSEED", "random, not recorded"),
        "python": sys.version.split()[0], "pytest": pytest.__version__, "platform": platform.platform(),
        "cpus": os.cpu_count(), "load": [round(x, 2) for x in os.getloadavg()], "tz": time.strftime("%Z"),
        "ci_run": os.environ.get("GITHUB_RUN_ID", ""), "commit": os.environ.get("GITHUB_SHA", ""),
        "ran_before": _ran[-21:-1], "output": report.longreprtext[-20_000:],
        "captured": report.capstdout[-10_000:] + report.capstderr[-10_000:] + report.caplog[-10_000:],
    }
    Path(out).mkdir(parents=True, exist_ok=True)
    with open(Path(out) / "failures.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "perf_canary: bounded WALL-CLOCK catastrophic-regression canary "
        "(perf-nightly rung, not the PR gate); collected but skipped unless "
        "PERF_CANARY=1",
    )


def pytest_collection_modifyitems(config, items):
    """perf_canary tests measure wall-clock time, so unlike the rest of the
    suite (operation-count based, runner-speed independent) they are opted
    INTO, not out of: perf-nightly.yml sets PERF_CANARY=1. Everywhere else —
    the blocking correlation-ci PR gate included — they show up as explicit
    skips, never as silent timing hazards on a busy 2-core runner."""
    if os.environ.get("PERF_CANARY") == "1":
        return
    skip = pytest.mark.skip(
        reason="wall-clock canary: set PERF_CANARY=1 (perf-nightly rung)")
    for item in items:
        if "perf_canary" in item.keywords:
            item.add_marker(skip)


@pytest.fixture(autouse=True)
def _hermetic_signal_batch():
    main.SIGNAL_BATCH.drop_pending()
    yield
    main.SIGNAL_BATCH.drop_pending()


@pytest.fixture(autouse=True)
def _hermetic_origin_rule():
    """A test that turns the one-device rule on or off leaves the default for the next one."""
    was = signals.origin_observer_enabled()
    yield
    signals.set_origin_observer(was)


@pytest.fixture(autouse=True)
def _hermetic_stream_clock():
    """Tracker 165: retention now runs on per-tenant STREAM watermarks, which
    are module-level state like the window itself.

    A suite that clears WINDOW_BUFFER but leaves TENANT_WATERMARK behind hands
    the next test a stream clock that is already far ahead of the signals it
    loads — so its evidence is expired the moment it prunes, and the failure
    surfaces somewhere unrelated. That is exactly the cross-test contamination
    the batcher fixture above exists to prevent, so it gets the same treatment:
    cleared on entry AND exit, for every test, whether or not it touches
    retention.
    """
    # Some suites REPLACE the window deques outright (direct assignment rather
    # than monkeypatch) to get a small maxlen. That leaks a 200-entry window
    # into every later test, which then cannot load enough signals to exercise
    # anything. Snapshot the objects and put them back.
    _orig = (main.WINDOW_BUFFER, main._BUFFERED_ID_ORDER, main._BUFFERED_IDS)
    main.TENANT_WATERMARK.clear()
    # tracker 166 adds two more window-scoped structures with the same hazard:
    # the processed frontier and the carried-edge cache. A suite that clears the
    # window but leaves these behind hands the next test signals that are
    # already "processed" and edges for nodes it never loaded.
    main._PROCESSED_IDS.clear()
    main._TENANT_EDGES.clear()
    # Co-partitioning health gates stream-time expiry (tracker 165 phase 2):
    # a suite that drives a divergent rebalance and leaves the flag false makes
    # every later test's retention silently stop expiring.
    main.COPARTITION_OK = True
    # Explicit storm mode (design 2026-08-28): _storm_state is a HYSTERETIC latch
    # in module state, and a test that fills a storm-sized window flips it True.
    # Under a DECLARED storm, window eviction is severity-aware (§4), so a leaked
    # latch would silently change a later test's FIFO-eviction premise. Same class
    # as the window/watermark leaks above — reset on entry AND exit, every test.
    main._STORM_ACTIVE = False
    # The write-amplification window closes on the wall clock (CORR_WA_FLUSH_S). Left
    # running, a slow suite closes it inside whichever test runs next, which then
    # sees one insert it did not make.
    main._WA_WINDOW_START = None
    main.TENANT_WA.clear()
    yield
    # A test that drives a rebalance leaves this process owning only some
    # partitions; a later test's cases then belong to "another worker" and are not
    # written.
    main.CONSUMER_ASSIGNMENT.clear()
    main.CONSUMER_PARTITION_TOTALS.clear()
    main.CONSUMER_PARTITION_ACQUIRED_AT.clear()
    main.CONSUMER_ASSIGNMENT_SEEN = False
    main.WINDOW_BUFFER, main._BUFFERED_ID_ORDER, main._BUFFERED_IDS = _orig
    main.WINDOW_BUFFER.clear()
    main._BUFFERED_ID_ORDER.clear()
    main._BUFFERED_IDS.clear()
    main.TENANT_WATERMARK.clear()
    main._PROCESSED_IDS.clear()
    main._TENANT_EDGES.clear()
    main.COPARTITION_OK = True
    main._STORM_ACTIVE = False


@pytest.fixture(autouse=True)
def _hermetic_consumer_supervision():
    """The consumer-supervision counters are module state with the same
    cross-test hazard as the window above — and, since 2026-09-02, they DECIDE
    /healthz `status`.

    Any suite that drives `main.consume()` (test_consumer_supervisor,
    test_optional_lane_subscription, ...) leaves CONSUMER_STARTS/RESTARTS
    non-zero and CONSUMER_RUNNING False, i.e. "the consumer was started and is
    not consuming" — which is exactly what `subscription_health()` reports as
    degraded. A later suite asserting a healthy payload would then fail for a
    reason that has nothing to do with it. Reset on entry AND exit, every test,
    like every other module-level structure here.
    """
    def clear():
        main.CONSUMER_RUNNING = False
        main.CONSUMER_STARTS = 0
        main.CONSUMER_START_FAILURES = 0
        main.CONSUMER_RESTARTS = 0
        main.CONSUMER_LAST_ERROR = ""
        main.CONSUMER_DOWN_SINCE = None
        main.INTAKE.reset()
        for site in main.CONSUMER_STRAY_CANCELS:
            main.CONSUMER_STRAY_CANCELS[site] = 0
        main.LIFESPAN_SHUTTING_DOWN = False
        main.EVIDENCE_TOPIC_REPROBES = 0
        main.EVIDENCE_TOPIC_RESUBSCRIBES = 0
        main.EVIDENCE_TOPICS_DROPPED.clear()
        main.SUBSCRIBED_TOPICS[:] = list(main.TOPICS)
    clear()
    yield
    clear()


@pytest.fixture
def legacy_rules():
    """The rules from before the significance registry decided what opens a case. A running
    engine never uses them (owner 2026-12-27); replay does, for a case they wrote. A test
    asks for them when they are its subject, by name, never by default."""
    was = signals.significance_enabled()
    signals.set_significance(False)
    yield
    signals.set_significance(was)


@pytest.fixture(params=["the current rules", "the older rules"])
def rule_set(request):
    """Both rule sets in turn, for a test that compares the catalogue with and without one
    change: what a running engine decides must be covered, not only what replay reads.
    Yields the loader that turns an edited template list into a catalogue of that set."""
    was, current = signals.significance_enabled(), request.param == "the current rules"
    signals.set_significance(current)

    def load(raw):
        if not current:
            return catalog.load_catalog(raw)
        return catalog.Catalog(
            templates=catalog.load_catalog(catalog.apply_significance_catalog(raw)).templates, significance=True)

    yield load
    signals.set_significance(was)
