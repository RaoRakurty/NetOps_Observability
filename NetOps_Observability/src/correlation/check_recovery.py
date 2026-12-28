# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""When a failed or lossy check has recovered (engine 3.18.0).

A check reports every result; the engine stored only the bad ones. A case therefore knew
that a check failed and never that it passed again. This module reads the good results too
and says, once per failure, `probe_loss_clear`: the check passed for
``RECOVERY_INTERVALS`` measurement intervals in a row.

What it never does:

  * a MISSING result is no result. A gap longer than one interval starts the count again,
    and a check that stops reporting while it fails gives `probe_monitoring_status`
    (state `unavailable`), never a recovery;
  * the recovery is the CHECK's: one vantage, one target, one protocol and port, one site.
    It says nothing about the component that failed. That one reports for itself.

Late, repeated and out-of-order results are placed by their own time. A failure that
arrives late inside a healthy run breaks that run.

The same results say how long a finding LASTED (`lasting`). First and last bad result far
apart prove nothing: the check may have passed in between, or not have run. A run is bad
results that follow one another with none missing. A healthy result ends it, a repeat adds
nothing, and a late result never makes it longer.

The same history shows when EVERY check of one checking point fails at once (`all_failing`).
Then what they share, on the checking side, is suspect before any of the places they check.

State is per process. A check whose past is not known (the engine restarted during the
failure) reports its first complete healthy run, marked `prior_state: unknown`; it answers
an earlier stored failure and is nothing on its own. Replay never runs this module.
"""
from __future__ import annotations

import os
from bisect import bisect_left, insort
from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from statistics import median

import intermittent
from signals import Severity, Signal
from significance import IMPACT_PERSISTENCE_S, IMPACT_RESULTS, SUSTAINED_ATTR

LOSS_CLEAR = "probe_loss_clear"
#: Whether the check itself still reports. Stored for the report; never evidence of a
#: fault or a recovery, so it does not enter the engine window.
MONITORING_STATUS = "probe_monitoring_status"

RECOVERY_INTERVALS = max(1, int(os.environ.get("CORR_CHECK_RECOVERY_INTERVALS", "3")))
FLAP_FAILURES = max(2, int(os.environ.get("CORR_CHECK_FLAP_FAILURES", "3")))
FLAP_WINDOW_S = max(1.0, float(os.environ.get("CORR_CHECK_FLAP_WINDOW_S", "1800")))
#: Results closer than this share of an interval are one measurement (a retry), and a gap
#: wider than this many intervals holds a missing one.
SAME_INTERVAL = 0.5
MISSING_INTERVAL = 1.75
#: The longest gap believed while the interval of a check is not known yet.
UNKNOWN_GAP_S = 900.0
#: A check that gave no result for this many intervals (and this long) has gone silent.
SILENT_INTERVALS = 3
SILENT_MIN_S = 180.0
MAX_CHECKS = 100_000
#: Checks of one place that fail together: at least this many different targets, each failure
#: started within this many seconds of the others. The numbers of `check_doubt`.
TOGETHER_TARGETS = 3
TOGETHER_S = 300.0


#: Where `producers.check_series` keeps the checking point (tenant, prober, site) and the target.
PLACE, TARGET = 3, 4


@dataclass(frozen=True)
class Recovered:
    """One completed healthy run."""

    at: datetime
    healthy_since: datetime
    intervals: int
    interval_s: float  # 0 = not known
    failed_since: datetime | None  # None: this process never saw the failure
    failed_last: datetime | None
    failures: int  # separate failures within FLAP_WINDOW_S
    no_result_from: datetime | None  # the longest interruption since the check failed
    no_result_to: datetime | None
    failed_egress: str

    def attrs(self) -> dict[str, object]:
        out: dict[str, object] = {
            "healthy_since": self.healthy_since.isoformat(), "healthy_intervals": self.intervals,
            "prior_state": "failing" if self.failed_since else "unknown",
        }
        if self.interval_s:
            out["interval_s"] = round(self.interval_s, 3)
        if self.failed_since and self.failed_last:
            out["failed_since"], out["failed_last"] = self.failed_since.isoformat(), self.failed_last.isoformat()
        if self.failures >= FLAP_FAILURES:
            out["flapping"], out["failures"], out["failures_window_s"] = "yes", self.failures, FLAP_WINDOW_S
        if self.no_result_from and self.no_result_to:
            out["no_result_from"], out["no_result_to"] = self.no_result_from.isoformat(), self.no_result_to.isoformat()
        if self.failed_egress:
            out["failed_egress"] = self.failed_egress
        return out


@dataclass
class _Run:
    """Results that show one finding, one after another, with none missing between them."""

    since: datetime
    last: datetime
    counted: datetime
    results: int = 1
    told: bool = False


@dataclass(frozen=True)
class Lasting:
    since: datetime
    results: int
    interval_s: float
    first: bool  # this result is the one that made the run long enough

    def attrs(self, began: str = SUSTAINED_ATTR) -> dict[str, object]:
        return {began: self.since.isoformat(), "sustained_results": self.results,
                "interval_s": round(self.interval_s, 3)}


@dataclass
class _Check:
    failing: bool = False
    known: bool = False  # a failure or a complete healthy run was seen
    last: datetime | None = None
    failed_since: datetime | None = None
    failed_last: datetime | None = None
    healthy: list[datetime] = field(default_factory=list)
    cleared_since: datetime | None = None  # start of the run that was reported
    gaps: deque[float] = field(default_factory=lambda: deque(maxlen=9))
    declared_s: float = 0.0
    starts: deque[datetime] = field(default_factory=lambda: deque(maxlen=64))
    silent: bool = False
    gap: tuple[datetime, datetime] | None = None
    egress: str = ""
    evidence: Signal | None = None  # the last failed result, for a status with no result
    runs: dict[str, _Run] = field(default_factory=dict)  # by finding, a closed set of names
    recent: intermittent.Recent | None = None  # only while intermittent.RULE is set

    def interval_s(self) -> float:
        return self.declared_s or (median(self.gaps) if self.gaps else 0.0)


class CheckRecovery:
    def __init__(self, intervals: int = RECOVERY_INTERVALS, max_checks: int = MAX_CHECKS) -> None:
        self._c: OrderedDict[tuple[str, ...], _Check] = OrderedDict()
        self._failing: set[tuple[str, ...]] = set()
        self._place: dict[tuple[str, ...], set[tuple[str, ...]]] = {}  # checking point -> its checks
        self._need = intervals
        self._max = max_checks
        self.recovered = self.late_or_repeated = self.went_silent = self.evicted = 0
        self.intermittent = self.intermittent_thin = 0

    def observe(self, key: tuple[str, ...], ts: datetime, healthy: bool, *,
                interval_s: float = 0.0, egress: str = "") -> Recovered | None:
        """One result of one check. Returns the recovery it completes, if any."""
        c = self._c.get(key)
        if c is None:
            c = self._c[key] = _Check()
            self._place.setdefault(key[:PLACE], set()).add(key)
            if len(self._c) > self._max:
                old, _ = self._c.popitem(last=False)
                self._failing.discard(old)
                self._place[old[:PLACE]].discard(old)
                if not self._place[old[:PLACE]]:
                    del self._place[old[:PLACE]]
                self.evicted += 1
        self._c.move_to_end(key)
        if interval_s > 0:
            c.declared_s = interval_s
        self._time(c, ts)
        if healthy:
            if (c.failed_last and ts <= c.failed_last) or self._held(c, ts):
                self.late_or_repeated += 1
                return None
            insort(c.healthy, ts)
            del c.healthy[:-8 * self._need]
        elif not self._fail(c, ts, egress):
            self.late_or_repeated += 1
            return None
        found = self._run(c, egress)
        (self._failing.add if c.failing else self._failing.discard)(key)
        return found

    def lasting(self, key: tuple[str, ...], finding: str, ts: datetime, found: bool) -> Lasting | None:
        """Whether this result of a check, already given to `observe`, completes or continues
        a run of `finding` that lasted long enough. A gap of a missing result starts again."""
        c = self._c.get(key)
        if c is None:
            return None
        run = c.runs.get(finding)
        if not found:
            if run is not None and ts >= run.last:
                del c.runs[finding]
            elif run is not None and ts > run.since:
                c.runs[finding] = _Run(run.last, run.last, run.last)
            return None
        if run is None or (ts - run.last).total_seconds() > self._limit(c):
            c.runs[finding] = _Run(ts, ts, ts)
            return None
        if ts <= run.last:
            return None
        run.last = ts
        if (ts - run.counted).total_seconds() >= c.interval_s() * SAME_INTERVAL:
            run.results, run.counted = run.results + 1, ts
        if run.results < IMPACT_RESULTS or (ts - run.since).total_seconds() < IMPACT_PERSISTENCE_S:
            return None
        first, run.told = not run.told, True
        return Lasting(run.since, run.results, c.interval_s(), first)

    def again_and_again(self, key: tuple[str, ...], ts: datetime, slow: bool,
                        reported: bool) -> intermittent.Finding | None:
        """Whether this result, already given to `observe`, completes the pattern of a path that
        is slow again and again. `reported`: the slowness that lasts already has its own record."""
        rule, c = intermittent.RULE, self._c.get(key)
        if rule is None or c is None:
            return None
        c.recent = c.recent or intermittent.Recent()
        if reported:
            c.recent.forget()
            return None
        found = c.recent.add(rule, ts, slow, c.interval_s())
        self.intermittent += found is not None
        self.intermittent_thin += c.recent.thin
        return found

    def all_failing(self, key: tuple[str, ...], ts: datetime) -> int:
        """How many targets the checking point of this check tests, when all of them fail
        since about the same moment. 0 when one of them still answers, and for a place that
        tests fewer than TOGETHER_TARGETS. A check with no recent result has no say."""
        starts: list[datetime] = []
        targets: set[str] = set()
        for k in self._place.get(key[:PLACE], ()):
            c = self._c[k]
            if c.last is None or (ts - c.last).total_seconds() > SILENT_INTERVALS * (c.interval_s() or SILENT_MIN_S):
                continue
            if not c.failing or c.failed_since is None or c.failed_last != c.last:
                return 0
            starts.append(c.failed_since)
            targets.add(k[TARGET])
        if len(targets) < TOGETHER_TARGETS or (max(starts) - min(starts)).total_seconds() > TOGETHER_S:
            return 0
        return len(targets)

    def _time(self, c: _Check, ts: datetime) -> None:
        if c.last is None or ts > c.last:
            if c.last is not None:
                gap = (ts - c.last).total_seconds()
                if c.failing and gap > self._limit(c) and (c.gap is None or ts - c.last > c.gap[1] - c.gap[0]):
                    c.gap = (c.last, ts)
                c.gaps.append(gap)
            c.last = ts

    @staticmethod
    def _held(c: _Check, ts: datetime) -> bool:
        i = bisect_left(c.healthy, ts)
        return i < len(c.healthy) and c.healthy[i] == ts

    @staticmethod
    def _limit(c: _Check) -> float:
        s = c.interval_s()
        return s * MISSING_INTERVAL if s else UNKNOWN_GAP_S

    @staticmethod
    def _fail(c: _Check, ts: datetime, egress: str) -> bool:
        """Place one failure. False: it repeats one, or a reported recovery already covers it."""
        if c.failed_last == ts or (not c.failing and c.cleared_since and ts < c.cleared_since):
            return False
        if not c.failing:
            c.failing, c.failed_since, c.gap = True, ts, None
            c.starts.append(ts)
        c.known = True
        if c.failed_since is None or ts < c.failed_since:
            c.failed_since = ts
        if c.failed_last is None or ts > c.failed_last:
            c.failed_last, c.egress = ts, egress or c.egress
        c.healthy = [t for t in c.healthy if t > c.failed_last]
        return True

    def _run(self, c: _Check, egress: str) -> Recovered | None:
        """The unbroken healthy run that ends with the newest result, when it is long enough."""
        if not c.healthy or (c.known and not c.failing):
            return None
        limit, apart = self._limit(c), c.interval_s() * SAME_INTERVAL
        count, start, counted = 1, c.healthy[-1], c.healthy[-1]
        for t in reversed(c.healthy[:-1]):
            if (start - t).total_seconds() > limit:
                break
            start = t
            if (counted - t).total_seconds() >= apart:
                count, counted = count + 1, t
        if count < self._need:
            return None
        floor = c.healthy[-1] - timedelta(seconds=FLAP_WINDOW_S)
        found = Recovered(
            at=c.healthy[-1], healthy_since=start, intervals=count, interval_s=c.interval_s(),
            failed_since=c.failed_since if c.failing else None, failed_last=c.failed_last if c.failing else None,
            failures=sum(1 for t in c.starts if t >= floor),
            no_result_from=c.gap[0] if c.gap else None, no_result_to=c.gap[1] if c.gap else None,
            failed_egress=c.egress if egress and c.egress and egress != c.egress else "")
        c.failing, c.known, c.cleared_since, c.gap, c.evidence = False, True, start, None, None
        self.recovered += 1
        return found

    def keep(self, key: tuple[str, ...], failed: Signal) -> None:
        """Remember the newest failed result: a silent check has no event to speak from."""
        c = self._c.get(key)
        if c is not None and c.failing and (c.evidence is None or failed.ts >= c.evidence.ts):
            c.evidence = failed

    def resumed(self, key: tuple[str, ...]) -> Signal | None:
        """The status of a check that reports again after it had gone silent."""
        c = self._c.get(key)
        if c is None or not c.silent or c.last is None:
            return None
        c.silent = False
        return _status(c.evidence, "available", c.last, c.gap[0] if c.gap else c.last) if c.evidence else None

    def silent(self, clock: Callable[[str], datetime | None]) -> list[Signal]:
        """Failing checks that stopped reporting. `clock` gives a tenant's newest event time,
        so a lag of the engine is not read as silence of the check."""
        out = []
        for key in sorted(self._failing):
            c = self._c[key]
            if c.silent or c.evidence is None or c.last is None:
                continue
            now = clock(c.evidence.tenant_id)
            wait = max(SILENT_MIN_S, SILENT_INTERVALS * (c.interval_s() or SILENT_MIN_S))
            if now is None or (now - c.last).total_seconds() <= wait:
                continue
            c.silent = True
            self.went_silent += 1
            out.append(_status(c.evidence, "unavailable", now, c.last))
        return out

    def health(self) -> dict[str, int]:
        return {"checks": len(self._c), "failing": len(self._failing),
                "failing_silent": sum(1 for k in self._failing if self._c[k].silent),
                "recovered": self.recovered, "late_or_repeated": self.late_or_repeated,
                "went_silent": self.went_silent, "evicted": self.evicted,
                "intermittent": self.intermittent, "intermittent_thin": self.intermittent_thin,
                "intervals_needed": self._need}

    def metric_lines(self) -> list[str]:
        out = []
        for name, kind in (("failing", "gauge"), ("failing_silent", "gauge"), ("recovered", "counter"),
                           ("late_or_repeated", "counter"), ("went_silent", "counter"), ("evicted", "counter"),
                           ("intermittent", "counter"), ("intermittent_thin", "counter")):
            metric = f"corr_check_recovery_{name}" + ("_total" if kind == "counter" else "")
            out += [f"# TYPE {metric} {kind}", f"{metric} {self.health()[name]}"]
        return out


def _status(failed: Signal, state: str, at: datetime, last_result: datetime) -> Signal:
    return replace(
        failed, kind=MONITORING_STATUS, ts=at, severity=Severity.INFO, value=0.0, stored_signal_id=None,
        metric_name=MONITORING_STATUS,
        native_id=f"{failed.native_id.rsplit('|', 2)[0]}|{MONITORING_STATUS}|{state}|{int(at.timestamp() * 1000)}",
        attrs={**{k: v for k, v in failed.attrs.items() if k not in ("loss_extent", "loss_basis")},
               "state": state, "last_result": last_result.isoformat()})
