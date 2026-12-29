# SPDX-FileCopyrightText: 2026 The Correlix Authors
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""A path that is slow again and again, with normal answers in between (engine 3.22.0).

`check_recovery.lasting` asks for slow answers in a row. A path that is slow every other
minute never has three, so it stays an event. This module is a second, separate rule for
that pattern. It is OFF by default: `CORR_INTERMITTENT_RISE=5/10` turns it on for a trial.

  slow     = the same judgement as for the lasting rule: a rise that reaches the minimum of
             the check's profile, or an answer above its budget (latency_minimum).
  finding  = K of the last N results are slow, the newest one included.
  span     = the first and the newest slow result are at least two minutes apart. A check that
             runs faster than that needs more results, in the same share.

A MISSING result is not in the list: it is neither healthy nor slow. When N results take more
than `STRETCH` times their normal time, too many are missing. Then the rule says nothing and
counts it. A repeated result adds nothing, two results closer than half an interval are one
measurement, and a late one is placed by its own time and never makes the finding by itself.

A run that the lasting rule already reported is taken out of the list, so the end of a long
slowness is no second finding. One finding is told once. It can be told again after N results
in which at most one was slow.

State is per process, like check_recovery: replay reads what was stored on the event.
"""
from __future__ import annotations

import logging
import math
import os
from bisect import insort
from dataclasses import dataclass, field
from datetime import datetime

from significance import IMPACT_PERSISTENCE_S, INTERMITTENT_ATTR

log = logging.getLogger("correlation")

#: N results may take this many times their normal time: at most one in three is missing.
STRETCH = 1.5
#: Two results closer than this share of an interval are one measurement.
SAME_INTERVAL = 0.5
MAX_RESULTS = 240


@dataclass(frozen=True)
class Rule:
    slow: int
    of: int

    def for_interval(self, interval_s: float) -> Rule:
        """The rule for a check of this interval, long enough to span two minutes."""
        of = max(self.of, math.ceil(IMPACT_PERSISTENCE_S / interval_s) + 1)
        return Rule(math.ceil(of * self.slow / self.of), of)

    def __str__(self) -> str:
        return f"{self.slow}/{self.of}"


def parse(stated: str) -> Rule | None:
    """`5/10` = five of the last ten. Empty or 0 = off. Anything else is off, and said."""
    text = stated.strip().lower()
    if text in ("", "0", "off", "no", "false"):
        return None
    slow, _, of = text.partition("/")
    if slow.isdigit() and of.isdigit() and 3 <= int(slow) <= int(of) <= 60 and 3 * int(slow) >= int(of):
        return Rule(int(slow), int(of))
    log.error("CORR_INTERMITTENT_RISE=%r is no rule such as 5/10: the rule stays off", stated[:40])
    return None


RULE: Rule | None = parse(os.environ.get("CORR_INTERMITTENT_RISE", ""))


@dataclass(frozen=True)
class Finding:
    since: datetime
    slow: int
    of: int
    interval_s: float

    def attrs(self) -> dict[str, object]:
        return {INTERMITTENT_ATTR: self.since.isoformat(), "slow_results": self.slow,
                "results_judged": self.of, "interval_s": round(self.interval_s, 3)}


@dataclass
class Recent:
    """The newest results of one check, oldest first: (time, slow)."""

    results: list[tuple[datetime, bool]] = field(default_factory=list)
    told: bool = False
    thin: bool = False  # the newest judgement had too many missing results

    def forget(self) -> None:
        self.results.clear()

    def add(self, rule: Rule, ts: datetime, slow: bool, interval_s: float) -> Finding | None:
        if interval_s <= 0:
            return None  # the interval is not known yet
        need = rule.for_interval(interval_s)
        if need.of > MAX_RESULTS:
            return None
        newest = self._place(ts, slow, interval_s * SAME_INTERVAL)
        del self.results[:-need.of]
        self.thin = False
        if len(self.results) < need.of:
            return None
        times = [t for t, s in self.results if s]
        if self.told:
            self.told = len(times) > 1
            return None
        if not (newest and slow) or len(times) < need.slow:
            return None
        if (times[-1] - times[0]).total_seconds() < IMPACT_PERSISTENCE_S:
            return None
        if (ts - self.results[0][0]).total_seconds() > STRETCH * (need.of - 1) * interval_s:
            self.thin = True
            return None
        self.told = True
        return Finding(times[0], len(times), need.of, interval_s)

    def _place(self, ts: datetime, slow: bool, same_s: float) -> bool:
        """Put one result where its time says. True when it is the newest measurement."""
        for i, (t, s) in enumerate(self.results):
            if abs((ts - t).total_seconds()) < same_s:
                self.results[i] = (t, s and slow)  # a repeat that was fast answers for both
                return i == len(self.results) - 1 and ts > t
        newest = not self.results or ts > self.results[-1][0]
        insort(self.results, (ts, slow))
        return newest
