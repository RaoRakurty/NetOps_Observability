# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""The shared-cause step, in SHADOW: it answers beside the engine and decides nothing.

design: docs/design/shared-dependency-2026-12-29.md. For every case whose content changed it
asks `shared_cause` what the failed objects have in common, and writes the answer to the log
beside the cause the engine ranked first. It asks the same of the facts alone, once per new
file, so a fault that lasts is seen when no case is open for it, and of all that a tenant just
lost, because many small losses can open no case at all: 17 tunnels reported by their edges
alone opened none (replay of the outage of 2026-12-29 06:34).

One outage can be cut into many cases, and a case that holds one lost object cannot show what
was lost with it. So a case is judged with everything its tenant lost around the same time,
and is told only the causes that explain its own objects.

The question is about the moment of the fault. What came back after it began had failed itself,
so a recovery is no sign that something worked all along, and neither is a reading taken after it.

Nothing reads the answer back: no signal, row, hash, score or verdict is touched, with the
flag on or off. Its outputs are log lines and counters. CORR_SHARED_CAUSE_SHADOW, default OFF.

§3a: a case is answered with the facts of its own tenant and no other's, the platform's own
scope included.
"""
from __future__ import annotations

import json
import logging
import os
import time
from collections import Counter, OrderedDict
from collections.abc import Iterable, Mapping

from canon import tenant_key
from dependencies import failed_objects, is_recovery, layers, situations, told_to_work
from entity_resolver import EntityResolver
from network_state import NetworkState, only_watched
from shared_cause import Answer, Situation, shared_causes

log = logging.getLogger("correlation.shared_cause")

MAX_REMEMBERED = 5_000          # cases whose last answer is kept, so that only a change is logged
MAX_CAUSES_LOGGED = 5
#: How far apart failures with one cause are noticed. The slowest usual detection is the BGP hold
#: timer (RFC 4271 suggests 90 s, some vendors use 180); the rest is the way to the engine.
NEAR_S = 300.0


class SharedCauseShadow:
    def __init__(self, state: NetworkState | None = None, *, enabled: bool | None = None) -> None:
        on = os.environ.get("CORR_SHARED_CAUSE_SHADOW", "0").strip().lower() in ("1", "true", "on", "yes")
        self.enabled = on if enabled is None else enabled
        self.state = state or NetworkState()
        self._said: OrderedDict[tuple[str, str], str] = OrderedDict()
        self.answers: Counter[str] = Counter()
        self.errors = 0
        self.no_case = 0
        self.slowest_s = 0.0
        self._newest: dict[str, float] = {}     # per tenant, the last loss that was asked about

    # ── answers ──────────────────────────────────────────────────────────────
    def losses(self, window: Iterable) -> tuple[tuple[float, dict], ...]:
        """What one tenant's window says was lost, with the time. Once per window, for all its cases."""
        try:
            events = self.state.table.events
            return tuple((s.ts.timestamp(), _record(s)) for s in window if s.kind in events)
        except Exception:
            self.errors += 1
            log.exception("shared cause: the window is unreadable; each case is judged alone")
            return ()

    def observe_case(self, tenant: str, case: str, signals: Iterable, leading: str, resolver: EntityResolver,
                     around: Iterable[tuple[float, Mapping]] = ()) -> None:
        """One case. ``leading`` is the cause the engine ranked first, for comparison. ``around`` is
        what `losses` returned for the window of the SAME tenant."""
        try:
            own = [(s.ts.timestamp(), _record(s)) for s in signals]
            lost = [t for t, r in own if r["kind"] in self.state.table.events]
            near = [(t, r) for t, r in around if lost and min(lost) - NEAR_S <= t <= max(lost) + NEAR_S]
            began = min([t for t, _ in near] + lost, default=0.0)
            own = [(t, r) for t, r in own if not (lost and t >= began and is_recovery(r["kind"]))]
            newest = max((t for t, _ in own + near), default=0.0)
        except Exception:
            self.errors += 1
            log.exception("shared cause: the events of case %s are unreadable", case)
            return
        self._answer(tenant, case, [r for _, r in own], self.state.rows(tenant, newest), leading, resolver, [r for _, r in near])

    def observe_window(self, tenant: str, around: tuple[tuple[float, Mapping], ...], held: Iterable,
                       resolver: EntityResolver) -> None:
        """All that the tenant lost around its newest loss. ``held`` are the signals that its cases
        hold: a shared cause of which they hold nothing is a fault that nobody is told about."""
        newest, key = max((t for t, _ in around), default=0.0), tenant_key(tenant)
        if newest <= self._newest.get(key, 0.0):
            return
        self._newest[key] = newest
        near = [r for t, r in around if t >= newest - NEAR_S]
        told = self._answer(tenant, "window", near, self.state.rows(tenant, newest), "", resolver, [])
        try:
            seen = failed_objects(self.state.table, [_record(s) for s in held], spelling=self.state.spelling(tenant, resolver))
            unseen = [c for t in told.values() for c in t.causes if len(c.explains) > 1 and seen.isdisjoint(c.explains)]
        except Exception:
            self.errors += 1
            log.exception("shared cause: which cases hold these losses is unknown")
            return
        for c in unseen:
            self.no_case += 1
            log.info("shared cause (shadow): tenant=%s no case holds the %d losses explained by %s", tenant, len(c.explains), c.object)

    def observe_standing(self, tenant: str, now: float, resolver: EntityResolver) -> None:
        """The facts alone: what is down now, whether a case is open for it or not."""
        if self.state.fresh(now):
            self._answer(tenant, "standing", [], self.state.rows(tenant), "", resolver)

    def _answer(self, tenant: str, case: str, records: list[Mapping], facts: Iterable[Mapping], leading: str,
                resolver: EntityResolver, near: list[Mapping] | None = None) -> dict[str, Answer]:
        started = time.perf_counter()
        try:
            table, spelling, facts = self.state.table, self.state.spelling(tenant, resolver), list(facts)
            if near is not None and not failed_objects(table, records, spelling=spelling).isdisjoint(told_to_work(table, facts, spelling)):
                facts = only_watched(facts)
            found = situations(table, records + (near or []), facts=facts, spelling=spelling)
            mine = None if near is None else {s: failed_objects(table, records, spelling=spelling, state=s) for s in found}
            answers = {state: shared_causes(s) for state, s in sorted(found.items()) if mine is None or mine[state]}
            told = {state: _told(found[state], a, None if mine is None else mine[state]) for state, a in answers.items()}
        except Exception:
            self.errors += 1
            log.exception("shared cause: no answer for case %s", case)
            return {}
        self.slowest_s = max(self.slowest_s, time.perf_counter() - started)
        for t in told.values():
            self.answers["none" if not t["causes"] else "one" if len(t["causes"]) == 1 else "several"] += 1
        text = json.dumps(told, sort_keys=True)
        key = (tenant_key(tenant), case)
        if self._said.get(key, "{}") == text:
            return answers
        self._said[key] = text
        self._said.move_to_end(key)
        while len(self._said) > MAX_REMEMBERED:
            self._said.popitem(last=False)
        log.info("shared cause (shadow): tenant=%s case=%s engine=%s answer=%s", tenant, case, leading or "-", text)
        return answers

    def metrics_lines(self) -> list[str]:
        lines = [
            "# HELP corr_shared_cause_shadow_enabled Shared-cause step on in shadow (CORR_SHARED_CAUSE_SHADOW); it never decides anything.",
            "# TYPE corr_shared_cause_shadow_enabled gauge",
            f"corr_shared_cause_shadow_enabled {int(self.enabled)}",
            "# HELP corr_shared_cause_shadow_answers_total Shadow answers by the number of causes they name.",
            "# TYPE corr_shared_cause_shadow_answers_total counter",
        ]
        lines += [f'corr_shared_cause_shadow_answers_total{{causes="{k}"}} {self.answers[k]}' for k in ("none", "one", "several")]
        return [*lines,
                "# HELP corr_shared_cause_shadow_no_case_total Shared causes of several losses of which no case holds one.",
                "# TYPE corr_shared_cause_shadow_no_case_total counter",
                f"corr_shared_cause_shadow_no_case_total {self.no_case}",
                "# HELP corr_shared_cause_shadow_errors_total Shadow evaluations that failed (contained; no case is affected).",
                "# TYPE corr_shared_cause_shadow_errors_total counter",
                f"corr_shared_cause_shadow_errors_total {self.errors}",
                "# HELP corr_shared_cause_shadow_slowest_seconds The slowest shadow answer of this process.",
                "# TYPE corr_shared_cause_shadow_slowest_seconds gauge",
                f"corr_shared_cause_shadow_slowest_seconds {self.slowest_s:.6f}"]


def _record(s) -> dict:
    return {"kind": s.kind, "entity_id": s.entity_id, "attrs": s.attrs, "metric_name": s.metric_name}


def _told(s: Situation, a: Answer, mine: frozenset[str] | None = None) -> dict:
    """``mine`` are the objects the case itself lost, None when the question is not about a case."""
    causes = [c for c in a.causes if mine is None or c.object in mine or not mine.isdisjoint(c.explains)]
    own = {} if mine is None else {"own": len(mine & s.failed)}
    return {
        **own, "failed": len(s.failed), "works": len(s.healthy), "note": a.note, "more": max(0, len(causes) - MAX_CAUSES_LOGGED),
        "causes": [{
            "object": c.object, "explains": len(c.explains), "silent": len(c.silent), "tested": c.tested,
            "instead": list(c.instead[:3]),
            "layers": [[x.type, x.failed, x.implied, x.works] for x in layers(s, c.object)],
        } for c in causes[:MAX_CAUSES_LOGGED]],
    }
