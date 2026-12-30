# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""The shared-cause step, in SHADOW: it answers beside the engine and decides nothing.

design: docs/design/shared-dependency-2026-12-29.md. For every case whose content changed it
asks `shared_cause` what the failed objects have in common, and writes the answer to the log
beside the cause the engine ranked first. It asks the same of the facts alone, once per new
file, so a fault that lasts is seen when no case is open for it.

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
from dependencies import layers, situations
from entity_resolver import EntityResolver
from network_state import NetworkState
from shared_cause import Answer, Situation, shared_causes

log = logging.getLogger("correlation.shared_cause")

MAX_REMEMBERED = 5_000          # cases whose last answer is kept, so that only a change is logged
MAX_CAUSES_LOGGED = 5


class SharedCauseShadow:
    def __init__(self, state: NetworkState | None = None, *, enabled: bool | None = None) -> None:
        on = os.environ.get("CORR_SHARED_CAUSE_SHADOW", "0").strip().lower() in ("1", "true", "on", "yes")
        self.enabled = on if enabled is None else enabled
        self.state = state or NetworkState()
        self._said: OrderedDict[tuple[str, str], str] = OrderedDict()
        self.answers: Counter[str] = Counter()
        self.errors = 0
        self.slowest_s = 0.0

    # ── answers ──────────────────────────────────────────────────────────────
    def observe_case(self, tenant: str, case: str, signals: Iterable, leading: str, resolver: EntityResolver) -> None:
        """One case. ``leading`` is the cause the engine ranked first, for comparison."""
        records = []
        newest = 0.0
        for s in signals:
            records.append({"kind": s.kind, "entity_id": s.entity_id, "attrs": s.attrs, "metric_name": s.metric_name})
            newest = max(newest, s.ts.timestamp())
        self._answer(tenant, case, records, self.state.rows(tenant, newest), leading, resolver)

    def observe_standing(self, tenant: str, now: float, resolver: EntityResolver) -> None:
        """The facts alone: what is down now, whether a case is open for it or not."""
        if self.state.fresh(now):
            self._answer(tenant, "standing", [], self.state.rows(tenant), "", resolver)

    def _answer(self, tenant: str, case: str, records: Iterable[Mapping], facts: Iterable[Mapping], leading: str,
                resolver: EntityResolver) -> None:
        started = time.perf_counter()
        try:
            found = situations(self.state.table, records, facts=facts, spelling=self.state.spelling(tenant, resolver))
            told = {state: _told(s, shared_causes(s)) for state, s in sorted(found.items())}
        except Exception:
            self.errors += 1
            log.exception("shared cause: no answer for case %s", case)
            return
        self.slowest_s = max(self.slowest_s, time.perf_counter() - started)
        for t in told.values():
            self.answers["none" if not t["causes"] else "one" if len(t["causes"]) == 1 else "several"] += 1
        text = json.dumps(told, sort_keys=True)
        key = (tenant_key(tenant), case)
        if self._said.get(key, "{}") == text:
            return
        self._said[key] = text
        self._said.move_to_end(key)
        while len(self._said) > MAX_REMEMBERED:
            self._said.popitem(last=False)
        log.info("shared cause (shadow): tenant=%s case=%s engine=%s answer=%s", tenant, case, leading or "-", text)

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
                "# HELP corr_shared_cause_shadow_errors_total Shadow evaluations that failed (contained; no case is affected).",
                "# TYPE corr_shared_cause_shadow_errors_total counter",
                f"corr_shared_cause_shadow_errors_total {self.errors}",
                "# HELP corr_shared_cause_shadow_slowest_seconds The slowest shadow answer of this process.",
                "# TYPE corr_shared_cause_shadow_slowest_seconds gauge",
                f"corr_shared_cause_shadow_slowest_seconds {self.slowest_s:.6f}"]


def _told(s: Situation, a: Answer) -> dict:
    return {
        "failed": len(s.failed), "works": len(s.healthy), "note": a.note, "more": max(0, len(a.causes) - MAX_CAUSES_LOGGED),
        "causes": [{
            "object": c.object, "explains": len(c.explains), "silent": len(c.silent), "tested": c.tested,
            "instead": list(c.instead[:3]),
            "layers": [[x.type, x.failed, x.implied, x.works] for x in layers(s, c.object)],
        } for c in a.causes[:MAX_CAUSES_LOGGED]],
    }
