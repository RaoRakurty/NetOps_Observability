# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""The running side of `common_cause`: what one tenant's window lost, judged with the state its
network was last read in. CORR_SHARED_CAUSE, default OFF.

A judgement that fails is counted and logged, and the window is evaluated without it: a case is
never lost to this step. §3a: the window, the facts and the resolver are those of one tenant."""
from __future__ import annotations

import logging
import time

from canon import tenant_key
from common_cause import CommonCause, enabled, judge
from entity_resolver import EntityResolver
from network_state import NetworkState

log = logging.getLogger("correlation.common_cause")


class CommonCauses:
    def __init__(self, state: NetworkState) -> None:
        self.state = state
        self.found = 0
        self.errors = 0
        self.slowest_s = 0.0
        self._said: dict[str, frozenset[str]] = {}

    def of(self, tenant: str, window: tuple, resolver: EntityResolver) -> tuple[CommonCause, ...]:
        started = time.perf_counter()
        try:
            spelling = self.state.spelling(tenant, resolver, window)
            causes = judge(window, self.state.table, spelling,
                           lambda records, newest: self.state.rows_about(tenant, records, newest, spelling, resolver))
        except Exception:
            self.errors += 1
            log.exception("common cause: no answer for tenant=%s, its losses are judged one by one", tenant)
            return ()
        self.slowest_s = max(self.slowest_s, time.perf_counter() - started)
        key = tenant_key(tenant)
        for c in causes:
            if c.object not in self._said.get(key, ()):
                self.found += 1
                log.info("common cause: tenant=%s %s (%d %s lost, %d devices, tested=%s)", tenant, c.object, c.lost, c.what[1],
                         c.devices, c.tested)
        self._said[key] = frozenset(c.object for c in causes)
        return causes

    def metrics_lines(self) -> list[str]:
        return [
            "# HELP corr_shared_cause_enabled Losses with one cause form one case (CORR_SHARED_CAUSE).",
            "# TYPE corr_shared_cause_enabled gauge",
            f"corr_shared_cause_enabled {int(enabled())}",
            "# HELP corr_shared_cause_found_total Common causes found, one per cause and appearance.",
            "# TYPE corr_shared_cause_found_total counter",
            f"corr_shared_cause_found_total {self.found}",
            "# HELP corr_shared_cause_errors_total Judgements that failed (contained; the losses are then judged one by one).",
            "# TYPE corr_shared_cause_errors_total counter",
            f"corr_shared_cause_errors_total {self.errors}",
            "# HELP corr_shared_cause_slowest_seconds The slowest judgement of this process.",
            "# TYPE corr_shared_cause_slowest_seconds gauge",
            f"corr_shared_cause_slowest_seconds {self.slowest_s:.6f}"]
