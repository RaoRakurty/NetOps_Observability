# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""When a failed check does not support the fault its measured path crosses (engine 3.17.0).

A check joins the stored path it measured, so an event on that path and the failed check can
confirm a fault together. Two situations make that link worthless, and both look the same from
inside one case:

  * the path of the FAILED PACKETS is not known to cross the faulted hop: traces alternate
    (ECMP), the traffic had already moved when the check failed, or no trace is of that time;
  * the checking point ITSELF fails: its checks to many destinations fail together, and most of
    those destinations are reached without crossing any reported fault.

`doubts` names those links. The engine keeps them, marked weak: they still group the evidence,
and never confirm. Downgrade-only. Pure: one tenant's prepared window in, no IO, no clock. The
result is stored on the case, because a replay of one case cannot see the other checks.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import replace
from datetime import datetime, timedelta
from itertools import pairwise
from typing import TYPE_CHECKING

from path_graph import Confidence, probe_path_key
from signals import ModalityClass

if TYPE_CHECKING:
    from engine import Edge, WindowPrep
    from path_graph import PathHop, PathObservation

#: (from_node, to_node, the confidence the link had, why it is doubted)
Doubt = tuple[str, str, str, str]

#: Checks that fail within this many seconds of each other are one occurrence.
TOGETHER_S = 300.0
#: How far a fault's own record may lie from the traffic it stopped, and how long routing may
#: take to move that traffic. A BGP hold timer is 180 s by default; polling adds up to 120 s.
#: After this long a trace from before the fault says nothing about the current path.
SETTLE_S = 300.0
#: A trace that starts this soon after a failed check still shows the path that failed: one
#: trace interval and its running time (the report uses the same limit, `pathGrace`).
AFTER_S = 120.0
#: Unexplained failing destinations from which the checking point is suspect. One or two are an
#: ordinary second fault.
SUSPECT_DESTINATIONS = 3


def _same_hop(a: PathHop, b: PathHop) -> bool:
    return bool((a.resolved_entity_ref and a.resolved_entity_ref == b.resolved_entity_ref)
                or (a.observed_address and a.observed_address == b.observed_address))


def _avoids(other: PathObservation, hop: PathHop) -> bool:
    """`other` answered at this distance from another device, and shows `hop` nowhere. A hop
    that did not answer proves nothing."""
    answered = [h for h in other.hops if h.responding]
    return (not any(_same_hop(h, hop) for h in answered)
            and any(h.hop_index == hop.hop_index for h in answered))


def _overlap(a: tuple[datetime, datetime], b: tuple[datetime, datetime]) -> bool:
    slack = timedelta(seconds=TOGETHER_S)
    return a[0] - slack <= b[1] and b[0] - slack <= a[1]


class _Window:
    """The checks of one prepared window, and what their paths cross."""

    def __init__(self, prep: WindowPrep) -> None:
        self.prep = prep
        self.memb = prep.memb or []
        self.fresh = timedelta(seconds=prep.paths.view.freshness_s) if prep.paths else timedelta()
        self.siblings: dict[tuple[str, str], list[PathObservation]] = defaultdict(list)
        self.by_id: dict[str, PathObservation] = {}
        for o in prep.paths.view.observations if prep.paths else ():
            self.siblings[(o.vantage_id, o.path_id)].append(o)
            self.by_id[o.observation_id] = o
        self.checks: dict[int, str] = {}  # node index -> checking point
        self.failing: dict[str, list[int]] = defaultdict(list)
        self.faults: list[int] = []
        for i, n in enumerate(prep.nodes):
            sig = n.signals[0]
            if sig.modality_class is ModalityClass.ACTIVE_PROBE:
                if prep.declared[i]:
                    self.checks[i] = sig.observer.observer_id
                    if n.kind == "probe_loss":
                        self.failing[sig.observer.observer_id].append(i)
            elif self.memb and self.memb[i]:
                self.faults.append(i)

    def _failed_at(self, check: int, obs: PathObservation) -> list[datetime]:
        """When the check of THIS path reported. One node can hold checks of several services."""
        key = self.prep.paths.measured_key(obs.observation_id) if self.prep.paths else "-"
        return sorted({s.ts for s in self.prep.nodes[check].signals
                       if s.path_id == obs.path_id or probe_path_key(s) == key})

    def path_unproven(self, ref: str, check: int, other: int) -> str:
        """Why the traces do not show that the failed packets crossed `other`, "" when they do.

        One failure on the faulted path is enough: what the traffic did afterwards (it usually
        moves away) takes nothing back. Each failure is judged by the traces around it."""
        obs, m = self.by_id.get(ref), self.memb[other].get(ref)
        hop = next((h for h in obs.hops if h.hop_index == m.hop_index), None) if obs and m else None
        if obs is None or hop is None:
            return ""
        why = ""
        for at in self._failed_at(check, obs):
            why = self._unproven_at(at, obs, hop, self.prep.windows[other][0], self.prep.nodes[other].entity_id)
            if not why:
                return ""
        return why

    def _unproven_at(self, at: datetime, obs: PathObservation, hop: PathHop, fault: datetime, name: str) -> str:
        settle = timedelta(seconds=SETTLE_S)
        if at < fault - settle:
            return f"the check failed long before {name} reported its fault"
        near = sorted((o for o in self.siblings[(obs.vantage_id, obs.path_id)]
                       if at - self.fresh <= o.observed_at <= at + self.fresh), key=lambda o: o.observed_at)
        away = [_avoids(o, hop) for o in near]
        varies = (f"the path of this check varies: recent traces do not all cross {name}, so the "
                  "failed packets may have taken another way")
        # Traffic that leaves the hop and comes back does so once per repair. Twice is ECMP.
        if sum(1 for a, b in pairwise(away) if b and not a) > 1:
            return varies
        before = [(o, gone) for o, gone in zip(near, away) if o.observed_at <= at]
        if not before:
            if near and near[0].observed_at <= at + timedelta(seconds=AFTER_S) and not away[0]:
                return varies if any(gone and o.observed_at <= at + timedelta(seconds=AFTER_S)
                                     for o, gone in zip(near, away)) else ""
            return f"no trace shows the path of this check when it failed, so it may not have crossed {name}"
        last, gone = before[-1]
        if gone and last.observed_at >= fault:
            return f"the traffic of this check had left {name} before the check failed"
        if any(g for _, g in before):
            return varies
        if last.observed_at < fault and at > fault + settle:
            return (f"the last trace before the check failed is older than the fault on {name}, so the "
                    "traffic may have moved since")
        return ""

    def suspect_vantage(self, check: int) -> str:
        """Why the checking point itself may be at fault."""
        vantage, w = self.checks[check], self.prep.windows
        together = [i for i in self.failing.get(vantage, ()) if _overlap(w[i], w[check])]
        if len({self.prep.nodes[i].entity_id for i in together}) <= SUSPECT_DESTINATIONS:
            return ""
        crossed = {o for f in self.faults if _overlap(w[f], w[check]) for o in self.memb[f]}
        explained = {self.prep.nodes[i].entity_id for i in together if crossed & self.memb[i].keys()}
        apart = {self.prep.nodes[i].entity_id for i in together if self.memb[i]} - explained
        if len(apart) < SUSPECT_DESTINATIONS or len(apart) <= len(explained):
            return ""
        return (f"checks from {vantage} also failed toward {len(apart)} destinations whose measured "
                "paths cross no reported fault, so the checking point itself may be at fault")


def doubts(prep: WindowPrep, edges: Iterable[Edge]) -> tuple[Doubt, ...]:
    """Every observed link between a check and another event that must not confirm."""
    if prep.paths is None or not prep.memb:
        return ()
    win: _Window | None = None
    out: list[Doubt] = []
    vantage_reason: dict[int, str] = {}
    for e in edges:
        rel = e.grounding.relation
        if rel is None or not rel.authoritative:
            continue
        a, b = prep.key_index.get(e.from_node), prep.key_index.get(e.to_node)
        if a is None or b is None:
            continue
        win = win or _Window(prep)
        if (a in win.checks) == (b in win.checks):
            continue
        check, other = (a, b) if a in win.checks else (b, a)
        if check not in vantage_reason:
            vantage_reason[check] = win.suspect_vantage(check)
        why = vantage_reason[check] or win.path_unproven(rel.ref, check, other)
        if why:
            out.append((e.from_node, e.to_node, rel.confidence, why))
    return tuple(sorted(out))


def _with_confidence(edges: Iterable[Edge], confidence: dict[tuple[str, str], str]) -> tuple[Edge, ...]:
    """The same edges; those named carry the given relationship confidence."""
    if not confidence:
        return tuple(edges)
    out = []
    for e in edges:
        c, rel = confidence.get((e.from_node, e.to_node)), e.grounding.relation
        if c is not None and rel is not None:
            e = replace(e, grounding=replace(e.grounding, relation=replace(rel, confidence=c)))
        out.append(e)
    return tuple(out)


def weakened(edges: Iterable[Edge], found: Iterable[Doubt]) -> tuple[Edge, ...]:
    return _with_confidence(edges, {(d[0], d[1]): Confidence.CANDIDATE.value for d in found})


def restored(edges: Iterable[Edge], found: Iterable[Doubt]) -> tuple[Edge, ...]:
    """The links as measured: a later cycle judges them again, with what it then knows."""
    return _with_confidence(edges, {(d[0], d[1]): d[2] for d in found})


def reasons(found: Iterable[Doubt]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(d[3] for d in found))
