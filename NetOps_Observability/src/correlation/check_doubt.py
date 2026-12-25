# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""When a failed check does not support the fault its measured path crosses (engine 3.16.0).

A check joins the stored path it measured, so an event on that path and the failed check can
confirm a fault together. Two situations make that link worthless, and both look the same from
inside one case:

  * the path VARIES (ECMP, a route change): recent traces of the same check do not all cross
    the faulted hop, so nobody knows whether the failed packets did;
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
from typing import TYPE_CHECKING

from path_graph import Confidence
from signals import ModalityClass

if TYPE_CHECKING:
    from engine import Edge, WindowPrep
    from path_graph import PathHop, PathObservation

#: (from_node, to_node, the confidence the link had, why it is doubted)
Doubt = tuple[str, str, str, str]

#: Checks that fail within this many seconds of each other are one occurrence.
TOGETHER_S = 300.0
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

    def path_varies(self, ref: str, check: int, other: int) -> str:
        """Why the trace `ref` does not show that the failed packets crossed `other`."""
        obs, m = self.by_id.get(ref), self.memb[other].get(ref)
        hop = next((h for h in obs.hops if h.hop_index == m.hop_index), None) if obs and m else None
        if obs is None or hop is None:
            return ""
        w = self.prep.windows
        start, end = min(w[check][0], w[other][0]), max(w[check][1], w[other][1])
        recent = [o for o in self.siblings[(obs.vantage_id, obs.path_id)]
                  if start - self.fresh <= o.observed_at <= end + self.fresh]
        # A fault moves traffic, so only the traces from before it show the path that failed.
        recent = [o for o in recent if o.observed_at <= start] or recent
        if not any(_avoids(o, hop) for o in recent):
            return ""
        name = self.prep.nodes[other].entity_id
        return (f"the path of this check varies: recent traces do not all cross {name}, so the "
                "failed packets may have taken another way")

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
        why = vantage_reason[check] or win.path_varies(rel.ref, check, other)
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
