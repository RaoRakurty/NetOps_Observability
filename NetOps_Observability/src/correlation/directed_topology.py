# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""DirectedTopology — the source-agnostic causal-direction oracle (C7).

Causal direction (§4.3) claims A→B only on a 2-of-3 vote: onset order, **topology
up/down**, OSI layer. This module supplies vote #2. It answers one question —
"is device A upstream of B?" — by fusing directed-direction SOURCES, measured over
inferred (the research finding: leaders derive direction from observed/measured paths,
never from undirected wiring). It is the order of two devices on a path, so it supports a
suspected direction between two events; it never proves that one caused the other. Design: docs/design/directed-topology-rca.md.

Pure + deterministic + replay-safe: orientation depends only on the registered
sources' data (which a snapshot embeds), never on wall-clock or call order. With NO
sources it returns UNKNOWN for every pair — i.e. vote #2 abstains, exactly today's
behavior — so wiring it in is a safe no-op until a source is fed (C7.3+).
"""
from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import Enum
from typing import Protocol


class Verdict(str, Enum):
    A_UPSTREAM = "a_upstream"   # a is upstream of b (traffic/causality candidate a→b)
    B_UPSTREAM = "b_upstream"   # b is upstream of a (b→a)
    AMBIGUOUS = "ambiguous"     # covered, but both ways or by sources that disagree → abstain
    UNKNOWN = "unknown"         # no source covers this pair → abstain


@dataclass(frozen=True)
class Orientation:
    """A directed answer plus its provenance — rendered into the evidence log so a
    claimed direction is always traceable to the source that oriented it."""

    verdict: Verdict
    confidence: float = 0.0
    source: str = ""


# A Source maps an ordered device pair → its confident Orientation, or None when it
# does not cover the pair. Sources are consulted in PRECEDENCE order (measured >
# observed > computed); each must answer for the SAME ordered (a, b) it is given.
Source = Callable[[str, str], Orientation | None]


class Oracle(Protocol):
    """Anything that can orient a device pair — the live DirectedTopology, a frozen
    replay oracle, or a recording wrapper. The engine depends only on this."""

    def orient(self, a: str | None, b: str | None) -> Orientation: ...


@dataclass(frozen=True)
class DirectedTopology:
    """Fuses ordered direction sources. The strongest source that covers the pair decides
    whether there is a direction: when it saw the pair both ways, a weaker source does not
    replace that by a direction (3.20.0; before, it did). A weaker source that disagrees
    makes the answer AMBIGUOUS too. A weaker source that has both ways says nothing against
    it: routing answers for every destination, so a transit link normally has both.
    UNKNOWN when no source covers the pair."""

    sources: tuple[tuple[str, Source], ...] = ()

    def orient(self, a: str | None, b: str | None) -> Orientation:
        if not a or not b or a == b:
            return Orientation(Verdict.UNKNOWN)
        answers = [o for _name, src in self.sources if (o := src(a, b)) is not None]
        if not answers:
            return Orientation(Verdict.UNKNOWN)
        first = answers[0]
        if first.verdict is Verdict.AMBIGUOUS:
            return first
        for o in answers[1:]:
            if o.verdict not in (first.verdict, Verdict.AMBIGUOUS):
                return Orientation(Verdict.AMBIGUOUS, source=f"{first.source}+{o.source}")
        return first


@dataclass
class RecordingOracle:
    """Wraps an oracle and remembers every answer it returned, a direction or a
    contradiction (AMBIGUOUS, with its sources), keyed by the ordered pair asked. run_window uses this to capture exactly the directed
    answers an object's edges were built on, so they can be EMBEDDED in the snapshot
    and replayed deterministically (like seams) — direction never depends on live
    state at replay time. UNKNOWN is not recorded: no source covers the pair."""

    inner: Oracle
    calls: dict[tuple[str, str], Orientation] = field(default_factory=dict)

    def orient(self, a: str | None, b: str | None) -> Orientation:
        o = self.inner.orient(a, b)
        if a and b and o.verdict is not Verdict.UNKNOWN:
            self.calls[(a, b)] = o
        return o


def frozen_oracle(orientations: Iterable[tuple]) -> DirectedTopology:
    """Build an oracle that returns EMBEDDED orientations verbatim — the replay path.
    Each row = (from_dev, to_dev, verdict_value, source). `orient(a,b)` returns the
    stored verdict for that ordered pair, UNKNOWN otherwise. No live state → a directed
    edge recomputes identically at replay time."""
    table: dict[tuple[str, str], Orientation] = {}
    for frm, to, verdict, source in orientations:
        table[(str(frm), str(to))] = Orientation(Verdict(verdict), source=str(source))

    def _src(a: str, b: str) -> Orientation | None:
        return table.get((a, b))

    return DirectedTopology(sources=(("embedded", _src),))
