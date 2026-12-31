# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""What do many failed objects have in common?

The general step of docs/design/shared-dependency-2026-12-29.md. It is given objects,
what each of them needs, and which of them failed. It returns the fewest objects whose
failure explains the others.

It knows no technology. What an object is, and what it needs, is data
(dependency_table.json). A name of a vendor, a protocol, a type of object or an event kind
in this file is a defect, and a test looks for one.

HOW AN ANSWER IS CHOSEN. Every cause costs 1. So does every object that would have to
have failed with it, whose state is collected, and that reported nothing. An object that
is known to work rules the cause out. The cheapest set of causes wins. That is what tells
one broken shared object from a few broken ones: the shared one would have taken more
with it.

WHAT IT DOES NOT SAY. An answer is where to look, never a proven cause. `tested` is False
when nothing that needs the cause has a collected state beyond the reports themselves;
the answer then rests on the failures alone.

Pure and deterministic: no clock, no I/O, the same input gives the same answer.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

#: Bounds. A case beyond them gets no answer, and says so.
MAX_FAILED = 20_000
MAX_OBJECTS = 60_000
MAX_DEPTH = 12
#: How many candidates are tried as the first cause.
MAX_STARTS = 24


@dataclass(frozen=True)
class Need:
    """One requirement. It holds while ANY of these objects works; an object with several
    requirements needs all of them."""

    any_of: tuple[str, ...]


@dataclass(frozen=True)
class Situation:
    """What is known in one case. ``watched`` are the objects whose state is collected, so
    that their silence means something. ``healthy`` were seen working."""

    needs: Mapping[str, tuple[Need, ...]]
    failed: frozenset[str]
    healthy: frozenset[str] = frozenset()
    watched: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Cause:
    object: str
    explains: tuple[str, ...]        # failed objects that follow from it, itself included
    silent: tuple[str, ...]          # should have failed with it and reported nothing
    tested: bool                     # some collected state could have spoken against it
    instead: tuple[str, ...] = ()    # other objects that explain the same, equally well


@dataclass(frozen=True)
class Answer:
    causes: tuple[Cause, ...] = ()
    note: str = ""                   # why there is no answer
    ruled_out: tuple[tuple[str, str], ...] = field(default=())   # (object, a healthy object that needs it)


class _Graph:
    def __init__(self, s: Situation) -> None:
        self.s = s
        self.users: dict[str, list[str]] = {}
        for obj, needs in s.needs.items():
            for need in needs:
                for n in need.any_of:
                    self.users.setdefault(n, []).append(obj)

    def falls_with(self, roots: Iterable[str]) -> frozenset[str]:
        """Everything that cannot work once these objects have failed."""
        down = set(roots)
        todo = sorted(down)
        while todo:
            for user in self.users.get(todo.pop(), ()):
                if user not in down and any(
                        all(n in down for n in need.any_of) for need in self.s.needs[user]):
                    down.add(user)
                    todo.append(user)
        return frozenset(down)

    def candidates(self) -> tuple[str, ...]:
        """The failed objects and all they need, directly or through others."""
        seen = set(self.s.failed)
        level = sorted(seen)
        for _ in range(MAX_DEPTH):
            level = sorted({n for o in level for need in self.s.needs.get(o, ())
                            for n in need.any_of} - seen)
            if not level:
                break
            seen.update(level)
        return tuple(sorted(seen))


def falls_with(needs: Mapping[str, tuple[Need, ...]], roots: Iterable[str]) -> frozenset[str]:
    """The roots, and everything that cannot work without them."""
    return _Graph(Situation(needs, frozenset())).falls_with(roots)


def shared_causes(s: Situation) -> Answer:
    """The fewest objects whose failure explains every failed object."""
    if not s.failed:
        return Answer(note="nothing failed")
    if len(s.failed) > MAX_FAILED or len(s.needs) > MAX_OBJECTS:
        return Answer(note="too many objects")
    g = _Graph(s)
    healthy = s.healthy - s.failed
    falls: dict[str, frozenset[str]] = {}
    ruled_out: list[tuple[str, str]] = []
    for c in g.candidates():
        down = g.falls_with((c,))
        against = down & healthy
        if against:
            ruled_out.append((c, min(against)))
        else:
            falls[c] = down

    def cost(roots: tuple[str, ...]) -> tuple[int, int, tuple[str, ...]]:
        down = g.falls_with(roots)
        return (len(roots) + len((down & s.watched) - s.failed), len(down - s.failed), roots)

    def complete(first: str) -> tuple[str, ...]:
        """Add the cause that explains most for its cost until nothing is left over."""
        roots = [first]
        left = s.failed - falls[first]
        silent = (falls[first] & s.watched) - s.failed
        while left:
            best, best_key = "", None
            for c, down in falls.items():
                gain = len(down & left)
                if not gain:
                    continue
                price = 1 + len((down & s.watched) - s.failed - silent)
                key = (-gain / price, len(down - s.failed), c)
                if best_key is None or key < best_key:
                    best, best_key = c, key
            if best_key is None:      # only what a healthy object speaks against: a fault of its own
                roots.extend(sorted(left))
                break
            roots.append(best)
            left -= falls[best]
            silent |= (falls[best] & s.watched) - s.failed
        for r in sorted(roots):       # a cause that the others already explain is none
            rest = [x for x in roots if x != r]
            if rest and r in g.falls_with(rest) and s.failed <= g.falls_with(rest) | (left & set(rest)):
                roots = rest
        return tuple(sorted(set(roots)))

    starts = sorted(falls, key=lambda c: (-len(falls[c] & s.failed), len(falls[c] - s.failed), c))
    tried = {complete(c) for c in starts[:MAX_STARTS]} or {tuple(sorted(s.failed))}
    roots = min(tried, key=cost)

    causes = []
    for r in roots:
        down = falls.get(r, frozenset((r,)))
        told, silent = down & s.failed, (down & s.watched) - s.failed
        causes.append(Cause(
            object=r, explains=tuple(sorted(told)), silent=tuple(sorted(silent)),
            tested=bool((down - {r}) & (s.watched | healthy)),
            instead=tuple(c for c in falls if c != r and falls[c] & s.failed == told
                          and len((falls[c] & s.watched) - s.failed) <= len(silent))))
    causes.sort(key=lambda c: (-len(c.explains), c.object))
    return Answer(tuple(causes), ruled_out=tuple(ruled_out))
