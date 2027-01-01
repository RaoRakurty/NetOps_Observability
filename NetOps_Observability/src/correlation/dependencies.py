# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""From events and facts to objects and what they need, by the rows of dependency_table.json.

The table is the only place that knows a technology. This file reads it, checks it, and
turns the events of a case into a `shared_cause.Situation`. A name of a vendor, a protocol,
a type of object or an event kind here is a defect, and a test looks for one.

EVENTS say that an object failed, or works again. FACTS are rows read from the network and
from the inventory. A row either gives the state of an object, or says that one object
needs another one: an event that names what its object runs on tells both. Facts of a row marked "choice" belong together: the object needs one of
all that they name, so losing a single one explains nothing. A row marked "answered" is about
an object that failed although both of its ends were heard: whatever carried them works."""
from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from shared_cause import MAX_OBJECTS, Need, Situation, falls_with

TABLE_FILE = Path(__file__).with_name("dependency_table.json")
_VAR = re.compile(r"\{(\w+)\}")
_GROUP = re.compile(r"\(\?P<(\w+)>(?:\[[^\]]*\]|\.)\+\)")
_MAX_FIELD = 256
#: The suffix of an event that says that something works again (stage [1]).
_WORKS_SUFFIX = "_clear"

#: What a row can say about an object.
WORKS = "works"
WATCHED = "watched"          # its state is collected; silence means that it works
AT_REST = "at rest"          # not working on purpose: no failure, and evidence of none
DOWN = "down"
FAILURES = (DOWN, "degraded")

_CARRIED = -2                 # the choice that comes from `carries`, beside those of the facts

#: Turns one way to write a name into the one the inventory uses, "" when it is no name.
Spelling = Callable[[str], str]


class TableError(ValueError):
    """The table contradicts itself. Raised when it is loaded, never while a case is read."""


@dataclass(frozen=True)
class Says:
    """How a case is told whose cause is an object of this type."""

    one: str                              # the headline
    many: str                             # the same for several of them, as {all}
    name: str
    owner: str
    first: tuple[str, ...]                # what to do
    confirm: str                          # what would prove it


@dataclass(frozen=True)
class _Type:
    id: re.Pattern[str]
    template: str                         # the same id with {names} in place of the groups
    needs: tuple[tuple[str, ...], ...]
    covers: str
    carries: str                          # runs inside objects of this type, any one is enough
    words: tuple[str, str]                # one of them, several of them
    says: Says | None                     # None: never the cause of a case of its own


@dataclass(frozen=True)
class _Reading:
    object: str
    state: str                            # "" for a row that adds a need
    fields: tuple[tuple[str, re.Pattern[str]], ...]
    needs: tuple[tuple[str, ...], ...] = ()
    choice: int = -1                      # rows with the same number are alternatives
    answered: bool = False


@dataclass(frozen=True)
class Table:
    version: str
    types: Mapping[str, _Type]
    names: Mapping[str, str]              # variable -> the sort of name it holds
    events: Mapping[str, tuple[_Reading, ...]]
    facts: tuple[_Reading, ...]
    gaps: tuple[str, ...]


# ── loading ──────────────────────────────────────────────────────────────────

def load_table(path: Path = TABLE_FILE) -> Table:
    raw = json.loads(path.read_text(encoding="utf-8"))
    types: dict[str, _Type] = {}
    for name, row in raw["objects"].items():
        if not str(row.get("source", "")).strip():
            raise TableError(f"{name}: no source")
        types[name] = _Type(re.compile(row["id"]), _GROUP.sub(r"{\1}", row["id"]).replace("\\", ""),
                            _needs(row), row.get("covers", ""), row.get("carries", ""), tuple(row.get("words", (name, name + "s"))), _says(name, row))
    for name, t in types.items():
        _check(name, t.needs + tuple((x,) for x in (t.covers, t.carries) if x), types, set(t.id.groupindex))
    facts: list[_Reading] = []
    for i, row in enumerate(raw["facts"]):
        if ("state" in row) == ("needs" in row) or row.get("state", WORKS) not in (*FAILURES, AT_REST, WORKS, WATCHED):
            raise TableError(f"fact {i} must give either a state or a need")
        facts.extend(_readings(row, types, i if row.get("choice") else -1))
    events: dict[str, list[_Reading]] = {}
    for i, row in enumerate(raw["events"], len(raw["facts"])):
        if ("state" in row) == ("needs" in row) or row.get("state", DOWN) not in (*FAILURES, AT_REST, WATCHED):
            raise TableError(f"the event row {row['kinds']} must give a need or a state, and an event cannot say {row.get('state')!r}")
        for reading in _readings(row, types, i if row.get("choice") else -1):
            for kind in row["kinds"]:
                events.setdefault(kind, []).append(reading)
    _no_circle(types, [*facts, *(r for rs in events.values() for r in rs)])
    return Table(str(raw["version"]), types, {v: sort for sort, vs in raw["names"].items() for v in vs},
                 {k: tuple(v) for k, v in events.items()}, tuple(facts), tuple(raw["gaps"]))


def _says(name: str, row: Mapping) -> Says | None:
    raw = row.get("says")
    if raw is None:
        return None
    says = Says(raw["one"], raw["many"], raw["name"], raw["owner"], tuple(raw["first"]), raw["confirm"])
    given = set(re.compile(row["id"]).groupindex)
    for text in (says.one, says.name, *says.first, says.confirm):
        if missing := set(_VAR.findall(text)) - given:
            raise TableError(f"{name}: {text!r} uses {sorted(missing)}, which is not given")
    if set(_VAR.findall(says.many)) != {"all"} or not says.first or not says.owner:
        raise TableError(f"{name}: what it says is not complete")
    return says


def _needs(row: Mapping) -> tuple[tuple[str, ...], ...]:
    return tuple(tuple(n) for n in row.get("needs", ()))


def _check(name: str, needs: Iterable[tuple[str, ...]], types: Mapping[str, _Type], given: set[str]) -> None:
    for template in (x for n in needs for x in n):
        if template.partition(":")[0] not in types:
            raise TableError(f"{name} names an unknown object: {template}")
        missing = set(_VAR.findall(template)) - given
        if missing:
            raise TableError(f"{name}: {template} uses {sorted(missing)}, which is not given")


def _readings(row: Mapping, types: Mapping[str, _Type], choice: int = -1) -> list[_Reading]:
    if row["object"] not in types:
        raise TableError(f"a row names an unknown object: {row['object']}")
    out = []
    for fields in row["read"]:
        compiled = tuple((f, re.compile(p)) for f, p in fields.items())
        given = {g for _, p in compiled for g in p.groupindex}
        missing = set(types[row["object"]].id.groupindex) - given
        if missing:
            raise TableError(f"{row['object']}: the reading {sorted(fields)} does not give {sorted(missing)}")
        _check(row["object"], _needs(row), types, given)
        out.append(_Reading(row["object"], row.get("state", ""), compiled, _needs(row), choice, bool(row.get("answered"))))
    return out


def _no_circle(types: Mapping[str, _Type], rows: Iterable[_Reading]) -> None:
    """No type of object may need itself, except through a row about another one of its kind."""
    below = {name: {x.partition(":")[0] for n in t.needs for x in n} for name, t in types.items()}
    for f in rows:
        below[f.object] |= {x.partition(":")[0] for n in f.needs for x in n} - {f.object}
    done: set[str] = set()

    def visit(name: str, path: tuple[str, ...]) -> None:
        if name in path:
            raise TableError("needs itself: " + " -> ".join((*path, name)))
        if name not in done:
            for n in sorted(below[name]):
                visit(n, (*path, name))
            done.add(name)

    for name in types:
        visit(name, ())


# ── reading ──────────────────────────────────────────────────────────────────

def _field(record: Mapping[str, object], path: str) -> str:
    value: object = record
    for part in path.split("."):
        value = value.get(part) if isinstance(value, Mapping) else None
    return value.strip() if isinstance(value, str) and len(value) <= _MAX_FIELD else ""


def _fill(template: str, values: Mapping[str, str]) -> str:
    return _VAR.sub(lambda v: values[v[1]], template)


def _read(table: Table, r: _Reading, record: Mapping[str, object],
          spelling: Mapping[str, Spelling]) -> tuple[str, dict[str, str]]:
    """The object a record names by this reading, and the names in it. ("", {}) when the
    record does not name all of it."""
    found: dict[str, str] = {}
    for path, pattern in r.fields:
        m = pattern.fullmatch(_field(record, path))
        if m is None:
            return "", {}
        found.update({k: v for k, v in m.groupdict().items() if v})
    for k, v in found.items():
        spell = spelling.get(table.names.get(k, ""))
        if spell is not None:
            found[k] = spell(v)
            if not found[k]:
                return "", {}
    t = table.types[r.object]
    if not set(t.id.groupindex) <= found.keys():
        return "", {}
    oid = _fill(t.template, found)
    return (f"{r.object}:{oid}", found) if t.id.fullmatch(oid) else ("", {})


def objects_of(table: Table, record: Mapping[str, object], spelling: Mapping[str, Spelling]) -> tuple[tuple[str, str], ...]:
    """What one event says: (object, state) pairs, one per type of object that it names."""
    kind = record.get("kind")
    if not isinstance(kind, str):
        return ()
    base = kind.removesuffix(_WORKS_SUFFIX)
    out: dict[str, tuple[str, str]] = {}  # per type of object the first reading that fits
    for r in table.events.get(base, ()):
        if r.state and r.object not in out and (oid := _read(table, r, record, spelling)[0]):
            out[r.object] = (oid, r.state if base == kind else WORKS)
    return tuple(out.values())


def situations(table: Table, records: Iterable[Mapping[str, object]], *, facts: Iterable[Mapping[str, object]] = (),
               spelling: Mapping[str, Spelling] | None = None) -> dict[str, Situation]:
    """One `Situation` per sort of failure ("down", "degraded") that was seen.

    ``records`` are events with ``kind``, ``entity_id`` and ``attrs``. ``facts`` are rows read
    from the network. ``spelling`` holds one function per sort of name."""
    spelling = spelling or {}
    said: dict[str, set[str]] = {s: set() for s in (*FAILURES, AT_REST, WORKS, WATCHED)}
    extra: dict[str, set[Need]] = {}
    choices: dict[tuple[str, int], set[str]] = {}

    def learn(r: _Reading, oid: str, names: Mapping[str, str]) -> None:
        for need in r.needs:
            filled = {_fill(x, names) for x in need}
            if r.choice < 0:
                extra.setdefault(oid, set()).add(Need(tuple(sorted(filled))))
            else:
                choices.setdefault((oid, r.choice), set()).update(filled)

    for rec in records:
        for oid, state in objects_of(table, rec, spelling):
            said[state].add(oid)
        kind = rec.get("kind")
        for r in table.events.get(kind.removesuffix(_WORKS_SUFFIX), ()) if isinstance(kind, str) else ():
            if r.needs and (found := _read(table, r, rec, spelling))[0]:
                learn(r, *found)
    seen_failing = set().union(*(said[s] for s in FAILURES))
    answered: set[str] = set()
    for fact in facts:
        for r in table.facts:
            oid, names = _read(table, r, fact, spelling)
            if not oid:
                continue
            if r.state:
                said[r.state].add(oid)
            if r.answered:
                answered.add(oid)
            learn(r, oid, names)
    # What ran inside the connections that are known to exist failed with the last of them. Said
    # only of what did fail: an unlisted connection may still carry what works.
    for o in set().union(*said.values()):
        name, _, oid = o.partition(":")
        t = table.types[name]
        if t.carries and (m := t.id.fullmatch(oid)) and (carried := _fill(t.carries, m.groupdict())) in seen_failing:
            choices.setdefault((carried, _CARRIED), set()).add(o)
    for (oid, _), any_of in choices.items():
        extra.setdefault(oid, set()).add(Need(tuple(sorted(any_of))))

    precise = _without_covered(table, set().union(*said.values()))
    for objects in said.values():
        objects &= precise
    needs = _expand(table, precise, extra)
    if needs is None:
        return {}
    # Both ends of an answered object were heard, so all that it needs by its type works.
    said[WORKS] |= _needed_by({o: n[:len(table.types[o.partition(":")[0]].needs)] if o in answered else n for o, n in needs.items()},
                              answered & precise)
    # A fact that puts an object down while something that needs it works is an old reading.
    # An event stays: it is what the case is about.
    old = _needed_by(needs, said[WORKS]) - seen_failing
    for state in (*FAILURES, AT_REST):
        said[state] -= old
    resting = falls_with(needs, said[AT_REST] - said[WORKS]) if said[AT_REST] else frozenset()
    out = {}
    for state in FAILURES:
        failed = said[state] - resting
        if failed:
            elsewhere = set().union(*(said[s] for s in FAILURES if s != state)) | resting
            out[state] = Situation(needs, frozenset(failed), frozenset(said[WORKS] - failed - elsewhere),
                                   frozenset(said[WATCHED] - elsewhere))
    return out


def failed_objects(table: Table, records: Iterable[Mapping[str, object]], *, facts: Iterable[Mapping[str, object]] = (),
                   spelling: Mapping[str, Spelling] | None = None, state: str = DOWN) -> frozenset[str]:
    """Every object that is down (or degraded), under each name it can be told by: a precise reading
    and one that leaves a part out ("covers") name the same object."""
    found = situations(table, records, facts=facts, spelling=spelling).get(state)
    return told_as(table, found.failed) if found else frozenset()


def told_as(table: Table, objects: Iterable[str]) -> frozenset[str]:
    """These objects, and the less precise names a message can give them."""
    objects = frozenset(objects)
    return objects | _covered(table, objects)


def tell(table: Table, obj: str, text: str, names: Mapping[str, str] | None = None) -> str:
    """``text`` with the parts of the object's id filled in, under the ``names`` a reader knows. A
    port is known by its device and its name (``device:name``): two devices write one name differently."""
    kind, _, oid = obj.partition(":")
    m = table.types[kind].id.fullmatch(oid)
    if m is None:
        return text
    names, parts = names or {}, m.groupdict()
    return _fill(text, {k: names.get(f"{parts.get('device')}:{v}", names.get(v, v)) for k, v in parts.items()})


def is_recovery(kind: str) -> bool:
    return kind.endswith(_WORKS_SUFFIX)


def told_to_work(table: Table, facts: Iterable[Mapping[str, object]], spelling: Mapping[str, Spelling]) -> frozenset[str]:
    """Every object that these rows report as working."""
    return frozenset(oid for f in facts for r in table.facts if r.state == WORKS and (oid := _read(table, r, f, spelling)[0]))


def _needed_by(needs: Mapping[str, tuple[Need, ...]], works: Iterable[str]) -> set[str]:
    """What must work because these objects do. A need with alternatives proves none of them."""
    todo, out = list(works), set()
    while todo:
        for need in needs.get(todo.pop(), ()):
            if len(need.any_of) == 1 and need.any_of[0] not in out:
                out.add(need.any_of[0])
                todo.append(need.any_of[0])
    return out


def _without_covered(table: Table, objects: set[str]) -> set[str]:
    """Drops an object that a more precise one in the same set describes."""
    return objects - _covered(table, objects)


def _covered(table: Table, objects: Iterable[str]) -> set[str]:
    covered = set()
    for o in objects:
        name, _, oid = o.partition(":")
        t = table.types[name]
        if t.covers and (m := t.id.fullmatch(oid)):
            covered.add(_fill(t.covers, m.groupdict()))
    return covered


def _expand(table: Table, objects: set[str], extra: Mapping[str, set[Need]]) -> dict[str, tuple[Need, ...]] | None:
    needs: dict[str, tuple[Need, ...]] = {}
    todo = sorted(objects)
    while todo:
        o = todo.pop()
        if o in needs:
            continue
        if len(needs) >= MAX_OBJECTS:
            return None
        name, _, oid = o.partition(":")
        t = table.types[name]
        m = t.id.fullmatch(oid)
        own = () if m is None else tuple(Need(tuple(_fill(x, m.groupdict()) for x in n)) for n in t.needs)
        needs[o] = own + tuple(sorted(extra.get(o, set()) - set(own), key=lambda n: n.any_of))
        todo.extend(x for n in needs[o] for x in n.any_of)
    return needs


# ── layers ───────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Layer:
    """One type of object on the way from the cause up to the last thing that failed."""

    type: str
    failed: int                           # reported as failed
    implied: int                          # must have failed with the cause; nothing reported it
    works: int                            # known to work: what speaks against a cause further down
    examples: tuple[str, ...]


def layers(s: Situation, cause: str, examples: int = 3) -> tuple[Layer, ...]:
    """The chain from a cause to its effects, the cause first.

    A layer is as high as the longest way to it, so that nothing stands below what it needs."""
    down = falls_with(s.needs, (cause,))
    height = {cause: 0}

    def climb(o: str, above: frozenset[str]) -> int:
        if o not in height:
            below = [n for need in s.needs.get(o, ()) for n in need.any_of if n in down and n not in above]
            height[o] = 1 + max((climb(n, above | {o}) for n in below), default=0)
        return height[o]

    level: dict[str, int] = {}
    members: dict[str, list[str]] = {}
    for o in sorted(down):
        name = o.partition(":")[0]
        level[name] = max(level.get(name, 0), climb(o, frozenset()))
        members.setdefault(name, []).append(o)
    works = Counter(o.partition(":")[0] for o in (s.healthy | s.watched) - s.failed - down)
    return tuple(Layer(name, sum(o in s.failed for o in members[name]), sum(o not in s.failed for o in members[name]), works[name],
                       tuple(o.partition(":")[2] for o in sorted(members[name], key=lambda o: (o not in s.failed, o))[:examples]))
                 for name in sorted(members, key=lambda n: (level[n], n)))
