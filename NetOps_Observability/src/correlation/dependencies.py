# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""From events to objects and what they need, by the rows of dependency_table.json.

The table is the only place that knows a technology. This file reads it, checks it, and
turns the events of a case into a `shared_cause.Situation`. A name of a vendor, a protocol,
a type of object or an event kind here is a defect, and a test looks for one."""
from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from shared_cause import MAX_OBJECTS, Need, Situation

TABLE_FILE = Path(__file__).with_name("dependency_table.json")
_VAR = re.compile(r"\{(\w+)\}")
_MAX_FIELD = 256
#: The suffix of an event that says that something works again (stage [1]).
_WORKS = "_clear"


class TableError(ValueError):
    """The table contradicts itself. Raised when it is loaded, never while a case is read."""


@dataclass(frozen=True)
class _Type:
    id: re.Pattern[str]
    needs: tuple[tuple[str, ...], ...]
    covers: str


@dataclass(frozen=True)
class _Reading:
    object: str
    state: str
    fields: tuple[tuple[str, re.Pattern[str]], ...]


@dataclass(frozen=True)
class Table:
    version: str
    types: Mapping[str, _Type]
    names: frozenset[str]
    events: Mapping[str, tuple[_Reading, ...]]
    watched: tuple[_Reading, ...]
    gaps: tuple[str, ...]


def load_table(path: Path = TABLE_FILE) -> Table:
    raw = json.loads(path.read_text(encoding="utf-8"))
    types: dict[str, _Type] = {}
    for name, row in raw["objects"].items():
        if not str(row.get("source", "")).strip():
            raise TableError(f"{name}: no source")
        types[name] = _Type(re.compile(row["id"]), tuple(tuple(n) for n in row["needs"]), row.get("covers", ""))
    for name, t in types.items():
        for template in [x for n in t.needs for x in n] + ([t.covers] if t.covers else []):
            if template.partition(":")[0] not in types:
                raise TableError(f"{name} names an unknown object: {template}")
            missing = set(_VAR.findall(template)) - set(t.id.groupindex)
            if missing:
                raise TableError(f"{name}: {template} uses {sorted(missing)}, which its id does not have")
    _no_circle(types)
    events: dict[str, list[_Reading]] = {}
    for row in raw["events"]:
        for reading in _readings(row, types):
            for kind in row["kinds"]:
                events.setdefault(kind, []).append(reading)
    return Table(str(raw["version"]), types, frozenset(raw["names"]), {k: tuple(v) for k, v in events.items()},
                 tuple(r for row in raw["watched"] for r in _readings({"state": "", **row}, types)), tuple(raw["gaps"]))


def _readings(row: dict, types: Mapping[str, _Type]) -> list[_Reading]:
    if row["object"] not in types:
        raise TableError(f"an event names an unknown object: {row['object']}")
    out = []
    for fields in row["read"]:
        compiled = tuple((f, re.compile(p)) for f, p in fields.items())
        missing = set(types[row["object"]].id.groupindex) - {g for _, p in compiled for g in p.groupindex}
        if missing:
            raise TableError(f"{row['object']}: the reading {sorted(fields)} does not give {sorted(missing)}")
        out.append(_Reading(row["object"], row["state"], compiled))
    return out


def _no_circle(types: Mapping[str, _Type]) -> None:
    done: set[str] = set()

    def visit(name: str, path: tuple[str, ...]) -> None:
        if name in path:
            raise TableError("needs itself: " + " -> ".join((*path, name)))
        if name in done:
            return
        for n in types[name].needs:
            for template in n:
                visit(template.partition(":")[0], (*path, name))
        done.add(name)

    for name in types:
        visit(name, ())


def _field(record: Mapping[str, object], path: str) -> str:
    value: object = record
    for part in path.split("."):
        value = value.get(part) if isinstance(value, Mapping) else None
    return value.strip() if isinstance(value, str) and len(value) <= _MAX_FIELD else ""


def _object(table: Table, r: _Reading, record: Mapping[str, object], known_as: Mapping[str, str]) -> str:
    """The object a record names by this reading, or "" when it does not name all of it."""
    found: dict[str, str] = {}
    for path, pattern in r.fields:
        m = pattern.fullmatch(_field(record, path))
        if m is None:
            return ""
        found.update({k: v for k, v in m.groupdict().items() if v})
    for k in found.keys() & table.names:
        found[k] = known_as.get(found[k], found[k])
    # The id is put together in the order of the type's own pattern.
    order = _template_of(table.types[r.object].id)
    oid = _VAR.sub(lambda v: found[v[1]], order)
    return f"{r.object}:{oid}" if table.types[r.object].id.fullmatch(oid) else ""


def _template_of(pattern: re.Pattern[str]) -> str:
    """`(?P<a>[^/]+)/(?P<b>.+)` -> `{a}/{b}`. The ids of the table are written this simply."""
    return re.sub(r"\(\?P<(\w+)>(?:\[[^\]]*\]|\.)\+\)", r"{\1}", pattern.pattern).replace("\\", "")


def situations(table: Table, records: Iterable[Mapping[str, object]], *, links: Iterable[Mapping[str, object]] = (),
               known_as: Mapping[str, str] | None = None) -> dict[str, Situation]:
    """One `Situation` per state the table knows ("down", "degraded").

    ``records`` are events with ``kind``, ``entity_id`` and ``attrs``. ``links`` are the rows of
    the topology export: what they name is watched. ``known_as`` maps every other name of a
    device to its inventory id, so that one device is one object."""
    known_as = known_as or {}
    seen: dict[str, set[str]] = {}
    works: set[str] = set()
    for rec in records:
        kind = rec.get("kind")
        if not isinstance(kind, str):
            continue
        base = kind.removesuffix(_WORKS)
        read: set[str] = set()       # per object type the first reading that fits
        for r in table.events.get(base, ()):
            if r.object in read:
                continue
            oid = _object(table, r, rec, known_as)
            if oid:
                read.add(r.object)
                (works if base != kind else seen.setdefault(r.state, set())).add(oid)
    watched = {o for link in links for r in table.watched if (o := _object(table, r, link, known_as))}
    out = {}
    for state, failed in seen.items():
        failed = _without_covered(table, failed | works) & failed
        healthy = _without_covered(table, works | failed) - failed
        needs = _expand(table, failed | healthy | watched)
        if needs is None:
            continue
        out[state] = Situation(needs, frozenset(failed), frozenset(healthy), frozenset(watched))
    return out


def _without_covered(table: Table, objects: set[str]) -> set[str]:
    """Drops an object that a more precise one in the same set describes."""
    covered = set()
    for o in objects:
        name, _, oid = o.partition(":")
        t = table.types[name]
        if t.covers and (m := t.id.fullmatch(oid)):
            covered.add(_VAR.sub(lambda v, m=m: m[v[1]], t.covers))
    return objects - covered


def _expand(table: Table, objects: set[str]) -> dict[str, tuple[Need, ...]] | None:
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
        needs[o] = () if m is None else tuple(
            Need(tuple(_VAR.sub(lambda v, m=m: m[v[1]], x) for x in n)) for n in t.needs)
        todo.extend(x for n in needs[o] for x in n.any_of)
    return needs
