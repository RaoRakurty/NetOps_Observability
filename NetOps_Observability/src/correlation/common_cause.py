# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""One case for everything that one cause took down.

design: docs/design/shared-dependency-2026-12-29.md. When a transport fails, every edge loses
its own tunnels. The edges share nothing that the grounding ladder sees, so each loss stood
alone, and a loss alone opens no case. `judge` asks `shared_cause` what the losses of one
moment have in common. The engine joins the losses that an answer explains (stage [4]), opens
the case (stage [5]) and names it (stage [6]).

WHAT IS WORTH A CASE. At least MIN_LOST objects were lost within NEAR_S and at least MIN_DEVICES
devices said so. That more of what needs the cause was lost than kept quiet follows from how
`shared_causes` weighs an answer.

WHAT IT CLAIMS. Never more than suspected or likely. "Likely" needs a collected state that
could have spoken against the answer and did not. Where several causes explain the same losses
equally well, the case names the one that failed whichever of them is true: a port, the circuit
behind it, and the device they belong to all end with the circuit gone. The others are told as
what can be behind it. Where there is no such one, the case names none, and says which they are.

It knows no technology: names and sentences come from dependency_table.json. Pure: no clock,
no I/O. A judgement is embedded in the case, so a replay repeats it without the network's state.
§3a: the caller passes the events and the facts of one tenant.
"""
from __future__ import annotations

import hashlib
import os
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, replace
from functools import lru_cache
from pathlib import Path

from dependencies import (
    DOWN,
    TABLE_FILE,
    Spelling,
    Table,
    layers,
    objects_of,
    situations,
    tell,
    told_as,
)
from scoring import HypothesisScore, RankingResult
from shared_cause import Cause, Situation, falls_with, shared_causes
from signals import Signal
from verdicts import Verdict, VerdictTier, coverage

#: Raised by hand when a rule of this file changes; part of the engine's config hash.
RULES_REV = "2"
#: How far apart failures with one cause are noticed. The slowest usual detection is the BGP hold
#: timer (RFC 4271 suggests 90 s, some vendors use 180); the rest is the way to the engine.
NEAR_S = 300.0
MIN_LOST = 3
MIN_DEVICES = 2
#: Moments of one window that are looked at, the one with most losses first.
MAX_MOMENTS = 4
MAX_NAMED = 5
ID_PREFIX = "sig.shared-cause."
SEVERAL = "several"
_ADDRESS = re.compile(r"[0-9.]+|[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*")


@dataclass(frozen=True)
class CommonCause:
    object: str                            # "transport:mpls": its type and its name, as in the table
    name: str                              # for a reader
    title: str
    title_many: str                        # for several of the same type, {all} in it
    owner: str
    first_steps: tuple[str, ...]
    confirm: str
    members: tuple[str, ...]               # the keys of the graph nodes it took down
    kinds: tuple[str, ...]                 # what those nodes reported
    lost: int
    what: tuple[str, str]                  # what was lost, one of them and several
    silent: int                            # needs it, is watched, and reported nothing
    devices: int                           # that reported a loss
    tested: bool
    began: int                             # epoch milliseconds
    within_s: int                          # from the first loss to the last
    instead: tuple[str, ...] = ()          # names of others that explain the same
    unaffected: tuple[str, ...] = ()       # names of others of its type that kept working
    chain: tuple[tuple[str, int, int, int], ...] = ()   # words, lost, implied, still working
    behind: tuple[str, ...] = ()           # names of what can have taken this object down with it

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Mapping) -> CommonCause:
        def texts(key: str) -> tuple[str, ...]:
            return tuple(str(x) for x in d.get(key) or ())
        one, many = texts("what")
        return cls(object=str(d["object"]), name=str(d["name"]), title=str(d["title"]), title_many=str(d["title_many"]),
                   owner=str(d["owner"]), first_steps=texts("first_steps"), confirm=str(d["confirm"]), members=texts("members"),
                   kinds=texts("kinds"), lost=int(d["lost"]), what=(one, many), silent=int(d["silent"]), devices=int(d["devices"]),
                   tested=bool(d["tested"]), began=int(d["began"]), within_s=int(d["within_s"]), instead=texts("instead"),
                   unaffected=texts("unaffected"), behind=texts("behind"),
                   chain=tuple((str(t), int(a), int(b), int(c)) for t, a, b, c in d.get("chain") or ()))


@dataclass(frozen=True)
class _Loss:
    t: float
    record: Mapping
    node: str
    device: str
    objects: frozenset[str]


def enabled() -> bool:
    """CORR_SHARED_CAUSE, default OFF."""
    return os.environ.get("CORR_SHARED_CAUSE", "0").strip().lower() in ("1", "true", "on", "yes")


@lru_cache(maxsize=4)
def digest(path: Path = TABLE_FILE) -> str:
    """The rules and the table: an engine with another of either is a different engine."""
    return f"{RULES_REV}.{hashlib.sha256(path.read_bytes()).hexdigest()[:12]}"


# ── judging ──────────────────────────────────────────────────────────────────

class TooMany(RuntimeError):
    """More failed than is ever weighed. The caller counts it; no answer may look like none was needed."""


def judge(window: Iterable, table: Table, spelling: Mapping[str, Spelling],
          facts_at=lambda records, newest: ()) -> tuple[CommonCause, ...]:
    """The common causes of one tenant's window. ``facts_at`` gives the state of the network
    that may be used for these events."""
    losses: list[_Loss] = []
    said: list[tuple[float, str, str]] = []
    names: dict[str, str] = {}
    for s in window:
        base = s.kind.removesuffix("_clear")
        if base not in table.events:
            continue
        rec = {"kind": s.kind, "entity_id": s.entity_id, "attrs": s.attrs, "metric_name": s.metric_name}
        t = s.ts.timestamp()
        objects = objects_of(table, rec, spelling)
        said.extend((t, oid, state) for oid, state in objects)
        down = frozenset(oid for oid, state in objects if state == DOWN)
        raw = str(s.attrs.get("origin_device") or s.observer.observer_id or s.entity_id.partition(":")[0])
        spelled = spelling.get("device", str)
        device = spelled(raw)
        _learn_ports(names, device, (s.attrs.get("interface"), s.attrs.get("wan_port")), spelling)
        if isinstance(peer := s.attrs.get("peer_serial"), str) and peer:
            _learn_ports(names, spelled(peer), (s.attrs.get("peer_port"),), spelling)
            if spelled(peer) == peer:
                names[peer] = f"the device with serial number {peer}"
        if down:
            for name in (raw, s.observer.observer_id):
                # A manager or a log server that passes the message on is not the device it is about.
                if name and spelled(name) == device and not _ADDRESS.fullmatch(name) and (device not in names or (len(name), name) < (len(names[device]), names[device])):
                    names[device] = name
            losses.append(_Loss(t, rec, f"{s.entity_type.value}:{s.entity_id}:{s.kind}", device, down))
    losses.sort(key=lambda x: (x.t, x.node))
    said.sort()
    found: dict[str, CommonCause] = {}
    for _ in range(MAX_MOMENTS):
        moment = _busiest(losses)
        if len(set().union(*(x.objects for x in moment))) < MIN_LOST:
            break
        for c in _judge_moment(moment, said, table, spelling, facts_at, names):
            found[c.object] = _joined(found[c.object], c) if c.object in found else c
        taken = {id(x) for x in moment}
        losses = [x for x in losses if id(x) not in taken]
    return tuple(sorted(found.values(), key=lambda c: (-c.lost, c.object)))


def _learn_ports(names: dict[str, str], device: str, ports: Iterable[object], spelling: Mapping[str, Spelling]) -> None:
    """Ports are compared under one spelling and told as the device writes them."""
    for raw in ports:
        if isinstance(raw, str) and raw:
            port = spelling["port"](raw) if "port" in spelling else raw
            if port:                       # "" is a name that no port can have
                key = f"{device}:{port}"
                names[key] = min(names.get(key, raw), raw, key=lambda n: (-len(n), n))


def _busiest(losses: list[_Loss]) -> list[_Loss]:
    """The NEAR_S in which most objects were lost; the first of them when several are equal."""
    best, held = (0, 0, 0), Counter[str]()
    start = 0
    for end, x in enumerate(losses):
        held.update(x.objects)
        while losses[start].t < x.t - NEAR_S:
            held.subtract(losses[start].objects)
            for o in losses[start].objects:
                if held[o] <= 0:
                    del held[o]
            start += 1
        if len(held) > best[0]:
            best = (len(held), start, end + 1)
    _, a, b = best
    if a < b:                               # everything within reach of its first loss, repeats too
        while b < len(losses) and losses[b].t <= losses[a].t + NEAR_S:
            b += 1
    return losses[a:b]


def _judge_moment(moment: list[_Loss], said: list[tuple[float, str, str]], table: Table, spelling: Mapping[str, Spelling],
                  facts_at, names: Mapping[str, str]) -> list[CommonCause]:
    began, newest = moment[0].t, moment[-1].t
    records = [x.record for x in moment]
    facts = facts_at(records, newest)
    names = dict(names)
    for f in facts:
        if isinstance(f.get("device"), str):
            _learn_ports(names, spelling.get("device", str)(f["device"]), (f.get("port"),), spelling)
    names = {**names, **{k: v for f in facts if isinstance(f.get("called"), Mapping) for k, v in f["called"].items()}}
    s = situations(table, records, facts=facts, spelling=spelling).get(DOWN)
    if s is None:
        return []
    # What was already down says nothing by its silence, and what had worked is watched.
    before = {oid: state for t, oid, state in said if t < began}
    down_before = {oid for oid, state in before.items() if state == DOWN}
    worked_before = {oid for oid, state in before.items() if state != DOWN and oid in s.needs}
    s = replace(s, healthy=s.healthy - down_before, watched=(s.watched | worked_before) - down_before)
    out: list[CommonCause] = []
    claimed: set[str] = set()              # a loss counts for one cause, the one that explains most
    answer = shared_causes(s)
    if answer.note:
        raise TooMany(f"{answer.note}: {len(s.failed)} failed, {len(s.needs)} known")
    for c in answer.causes:
        c, behind = _certain(s, c, table)
        reasons = [(o, other) for o in behind if (other := table.types[o.partition(":")[0]].says)]
        kind = c.object.partition(":")[0]
        says = table.types[kind].says
        told = told_as(table, c.explains) - {c.object}
        mine = [x for x in moment if x.objects & told]
        heard = frozenset().union(*(x.objects for x in mine))
        lost = {o for o in c.explains if o != c.object and o not in claimed and told_as(table, (o,)) & heard}
        if says is None or len(lost) < MIN_LOST or len({x.device for x in mine}) < MIN_DEVICES:
            continue
        claimed |= lost
        what = Counter(o.partition(":")[0] for o in lost)
        most = min(what, key=lambda k: (-what[k], k))
        out.append(CommonCause(
            object=c.object, name=tell(table, c.object, says.name, names), title=re.sub("^the ", "The ", tell(table, c.object, says.one, names)),
            # Until it is known which of them it was, the own team looks first.
            title_many=says.many, owner=says.owner if all(o.owner == says.owner for _, o in reasons) else "netops", first_steps=tuple(tell(table, c.object, x, names) for x in says.first),
            confirm=tell(table, c.object, says.confirm, names), members=tuple(sorted({x.node for x in mine})),
            kinds=tuple(sorted({str(x.record["kind"]) for x in mine})), lost=what[most], what=table.types[most].words,
            silent=len(c.silent), devices=len({x.device for x in mine}), tested=c.tested, began=round(mine[0].t * 1000),
            within_s=max(1, round(mine[-1].t - mine[0].t)),
            instead=tuple(sorted(tell(table, o, other.name, names)
                                 for o in c.instead if (other := table.types[o.partition(":")[0]].says))),
            behind=tuple(sorted(tell(table, o, other.name, names) for o, other in reasons)),
            unaffected=_unaffected(s, c, table, names),
            chain=tuple((_stage(table.types[x.type].words[x.failed + x.implied > 1]), x.failed, x.implied, x.works)
                        for x in layers(s, c.object))))
    return out


def _certain(s: Situation, c: Cause, table: Table) -> tuple[Cause, tuple[str, ...]]:
    """The cause that failed whichever of the equally good ones is true, and the others behind it.
    The cause as it is when there is no such one."""
    equal = (c.object, *c.instead)
    if len(equal) == 1:
        return c, ()
    every = frozenset.intersection(*(falls_with(s.needs, (o,)) for o in equal))
    for o in equal:
        if o in every and table.types[o.partition(":")[0]].says:
            down = falls_with(s.needs, (o,))
            return replace(c, object=o, silent=tuple(sorted((down & s.watched) - s.failed)), instead=(),
                           tested=bool((down - {o}) & (s.watched | s.healthy))), tuple(x for x in equal if x != o)
    return c, ()


def _stage(words: str) -> str:
    return words[:1].upper() + words[1:]


def _unaffected(s: Situation, cause: Cause, table: Table, names: Mapping[str, str]) -> tuple[str, ...]:
    """Others of the same type that something watched needs, and nothing lost does."""
    kind = cause.object.partition(":")[0]
    says = table.types[kind].says
    out = []
    for o in sorted(s.needs):
        if says and o != cause.object and o.partition(":")[0] == kind:
            down = falls_with(s.needs, (o,)) - {o}
            if down & (s.healthy | s.watched) and not down & s.failed:
                out.append(tell(table, o, says.name, names))
    return tuple(out[:MAX_NAMED])


def _joined(a: CommonCause, b: CommonCause) -> CommonCause:
    """The same cause at two moments: told as the larger one, holding what both took down."""
    big = a if (a.lost, -a.began) >= (b.lost, -b.began) else b
    return replace(big, members=tuple(sorted({*a.members, *b.members})), kinds=tuple(sorted({*a.kinds, *b.kinds})))


# ── telling ──────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Told:
    """The one explanation of a case, from all the common causes that it holds."""

    id: str
    title: str
    phrase: str
    owner: str
    first_steps: tuple[str, ...]
    confirm: tuple[str, ...]
    likely: bool
    share: float                           # of what should have been lost with it, what was
    notes: tuple[str, ...]
    chain: tuple[tuple[str, str, bool], ...]             # words, note, reported


def tell_case(causes: tuple[CommonCause, ...]) -> Told:
    first = causes[0]
    kinds = {c.object.partition(":")[0] for c in causes}
    lost, silent = sum(c.lost for c in causes), sum(c.silent for c in causes)
    losses = (_losses(first) if len(causes) == 1 else
              ". ".join(f"{re.sub('^the ', 'The ', c.name)}: {_losses(c)}" for c in causes[:MAX_NAMED]))
    if len(causes) > 1:
        all_names = _and([c.name for c in causes[:MAX_NAMED]])
        title = re.sub("^the ", "The ", first.title_many.replace("{all}", all_names)) if len(kinds) == 1 else "; ".join(c.title for c in causes[:MAX_NAMED])
        at_once = max(c.began for c in causes) - min(c.began for c in causes) <= NEAR_S * 1000
        tail = (f" They failed at about the same time. Correlix sees nothing that {all_names} share, so look for it: a site, a device "
                "or a provider." if at_once else " They did not fail at the same time.")
    elif first.instead:
        title = f"{first.lost} {first.what[1]} were lost at about the same time"
        tail = f" Each of these alone would explain all of them: {_and([first.name, *first.instead[:MAX_NAMED]], 'or')}."
    else:
        title = first.title
        tail = f" All of them need {first.name}."
        if first.tested and not first.silent:
            tail += " Nothing that needs it is known to have kept working."
        elif first.silent:
            tail += f" {first.silent} more need it and reported nothing."
        if first.behind:
            tail += f" Behind it can be {_and(list(first.behind[:MAX_NAMED]), 'or')}: nothing tells them apart yet."
        if first.unaffected:
            tail += f" Not affected: {_and(list(first.unaffected))}."
    alone = len(causes) == 1 and not first.instead
    many = first.instead and len(causes) == 1            # no cause is named, so the id names none
    kind = SEVERAL if many or len(kinds) > 1 else next(iter(kinds)).replace(" ", "-")
    return Told(
        # Lists hold a case's id and not its text, so the id carries what the case is called.
        id=ID_PREFIX + kind + ("" if many else f"|{title}"), title=title, phrase=losses + "." + tail, owner=first.owner if len({c.owner for c in causes}) == 1 and not first.instead else "netops",
        first_steps=first.first_steps if alone else tuple(dict.fromkeys(c.first_steps[0] for c in causes[:MAX_NAMED])),
        confirm=tuple(dict.fromkeys(c.confirm for c in causes[:MAX_NAMED])),
        likely=alone and first.tested and not first.silent, share=lost / (lost + silent),
        notes=() if all(c.tested for c in causes) else
        ("rests on the losses alone: the state of what did not fail is not collected",),
        chain=tuple((words, "" if n else "Follows from the cause; nothing reported it", bool(n))
                    for words, n, _, _ in first.chain) if alone else ())


def named(ranking: RankingResult, causes: tuple[CommonCause, ...], evidence: Mapping[str, tuple[Signal, ...]]) -> RankingResult:
    """The ranking with what the losses have in common in it: first, unless a signature is better
    supported. The signatures stay below it, for they say what each loss looks like.
    ``evidence`` holds the events of the case's nodes."""
    told = tell_case(causes)
    members = {k for c in causes for k in c.members}
    events = [s for k in sorted(members & evidence.keys()) for s in evidence[k]]
    kinds = tuple(sorted({s.kind for s in events}))
    ours = HypothesisScore(
        template_id=told.id, title=told.title, coverage=told.share, confidence_rank=told.share, contradicted=False,
        verdict_gate=Verdict(VerdictTier.SUSPECTED, coverage(events), ("reasoned from what the lost objects need, not measured",)),
        satisfied=kinds, missing=(), contradictions=(), forced_competitors=(), notes=told.notes, owner=told.owner,
        first_steps=told.first_steps, supporting_hit=told.likely, operator_phrase=told.phrase,
        blast_radius=f"what needs {_and([c.name for c in causes[:MAX_NAMED]])}: {'; '.join(_count(c) for c in causes[:MAX_NAMED])}",
        causal_chain=tuple({"stage": words, "root": i == 0, "witnessed": seen, "kinds": list(kinds) if seen else [], "note": note}
                           for i, (words, note, seen) in enumerate(told.chain)))
    rest = ranking.hypotheses
    if ranking.top_hypothesis != "undetermined" and rest and _LABELS[rest[0].confidence_label()] > _LABELS[ours.confidence_label()]:
        return replace(ranking, hypotheses=(rest[0], ours, *rest[1:]))
    return replace(ranking, top_hypothesis=told.id, verdict_tier=VerdictTier.SUSPECTED, hypotheses=(ours, *rest),
                   evidence_missing=tuple(dict.fromkeys(told.confirm + ranking.evidence_missing)))


_LABELS = {"suspected": 0, "likely": 1, "confirmed": 2}


def _count(c: CommonCause) -> str:
    return f"{c.lost} {c.what[0] if c.lost == 1 else c.what[1]}"


def _losses(c: CommonCause) -> str:
    return (f"{_count(c)} {'was' if c.lost == 1 else 'were'} lost within "
            f"{c.within_s} s, reported by {c.devices} devices")


def _and(items: list[str], word: str = "and") -> str:
    return items[0] if len(items) == 1 else f"{', '.join(items[:-1])} {word} {items[-1]}"


def from_blob(rows: object) -> tuple[CommonCause, ...]:
    """What a stored case holds. A row that cannot be read is an error, not an absence."""
    return tuple(CommonCause.from_dict(r) for r in rows) if isinstance(rows, list) else ()


__all__ = ["ID_PREFIX", "RULES_REV", "CommonCause", "Told", "from_blob", "judge", "named", "tell_case"]
