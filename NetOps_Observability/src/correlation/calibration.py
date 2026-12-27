# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Replay-driven calibration harness (C9 / design P4).

The engine's constants (`EngineConfig`: tau, thresholds, weights) ship as deterministic
DEFAULTS. P4 calls for RE-FITTING them against LABELED incidents instead of tuning them
by feel. This module is that harness: given a set of labeled incidents (a window + the
outcome it SHOULD produce) and a grid of candidate constant values, it replays the pure
engine over every incident under every candidate config, scores the outcomes, and ranks
the configs — best first, deterministically.

It is the MECHANISM, not the fit: the actual re-fit needs a corpus of labeled incidents
(accumulated from end-to-end testing / real RCA outcomes), which is owner-supplied. With
the single golden fixture it already demonstrates the loop and guards against regressions.

Replay-honest by construction: a chosen re-fit config has a DIFFERENT `config_hash` →
a different `engine_version`, so replay of objects scored under the old config reports a
pin mismatch (expected evolution, never a silent substitution — replay.py contract).

Pure + deterministic: no I/O, no clock; the caller supplies the labeled corpus.
"""
from __future__ import annotations

import dataclasses
import itertools
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from catalog import Catalog, builtin_catalog
from engine import (
    CONTEXT_KINDS,
    NO_ADJACENCY,
    EngineConfig,
    ObjectSnapshot,
    SeamView,
    TopologyAdjacency,
    build_nodes,
    engine_version,
    run_window,
)
from signals import (
    EntityType,
    ModalityClass,
    Observer,
    ObserverType,
    Severity,
    Signal,
    Source,
)

# A label of "" means "no correlation object should form" — the negative case that keeps
# calibration honest (maximizing recall alone would over-correlate; precision needs these).
NO_OBJECT = ""


@dataclass(frozen=True)
class ExpectedFault:
    """One fault of a labeled window. A correct engine reports it as exactly one case."""

    name: str
    events: frozenset[str]          # its fault events, by node key: entity_type:entity_id:kind
    causes: tuple[str, ...]         # every leading hypothesis that is right; 'undetermined' can be one
    verdicts: tuple[str, ...] = ()  # the verdicts the evidence allows; empty = not judged


@dataclass(frozen=True)
class LabeledIncident:
    """One window with the outcome a correct engine should produce: `faults`, one case for
    each and no other case. A window with no fault is a negative one: nothing may open.

    The short form names one fault that all events of the window belong to:
    `expected_hypothesis` is the template_id the top hypothesis must equal (or
    'undetermined', or NO_OBJECT for a negative window); `expected_verdict` is checked only
    when non-empty. `group` is what the window is held out by: a site, a device family, a
    period. Windows of one group resemble each other, so they are never split between
    fitting and checking."""

    name: str
    window: tuple[Signal, ...]
    seams: tuple[SeamView, ...] = ()
    adjacency: TopologyAdjacency = NO_ADJACENCY
    expected_hypothesis: str = NO_OBJECT
    expected_verdict: str = ""
    faults: tuple[ExpectedFault, ...] = ()
    group: str = ""

    def expected(self) -> tuple[ExpectedFault, ...]:
        """The faults of this window. ValueError on a label that cannot be judged."""
        keys = {n.key for n in build_nodes(self.window) if n.kind not in CONTEXT_KINDS}
        faults = self.faults
        if self.expected_hypothesis != NO_OBJECT:
            if faults:
                raise ValueError(f"{self.name}: give either the faults or the short form")
            faults = (ExpectedFault(self.name, frozenset(keys), (self.expected_hypothesis,),
                                    (self.expected_verdict,) if self.expected_verdict else ()),)
        seen: set[str] = set()
        for f in faults:
            if not f.events or not f.events <= keys or f.events & seen:
                raise ValueError(f"{self.name}: fault {f.name!r} needs fault events of this window "
                                 f"that no other fault has: {sorted(f.events - keys | f.events & seen)}")
            seen |= f.events
        return faults


#: What can be wrong with the cases of a window. Counts, never blended into one number.
ERRORS = (
    "missed",           # a fault with no case
    "extra",            # a case with no fault
    "merged",           # each further fault inside one case
    "split",            # each further case of one fault
    "duplicate",        # those of the split cases that name the same object as another one
    "left_out",         # a fault event in no case, although its fault has one
    "unrelated",        # an event in the case of a fault, though the label gives it to no fault
    "wrong_cause",      # the fault's case leads with a cause that is not right
    "wrong_verdict",    # ... or with a verdict the evidence does not allow
    "false_confirmed",  # a confirmed case that is extra, or wrong in its cause or verdict
)
_CAUSE_ERRORS = ERRORS[:8]


@dataclass(frozen=True)
class IncidentScore:
    """How the complete set of cases of one window compares with its label."""

    name: str
    errors: dict[str, int]                 # one count for each name in ERRORS
    got: tuple[tuple[str, str], ...] = ()  # (top hypothesis, verdict) of every case, largest first

    @property
    def correct(self) -> bool:
        return not any(self.errors.values())

    @property
    def hypothesis_ok(self) -> bool:
        return not any(self.errors[e] for e in _CAUSE_ERRORS)

    @property
    def verdict_ok(self) -> bool:
        return not (self.errors["wrong_verdict"] or self.errors["false_confirmed"])

    @property
    def got_hypothesis(self) -> str:
        return "; ".join(h for h, _ in self.got)

    @property
    def got_verdict(self) -> str:
        return "; ".join(v for _, v in self.got)


@dataclass
class CalibrationResult:
    overrides: dict        # the constants this candidate changed from the base
    config: EngineConfig
    config_hash: str
    engine_version: str
    score: float           # share of windows whose cases are all right, with none too many or too few
    hypothesis_acc: float
    verdict_acc: float
    errors: dict[str, int] = field(default_factory=dict)
    scores: list[IncidentScore] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "overrides": self.overrides,
            "config_hash": self.config_hash,
            "engine_version": self.engine_version,
            "score": round(self.score, 4),
            "hypothesis_acc": round(self.hypothesis_acc, 4),
            "verdict_acc": round(self.verdict_acc, 4),
            "errors": self.errors,
        }


def compare(name: str, faults: tuple[ExpectedFault, ...], cases: list[ObjectSnapshot]) -> IncidentScore:
    """Match EVERY case with the faults its events belong to. Context events never decide it."""
    err = dict.fromkeys(ERRORS, 0)
    cases = sorted(cases, key=lambda s: (-s.signal_count(), -s.top_confidence(), s.correlation_id))
    keys = [{n.key for n in c.nodes if n.kind not in CONTEXT_KINDS} for c in cases]
    labeled = frozenset().union(*(f.events for f in faults))
    for case, held in zip(cases, keys):
        faults_in_it = sum(1 for f in faults if f.events & held)
        err["merged"] += max(faults_in_it - 1, 0)
        if not faults_in_it:
            err["extra"] += 1
            err["false_confirmed"] += case.ranking.verdict_tier.value == "confirmed"
        else:
            err["unrelated"] += len(held - labeled)
    for f in faults:
        own = [i for i, held in enumerate(keys) if f.events & held]
        if not own:
            err["missed"] += 1
            continue
        err["split"] += len(own) - 1
        entities = [{k.rsplit(":", 1)[0] for k in f.events & keys[i]} for i in own]
        err["duplicate"] += sum(1 for n, e in enumerate(entities) if any(e & earlier for earlier in entities[:n]))
        err["left_out"] += len(f.events - set().union(*(keys[i] for i in own)))
        best = max(own, key=lambda i: (len(f.events & keys[i]), -i))
        ranking = cases[best].ranking
        cause = ranking.top_hypothesis not in f.causes
        verdict = bool(f.verdicts) and ranking.verdict_tier.value not in f.verdicts
        err["wrong_cause"] += cause
        err["wrong_verdict"] += verdict
        err["false_confirmed"] += (cause or verdict) and ranking.verdict_tier.value == "confirmed"
    return IncidentScore(name, err, tuple((c.ranking.top_hypothesis, c.ranking.verdict_tier.value) for c in cases))


def score_incident(cfg: EngineConfig, inc: LabeledIncident, catalog: Catalog) -> IncidentScore:
    faults = inc.expected()
    unknown = {c for f in faults for c in f.causes} - {t.id for t in catalog.enabled_templates()} - {"undetermined"}
    if unknown:
        raise ValueError(f"{inc.name}: no such signature: {sorted(unknown)}")
    return compare(inc.name, faults, run_window(inc.window, catalog, inc.seams, cfg, adjacency=inc.adjacency))


def evaluate(cfg: EngineConfig, labeled: list[LabeledIncident],
             catalog: Catalog | None = None) -> CalibrationResult:
    """Score one config over the labeled corpus."""
    catalog = catalog or builtin_catalog()
    scores = [score_incident(cfg, inc, catalog) for inc in labeled]
    n = max(len(scores), 1)
    return CalibrationResult(
        overrides={}, config=cfg, config_hash=cfg.config_hash(), engine_version=engine_version(cfg),
        score=sum(s.correct for s in scores) / n,
        hypothesis_acc=sum(s.hypothesis_ok for s in scores) / n,
        verdict_acc=sum(s.verdict_ok for s in scores) / n,
        errors={e: sum(s.errors[e] for s in scores) for e in ERRORS},
        scores=scores,
    )


def grid_search(labeled: list[LabeledIncident], grid: dict[str, list],
                base_cfg: EngineConfig | None = None,
                catalog: Catalog | None = None) -> list[CalibrationResult]:
    """Replay the corpus under every combination of `grid` constant overrides and return
    the candidates ranked best-first (most windows right, then fewest errors in the others;
    ties broken by FEWEST changes from the base, then config_hash — so the smallest config
    that fits a tie wins, deterministic).
    An empty grid evaluates just the base config."""
    base_cfg = base_cfg or EngineConfig()
    catalog = catalog or builtin_catalog()
    keys = sorted(grid)
    combos = list(itertools.product(*(grid[k] for k in keys))) or [()]
    results: list[CalibrationResult] = []
    for combo in combos:
        overrides = {k: v for k, v in zip(keys, combo)
                     if v != getattr(base_cfg, k)}  # only real changes from the base
        cfg = dataclasses.replace(base_cfg, **dict(zip(keys, combo)))
        res = evaluate(cfg, labeled, catalog)
        res.overrides = overrides
        results.append(res)
    results.sort(key=lambda r: (-r.score, sum(r.errors.values()), len(r.overrides), r.config_hash))
    return results


def best_config(labeled: list[LabeledIncident], grid: dict[str, list],
                base_cfg: EngineConfig | None = None,
                catalog: Catalog | None = None) -> CalibrationResult:
    """The top-ranked candidate — the re-fit the owner would adopt (its config_hash is the
    new pin). Falls back to the base config's score when the grid is empty."""
    return grid_search(labeled, grid, base_cfg, catalog)[0]


def held_out(labeled: list[LabeledIncident], grid: dict[str, list],
             base_cfg: EngineConfig | None = None, catalog: Catalog | None = None) -> dict[str, CalibrationResult]:
    """For each group, the constants fitted WITHOUT its windows, scored on its windows. This is
    the figure to quote: a score on the windows the constants were fitted to proves nothing."""
    groups = sorted({inc.group for inc in labeled})
    if "" in groups or len(groups) < 2:
        raise ValueError("held-out scoring needs every window to name its group, and two groups or more")
    out = {}
    for g in groups:
        fitted = best_config([inc for inc in labeled if inc.group != g], grid, base_cfg, catalog)
        out[g] = evaluate(fitted.config, [inc for inc in labeled if inc.group == g], catalog)
        out[g].overrides = fitted.overrides
    return out


# ── labeled-corpus loading (the owner-supplied fit data) ──────────────────────────
#
# A corpus is JSON: {"incidents": [{name, group?, seams?, adjacency?, signals: [<spec>], and
# faults: [{name, events: [<node key>], causes: [<template id>], verdicts?}] or the short form
# expected_hypothesis, expected_verdict?}]}. Each signal <spec> uses the SAME shape as the golden
# replay fixture (kind/entity_type/entity_id/observer_id/modality/severity/ts_offset_s/…),
# so a confirmed real object's archived window can be exported straight into a corpus and
# labeled with its (operator-validated) outcome.

_MODALITY_SOURCE = {
    ModalityClass.ACTIVE_PROBE: Source.PROBE,
    ModalityClass.PASSIVE_FLOW: Source.FLOW,
    ModalityClass.CONTROL_PLANE: Source.TOPOLOGY,
    ModalityClass.DEVICE_TELEMETRY: Source.METRIC,
}

CORPUS_T0 = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)  # fixed epoch → deterministic


def _signal_from_spec(spec: dict, t0: datetime, i: int) -> Signal:
    modality = ModalityClass(spec["modality"])
    attrs = dict(spec.get("attrs", {}))
    if modality is ModalityClass.ACTIVE_PROBE:
        attrs.setdefault("probe_authority", spec.get("probe_authority", "high"))
    return Signal(
        tenant_id=str(spec.get("tenant_id", "")),
        ts=t0 + timedelta(seconds=float(spec.get("ts_offset_s", i))),
        source=_MODALITY_SOURCE[modality],
        kind=spec["kind"],
        observer=Observer(
            observer_id=spec["observer_id"],
            observer_type=ObserverType(spec.get("observer_type", "device")),
            collection_path=spec.get("collection_path", "direct"),
        ),
        modality_class=modality,
        entity_type=EntityType(spec.get("entity_type", "device")),
        entity_id=spec.get("entity_id", spec["observer_id"]),
        severity=Severity(spec.get("severity", "warn")),
        native_id=f"corpus|{i}|{spec['kind']}",
        entity_tokens=tuple(spec.get("entity_tokens", ())),
        deviation=float(spec.get("deviation", 0.0)),
        attrs=attrs,
    )


def load_corpus(data: dict, t0: datetime = CORPUS_T0) -> list[LabeledIncident]:
    """Parse a labeled-corpus dict into LabeledIncidents (deterministic event times off a
    fixed epoch). Raises KeyError/ValueError on a malformed spec — fail loud, never guess."""
    out: list[LabeledIncident] = []
    for inc in data.get("incidents", []):
        sigs = tuple(_signal_from_spec(s, t0, i) for i, s in enumerate(inc.get("signals", [])))
        seams = tuple(SeamView.from_dict(d) for d in inc.get("seams", ()))
        adj = TopologyAdjacency.from_links(inc.get("adjacency", []))
        out.append(LabeledIncident(
            name=str(inc.get("name", f"incident-{len(out)}")),
            window=sigs, seams=seams, adjacency=adj,
            expected_hypothesis=str(inc.get("expected_hypothesis", NO_OBJECT)),
            expected_verdict=str(inc.get("expected_verdict", "")),
            faults=tuple(ExpectedFault(str(f["name"]), frozenset(f["events"]), tuple(f["causes"]),
                                       tuple(f.get("verdicts", ()))) for f in inc.get("faults", ())),
            group=str(inc.get("group", "")),
        ))
    return out


def format_report(results: list[CalibrationResult], top: int = 10) -> str:
    """A ranked human-readable report for the CLI — best config first."""
    lines = [f"calibration: {len(results)} candidate config(s), best first",
             f"{'score':>6}  {'hyp':>5}  {'verdict':>7}  {'config_hash':>14}  overrides"]
    for r in results[:top]:
        ov = ", ".join(f"{k}={v}" for k, v in sorted(r.overrides.items())) or "(base)"
        lines.append(f"{r.score:>6.3f}  {r.hypothesis_acc:>5.2f}  {r.verdict_acc:>7.2f}  "
                     f"{r.config_hash:>14}  {ov}")
    best = results[0]
    lines.append("")
    lines.append("errors: " + (", ".join(f"{k} {n}" for k, n in best.errors.items() if n) or "none"))
    lines.append(f"adopt → engine_version {best.engine_version} "
                 f"({'no change' if not best.overrides else 'config-hash bumped; replay reports the pin'})")
    for s in best.scores:
        wrong = ", ".join(f"{k} {n}" for k, n in s.errors.items() if n)
        lines.append(f"  [{'MISS' if wrong else 'ok '}] {s.name}: got hyp={s.got_hypothesis or '(none)'} "
                     f"verdict={s.got_verdict or '-'}{f'  ({wrong})' if wrong else ''}")
    return "\n".join(lines)


def _default_grid() -> dict[str, list]:
    """A conservative default sweep around the shipped defaults — the constants whose
    tuning most affects precision/recall. The owner overrides with a --grid JSON."""
    return {
        "tau_s": [200.0, 300.0, 450.0],
        "attach_threshold": [0.25, 0.3, 0.35],
        "reinforce_cross_modality": [1.15, 1.25, 1.35],
    }


def main(argv: list[str] | None = None) -> int:
    import argparse
    p = argparse.ArgumentParser(description="Replay-driven engine calibration (C9 / P4).")
    p.add_argument("corpus", help="labeled-corpus JSON ({incidents:[...]})")
    p.add_argument("--grid", help="grid JSON ({param:[values]}); default sweeps tau/attach/reinforce")
    p.add_argument("--top", type=int, default=10, help="how many ranked candidates to print")
    p.add_argument("--held-out", action="store_true", help="also score each group with constants fitted without it")
    args = p.parse_args(argv)
    with open(args.corpus) as f:
        corpus = load_corpus(json.load(f))
    grid = _default_grid()
    if args.grid:
        with open(args.grid) as f:
            grid = json.load(f)
    if not corpus:
        print("calibration: empty corpus — nothing to fit")
        return 1
    results = grid_search(corpus, grid)
    print(format_report(results, top=args.top))
    if args.held_out:
        print("\nheld out, each group scored with the constants fitted without it:")
        for g, r in held_out(corpus, grid).items():
            print(f"  {g}: {sum(s.correct for s in r.scores)} of {len(r.scores)} windows right; "
                  f"errors: {', '.join(f'{k} {n}' for k, n in r.errors.items() if n) or 'none'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
