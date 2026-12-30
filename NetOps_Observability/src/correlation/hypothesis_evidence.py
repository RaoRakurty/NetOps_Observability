# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""RCA v3 E6 — per-hypothesis evidence rows for netops.corr_evidence.

A hypothesis on the object keeps only clause KINDS and contradiction TAGS
(`HypothesisScore.satisfied` / `.contradictions`): a reader can say "BGP went
down" but not WHICH signal said so. This module writes the ids, as
`subject_kind=hypothesis` rows (`subject_id` = template id) with role
`supports`, `contradicts` or `discriminates` — the table already allows all
three (clickhouse/init.sql corr_evidence), so no migration.

Built at PERSIST time, outside the engine's decision: it re-runs
`scoring.explain_template` (the same predicates as `score_template`) over the
object's stored signals. It never touches the ranking, content_hash,
material_hash or ENGINE_SEMVER, and the ids are never put into
`HypothesisScore` — the cross-epoch rank memo is keyed on a projection without
signal instances, so ids there would be another window's.

Honesty rules:
- No signal id resolves for a clause (storm dedup kept another representative,
  a memo/projection mismatch) → no row, and the miss is COUNTED per role. Never
  the nil UUID.
- The catalog that ranked the object is not the one loaded now → no rows, counted.
- Bounded: at most `CAP` ids per (hypothesis, clause, role), the earliest by
  (ts, signal_id); the note carries the true count.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import common_cause
from catalog import Catalog
from scoring import explain_template
from signals import Signal

CAP = 8


@dataclass
class HypEvidenceStats:
    """What one build wrote and what it could not resolve (metrics feed)."""

    rows: int = 0
    catalog_mismatch: int = 0
    unresolved: dict[str, int] = field(default_factory=lambda: {"supports": 0, "contradicts": 0})
    unknown_template: int = 0


def _evidence(snap) -> tuple[Signal, ...]:
    # The scored evidence is the component's signals (engine: comp_sigs); the
    # stored nodes are that component, or its storm-deduped representatives.
    return tuple(s for n in snap.nodes for s in n.signals)


def _losses(snap, subject: str, version: int) -> list[dict]:
    """What a common cause took down is what speaks for it: the first CAP events of each kind."""
    members = {k for c in snap.causes for k in c.members}
    by_kind: dict[str, dict[str, Signal]] = {}
    for n in snap.nodes:
        if n.key in members:
            for s in n.signals:
                by_kind.setdefault(s.kind, {})[str(s.signal_id)] = s
    rows = []
    for kind, held in sorted(by_kind.items()):
        ordered = sorted(held.values(), key=lambda s: (s.ts, str(s.signal_id)))
        rows += [{"tenant_id": snap.tenant_id, "correlation_id": snap.correlation_id, "version": version,
                  "subject_kind": "hypothesis", "subject_id": subject, "signal_id": str(s.signal_id), "role": "supports",
                  "note": f"clause={kind} loss n={len(ordered)} shown={min(len(ordered), CAP)}"} for s in ordered[:CAP]]
    return rows


def hypothesis_evidence_rows(snap, catalog: Catalog, version: int,
                             stats: HypEvidenceStats | None = None) -> list[dict]:
    """The hypothesis rows for one object version, in a deterministic order."""
    st = stats if stats is not None else HypEvidenceStats()
    ranking = getattr(snap, "ranking", None)
    if ranking is None or not ranking.hypotheses:
        return []
    if catalog.version_hash() != ranking.catalog_version:
        st.catalog_mismatch += 1
        return []
    by_id = {t.id: t for t in catalog.templates}
    evidence = _evidence(snap)
    rows: list[dict] = []
    seen: set[tuple[str, str, str, str]] = set()
    for h in ranking.hypotheses:
        t = by_id.get(h.template_id)
        if t is None and h.template_id.startswith(common_cause.ID_PREFIX):
            rows += _losses(snap, h.template_id, version)
            continue
        if t is None:
            st.unknown_template += 1
            continue
        explained = explain_template(t, evidence)
        sup = {c.tag for c in explained if c.role == "supports" and c.subject == t.id}
        con = {c.tag for c in explained if c.role == "contradicts" and c.subject == t.id}
        st.unresolved["supports"] += len(set(h.satisfied) - sup)
        st.unresolved["contradicts"] += len(set(h.contradictions) - con)
        for ce in explained:
            ordered = sorted({str(s.signal_id): s for s in ce.signals}.values(),
                             key=lambda s: (s.ts, str(s.signal_id)))
            shown = ordered[:CAP]
            note = (f"clause={ce.detail if ce.role == 'supports' else ce.tag} {ce.weight} "
                    f"n={len(ordered)} shown={len(shown)}")
            if ce.role != "supports" and ce.detail:
                note += f" — {ce.detail}"
            for s in shown:
                key = (ce.subject, str(s.signal_id), ce.role, ce.tag)
                if key in seen:
                    continue
                seen.add(key)
                rows.append({
                    "tenant_id": snap.tenant_id,
                    "correlation_id": snap.correlation_id,
                    "version": version,
                    "subject_kind": "hypothesis",
                    "subject_id": ce.subject,
                    "signal_id": str(s.signal_id),
                    "role": ce.role,
                    "note": note,
                })
    st.rows += len(rows)
    return rows
