# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""RCA v3 E6 — per-hypothesis evidence rows (hypothesis_evidence.py,
scoring.explain_template, main._emit_hypothesis_evidence).

What is pinned:
- explain_template agrees with score_template over the whole corpus: the kinds
  it explains are exactly `satisfied`, its tags exactly `contradictions`;
- every row cites a real signal of the object (never the nil UUID), stamped
  with the object's tenant, bounded by CAP with the true count in the note;
- an unresolvable clause writes no row and is counted; a foreign catalog
  writes nothing and is counted;
- a cross-epoch rank-memo hit cites THIS window's ids, never the memo's;
- the switch OFF leaves the evidence stream byte-identical; ON appends one
  bounded insert with its own token; nothing touches the object's hashes.
"""
from __future__ import annotations

import asyncio
import types
import uuid
from dataclasses import replace
from datetime import timedelta

import pytest

import hypothesis_evidence as HE
import main
from catalog import builtin_catalog
from engine import run_window
from evidence_plane import EvidenceItem
from hypothesis_evidence import HypEvidenceStats, hypothesis_evidence_rows
from rank_memo import RankMemo
from scoring import VERIFICATION_HEALTHY_KIND, explain_template, score_template
from significance_offparity import corpus
from test_p2_rank_memo import CFG, keys_of, mixed_window, sig

CAT = builtin_catalog()
BY_ID = {t.id: t for t in CAT.templates}
NIL = str(uuid.UUID(int=0))


def _snapshots():
    for label, window in corpus():
        for snap in run_window(tuple(window), CAT, ()):
            if snap.ranking is not None and snap.ranking.hypotheses:
                yield label, snap


SNAPS = list(_snapshots())


def _sig_ids(snap) -> set[str]:
    return {str(s.signal_id) for n in snap.nodes for s in n.signals}


def test_corpus_is_not_empty() -> None:
    assert len(SNAPS) > 100


def test_explain_matches_score_template_over_the_corpus() -> None:
    """The ids are read by the SAME predicates the score used: what explain
    finds is exactly what the hypothesis says was satisfied / contradicted."""
    checked = 0
    for label, snap in SNAPS:
        ev = tuple(s for n in snap.nodes for s in n.signals)
        for h in snap.ranking.hypotheses:
            t = BY_ID.get(h.template_id)
            if t is None:
                continue
            ex = explain_template(t, ev)
            sup = {c.tag for c in ex if c.role == "supports" and c.subject == t.id}
            con = {c.tag for c in ex if c.role == "contradicts" and c.subject == t.id}
            assert sup == set(h.satisfied), (label, t.id, sup, h.satisfied)
            assert con == set(h.contradictions), (label, t.id, con, h.contradictions)
            checked += 1
    assert checked > 100


def test_rows_cite_real_signals_of_the_object_with_its_tenant() -> None:
    roles = set()
    for label, snap in SNAPS:
        rows = hypothesis_evidence_rows(snap, CAT, 3)
        ids = _sig_ids(snap)
        for r in rows:
            assert r["signal_id"] != NIL, label
            assert r["signal_id"] in ids, (label, r)
            assert r["tenant_id"] == snap.tenant_id
            assert r["correlation_id"] == snap.correlation_id and r["version"] == 3
            assert r["subject_kind"] == "hypothesis"
            assert r["role"] in ("supports", "contradicts", "discriminates")
            roles.add(r["role"])
        assert len({(r["subject_id"], r["signal_id"], r["role"], r["note"]) for r in rows}) == len(rows)
    assert {"supports", "contradicts", "discriminates"} <= roles, roles


def test_every_satisfied_clause_has_rows_and_nothing_is_unresolved_on_whole_objects() -> None:
    for label, snap in SNAPS:
        st = HypEvidenceStats()
        rows = hypothesis_evidence_rows(snap, CAT, 1, st)
        assert st.unresolved == {"supports": 0, "contradicts": 0}, label
        assert st.catalog_mismatch == 0 and st.unknown_template == 0
        for h in snap.ranking.hypotheses:
            got = {r["note"].split()[0].removeprefix("clause=") for r in rows
                   if r["subject_id"] == h.template_id and r["role"] == "supports"}
            assert len(got) >= len(set(h.satisfied)), (label, h.template_id)


def test_context_clauses_are_labelled_never_witnesses() -> None:
    notes = [r["note"] for _, snap in SNAPS for r in hypothesis_evidence_rows(snap, CAT, 1)]
    assert any(" required " in n for n in notes)
    for n in notes:
        assert ("context — not a witness" in n) or (" context " not in n)


def test_a_context_clause_supports_but_is_labelled_not_a_witness() -> None:
    """3.7.0 rule: traffic volume beside a link fault supports the rank, never
    the verdict gate — and its evidence row says so."""
    t = BY_ID["sig.ent.access.local-link-fault"]
    ev = (sig("link_state_change", "sw1:Gi0/1", tokens=("sw1", "Gi0/1")),
          sig("if_errors", "sw1:Gi0/1", offset_s=2, tokens=("sw1", "Gi0/1")),
          sig("if_metric_anomaly", "sw1:Gi0/1", offset_s=4, tokens=("sw1", "Gi0/1")))
    by_tag = {c.tag: c.weight for c in explain_template(t, ev) if c.role == "supports"}
    assert by_tag["link_state_change"] == "required"
    assert by_tag["if_metric_anomaly"] == "context — not a witness", by_tag


def test_a_healthy_verification_on_the_same_entity_contradicts_with_its_own_id() -> None:
    """A read-only check that found the entity healthy refutes the clause it
    names: the contradicts row cites the verification signal, and the tag is the
    one score_template wrote. On another entity it refutes nothing."""
    t = BY_ID["sig.ent.access.local-link-fault"]
    base = (sig("link_state_change", "sw1:Gi0/1", tokens=("sw1", "Gi0/1")),
            sig("if_errors", "sw1:Gi0/1", offset_s=2, tokens=("sw1", "Gi0/1")))
    ok = sig(VERIFICATION_HEALTHY_KIND, "sw1:Gi0/1", offset_s=6, tokens=("sw1", "Gi0/1"),
             attrs={"refutes_kinds": ["link_state_change"]})
    ev = base + (ok,)
    con = [c for c in explain_template(t, ev) if c.role == "contradicts"]
    assert [(c.tag, c.weight, tuple(str(x.signal_id) for x in c.signals)) for c in con] == [
        (f"{VERIFICATION_HEALTHY_KIND}:link_state_change", "verification", (str(ok.signal_id),))]
    assert {c.tag for c in con} == set(score_template(t, ev).contradictions)
    far = sig(VERIFICATION_HEALTHY_KIND, "sw9:Gi0/9", offset_s=6, tokens=("sw9", "Gi0/9"),
              attrs={"refutes_kinds": ["link_state_change"]})
    assert not [c for c in explain_template(t, base + (far,)) if c.role == "contradicts"]
    assert not score_template(t, base + (far,)).contradictions


def test_rows_name_every_matching_signal_of_the_object_up_to_the_cap() -> None:
    """Every stored signal is evidence — not one per node."""
    multi = 0
    for label, snap in SNAPS:
        ev = tuple(s for n in snap.nodes for s in n.signals)
        multi += sum(1 for n in snap.nodes if len(n.signals) > 1)
        want: set[tuple[str, str, str]] = set()
        for h in snap.ranking.hypotheses:
            t = BY_ID.get(h.template_id)
            for ce in (explain_template(t, ev) if t else ()):
                ids = sorted({str(x.signal_id): x for x in ce.signals}.values(),
                             key=lambda x: (x.ts, str(x.signal_id)))[:HE.CAP]
                want |= {(ce.subject, ce.role, str(x.signal_id)) for x in ids}
        got = {(r["subject_id"], r["role"], r["signal_id"]) for r in hypothesis_evidence_rows(snap, CAT, 1)}
        assert got == want, label
    assert multi > 0, "the corpus must hold nodes with more than one signal"


def test_rows_are_capped_and_the_note_keeps_the_true_count(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(HE, "CAP", 1)
    capped = False
    for label, snap in SNAPS:
        rows = hypothesis_evidence_rows(snap, CAT, 1)
        per: dict[tuple, int] = {}
        for r in rows:
            k = (r["subject_id"], r["role"], r["note"])
            per[k] = per.get(k, 0) + 1
            n = int(r["note"].split(" n=")[1].split()[0])
            capped = capped or n > 1
            assert " shown=1" in r["note"]
        assert all(v == 1 for v in per.values()), label
    assert capped, "the corpus must exercise a clause with more hits than the cap"


def test_rows_are_deterministic() -> None:
    for _, snap in SNAPS[:50]:
        assert hypothesis_evidence_rows(snap, CAT, 1) == hypothesis_evidence_rows(snap, CAT, 1)


def test_a_clause_with_no_resolvable_id_writes_no_row_and_is_counted() -> None:
    label, snap = SNAPS[0]
    bare = types.SimpleNamespace(ranking=snap.ranking, nodes=(), tenant_id=snap.tenant_id,
                                 correlation_id=snap.correlation_id)
    st = HypEvidenceStats()
    assert hypothesis_evidence_rows(bare, CAT, 1, st) == []
    want = sum(len(set(h.satisfied)) for h in snap.ranking.hypotheses if h.template_id in BY_ID)
    assert want > 0 and st.unresolved["supports"] == want, label


def test_a_foreign_catalog_writes_nothing_and_is_counted() -> None:
    _, snap = SNAPS[0]
    other = types.SimpleNamespace(ranking=replace(snap.ranking, catalog_version="cat-other"),
                                  nodes=snap.nodes, tenant_id=snap.tenant_id,
                                  correlation_id=snap.correlation_id)
    st = HypEvidenceStats()
    assert hypothesis_evidence_rows(other, CAT, 1, st) == []
    assert st.catalog_mismatch == 1 and st.rows == 0


def test_building_rows_never_moves_the_objects_hashes() -> None:
    for _, snap in SNAPS[:80]:
        before = (snap.content_hash(), snap.material_hash())
        hypothesis_evidence_rows(snap, CAT, 1)
        assert (snap.content_hash(), snap.material_hash()) == before


def test_a_rank_memo_hit_cites_this_windows_ids_never_the_memos() -> None:
    """The memo is keyed on a projection without signal instances: the second
    window reuses the first's RankingResult, and its rows must still name the
    second window's signals."""
    rm = RankMemo()
    w1 = mixed_window(3)
    w2 = [replace(s, ts=s.ts + timedelta(seconds=40)) for s in w1]
    s1 = run_window(w1, CAT, (), CFG, cohort_keys=keys_of(w1), rank_memo=rm)
    hits = rm.hits
    s2 = run_window(w2, CAT, (), CFG, cohort_keys=keys_of(w2), rank_memo=rm)
    assert rm.hits > hits, "the second window must be served from the rank memo"
    ids1 = {i for s in s1 for i in _sig_ids(s)}
    wrote = 0
    for snap in s2:
        for r in hypothesis_evidence_rows(snap, CAT, 1):
            assert r["signal_id"] in _sig_ids(snap) and r["signal_id"] not in ids1
            wrote += 1
    assert wrote > 0


class _Sink:
    def __init__(self) -> None:
        self.calls: list[tuple[str, list[dict], str]] = []

    async def __call__(self, table, rows, token, ctx) -> bool:
        self.calls.append((table, list(rows), token))
        return True


def _write(snap, on: bool, monkeypatch: pytest.MonkeyPatch) -> _Sink:
    monkeypatch.setattr(main, "CORR_HYPOTHESIS_EVIDENCE", on)
    sink = _Sink()
    item = EvidenceItem(correlation_id=snap.correlation_id, tenant_id=snap.tenant_id, version=2,
                        state="open", tok=f"obj:{snap.correlation_id}:v2:open:aa", snap=snap,
                        priority_class=0, window_start_ts=0.0)

    async def _noyield() -> None:
        return None

    asyncio.run(main._write_evidence_inner(item, _noyield, sink))
    return sink


def test_switch_off_is_byte_identical_and_on_appends_one_bounded_insert(monkeypatch: pytest.MonkeyPatch) -> None:
    label, snap = max(SNAPS, key=lambda ls: len(ls[1].ranking.hypotheses))
    off = _write(snap, False, monkeypatch)
    on = _write(snap, True, monkeypatch)
    assert not any(":hyp_evidence" in t for _, _, t in off.calls)
    extra = [c for c in on.calls if ":hyp_evidence" in c[2]]
    assert [c for c in on.calls if ":hyp_evidence" not in c[2]] == off.calls, label
    assert len(extra) == 1
    table, rows, token = extra[0]
    assert table == "netops.corr_evidence" and token.endswith(":hyp_evidence:0")
    assert rows == hypothesis_evidence_rows(snap, CAT, 2) and rows


def test_a_build_failure_is_counted_and_never_fails_the_objects_evidence(monkeypatch: pytest.MonkeyPatch) -> None:
    _, snap = SNAPS[0]

    def boom(*a, **k):
        raise RuntimeError("synthetic")

    monkeypatch.setattr(main, "hypothesis_evidence_rows", boom)
    monkeypatch.setattr(main, "HYP_EVIDENCE_BUILD_ERRORS", 0)
    off = _write(snap, False, monkeypatch)
    on = _write(snap, True, monkeypatch)
    assert on.calls == off.calls
    assert main.HYP_EVIDENCE_BUILD_ERRORS == 1
    assert "corr_hypothesis_evidence_build_errors_total 1" in main._metrics_text()


def test_two_tenants_rows_carry_only_their_own_owner() -> None:
    a = [s for snap in run_window(mixed_window(2, tenant="tenant-a"), CAT, (), CFG) for s in [snap]]
    b = [s for snap in run_window(mixed_window(2, tenant="tenant-b"), CAT, (), CFG) for s in [snap]]
    ids_b = {i for s in b for i in _sig_ids(s)}
    rows_a = [r for s in a for r in hypothesis_evidence_rows(s, CAT, 1)]
    assert rows_a and all(r["tenant_id"] == "tenant-a" for r in rows_a)
    assert not {r["signal_id"] for r in rows_a} & ids_b
