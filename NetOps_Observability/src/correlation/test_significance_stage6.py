# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Significance PR 4d — the stage [6] half of PR 4 (tracker 520, owner decisions
2026-12-05; plan "Zero-required templates, conditional first steps, D13").

Proven here (the adversarial windows 3, 19 and the D13 delta are in
test_significance_adversarial.py):
  * The catalog: `Catalog.significance` and `Verdict.step_needs` stay out of the
    version hash while false / empty (the flag-off pin is the 3.12.0 one);
    `apply_significance_catalog` is pure, finds its targets by id and refuses a
    missing one; `builtin_catalog()` follows CORR_SIGNIFICANCE; a step need is
    validated (index in range, unique, a plain clause, never every step).
  * `rank`: with a flag-on catalog a hypothesis that satisfied no required clause is
    hidden — a forced competitor and a structure-gate refusal row included — and with
    nothing left the answer is undetermined, no hypotheses, no evidence_missing. The
    same catalog flag off ranks exactly as before. `required_met` is set by the
    scorer and the analytic score, and never reaches `to_dict`.
  * Conditional steps keep the tracker-167 fast path exact (a step need's kind is
    indexed) and survive the rank-memo codec byte for byte.
  * A config/catalog flag mismatch is counted, never raised: the objects still open.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

import engine
import rank_memo as RM
import scoring
import signals
import significance_offparity as O
from catalog import (
    BUILTIN_TEMPLATES,
    SIGNIFICANCE_STEP_NEEDS,
    SIGNIFICANCE_TEMPLATES,
    Catalog,
    Verdict,
    apply_significance_catalog,
    builtin_catalog,
    load_catalog,
)
from engine import EngineConfig, run_window
from scoring import rank, score_template
from signals import (
    EntityType,
    ModalityClass,
    Observer,
    ObserverType,
    Severity,
    Signal,
    Source,
)
from verdicts import VerdictTier

T0 = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
OSPF_FLAP = "sig.ent.access.ospf-adjacency-flap"


def sig(kind: str, *, t: float = 0.0, entity: str = "dev-1:Gi1",
        entity_type: EntityType = EntityType.INTERFACE) -> Signal:
    return Signal(tenant_id="t1", ts=T0 + timedelta(seconds=t), source=Source.SYSLOG, kind=kind,
                  observer=Observer(observer_id="dev-1", observer_type=ObserverType.DEVICE),
                  modality_class=ModalityClass.CONTROL_PLANE, entity_type=entity_type,
                  entity_id=entity, severity=Severity.HIGH, native_id=f"s6|{kind}|{t}",
                  entity_tokens=("dev-1",))


def tpl(tid: str, requires: list[dict], **extra: object) -> dict:
    return {"id": tid, "title": tid, "domain": "ent.test", "requires": requires,
            "verdict": {"owner": "netops", "layer": "L1", "first_steps": ["look", "then this"]},
            **extra}


# Three synthetic templates: MAIN is what a link change is about; COMP shares only an
# optional clue with the evidence and is MAIN's forced competitor; STRUCT names a
# structure the evidence cannot attest (its row is the structure-gate refusal).
SYNTHETIC = [
    tpl("sig.ent.test.main", [{"kind": "link_state_change"}],
        discriminators=[{"absent": {"kind": "if_errors"}, "else_prefer": "sig.ent.test.comp"}]),
    tpl("sig.ent.test.comp", [{"kind": "bgp_adjacency_change"},
                              {"kind": "link_state_change", "optional": True}]),
    tpl("sig.ent.test.struct", [{"kind": "link_state_change"}],
        requires_structure=["redundancy_group"]),
]


def synthetic(significance: bool) -> Catalog:
    return Catalog(templates=load_catalog(SYNTHETIC).templates, significance=significance)


# ── the catalog ──────────────────────────────────────────────────────────────

def test_flag_off_catalog_is_the_3_12_0_one_and_flag_on_differs() -> None:
    off, on = builtin_catalog(significance=False), builtin_catalog(significance=True)
    assert off.version_hash() == "cat-cf9f4b66cfac"
    assert not off.significance and on.significance
    assert on.version_hash() != off.version_hash()
    assert all(not t.verdict.step_needs for t in off.templates)


def test_the_flag_alone_moves_the_version_hash() -> None:
    """Identical templates, flag different: rank answers differently, so replay must
    be able to tell the two catalogs apart."""
    assert synthetic(True).version_hash() != synthetic(False).version_hash()
    assert synthetic(False).version_hash() == load_catalog(SYNTHETIC).version_hash()


def test_an_empty_step_needs_is_not_hashed() -> None:
    explicit = [dict(t, verdict={**t["verdict"], "step_needs": []}) for t in SYNTHETIC]
    assert load_catalog(explicit).version_hash() == load_catalog(SYNTHETIC).version_hash()
    gated = [dict(SYNTHETIC[0], verdict={**SYNTHETIC[0]["verdict"], "step_needs": [
        {"index": 1, "needs": {"kind": "if_errors"}}]}), *SYNTHETIC[1:]]
    assert load_catalog(gated).version_hash() != load_catalog(SYNTHETIC).version_hash()


def test_builtin_catalog_follows_the_flag() -> None:
    before = signals.significance_enabled()
    try:
        signals.set_significance(True)
        assert builtin_catalog().significance is True
        signals.set_significance(False)
        assert builtin_catalog().significance is False
        assert builtin_catalog().version_hash() == "cat-cf9f4b66cfac"
    finally:
        signals.set_significance(before)


def test_apply_significance_catalog_is_pure_and_targeted() -> None:
    import copy
    snapshot = copy.deepcopy(BUILTIN_TEMPLATES)
    out = apply_significance_catalog(BUILTIN_TEMPLATES)
    assert BUILTIN_TEMPLATES == snapshot, "the rewrite mutated its input"
    # PR 5b: the flag-on-only templates are APPENDED after the edited built-ins.
    edited, appended = out[:len(BUILTIN_TEMPLATES)], out[len(BUILTIN_TEMPLATES):]
    assert [t["id"] for t in appended] == [t["id"] for t in SIGNIFICANCE_TEMPLATES]
    assert appended == [dict(t) for t in SIGNIFICANCE_TEMPLATES]
    changed = {a["id"] for a, b in zip(edited, BUILTIN_TEMPLATES, strict=True) if a != b}
    # Engine 3.15.0: the flag-off catalog anchors the congestion clause itself, so the
    # rewrite finds that done.
    assert changed == set(SIGNIFICANCE_STEP_NEEDS)
    flap = next(t for t in out if t["id"] == OSPF_FLAP)
    assert flap["verdict"]["step_needs"] == [
        {"index": 2, "needs": {"kind": "ospf_adjacency_not_full", "entity_type": "device"}}]
    assert "EXSTART" in flap["verdict"]["first_steps"][2]


def test_apply_significance_catalog_refuses_a_missing_target() -> None:
    with pytest.raises(ValueError, match="not in the catalog"):
        apply_significance_catalog([t for t in BUILTIN_TEMPLATES if t["id"] != OSPF_FLAP])
    no_clause = [dict(t, requires=[c for c in t["requires"] if c["kind"] != "if_util_high"])
                 if t["id"] == "sig.ent.wan-edge.congestion" else t for t in BUILTIN_TEMPLATES]
    with pytest.raises(ValueError, match="if_util_high"):
        apply_significance_catalog(no_clause)


@pytest.mark.parametrize("needs,why", [
    ([{"index": 1, "needs": {"kind": "x"}}, {"index": 1, "needs": {"kind": "y"}}], "repeats"),
    ([{"index": 2, "needs": {"kind": "x"}}], "outside"),
    ([{"index": 0, "needs": {"kind": "x"}}, {"index": 1, "needs": {"kind": "y"}}], "every first step"),
    ([{"index": 1, "needs": {"kind": "x", "optional": True}}], "plain clause"),
    ([{"index": 1, "needs": {"kind": "x", "anchor": True}}], "plain clause"),
    ([{"index": 1, "needs": {"kind": "x", "optional": True, "context": True}}], "plain clause"),
    ([{"index": -1, "needs": {"kind": "x"}}], "greater than or equal"),
])
def test_a_step_need_is_validated(needs: list[dict], why: str) -> None:
    with pytest.raises(ValidationError, match=why):
        Verdict(owner="netops", layer="L1", first_steps=("a", "b"), step_needs=needs)  # type: ignore[arg-type]


# ── rank: zero-required hypotheses are hidden with the flag on ───────────────

def test_required_met_is_set_and_never_serialized() -> None:
    cat = synthetic(False)
    ev = (sig("link_state_change"),)
    main, comp, _ = (score_template(t, ev) for t in cat.templates)
    assert (main.required_met, comp.required_met) == (1, 0)
    for h in (main, comp):
        assert "required_met" not in h.to_dict()
    for t in cat.templates:
        assert scoring._inapplicable_score(t).required_met == 0


def test_forced_competitor_and_structure_refusal_are_hidden_with_the_flag_on() -> None:
    """Plan decision 0.4: MAIN is contradicted (if_errors present) and forces COMP,
    which matched only its optional clue; STRUCT is refused by the structure gate.
    Flag off all three are visible (3.12.0); flag on only MAIN is."""
    ev = (sig("link_state_change"), sig("if_errors", t=2))
    off, on = rank(synthetic(False), ev), rank(synthetic(True), ev)
    assert [h.template_id for h in off.hypotheses] == [
        "sig.ent.test.main", "sig.ent.test.comp", "sig.ent.test.struct"]
    assert off.hypotheses[0].forced_competitors == ("sig.ent.test.comp",)
    assert any("suppressed" in n for n in off.hypotheses[2].notes)
    assert [h.template_id for h in on.hypotheses] == ["sig.ent.test.main"]
    # The surviving row is the row it always was.
    assert on.hypotheses[0] == off.hypotheses[0]
    assert (on.top_hypothesis, on.verdict_tier) == (off.top_hypothesis, off.verdict_tier)


def test_nothing_required_met_is_undetermined_with_no_checklist() -> None:
    ev = (sig("if_errors"),)                         # only MAIN's discriminator kind
    off = rank(synthetic(False), ev)
    assert off.top_hypothesis == "undetermined" and off.evidence_missing  # 3.12.0
    on = rank(synthetic(True), ev)
    assert on.top_hypothesis == "undetermined"
    assert on.verdict_tier is VerdictTier.UNDETERMINED
    assert on.hypotheses == () and on.evidence_missing == ()
    assert on.catalog_version == synthetic(True).version_hash()


# ── conditional first steps: the fast path and the memo stay exact ───────────

def test_the_fast_path_is_exact_for_the_flag_on_catalog() -> None:
    """Tracker 167 over the flag-on catalog: a template the evidence cannot reach
    scores analytically, and that score equals the real scorer's — including its
    first steps, because a step need's kind is indexed."""
    cat = builtin_catalog(significance=True)
    index = scoring._catalog_kind_index(cat)
    for kinds in [("a_kind_no_template_declares",), ("ospf_adjacency_not_full",),
                  ("ospf_adjacency_change", "if_errors"),
                  ("ospf_adjacency_change", "ospf_adjacency_not_full")]:
        ev = tuple(sig(k, t=i, entity="dev-1", entity_type=EntityType.DEVICE)
                   for i, k in enumerate(kinds))
        present = scoring.evidence_kinds(ev)
        for t in cat.enabled_templates():
            real = score_template(t, ev)
            if not index[t.id] & present:
                assert scoring._inapplicable_score(t) == real, (kinds, t.id)
    flap = cat.get(OSPF_FLAP)
    assert flap is not None and "ospf_adjacency_not_full" in index[OSPF_FLAP]
    lone = (sig("ospf_adjacency_not_full", entity="dev-1", entity_type=EntityType.DEVICE),)
    scored = score_template(flap, lone)
    assert scored.required_met == 0 and len(scored.first_steps) == 3
    assert len(scoring._inapplicable_score(flap).first_steps) == 2


def test_conditional_steps_survive_the_rank_memo_codec() -> None:
    cat = builtin_catalog(significance=True)
    for variant, want in (("a", 2), ("b", 3)):
        ev = tuple(O.expand(O.load_fixture("03-ospf-stuck-exstart")["windows"][variant]))
        result = rank(cat, ev)
        flap = next(h for h in result.hypotheses if h.template_id == OSPF_FLAP)
        assert len(flap.first_steps) == want
        blob = RM.encode_result(result)
        assert blob is not None, variant
        back = RM.decode_result(blob)
        assert back == result and back.to_dict() == result.to_dict(), variant
        assert [h.required_met for h in back.hypotheses] == [h.required_met for h in result.hypotheses]


def test_the_codec_refuses_what_it_cannot_rebuild() -> None:
    from dataclasses import replace
    cat = builtin_catalog(significance=True)
    ev = tuple(O.expand(O.load_fixture("03-ospf-stuck-exstart")["windows"]["a"]))
    result = rank(cat, ev)
    i = next(n for n, h in enumerate(result.hypotheses) if h.template_id == OSPF_FLAP)
    flap = result.hypotheses[i]
    for forged in (replace(flap, required_met=flap.required_met + 1),
                   replace(flap, first_steps=flap.first_steps[1:]),       # an unconditional step dropped
                   replace(flap, first_steps=("a step nobody declared",))):
        hyps = list(result.hypotheses)
        hyps[i] = forged
        assert RM.encode_result(replace(result, hypotheses=tuple(hyps))) is None


# ── run_window: a config/catalog mismatch is counted, never raised ────────────

def test_a_flag_mismatch_is_counted_and_the_object_still_opens() -> None:
    window = tuple(O.expand(O.load_fixture("14-fault-beyond-planned-impact")["windows"]["a"]))
    before = engine.significance_catalog_mismatch_total()
    matched = run_window(window, builtin_catalog(significance=True), (), EngineConfig(significance=True))
    assert engine.significance_catalog_mismatch_total() == before
    for cfg, cat in ((EngineConfig(significance=True), builtin_catalog(significance=False)),
                     (EngineConfig(significance=False), builtin_catalog(significance=True))):
        snaps = run_window(window, cat, (), cfg)
        assert len(snaps) == len(matched) == 1
        assert snaps[0].ranking.catalog_version == cat.version_hash()
    assert engine.significance_catalog_mismatch_total() == before + 2
    assert f"corr_significance_catalog_mismatch_total {before + 2}" in engine.significance_metric_lines()
