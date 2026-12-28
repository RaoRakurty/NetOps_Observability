# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Replay-driven calibration harness (C9 / design §P4) tests.

Proves the loop the design names: replay LABELED incidents through the pure engine under
candidate EngineConfigs, score against the labels, rank best-first — and that a re-fit
config bumps the config-hash pin (so replay reports the change, never silently).
"""
import dataclasses
import itertools
import json
from datetime import timedelta
from pathlib import Path

import pytest

import calibration
from calibration import (
    CORPUS_T0,
    NO_OBJECT,
    ExpectedFault,
    LabeledIncident,
    evaluate,
    grid_search,
    load_corpus,
    score_incident,
)
from catalog import builtin_catalog
from engine import EngineConfig, TopologyAdjacency, engine_version
from signals import (
    EntityType,
    ModalityClass,
    Observer,
    ObserverType,
    Severity,
    Signal,
    Source,
)
from test_fixtures import FIXTURE_DIR, signal_from_fixture

CORPUS = Path(__file__).parent / "examples" / "calibration-corpus.json"


def _sig(kind, etype, eid, off, *, modality=ModalityClass.DEVICE_TELEMETRY, sev=Severity.WARN):
    return Signal(
        tenant_id="", ts=CORPUS_T0 + timedelta(seconds=off),
        source=Source.METRIC, kind=kind,
        observer=Observer(observer_id=eid.split(":")[0], observer_type=ObserverType.DEVICE),
        modality_class=modality, entity_type=etype, entity_id=eid, severity=sev,
        native_id=f"t|{kind}|{eid}|{off}", attrs={"onset_uncertainty_s": 2.0})


# ── the corpus + scoring ────────────────────────────────────────────────────────

def test_loads_corpus_and_scores_the_labeled_outcomes():
    corpus = load_corpus(json.loads(CORPUS.read_text()))
    assert len(corpus) == 2
    res = evaluate(EngineConfig(), corpus)
    assert res.score == 1.0 and res.hypothesis_acc == 1.0 and res.verdict_acc == 1.0
    by = {s.name.split(" ")[0]: s for s in res.scores}
    # positive: the golden window confirms the congestion hypothesis
    pos = by["dallas-wan-congestion"]
    assert pos.correct and pos.got_hypothesis == "sig.ent.wan-edge.congestion" and pos.got_verdict == "confirmed"
    # negative: an isolated warn blip must NOT correlate (precision)
    assert by["isolated-warn-blip"].correct and by["isolated-warn-blip"].got_hypothesis == NO_OBJECT


# ── the complete set of cases ────────────────────────────────────────────────────

FLAP = "sig.ent.access.local-link-fault"


def _down(port, at=0, sev=Severity.HIGH):
    return dataclasses.replace(_sig("link_state_change", EntityType.INTERFACE, port, at,
                                    modality=ModalityClass.CONTROL_PLANE, sev=sev), attrs={"link_cause": "fault"})


def _fault(name, *ports, causes=(FLAP,), verdicts=()):
    return ExpectedFault(name, frozenset(f"interface:{p}:link_state_change" for p in ports), causes, verdicts)


def _judge(window, faults, **kw):
    inc = LabeledIncident("w", tuple(window), faults=tuple(faults), **kw)
    return score_incident(EngineConfig(), inc, builtin_catalog())


def _wrong(score):
    return {k: n for k, n in score.errors.items() if n}


def test_a_wrong_extra_case_beside_the_right_one_is_an_error():
    """The old score looked at the largest case only, so five false cases cost nothing."""
    window = [_down("r1:Gi1"), *(_down(f"other{i}:Gi1", sev=Severity.CRIT) for i in range(5))]
    score = _judge(window, [_fault("the outage", "r1:Gi1")])
    assert _wrong(score) == {"extra": 5}
    assert len(score.got) == 6 and not score.correct


def test_a_right_small_case_is_not_hidden_by_a_larger_one():
    window = [_down("r1:Gi1"), _down("r2:Gi1"), _sig("if_errors", EntityType.INTERFACE, "r2:Gi1", 5)]
    both = [_fault("small", "r1:Gi1"),
            ExpectedFault("large", frozenset({"interface:r2:Gi1:link_state_change", "interface:r2:Gi1:if_errors"}), (FLAP,))]
    assert _judge(window, both).correct


def test_two_faults_in_one_case_are_a_merge():
    window = [_down("r1:Gi1"), _down("r1:Gi2", 2)]                      # one router: one case
    assert _wrong(_judge(window, [_fault("a", "r1:Gi1"), _fault("b", "r1:Gi2")])) == {"merged": 1}


def test_one_fault_in_two_cases_is_a_split():
    window = [_down("r1:Gi1"), _down("r2:Gi1", 1)]
    assert _wrong(_judge(window, [_fault("one cable", "r1:Gi1", "r2:Gi1")])) == {"split": 1}
    known = TopologyAdjacency.from_links([{"a": "r1", "b": "r2"}])
    assert _judge(window, [_fault("one cable", "r1:Gi1", "r2:Gi1")], adjacency=known).correct


def test_two_cases_for_one_object_are_duplicates():
    window = [_down("r1:Gi1"), _sig("if_errors", EntityType.INTERFACE, "r1:Gi1", 890, sev=Severity.HIGH)]
    label = ExpectedFault("a", frozenset({"interface:r1:Gi1:link_state_change", "interface:r1:Gi1:if_errors"}), (FLAP,))
    assert _wrong(_judge(window, [label])) == {"split": 1, "duplicate": 1}


def test_an_unrelated_event_pulled_into_a_case_is_an_error():
    window = [_down("r1:Gi1"), _sig("if_errors", EntityType.INTERFACE, "r1:Gi7", 5)]
    assert _wrong(_judge(window, [_fault("a", "r1:Gi1")])) == {"unrelated": 1}


def test_a_fault_event_left_out_of_its_case_is_an_error():
    corpus = load_corpus(json.loads(CORPUS.read_text()))
    golden = next(i for i in corpus if i.faults)
    whole = dataclasses.replace(golden.faults[0], events=golden.faults[0].events | {"device:austin-core:metric_anomaly"})
    assert _wrong(score_incident(EngineConfig(), dataclasses.replace(golden, faults=(whole,)), builtin_catalog())) \
        == {"left_out": 1}


def test_a_fault_without_a_case_is_missed():
    quiet = _sig("if_errors", EntityType.INTERFACE, "r1:Gi1", 0)
    label = ExpectedFault("errors", frozenset({"interface:r1:Gi1:if_errors"}), ("undetermined",))
    assert _wrong(_judge([quiet], [label])) == {"missed": 1}


def test_a_wrong_cause_and_a_verdict_beyond_the_evidence_are_counted():
    window = [_down("r1:Gi1")]
    assert _wrong(_judge(window, [_fault("a", "r1:Gi1", causes=("undetermined",))])) == {"wrong_cause": 1}
    assert _wrong(_judge(window, [_fault("a", "r1:Gi1", verdicts=("undetermined",))])) == {"wrong_verdict": 1}


def test_a_false_confirmation_is_counted_on_its_own():
    corpus = load_corpus(json.loads(CORPUS.read_text()))
    golden = next(i for i in corpus if i.faults)
    negative = dataclasses.replace(golden, faults=())
    assert _wrong(score_incident(EngineConfig(), negative, builtin_catalog())) == {"extra": 1, "false_confirmed": 1}


def test_context_events_never_decide_the_match():
    """A login may sit in the case, in another case or in none. That is no error."""
    login = _sig("login_activity", EntityType.DEVICE, "r1", 1, modality=ModalityClass.CONTROL_PLANE, sev=Severity.INFO)
    assert _judge([_down("r1:Gi1"), login], [_fault("a", "r1:Gi1")]).correct
    assert LabeledIncident("w", (_down("r1:Gi1"), login), expected_hypothesis=FLAP).expected()[0].events \
        == {"interface:r1:Gi1:link_state_change"}


@pytest.mark.parametrize("faults", [
    [_fault("not in the window", "r9:Gi9")],
    [_fault("a", "r1:Gi1"), _fault("the same event again", "r1:Gi1")],
    [ExpectedFault("no event", frozenset(), (FLAP,))],
    [_fault("no such signature", "r1:Gi1", causes=("sig.ent.no.such",))],
])
def test_a_label_that_cannot_be_judged_is_refused(faults):
    with pytest.raises(ValueError):
        _judge([_down("r1:Gi1")], faults)


def test_the_score_does_not_depend_on_the_order_of_the_events():
    window = [_down("r1:Gi1"), _down("r1:Gi2", 2), _down("r2:Gi1", 1), _down("r3:Gi1", 3)]
    label = [_fault("a", "r1:Gi1"), _fault("b", "r1:Gi2", "r2:Gi1")]
    want = _judge(window, label)
    assert _wrong(want) == {"extra": 1, "merged": 1, "split": 1}
    for order in itertools.permutations(window):
        assert _judge(order, label).errors == want.errors


def test_the_signature_fixtures_through_grouping_and_ranking_together():
    """The fixture gate ranks the events of a fixture as one group. Here the engine groups
    them itself, without topology: a floor against regressions, not the product's accuracy."""
    total, right = dict.fromkeys(calibration.ERRORS, 0), 0
    for f in sorted(FIXTURE_DIR.glob("*.json")):
        d = json.loads(f.read_text())
        if "signals" not in d:
            continue
        window = tuple(dataclasses.replace(signal_from_fixture(s, i), severity=Severity.HIGH)
                       for i, s in enumerate(d["signals"]))
        score = score_incident(EngineConfig(), LabeledIncident(
            f.stem, window, expected_hypothesis=d["expect"]["top"], expected_verdict=d["expect"].get("tier") or ""),
            builtin_catalog())
        right += score.correct
        total = {e: n + score.errors[e] for e, n in total.items()}
    assert right >= 54
    # The one left is private-connectivity-down: nothing says which application the circuit
    # carries. The last-mile circuit left in 3.22.0 (one router's log and poll confirm nothing).
    assert total["false_confirmed"] <= 1
    assert total["extra"] == total["merged"] == total["duplicate"] == total["unrelated"] == 0
    # One miss more and one wrong cause less since one slow answer opens no case (3.20.0): in
    # dx-optics-degrade-confirmed it used to open a case with the wrong cause.
    # 3.22.0 added seven examples: 53 -> 55 right, 22 -> 26 split, 27 -> 30 wrong cause. Four of
    # them need the far end of a link or a measured path, which this test does not give.
    assert total["missed"] <= 26 and total["split"] <= 26 and total["wrong_cause"] <= 30


# ── held-out windows ─────────────────────────────────────────────────────────────

def test_held_out_scores_each_group_with_constants_fitted_without_it(monkeypatch):
    fitted_on = []
    best = calibration.best_config

    def spy(labeled, *a, **k):
        fitted_on.append({i.group for i in labeled})
        return best(labeled, *a, **k)

    monkeypatch.setattr(calibration, "best_config", spy)
    far = _over_correlation_incident()
    corpus = [dataclasses.replace(far, name=f"{g}{n}", group=g) for g in ("dc-1", "dc-2", "wan") for n in range(2)]
    out = calibration.held_out(corpus, {"attach_threshold": [0.25, 0.35]})
    assert fitted_on == [{"dc-2", "wan"}, {"dc-1", "wan"}, {"dc-1", "dc-2"}]
    assert [len(r.scores) for r in out.values()] == [2, 2, 2]
    assert all(r.overrides == {"attach_threshold": 0.35} and r.score == 1.0 for r in out.values())


def test_held_out_needs_groups():
    inc = _over_correlation_incident()
    for corpus in ([inc, inc], [dataclasses.replace(inc, group="one")] * 2):
        with pytest.raises(ValueError):
            calibration.held_out(corpus, {})


def test_a_corpus_file_can_name_faults_and_groups():
    down = {"kind": "link_state_change", "entity_type": "interface", "observer_id": "r1", "modality": "control_plane",
            "severity": "high", "attrs": {"link_cause": "fault"}}
    data = {"incidents": [{"name": "two", "group": "dc-1", "signals": [{**down, "entity_id": "r1:Gi1"}],
                           "faults": [{"name": "a", "events": ["interface:r1:Gi1:link_state_change"], "causes": [FLAP]}]}]}
    [inc] = load_corpus(data)
    assert inc.group == "dc-1" and score_incident(EngineConfig(), inc, builtin_catalog()).correct


def test_empty_grid_evaluates_base_config_only():
    corpus = load_corpus(json.loads(CORPUS.read_text()))
    results = grid_search(corpus, {})
    assert len(results) == 1 and results[0].overrides == {}


# ── ranking + discrimination (the harness must FIND the better config) ───────────

def _over_correlation_incident() -> LabeledIncident:
    # Two WARN cross-modality signals on ONE device (containment-grounded), 400 s apart.
    # weight = exp(-400/300)·w_topo_containment(0.9)·reinforce(1.25) ≈ 0.296 — between
    # attach_threshold 0.25 and 0.35. They should NOT correlate (isolated warns); a too-low
    # threshold over-correlates them into a spurious object. Label: NO_OBJECT.
    a = _sig("if_errors", EntityType.INTERFACE, "leaf1:Ethernet1", 0)
    b = _sig("bgp_adjacency_change", EntityType.DEVICE, "leaf1", 400,
             modality=ModalityClass.CONTROL_PLANE)
    return LabeledIncident(name="over-correlation", window=(a, b), expected_hypothesis=NO_OBJECT)


def test_harness_picks_the_threshold_that_avoids_over_correlation():
    inc = _over_correlation_incident()
    results = grid_search([inc], {"attach_threshold": [0.25, 0.35]})
    best = results[0]
    assert best.overrides.get("attach_threshold") == 0.35   # abstains → correct
    assert best.score == 1.0
    low = next(r for r in results if r.overrides.get("attach_threshold") == 0.25)
    assert low.score == 0.0                                 # over-correlates → wrong


def test_grid_search_is_deterministic_and_ranks_best_first():
    inc = _over_correlation_incident()
    grid = {"attach_threshold": [0.25, 0.35], "tau_s": [200.0, 300.0]}
    r1 = grid_search([inc], grid)
    r2 = grid_search([inc], grid)
    assert [x.config_hash for x in r1] == [x.config_hash for x in r2]   # deterministic
    assert all(r1[i].score >= r1[i + 1].score for i in range(len(r1) - 1))  # best-first
    # a tie is broken toward the FEWEST overrides (smallest change that fits)
    top = [r for r in r1 if r.score == r1[0].score]
    assert r1[0].overrides == min((t.overrides for t in top), key=len)


# ── the replay-contract pin (a re-fit is never silent) ───────────────────────────

def test_refit_config_bumps_the_pin():
    base = EngineConfig()
    refit = EngineConfig(attach_threshold=0.35)
    assert refit.config_hash() != base.config_hash()
    assert engine_version(refit) != engine_version(base)
    # the harness reports the candidate's pin so the owner adopts a NAMED engine_version
    res = grid_search([_over_correlation_incident()], {"attach_threshold": [0.35]})[0]
    assert res.engine_version == engine_version(refit)
