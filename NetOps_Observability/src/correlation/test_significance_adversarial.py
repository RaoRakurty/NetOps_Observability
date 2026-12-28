# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Significance PR 4b/4d — the stage [5] opening rule and Problem basis, and the
stage [6] half: zero-required hypotheses hidden, conditional first steps, the D13
anchor (tracker 520).

Owner decisions 2026-12-05; design "Lab replay and acceptance → Adversarial fixtures,
each must pass on its own". The windows live in fixtures/significance/NN-name.json
(significance_offparity.py loads them); every case runs `run_window` with the flag
OFF (`EngineConfig(significance=False)`, `builtin_catalog(significance=False)`) and ON (`EngineConfig(
significance=True)` with `builtin_catalog(significance=True)`, as production builds both
from CORR_SIGNIFICANCE).

Proven here:
  * FLAG OFF IS 3.12.0. Every snapshot of the catalog fixtures (as written and raised
    to high), the golden-wire fixtures and every adversarial window reproduces, with
    ENGINE_SEMVER patched back to "3.12.0", the ids, content hash, material hash and
    row digest a baseline written by the PRE-change engine recorded
    (fixtures/significance/offparity_baseline.json). The config hash and the catalog
    version are the 3.12.0 ones; no flag-off blob or row carries a significance key.
  * FLAG ON NEVER ADDS. The opening rule is ANDed with the legacy gates: the flag-on
    objects are a subset of the flag-off ones and the tier never rises. Stage [6]
    hides only hypotheses that satisfied no required clause, so the top hypothesis is
    unchanged except the enumerated D13 delta (the congestion template, now anchored
    on if_util_high, leaves the headline it held on loss + drops alone).
  * The 20 adversarial cases (3 and 19 are stage [6], PR 4d). Where
    the design asks for something the code cannot know yet, the case is
    `xfail(strict=True)` naming the plan's contradiction (C5, C6, C7, C10), so the day
    it starts passing the test says so.
"""
from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

import engine
import main
import producers
import scoring
import significance as S
import significance_offparity as O
import synthetic_normalize
from catalog import builtin_catalog
from check_recovery import CheckRecovery
from engine import CONTEXT_KINDS, EngineConfig, ObjectSnapshot, run_window
from old_wording import old_wording
from signals import Severity, Signal, set_origin_observer
from verdicts import VerdictTier, assess

OFF = EngineConfig(significance=False)
ON = EngineConfig(significance=True)
TIER_RANK = {VerdictTier.UNDETERMINED: 0, VerdictTier.SUSPECTED: 1, VerdictTier.CONFIRMED: 2}


def run(window: list[Signal], cfg: EngineConfig, **kw: object) -> list[ObjectSnapshot]:
    """The engine as production builds it: config and catalog from the same flag
    (stage [5] reads the config, stage [6] the catalog — significance PR 4d)."""
    catalog = builtin_catalog(significance=cfg.significance)
    return run_window(tuple(window), catalog, (), cfg, **kw)  # type: ignore[arg-type]


def win(name: str, variant: str) -> list[Signal]:
    return O.expand(O.load_fixture(name)["windows"][variant])


def measured(window: list[Signal]) -> list[Signal]:
    """The window as stage [1] hands it over since 3.20.0: the results of each check go
    through the check history, which marks a failure that lasted. The windows are older."""
    history, out = CheckRecovery(), []
    for s in window:
        if s.kind in ("probe_loss", "synthetic_icmp_loss"):
            history.observe((s.entity_id, s.kind), s.ts, False)
            lasted = history.lasting((s.entity_id, s.kind), s.kind, s.ts, True)
            if lasted is not None:
                s = replace(s, attrs={**s.attrs, **lasted.attrs()})
        out.append(s)
    return out


def both(name: str, variant: str) -> tuple[list[ObjectSnapshot], list[ObjectSnapshot]]:
    w = win(name, variant)
    return run(w, OFF), run(measured(w), ON)


def one(snaps: list[ObjectSnapshot]) -> ObjectSnapshot:
    assert len(snaps) == 1, [(s.correlation_id, [n.kind for n in s.nodes]) for s in snaps]
    return snaps[0]


def state(snaps: list[ObjectSnapshot]) -> S.SignificanceState:
    st = one(snaps).significance
    assert st is not None
    return st


def at(t: float) -> datetime:
    return O.T0 + timedelta(seconds=t)


# ── the flag-off identity proof (plan §5) ────────────────────────────────────

BASELINE = json.loads(O.BASELINE_FILE.read_text())


@pytest.mark.usefixtures("legacy_rules")
def test_flag_off_pins_are_the_3_12_0_ones() -> None:
    assert BASELINE["engine_semver"] == "3.12.0"
    assert OFF.config_hash() == BASELINE["config_hash"] == "d92aacb66561"
    with old_wording():
        assert builtin_catalog().version_hash() == BASELINE["catalog_version"] == "cat-27e5adfadf2b"
    assert engine.ENGINE_SEMVER == "3.22.0"
    assert engine.engine_version(OFF) == "3.22.0+cfg.d92aacb66561"
    assert ON.config_hash() != OFF.config_hash()


@pytest.mark.usefixtures("legacy_rules")
def test_flag_off_reproduces_the_pre_change_engine_byte_for_byte(monkeypatch: pytest.MonkeyPatch) -> None:
    """Plan §5.2 / decision 1: identical except the semver leaf. With ENGINE_SEMVER
    patched back, every window of the corpus gives exactly the snapshots (ids, content
    hash, material hash, row digest) the 3.12.0 engine wrote into the baseline."""
    monkeypatch.setattr(engine, "ENGINE_SEMVER", "3.12.0")
    # 3.17.0: an event id of a check carries the whole target, before only its host.
    for module in (producers, synthetic_normalize):
        monkeypatch.setattr(module, "check_ref", producers.probe_host)
    # 3.19.0: a check stores its whole identity, and its event ids carry it.
    monkeypatch.setattr(producers, "_context_ref", lambda _ev: "")
    monkeypatch.setattr(producers, "check_context", lambda _ev: {})
    # 3.22.0: what may confirm. Its rules, taken away one by one: one device is one witness,
    # background never confirms, the same port, one session with an event the signature requires.
    set_origin_observer(False)
    monkeypatch.setattr(scoring, "BACKGROUND_KINDS", frozenset())
    monkeypatch.setattr(scoring, "_on_the_same_port", lambda _t, signals, _far_end=None: signals)
    for module in (scoring, engine):
        monkeypatch.setattr(module, "confirm_within", lambda t, group, _far_end=None: assess(
            group, required_modalities=frozenset(t.required_modalities) or None))
    with old_wording():
        got = O.baseline_records()
    want = BASELINE["records"]
    assert set(got) == set(want), sorted(set(got) ^ set(want))[:10]
    moved = [label for label in want if got[label] != want[label]]
    assert not moved, f"{len(moved)} windows moved with the flag off, e.g. {moved[:5]}"
    assert sum(len(v) for v in want.values()) > 250


def test_the_baseline_leaves_out_only_the_named_later_keys() -> None:
    """The row digest drops exactly ROW_KEYS_AFTER_BASELINE, and each of them is
    really on some row (a stale name would hide nothing and prove nothing):
    fault_claim (RCA claims C4-2) is on every row; counts (governance policy 6
    W2) is present-only, so it must appear on at least one corpus row."""
    assert O.ROW_KEYS_AFTER_BASELINE == ("fault_claim", "counts")
    snap = one(run(win("14-fault-beyond-planned-impact", "a"), OFF))
    row = snap.to_object_row(1)
    assert "fault_claim" in row
    assert row["fault_claim"] in ("observed", "suspected", "confirmed")
    seen = set()
    for _label, window in O.corpus():
        for s in run_window(tuple(window), builtin_catalog(), ()):
            seen |= set(s.to_object_row(1)) & {"counts"}
    assert seen == {"counts"}, seen


def test_flag_off_semver_is_the_only_moved_leaf() -> None:
    """Without the patch the hashes move (engine_ver is hashed) and nothing else does:
    the ids are unchanged and the row differs only in engine_version."""
    w = win("14-fault-beyond-planned-impact", "a")
    snap = one(run(w, OFF))
    assert snap.significance is None
    row = snap.to_object_row(1)
    assert row["engine_version"] == "3.22.0+cfg.d92aacb66561"
    assert not any("signif" in k or k in ("problem_basis", "problem_since", "reclass_reason",
                                          "first_fault_at", "first_impact_at") for k in row)
    assert "significance" not in json.loads(row["hypotheses"])
    label = "14-fault-beyond-planned-impact/a"
    assert [snap.correlation_id] == [r[0] for r in BASELINE["records"][label]]


def _corpus() -> Iterator[tuple[str, list[Signal]]]:
    yield from O.corpus()


# Plan §5.6: the only windows of the corpus whose top hypothesis moves with the flag
# on. Each is the D13 congestion template losing a headline it held without the
# utilisation reading its anchor names (significance PR 4d).
D13_TEMPLATE = "sig.ent.wan-edge.congestion"
# Engine 3.15.0 anchors the congestion signature in both catalogues, so the flag no
# longer moves any leader (it moved "10-partial-loss-latency/e" before).
D13_DELTA: frozenset[str] = frozenset()
# 3.20.0 (owner review 2026-12-27): headlines that a failed check held alone. Eight said
# "IPsec tunnel down" with no tunnel event, one "edge load balancer" with no such device.
SYMPTOM_DELTA: frozenset[str] = frozenset({
    "10-partial-loss-latency/e",
    *(f"catalog_fixtures/{n}" for n in ("0013", "0017", "0113", "0139", "0149", "0161", "0209", "0211"))})


def test_flag_on_objects_are_a_subset_and_never_rise() -> None:
    """Plan decision 3 / §5.6 over the whole corpus: the rule is ANDed with the legacy
    gates, so every flag-on object is a flag-off object with the same evidence and a
    tier that is never higher (a check failure marked as lasting is the one exception,
    3.20.0; these windows are older and carry no such mark); the top hypothesis is the same
    except the enumerated D13 delta and a cause whose own event is missing (SYMPTOM_DELTA); no flag-on hypothesis satisfied zero required clauses; every flag-on
    object carries a state, every flag-off object none. The id is the same too, unless
    the flag-off object was named after a context event (3.20.0)."""
    opened = closed = 0
    moved: set[str] = set()
    symptom: set[str] = set()
    renamed: set[str] = set()
    for label, window in _corpus():
        off, on = run(window, OFF), run(window, ON)
        held_by = [[o for o in off if {n.key for n in s.nodes} <= {n.key for n in o.nodes}] for s in on]
        assert all(len(h) == 1 for h in held_by), label
        assert len({h[0].correlation_id for h in held_by}) == len(on), label
        closed += len(off) - len(on)
        for s_on, [s_off] in zip(on, held_by):
            if s_on.correlation_id != s_off.correlation_id:
                renamed.add(label)
                assert min(s_off.nodes, key=lambda n: (n.onset, n.key)).kind in CONTEXT_KINDS, label
            opened += 1
            assert s_off.significance is None and s_on.significance is not None, label
            assert s_on.significance.current in S.SIGNIFICANCE_CURRENT, label
            if s_on.ranking.top_hypothesis != s_off.ranking.top_hypothesis:
                if s_on.ranking.top_hypothesis == "undetermined":
                    # Only a check failure was seen, and the old headline needs another event.
                    old = next(h for h in s_off.ranking.hypotheses if h.template_id == s_off.ranking.top_hypothesis)
                    assert old.missing and all(S.read(n.kind).impact_bearing for n in s_on.nodes
                                               if S.read(n.kind).cls in S._FAULTISH), label
                    symptom.add(label)
                    continue
                moved.add(label)
                assert s_off.ranking.top_hypothesis == D13_TEMPLATE, label
                assert D13_TEMPLATE not in {h.template_id for h in s_on.ranking.hypotheses}, label
            assert all(h.required_met > 0 for h in s_on.ranking.hypotheses), label
            assert TIER_RANK[s_on.ranking.verdict_tier] <= TIER_RANK[s_off.ranking.verdict_tier], label
            # D14 is the only node-level difference: a CLEAR-row kind leaves.
            assert ({n.key for n in s_off.nodes} - {n.key for n in s_on.nodes}) <= {
                n.key for n in s_off.nodes if n.kind in S.CLEAR_ROW_KINDS}, label
    assert opened > 50 and closed > 0
    assert moved == D13_DELTA, sorted(moved ^ D13_DELTA)
    assert symptom == SYMPTOM_DELTA, sorted(symptom ^ SYMPTOM_DELTA)
    # In these windows a traffic change, a tunnel address or a login came before the fault.
    assert renamed == {"05-ipsec-rekey-vs-failed-rekey/b", "06-port-hopping-vs-bfd-loss/b",
                       "20-per-minute-activity-nine-hours/fault", "golden_wire/passive_flow_drop_teams_appid"}


def test_flag_on_hashes_carry_the_state_present_only() -> None:
    w = win("14-fault-beyond-planned-impact", "a")
    off, on = one(run(w, OFF)), one(run(w, ON))
    assert json.loads(on.hypotheses_blob())["significance"] == {"current": "problem", "basis": "hard_fault"}
    assert on.content_hash() != off.content_hash()
    assert on.material_hash() != off.material_hash()
    # Under watch -> Problem re-versions (the damping digest moves on the state alone).
    assert replace(on, significance=S.SignificanceState("under_watch")).material_hash() != on.material_hash()
    # The timestamps are not hashed: they are derived from the same signals.
    assert replace(on, significance=replace(on.significance, first_fault_at=None)).material_hash() \
        == on.material_hash()
    # The row is unchanged in shape until PR 4c writes the columns.
    assert set(on.to_object_row(1)) == set(off.to_object_row(1))


# ── stage [5] mechanics ──────────────────────────────────────────────────────

def test_a_decision_that_raises_still_opens_the_object(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: object, **_k: object) -> S.Decision:
        raise RuntimeError("registry bug")
    monkeypatch.setattr(engine, "significance_decide", boom)
    before = engine.significance_errors_total()
    snap = one(run(win("14-fault-beyond-planned-impact", "a"), ON))
    assert snap.significance is None
    assert engine.significance_errors_total() == before + 1


def test_not_opened_is_counted_on_cohort_touch() -> None:
    before = engine.significance_not_opened_total()
    assert run(win("16-correlix-collection-login", "a"), ON) == []
    assert engine.significance_not_opened_total() == before + 1
    lines = engine.significance_metric_lines()
    assert f"corr_significance_not_opened_total {before + 1}" in lines
    assert any(line.startswith("corr_significance_errors_total ") for line in lines)


def test_the_storm_aggregate_is_under_watch_with_the_flag_on() -> None:
    w = [replace(s, severity=Severity.WARN, entity_id=f"edge-{i}", native_id=f"st|{i}")
         for i, s in enumerate(win("14-fault-beyond-planned-impact", "a") * 3)]
    agg_off = [s for s in run(w, OFF, storm_mode=True) if s.storm_aggregate]
    agg_on = [s for s in run(w, ON, storm_mode=True) if s.storm_aggregate]
    assert len(agg_off) == len(agg_on) == 1
    assert agg_off[0].significance is None
    assert agg_on[0].significance == S.STORM_AGGREGATE_STATE


def test_debug_only_probes_never_count() -> None:
    w = [replace(s, attrs={**s.attrs, "probe_authority": "debug_only"})
         for s in win("10-partial-loss-latency", "a")]
    assert run(w, ON) == []
    assert one(run(win("10-partial-loss-latency", "a"), ON)).significance is not None


def test_shadow_counts_what_the_flag_on_engine_decides() -> None:
    """PR 3's shadow is now a view of `decide`: for each opened flag-on object the
    shadow outcome is its state."""
    for name in O.fixture_names():
        for variant in sorted(O.load_fixture(name).get("windows", {})):
            S.SHADOW.reset()
            snaps = run(win(name, variant), ON)
            outcomes = {k: v for k, v in S.SHADOW.outcomes.items() if v}
            states = {}
            for s in snaps:
                assert s.significance is not None
                key = s.significance.basis or s.significance.current
                states[key] = states.get(key, 0) + 1
            assert states == outcomes, (name, variant)
    S.SHADOW.reset()


# ── the adversarial fixtures ─────────────────────────────────────────────────

def test_01_bgp_never_established_vs_expected_peer_failing() -> None:
    off, on = both("01-bgp-never-established-vs-peer-failing", "a")
    st = state(on)
    assert (st.current, st.basis) == ("problem", "sustained_degradation")
    assert one(on).ranking.top_hypothesis == "undetermined"  # a Problem, never an RCA cause
    assert st.problem_since == at(0) and st.first_fault_at == at(0)
    assert one(off).significance is None
    off, on = both("01-bgp-never-established-vs-peer-failing", "b")
    st = state(on)
    assert (st.current, st.basis) == ("problem", "hard_fault")
    # Restart grace (300 s + 600 s) is PR 5.


def test_02_ospf_two_way_alone_opens_nothing() -> None:
    off, on = both("02-ospf-two-way", "alone")
    assert off == [] and on == []


@pytest.mark.xfail(strict=True, reason="C6: OSPF 2-Way has no registry variant (no closed attr "
                   "carries the neighbour state), so a grounded warn ospf_adjacency_change is an "
                   "opening-eligible fault")
def test_02_ospf_two_way_grounded_opens_nothing() -> None:
    off, on = both("02-ospf-two-way", "grounded")
    assert len(off) == 1
    assert on == []


def _hyp(snap: ObjectSnapshot, template_id: str):  # type: ignore[no-untyped-def]
    found = [h for h in snap.ranking.hypotheses if h.template_id == template_id]
    assert len(found) == 1, [h.template_id for h in snap.ranking.hypotheses]
    return found[0]


OSPF_FLAP = "sig.ent.access.ospf-adjacency-flap"
EXSTART_STEP = ("If the peer stays in EXSTART or EXCHANGE, compare the IP MTU on both ends. A difference stops OSPF from "
                "completing; if they match, look for loss of large packets.")


def test_03_ospf_stuck_in_exstart() -> None:
    """Stage [6], conditional first steps (plan decision 0.5, C4: kind-level). The
    EXSTART/MTU step is advice for an adjacency that stayed short of FULL, so with
    the flag on the flap hypothesis carries it only beside ospf_adjacency_not_full."""
    off, on = (one(s) for s in both("03-ospf-stuck-exstart", "a"))
    assert off.ranking.top_hypothesis == on.ranking.top_hypothesis == OSPF_FLAP
    assert EXSTART_STEP in _hyp(off, OSPF_FLAP).first_steps          # 3.12.0 behaviour
    steps = _hyp(on, OSPF_FLAP).first_steps
    assert EXSTART_STEP not in steps and len(steps) == 2
    assert steps == _hyp(off, OSPF_FLAP).first_steps[:2]
    assert on.significance is not None and on.significance.basis == "hard_fault"
    off, on = (one(s) for s in both("03-ospf-stuck-exstart", "b"))
    assert on.ranking.top_hypothesis == OSPF_FLAP
    assert _hyp(on, OSPF_FLAP).first_steps == _hyp(off, OSPF_FLAP).first_steps
    assert EXSTART_STEP in _hyp(on, OSPF_FLAP).first_steps
    # The persisted blob carries exactly the emitted steps.
    blob = json.loads(on.hypotheses_blob())
    flap = [h for h in blob["ranking"]["hypotheses"] if h["id"] == OSPF_FLAP]
    assert flap and flap[0]["verdict"]["first_steps"][2] == EXSTART_STEP


def test_04_bfd_admin_down_vs_failure() -> None:
    off, on = both("04-bfd-admin-down-vs-failure", "a")
    assert len(off) == 1 and on == []
    st = state(both("04-bfd-admin-down-vs-failure", "b")[1])
    assert (st.current, st.basis) == ("problem", "hard_fault")


def test_05_ipsec_rekey_vs_failed_rekey() -> None:
    off, on = both("05-ipsec-rekey-vs-failed-rekey", "a")
    assert off == [] and on == []
    st = state(both("05-ipsec-rekey-vs-failed-rekey", "b")[1])
    assert (st.current, st.basis) == ("problem", "hard_fault")
    assert st.first_fault_at == at(250) == st.problem_since  # the tunnel signal, not a rekey


def test_06_port_hopping_vs_hopping_with_bfd_loss() -> None:
    off, on = both("06-port-hopping-vs-bfd-loss", "a")
    assert off == [] and on == []  # C9: no TLOC churn degradation exists yet
    st = state(both("06-port-hopping-vs-bfd-loss", "b")[1])
    assert (st.current, st.basis) == ("problem", "hard_fault")
    assert st.first_fault_at == at(460)


@pytest.mark.xfail(strict=True, reason="C5: no lane stamps a restart reason, so an operator "
                   "reload reads as an unplanned restart (a hard fault)")
def test_07_planned_reload_without_impact_is_not_a_problem() -> None:
    assert state(both("07-planned-reload", "a")[1]).current != "problem"


def test_07_reload_with_measured_impact() -> None:
    st = state(both("07-planned-reload", "b")[1])
    assert st.current == "problem"
    assert st.first_impact_at == at(5)       # the first probe of the persisted loss
    assert st.problem_since == at(0)         # the restart itself (hard fault) came first


def test_08_busy_poll_cpu_vs_saturation() -> None:
    off, on = both("08-busy-poll-cpu-vs-saturation", "a")
    assert off == [] and on == []
    st = state(both("08-busy-poll-cpu-vs-saturation", "b")[1])
    assert (st.current, st.basis) == ("problem", "sustained_degradation")
    st = state(both("08-busy-poll-cpu-vs-saturation", "c")[1])
    assert (st.current, st.basis, st.problem_since) == ("under_watch", "", None)


def test_09_one_cloud_peer_vs_total_loss_with_impact() -> None:
    st = state(both("09-cloud-peer-redundancy", "a")[1])
    assert (st.current, st.basis) == ("under_watch", "")
    assert st.first_fault_at == at(0)  # a fault was observed; it is not (yet) a Problem
    st = state(both("09-cloud-peer-redundancy", "b")[1])
    assert (st.current, st.basis) == ("problem", "measured_impact")
    assert st.first_impact_at == at(5) and st.problem_since == at(125)


@pytest.mark.xfail(strict=True, reason="C7: stage [5] has no redundancy-group membership, so "
                   "'all of the group's peers down' cannot be told from 'two peers down'")
def test_09_total_cloud_loss_without_impact_is_a_problem() -> None:
    assert state(both("09-cloud-peer-redundancy", "c")[1]).current == "problem"


def test_09_cloud_up_is_not_a_node_with_the_flag_on() -> None:
    off, on = both("09-cloud-peer-redundancy", "up")
    assert "cloud_bgp_session_up" in [n.kind for n in one(off).nodes]
    assert [n.kind for n in one(on).nodes] == ["cloud_bgp_session_down"]


def test_10_partial_loss_and_latency() -> None:
    st = state(both("10-partial-loss-latency", "a")[1])
    assert (st.current, st.basis) == ("problem", "measured_impact")
    assert st.first_impact_at == at(0) and st.problem_since == at(120)
    st = state(both("10-partial-loss-latency", "b")[1])  # one minute of total loss
    assert (st.current, st.basis, st.first_impact_at) == ("under_watch", "", None)
    # 3.20.0: one unusually slow answer, from one place, with nothing beside it, is an event
    # and no case. It was a case "ISP / DIA egress latency" before.
    assert both("10-partial-loss-latency", "c")[1] == []


def test_10_d13_loss_and_drops_no_longer_read_as_congestion() -> None:
    """Coverage audit D13 (tracker 528): segment loss beside QoS drops headlined WAN
    edge congestion (0.55) though nothing measured utilisation — the template needs
    if_util_high. That clause is the anchor (flag on since PR 4d, flag off since engine
    3.15.0), so the template leaves this ranking; the tier is never higher."""
    off, on = (one(s) for s in both("10-partial-loss-latency", "e"))
    assert D13_TEMPLATE not in {h.template_id for h in off.ranking.hypotheses}
    assert D13_TEMPLATE not in {h.template_id for h in on.ranking.hypotheses}
    assert on.ranking.top_hypothesis != D13_TEMPLATE
    assert TIER_RANK[on.ranking.verdict_tier] <= TIER_RANK[off.ranking.verdict_tier]
    assert not any(D13_TEMPLATE in m for m in on.ranking.evidence_missing)


def test_10_ungrounded_warn_loss_for_ten_minutes_is_measured_impact() -> None:
    st = state(both("10-partial-loss-latency", "d")[1])
    assert (st.current, st.basis) == ("problem", "measured_impact")


def test_11_flow_export_loss_never_opens() -> None:
    off, on = both("11-flow-export-loss", "a")
    assert off == [] and on == []


def test_12_one_wireless_client_is_never_a_problem() -> None:
    off, on = both("12-wireless-client-vs-storm", "warn")
    assert off == [] and on == []
    st = state(both("12-wireless-client-vs-storm", "high")[1])
    assert (st.current, st.basis) == ("under_watch", "")
    # C8: no site-wide auth-storm kind exists (no producer), so the storm half of
    # the case cannot be built yet.
    assert not any("storm" in k and "wireless" in k for k in S.REGISTRY)


def test_13_generic_alarm_text_changes_nothing() -> None:
    for high in ("ctl_high", "dev_high"):
        off, on = both("13-generic-alarm-fault-words", high)
        assert len(off) == 1 and on == [], high
    for crit in ("ctl_crit", "dev_crit"):
        st = state(both("13-generic-alarm-fault-words", crit)[1])
        assert (st.current, st.basis, st.problem_since) == ("needs_classification", "", None), crit
    words, plain = (one(both("13-generic-alarm-fault-words", v)[1])
                    for v in ("ctl_crit", "ctl_crit_plain"))
    assert words.significance == plain.significance
    assert words.ranking.top_hypothesis == plain.ranking.top_hypothesis


def test_14_a_hard_fault_is_a_problem() -> None:
    st = state(both("14-fault-beyond-planned-impact", "a")[1])
    assert (st.current, st.basis) == ("problem", "hard_fault")
    # The maintenance half (planned vs exceeded) is PR 6.


def test_15_config_change_and_login_alone_vs_with_a_fault() -> None:
    off, on = both("15-config-read-vs-write", "activity")
    assert len(off) == 1 and on == []
    off, on = both("15-config-read-vs-write", "with_fault")
    snap = one(on)
    assert snap.significance is not None
    assert (snap.significance.current, snap.significance.basis) == ("problem", "hard_fault")
    assert {"device_config_change", "login_activity"} <= {n.kind for n in snap.nodes}
    assert snap.ranking.top_hypothesis == one(off).ranking.top_hypothesis \
        == "sig.ent.access.local-link-fault"
    assert snap.significance.first_fault_at == at(20)  # the fault, never the earlier activity


def test_16_correlix_own_collection_login_opens_nothing() -> None:
    off, on = both("16-correlix-collection-login", "a")
    assert len(off) == 1 and on == []


def test_17_trap_syslog_and_relay_of_one_event() -> None:
    set_origin_observer(True)
    try:
        snap = one(both("17-trap-syslog-relay-one-event", "a")[1])
    finally:
        set_origin_observer(False)
    assert snap.significance is not None
    assert (snap.significance.current, snap.significance.basis) == ("problem", "hard_fault")
    assert snap.ranking.verdict_tier is not VerdictTier.CONFIRMED


def test_18_a_clear_on_another_device_changes_nothing() -> None:
    on = one(run(win("18-clear-on-another-device", "a"), ON))
    alone = one(run(win("18-clear-on-another-device", "a_only"), ON))
    assert [n.entity_id for n in on.nodes] == ["edge-a:Gi1"]
    assert on.significance == alone.significance
    assert on.content_hash() == alone.content_hash()
    again = one(run(win("18-clear-on-another-device", "a"), ON))
    assert again.content_hash() == on.content_hash()  # deterministic re-run


def test_19_optional_only_template_match_is_hidden() -> None:
    """Stage [6], plan decision 0.4: interface errors beside a config change satisfy
    only optional clauses (the IGP flaps' corroboration, 'what changed?'). Flag off
    those templates fill the hypothesis list and the checklist names kinds the
    evidence never suggested; flag on the object is Under watch with no hypothesis
    and no evidence_missing."""
    off, on = (one(s) for s in both("19-optional-only-template-match", "a"))
    assert off.ranking.top_hypothesis == "undetermined"
    assert off.ranking.hypotheses and all(h.required_met == 0 for h in off.ranking.hypotheses)
    assert off.ranking.evidence_missing                               # 3.12.0 behaviour
    assert on.significance is not None
    assert (on.significance.current, on.significance.basis) == ("under_watch", "")
    assert on.ranking.top_hypothesis == "undetermined"
    assert on.ranking.verdict_tier is VerdictTier.UNDETERMINED
    assert on.ranking.hypotheses == ()
    assert on.ranking.evidence_missing == ()
    assert json.loads(on.hypotheses_blob())["ranking"]["evidence_missing"] == []


# ── fixture 20: per-minute activity on one device for nine hours ──────────────

HORIZON_S = 516.5


def _sliding(signals: list[Signal], cycles: int, every_s: float) -> list[list[ObjectSnapshot]]:
    out = []
    for k in range(cycles):
        now = O.T0 + timedelta(seconds=k * every_s + 1)
        lo = now - timedelta(seconds=HORIZON_S)
        window = [s for s in signals if lo <= s.ts <= now]
        out.append(run(window, ON) if window else [])
    return out


def _nine_hours(with_fault: bool) -> list[Signal]:
    fx = O.load_fixture("20-per-minute-activity-nine-hours")
    sigs: list[Signal] = []
    for k in range(fx["cycles"]):
        sigs += O.expand(fx["cycle"], t_offset=k * fx["every_s"])
    if with_fault:
        sigs += O.expand([fx["fault"]])
    return sorted(sigs, key=lambda s: s.ts)


def test_20_nine_hours_of_activity_open_nothing() -> None:
    fx = O.load_fixture("20-per-minute-activity-nine-hours")
    sigs = _nine_hours(with_fault=False)
    assert run(sigs[:2], OFF), "the 3.12.0 engine opens the rolling activity object"
    cycles = _sliding(sigs, fx["cycles"], fx["every_s"])
    assert all(snaps == [] for snaps in cycles)


def test_20_a_fault_at_hour_five_is_one_problem_that_ages_out() -> None:
    fx = O.load_fixture("20-per-minute-activity-nine-hours")
    cycles = _sliding(_nine_hours(with_fault=True), fx["cycles"], fx["every_s"])
    live = [k for k, snaps in enumerate(cycles) if snaps]
    assert live, "the fault never opened"
    assert live == list(range(live[0], live[-1] + 1)), "one contiguous run, never re-adopted"
    assert len(live) <= int(HORIZON_S // fx["every_s"]) + 1
    # One object per live cycle. Its pure id follows the component's earliest node,
    # which slides with the window; the live engine keeps ONE id across cycles by
    # continuation (main), pinned in the persist test below.
    assert all(len(cycles[k]) == 1 for k in live)
    for k in live:
        st = state(cycles[k])
        assert (st.current, st.basis) == ("problem", "hard_fault")
        assert st.first_fault_at == at(18000.5)
    assert all(snaps == [] for snaps in cycles[live[-1] + 1:])


class _StubCH:
    def __init__(self) -> None:
        self.rows: dict = {}

    async def insert(self, table: str, rows: list, dedup_token: str = "") -> None:
        self.rows.setdefault(table, []).extend(rows)


@pytest.fixture
def persist(monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[_StubCH, datetime]]:
    """The engine cycle with the flag on (the shape of test_heartbeat_touch_p3's)."""
    stub = _StubCH()
    monkeypatch.setattr(main, "ch", stub)
    monkeypatch.setattr(main, "OPEN_OBJECTS", {})
    monkeypatch.setattr(main, "ENGINE_CFG", ON)
    main.WINDOW_BUFFER.clear()
    main._BUFFERED_IDS.clear()
    try:
        yield stub, datetime.now(timezone.utc)
    finally:
        main.WINDOW_BUFFER.clear()
        main._BUFFERED_IDS.clear()


def _at(spec: dict, now: datetime, offset_s: float, n: int) -> Signal:
    s = O.signal_from_spec(spec, n)
    return replace(s, ts=now + timedelta(seconds=offset_s), native_id=f"{s.native_id}|{offset_s}")


def test_20_persisted_activity_writes_nothing_and_a_fault_one_problem(persist: tuple[_StubCH, datetime]) -> None:
    stub, now = persist
    fx = O.load_fixture("20-per-minute-activity-nine-hours")
    n = 0
    for minute in range(8, 0, -1):            # eight one-minute cycles of activity
        for spec in fx["cycle"]:
            n += 1
            main.buffer_signal(_at(spec, now, -60.0 * minute + float(spec.get("t", 0)), n))
        asyncio.run(main.engine_cycle())
    assert stub.rows.get("netops.corr_objects", []) == []
    assert main.OPEN_OBJECTS == {}
    main.buffer_signal(_at(fx["fault"], now, -5.0, n + 1))
    asyncio.run(main.engine_cycle())
    rows = stub.rows["netops.corr_objects"]
    assert len(rows) == 1 and len(main.OPEN_OBJECTS) == 1
    assert json.loads(rows[0]["hypotheses"])["significance"] == {"current": "problem", "basis": "hard_fault"}
    assert rows[0]["engine_version"] == engine.engine_version(ON)
    # The next cycle's activity joins the fault's component: continuation keeps the
    # ONE id (find_continuation scans OPEN_OBJECTS only; no code change in PR 4b).
    for spec in fx["cycle"]:
        n += 1
        main.buffer_signal(_at(spec, now, -1.0, n))
    asyncio.run(main.engine_cycle())
    assert {r["correlation_id"] for r in stub.rows["netops.corr_objects"]} == {rows[0]["correlation_id"]}
    assert len(main.OPEN_OBJECTS) == 1
