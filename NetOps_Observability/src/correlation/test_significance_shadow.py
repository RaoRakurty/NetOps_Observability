# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Significance PR 3 — the stage [5] shadow counters (tracker 520).

Two things are proven here:
  1. the shadow evaluates the design's opening rule and Problem basis as written
     (`significance.shadow_decide`), and counts it beside the live decision;
  2. it changes NOTHING the engine emits: every snapshot is byte-identical with the
     hook present or replaced by a no-op (the flag-off parity the design requires,
     without a flag: PR 3 has no behaviour to switch).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import engine
import significance as S
from catalog import builtin_catalog
from check_recovery import Lasting
from engine import run_window
from signals import (
    EntityType,
    ModalityClass,
    Observer,
    ObserverType,
    Severity,
    Signal,
    Source,
)
from test_fixtures import fixture_files, signal_from_fixture

T0 = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
FLOOR = 2  # severity_open_floor "high"


def sig(kind: str, *, sev: Severity = Severity.HIGH, entity: str = "edge-1", t: float = 0.0,
        source: Source = Source.TRAP, modality: ModalityClass = ModalityClass.CONTROL_PLANE,
        observer: str = "edge-1", path: str = "direct", attrs: dict | None = None,
        entity_type: EntityType = EntityType.DEVICE, n: int = 0) -> Signal:
    return Signal(
        tenant_id="t1", ts=T0 + timedelta(seconds=t), source=source, kind=kind,
        observer=Observer(observer_id=observer, observer_type=ObserverType.DEVICE, collection_path=path),
        modality_class=modality, entity_type=entity_type, entity_id=entity, severity=sev,
        native_id=f"n|{kind}|{entity}|{t}|{n}", attrs=dict(attrs or {}))


@dataclass(frozen=True)
class FakeNode:
    kind: str
    signals: tuple[Signal, ...]

    @property
    def peak_severity(self) -> Severity:
        order = [Severity.INFO, Severity.WARN, Severity.HIGH, Severity.CRIT]
        return max((s.severity for s in self.signals), key=order.index)


def node(*sigs: Signal) -> FakeNode:
    return FakeNode(kind=sigs[0].kind, signals=tuple(sigs))


# ── the rules, unit by unit ──────────────────────────────────────────────────

def test_hard_fault_singleton_opens_as_a_problem() -> None:
    d = S.shadow_decide([node(sig("link_state_change"))], has_edge=False, open_floor=FLOOR)
    assert d == S.ShadowDecision(True, "hard_fault")


def test_operator_shutdown_opens_nothing() -> None:
    d = S.shadow_decide([node(sig("link_state_change", attrs={"link_cause": "admin"}))],
                        has_edge=False, open_floor=FLOOR)
    assert not d.opens


def test_the_singleton_rule_still_applies() -> None:
    """A fault at warn is opening-eligible, but a no-edge component below the floor
    still opens nothing (design: 'the existing singleton rule still applies')."""
    d = S.shadow_decide([node(sig("bfd_session_flap", sev=Severity.WARN))], has_edge=False, open_floor=FLOOR)
    assert not d.opens
    d = S.shadow_decide([node(sig("bfd_session_flap", sev=Severity.WARN)),
                         node(sig("if_errors", sev=Severity.WARN, source=Source.METRIC))],
                        has_edge=True, open_floor=FLOOR)
    assert d == S.ShadowDecision(True, "under_watch")


def test_activity_only_component_opens_nothing_even_grounded() -> None:
    """The cEDGE-80 / cEDGE-81 objects: an admin login, a config write and a warn CPU
    shift on one box ground by containment, so the live engine opens an object; the
    design's opening rule opens none (owner decision 1)."""
    comp = [node(sig("login_activity", sev=Severity.INFO, source=Source.CONTROLLER)),
            node(sig("device_config_change", sev=Severity.INFO)),
            node(sig("device_resource_anomaly", sev=Severity.WARN, source=Source.METRIC))]
    assert not S.shadow_decide(comp, has_edge=True, open_floor=FLOOR).opens


def test_unknown_opens_only_at_crit_and_waits_for_classification() -> None:
    assert not S.shadow_decide([node(sig("controller_alarm", source=Source.CONTROLLER))],
                               has_edge=False, open_floor=FLOOR).opens
    d = S.shadow_decide([node(sig("controller_alarm", sev=Severity.CRIT, source=Source.CONTROLLER))],
                        has_edge=False, open_floor=FLOOR)
    assert d == S.ShadowDecision(True, "needs_classification")


def test_degradation_opens_at_high_and_is_under_watch() -> None:
    d = S.shadow_decide([node(sig("device_resource_anomaly", source=Source.METRIC))],
                        has_edge=False, open_floor=FLOOR)
    assert d == S.ShadowDecision(True, "under_watch")


def test_measured_impact_needs_persistence() -> None:
    short = node(sig("probe_loss", t=0, source=Source.PROBE), sig("probe_loss", t=60, source=Source.PROBE))
    # 3.20.0: far apart is not lasting. The check may have passed in between.
    apart = node(sig("probe_loss", t=0, source=Source.PROBE), sig("probe_loss", t=130, source=Source.PROBE))
    long = node(*(sig("probe_loss", t=t, source=Source.PROBE) for t in (0, 60)),
                replace(sig("probe_loss", t=130, source=Source.PROBE), attrs=Lasting(T0, 3, 60.0, True).attrs()))
    assert S.shadow_decide([short], has_edge=False, open_floor=FLOOR) == S.ShadowDecision(True, "under_watch")
    assert S.shadow_decide([apart], has_edge=False, open_floor=FLOOR) == S.ShadowDecision(True, "under_watch")
    assert S.shadow_decide([long], has_edge=False, open_floor=FLOOR) == S.ShadowDecision(True, "measured_impact")


def test_sustained_a4_check_is_a_problem() -> None:
    d = S.shadow_decide([node(sig("device_resource_saturation", source=Source.METRIC))],
                        has_edge=False, open_floor=FLOOR)
    assert d == S.ShadowDecision(True, "sustained_degradation")


def test_conditional_fault_is_not_a_hard_fault() -> None:
    """Row 20: one cloud peer down is 'redundancy reduced' unless the group or impact
    says otherwise — so it opens, but not as a hard-fault Problem."""
    d = S.shadow_decide([node(sig("cloud_bgp_session_down", source=Source.CLOUD))],
                        has_edge=False, open_floor=FLOOR)
    assert d == S.ShadowDecision(True, "under_watch")


def test_clears_and_meta_kinds_never_open() -> None:
    for kind in ("link_state_change_clear", "cloud_bgp_session_up", "clock_skew", "app_identity"):
        assert not S.shadow_decide([node(sig(kind, sev=Severity.CRIT))], has_edge=True,
                                   open_floor=FLOOR).opens, kind


# ── the counters and their exposition ────────────────────────────────────────

@pytest.fixture
def counters():
    S.SHADOW.reset()
    yield S.SHADOW
    S.SHADOW.reset()


@pytest.mark.usefixtures("legacy_rules")
def test_metric_lines_and_health_are_declared_at_zero(counters: S.ShadowCounters) -> None:
    lines = counters.metric_lines()
    assert f'corr_significance_registry_info{{digest="{S.REGISTRY_DIGEST}"}} 1' in lines
    assert 'corr_significance_shadow_components_total{live="open",shadow="none"} 0' in lines
    assert 'corr_significance_shadow_outcomes_total{outcome="hard_fault"} 0' in lines
    assert "corr_significance_shadow_errors_total 0" in lines
    h = counters.health()
    assert h["registry_digest"] == S.REGISTRY_DIGEST and h["in_engine_hash"] is False
    assert set(h["shadow_outcomes"]) == set(S.SHADOW_OUTCOMES)


@pytest.mark.usefixtures("legacy_rules")
def test_the_cedge80_window_counts_live_open_shadow_none(counters: S.ShadowCounters) -> None:
    window = [
        sig("login_activity", sev=Severity.INFO, source=Source.CONTROLLER,
            modality=ModalityClass.MANAGEMENT_PLANE, observer="vmanage", path="via_controller", t=0),
        sig("device_config_change", sev=Severity.INFO, t=1),
        sig("device_resource_anomaly", sev=Severity.WARN, source=Source.METRIC,
            modality=ModalityClass.DEVICE_TELEMETRY, path="snmp_poll", t=2),
    ]
    snaps = run_window(window, builtin_catalog(), ())
    assert len(snaps) == 1, "the live engine opens the activity-only object the design removes"
    assert counters.components == {("open", "none"): 1}
    assert counters.outcomes == {}


def test_a_link_down_counts_both_open_as_hard_fault(counters: S.ShadowCounters) -> None:
    snaps = run_window([sig("link_state_change", entity_type=EntityType.INTERFACE, entity="edge-1:Gi1")],
                       builtin_catalog(), ())
    assert len(snaps) == 1
    assert counters.components == {("open", "open"): 1}
    assert counters.outcomes == {"hard_fault": 1}


def test_a_registry_error_is_counted_not_raised(counters: S.ShadowCounters,
                                                monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: object, **_k: object) -> S.ShadowDecision:
        raise RuntimeError("registry bug")
    monkeypatch.setattr(engine, "shadow_decide", boom)
    snaps = run_window([sig("link_state_change")], builtin_catalog(), ())
    assert len(snaps) == 1 and counters.errors == 1 and counters.components == {}


# ── parity: the hook changes nothing the engine emits ────────────────────────

def _corpus(files: list[Path] | None = None) -> list[list[Signal]]:
    """Every catalog fixture as a window, twice: as written (warn) and with every
    signal raised to high, so singletons and the open floor are exercised too."""
    out: list[list[Signal]] = []
    for path in fixture_files() if files is None else files:
        data = json.loads(path.read_text())
        window = [signal_from_fixture(s, i) for i, s in enumerate(data["signals"])]
        out.append(window)
        out.append([replace(s, severity=Severity.HIGH) for s in window])
    return out


CORPUS = _corpus()


def _emit(window: list[Signal]) -> list[tuple]:
    snaps = run_window(window, builtin_catalog(), ())
    return [(s.correlation_id, s.content_hash(), s.material_hash(),
             json.dumps(s.to_object_row(1), sort_keys=True, default=str)) for s in snaps]


@pytest.mark.usefixtures("legacy_rules")
def test_snapshots_are_byte_identical_with_the_hook_removed(monkeypatch: pytest.MonkeyPatch,
                                                             counters: S.ShadowCounters) -> None:
    """The parity proof, over every catalog fixture window (warn and high). On the way
    it pins `engine._opens_live` against run_window itself: per window, the shadow's
    live=open count equals the number of objects the engine emitted, so the mirrored
    predicate cannot drift from the loop's real gates."""
    assert len(CORPUS) > 100
    with_hook: list[list[tuple]] = []
    evaluated = 0
    for window in CORPUS:
        counters.reset()
        emitted = _emit(window)
        live_open = sum(v for (live, _), v in counters.components.items() if live == "open")
        assert live_open == len(emitted), [s.kind for s in window]
        assert counters.errors == 0
        evaluated += sum(counters.components.values())
        with_hook.append(emitted)
    assert evaluated > 0
    monkeypatch.setattr(engine, "_significance_shadow", lambda *_a, **_k: None)
    without = [_emit(w) for w in CORPUS]
    assert with_hook == without


@pytest.mark.usefixtures("legacy_rules")
def test_engine_version_and_catalog_unchanged_with_the_flag_off() -> None:
    """The shadow decides nothing. PR 4b (3.13.0) added `EngineConfig.significance`,
    which stays out of the config hash while off, so the flag-off hash is the 3.12.0
    one; the shadow's corpus above ran with the default (flag-off) config."""
    assert engine.ENGINE_SEMVER == "3.22.0"
    assert engine.EngineConfig().significance is False
    assert engine.EngineConfig().config_hash() == "d92aacb66561"
