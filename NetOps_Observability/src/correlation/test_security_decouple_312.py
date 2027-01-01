# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Security is self-contained (owner decision 2026-12-03, ENGINE_SEMVER 3.12.0,
INVARIANTS §48).

No security VERDICT — a hardening / compliance control, an advisory exposure, a
config-drift finding — is correlation evidence any more. Before it, a failed
control beside an unrelated fault was folded into the network object as an
"exposure story". The stage deltas, each pinned here:

  [1] normalize: the `security` evidence class is gone from
      signals.EVIDENCE_CLASSES, so the default CORR_EVIDENCE_TOPICS no longer
      subscribes to netops.security, and a security record that reaches the
      generic evidence intake anyway (an old .env, a stray producer) is an
      unknown kind: dead-lettered, counted under class "unknown", never written
      to corr_signals, never in the window.
  [5] components: STANDING_SECURITY_KINDS and its singleton counter are gone —
      no security node can exist to need them.
  [6] scoring: `sig.ent.security.exposure-story` and
      `sig.ent.security.hardening-drift-story` are gone; the firewall / NAT /
      WAF / proxy `sig.ent.security.*` templates (network faults) stay. No
      template reads a security kind.
  [7] verdicts: the security plane stays a support plane, fail-closed — it can
      never anchor a confirming pair even if a future lane minted it again.

Device-stated network lines (device_config_change from syslog/trap) are NOT
security verdicts and are untouched.

The generic stage-[1] verdict gate (`evidence_verdict_withheld`, PR0) stays as
registry machinery any future class may declare; it is pinned here on a
synthetic class row, since no registered class states a verdict today.
"""
from __future__ import annotations

import ast
import asyncio
import pathlib
from datetime import datetime, timedelta, timezone

import pytest

import engine as E
import layers
import main
import signals
from catalog import builtin_catalog
from confirmability import KIND_MODALITY
from coverage import EMITTED_KINDS, INTENTIONAL_BLIND
from engine import EngineConfig, run_window
from signals import (
    EntityType,
    EvidenceClassSpec,
    ModalityClass,
    Observer,
    ObserverType,
    Severity,
    Signal,
    Source,
)
from verdicts import SUPPORT_PLANE_MODALITIES, VerdictTier, plane_may_anchor

T0 = datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)

SECURITY_KINDS = ("security_posture", "security_exposure", "security_posture_clear",
                  "security_exposure_clear", "security_signal", "security_signal_clear")
REMOVED_STORIES = ("sig.ent.security.exposure-story",
                   "sig.ent.security.hardening-drift-story",
                   "sig.ent.security.threat-signal-story")


def envelope(kind: str = "security_exposure", status: str | None = "Fail") -> dict:
    attrs = {"evidence_class": "exposure", "provider_source": "correlix-netrule",
             "control_id": "exposure-telnet", "raw_rule_id": "exposure-telnet",
             "scan_id": "scan-1"}
    if status is not None:
        attrs["status"] = status
    return {
        "schema_version": "1", "tenant_id": "acme", "ts": "2026-12-03T12:00:00Z",
        "kind": kind, "entity_id": "edge-r1", "entity_type": "device",
        "entity_tokens": ["edge-r1", "device:edge-r1"], "severity": "high",
        "native_id": f"security|{kind}|exposure|acme|exposure-telnet|edge-r1|f-1",
        "attrs": attrs,
    }


class FakeCH:
    def __init__(self) -> None:
        self.rows: list[dict] = []

    async def insert(self, table: str, rows, dedup_token="") -> None:
        for r in rows:
            self.rows.append({"_table": table, **r})


@pytest.fixture
def rig(monkeypatch):
    ch = FakeCH()
    monkeypatch.setattr(main, "ch", ch)
    monkeypatch.setattr(main, "CORR_SIGNALS_ENABLED", True)
    monkeypatch.setattr(main, "_tenant_registry", lambda: {"edge-r1": "acme"})
    main.WINDOW_BUFFER.clear()
    main._BUFFERED_IDS.clear()
    return ch


def drive(ev: dict) -> None:
    asyncio.run(main.handle_evidence_event(ev))
    asyncio.run(main.SIGNAL_BATCH.flush())


def corr_signal_rows(ch: FakeCH) -> list[dict]:
    return [r for r in ch.rows if r["_table"] == "netops.corr_signals"]


# ══ [1] the class is gone, and the topic is no longer consumed ═══════════════

def test_the_security_class_is_not_registered():
    assert "security" not in signals.EVIDENCE_CLASSES
    for kind in SECURITY_KINDS:
        assert kind not in signals.EVIDENCE_CLASS_BY_KIND, kind
        assert kind not in signals.EVIDENCE_BUS_KINDS, kind


def test_netops_security_is_not_in_the_default_subscription():
    assert signals.EVIDENCE_TOPICS == ("netops.bgp",)
    assert main.evidence_topics_from_env(None) == ("netops.bgp",)
    assert "netops.security" not in main.CORR_EVIDENCE_TOPICS
    assert "netops.security" not in main.TOPICS
    assert "netops.security" not in main.OPTIONAL_TOPICS
    # The findings-store topic was never consumed and still is not.
    assert "netops.security.audit" not in main.TOPICS


def test_a_record_on_netops_security_is_not_even_dispatched(rig):
    """With the default subscription the lane dispatch never reaches the
    evidence handler for netops.security."""
    received = main.EVIDENCE_EVENTS_RECEIVED
    asyncio.run(main._handle_lane("netops.security", envelope()))
    assert main.EVIDENCE_EVENTS_RECEIVED == received
    assert corr_signal_rows(rig) == [] and not main.WINDOW_BUFFER


@pytest.mark.parametrize("kind", SECURITY_KINDS)
def test_a_security_record_that_reaches_the_intake_dead_letters(rig, kind):
    """An operator .env that still lists netops.security explicitly: the record
    is an unknown kind — dead-lettered and counted, never persisted as a
    signal and never in the window, so it can never be a node."""
    dl = main.DEADLETTER_COUNT
    unknown = main.EVIDENCE_EVENTS_TOTAL["unknown|invalid"]
    drive(envelope(kind))
    assert main.DEADLETTER_COUNT == dl + 1
    assert main.EVIDENCE_EVENTS_TOTAL["unknown|invalid"] == unknown + 1
    assert corr_signal_rows(rig) == []
    assert not main.WINDOW_BUFFER


def test_the_metric_label_set_has_no_security_class():
    assert not any(k.startswith("security|") for k in main.EVIDENCE_EVENTS_TOTAL)


def test_the_enum_values_stored_rows_carry_are_kept():
    """corr_signals rows written before 3.12.0 carry source/modality 'security';
    the ClickHouse Enum8 lockstep needs the values to stay."""
    assert Source.SECURITY.value == "security"
    assert ModalityClass.SECURITY.value == "security"


def test_no_security_kind_is_an_emitted_kind_layer_or_blind_declaration():
    for kind in SECURITY_KINDS:
        assert kind not in EMITTED_KINDS, kind
        assert kind not in KIND_MODALITY, kind
        assert kind not in INTENTIONAL_BLIND, kind
        assert kind not in layers._KIND_LAYER, kind


# ══ [5] the standing-findings rule is gone ═══════════════════════════════════

def test_the_standing_security_rule_and_its_counter_are_gone():
    assert not hasattr(E, "STANDING_SECURITY_KINDS")
    assert not hasattr(E, "standing_finding_singletons_total")
    body = main._metrics_text()
    assert "corr_security_standing_finding_singletons_total" not in body


# ══ [6] no security story template exists ════════════════════════════════════

def test_no_security_story_template_exists():
    ids = {t.id for t in builtin_catalog().templates}
    for tid in REMOVED_STORIES:
        assert tid not in ids, tid


def test_no_template_reads_a_security_kind():
    for t in builtin_catalog().templates:
        for c in t.requires:
            assert not (c.kinds() & set(SECURITY_KINDS)), (t.id, c.kind)


def test_the_network_fault_security_templates_stay():
    """Firewall / NAT / WAF / proxy faults are network evidence, not verdicts."""
    ids = {t.id for t in builtin_catalog().templates}
    for tid in ("sig.ent.security.fw-ha-failover-drift",
                "sig.ent.security.nat-snat-exhaustion",
                "sig.ent.security.waf-rule-false-positive"):
        assert tid in ids, tid


def test_engine_semver():
    assert E.ENGINE_SEMVER == "3.23.0"  # 3.21.0 (smallest rise), 3.14.0 (related pair), 3.15.0 (one fault), 3.16.0 (check doubt), 3.17.0 (check identity), 3.13.0 (significance PR 4b, 2026-12-06) is a later change


# ══ [7] the security plane still never anchors (fail-closed) ═════════════════

def _sig(kind: str, modality: ModalityClass, observer: str, *, secs: int, source: Source,
         otype: ObserverType = ObserverType.DEVICE, path: str = "direct",
         deviation: float = 0.0) -> Signal:
    return Signal(
        tenant_id="t1", ts=T0 + timedelta(seconds=secs), source=source, kind=kind,
        observer=Observer(observer_id=observer, observer_type=otype, collection_path=path),
        modality_class=modality, entity_type=EntityType.DEVICE, entity_id="br-r7",
        severity=Severity.HIGH, native_id=f"{observer}|{kind}|{secs}",
        entity_tokens=("br-r7",), deviation=deviation, attrs={})


def test_the_security_plane_stays_support_only():
    assert ModalityClass.SECURITY in SUPPORT_PLANE_MODALITIES
    s = _sig("security_exposure", ModalityClass.SECURITY, "security:correlix-netrule",
             secs=0, source=Source.SECURITY, otype=ObserverType.PLATFORM,
             path="via_aggregator")
    assert not plane_may_anchor(s)


def test_a_security_signal_built_by_hand_confirms_nothing():
    """Even a hand-built security Signal (no producer can make one) beside
    device telemetry is no confirming pair."""
    window = [
        _sig("security_exposure", ModalityClass.SECURITY, "security:correlix-netrule",
             secs=0, source=Source.SECURITY, otype=ObserverType.PLATFORM,
             path="via_aggregator"),
        _sig("if_errors", ModalityClass.DEVICE_TELEMETRY, "snmp-br-r7", secs=60,
             source=Source.METRIC, deviation=5.0),
    ]
    cases = run_window(window, builtin_catalog(), (), EngineConfig())
    assert cases, "no case, so nothing would be checked"
    for snap in cases:
        assert snap.ranking.verdict_tier is not VerdictTier.CONFIRMED
        assert snap.ranking.top_hypothesis not in REMOVED_STORIES


# ══ the generic verdict gate stays registry machinery (PR0) ═════════════════

SYNTH = EvidenceClassSpec(
    name="synthetic", topic="netops.synthetic", kinds=frozenset({"synthetic_finding"}),
    source=Source.BGP, modality=ModalityClass.CONTROL_PLANE,
    observer_type=ObserverType.PLATFORM, default_entity_type=EntityType.DEVICE,
    verdict_attr="status", evidence_verdicts=frozenset({"fail", "warning"}))


@pytest.mark.parametrize("status,reason", [
    ("Fail", ""), ("Warning", ""), (" WARNING ", ""), ("Pass", "pass"),
    ("Unknown", "unknown"), ("NotApplicable", "notapplicable"), ("Error", "error"),
    (None, "unstated"), ("Bogus", "other"), ("x" * 300, "other"),
])
def test_the_generic_verdict_gate(status, reason):
    attrs = {} if status is None else {"status": status}
    assert signals.evidence_verdict_withheld(SYNTH, "synthetic_finding", attrs) == reason


def test_a_clear_and_a_verdictless_class_always_pass():
    assert signals.evidence_verdict_withheld(SYNTH, "synthetic_finding_clear", {}) == ""
    bgp = signals.EVIDENCE_CLASSES["bgp"]
    assert bgp.verdict_attr == ""
    assert signals.evidence_verdict_withheld(bgp, "bgp_peer_down", {}) == ""
    assert set(main.EVIDENCE_EVENTS_WITHHELD) == set(signals.EVIDENCE_WITHHELD_REASONS)


# ══ the engine still imports nothing from the security domain ═══════════════

FORBIDDEN_IMPORT_TOKENS = ("security", "secbus", "secfindings", "vuln",
                           "compliance", "threat", "hardening", "advisory")


def test_the_engine_imports_nothing_named_security():
    here = pathlib.Path(__file__).parent
    offenders: list[str] = []
    for path in sorted(here.glob("*.py")):
        if path.name.startswith(("test_", "bench_")):
            continue
        tree = ast.parse(path.read_text(), str(path))
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            for name in names:
                head = name.split(".")[0].lower()
                if any(tok in head for tok in FORBIDDEN_IMPORT_TOKENS):
                    offenders.append(f"{path.name}: import {name}")
    assert not offenders, offenders
