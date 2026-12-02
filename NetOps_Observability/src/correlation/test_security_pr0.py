# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Security PR0 (owner decisions 2026-12-02, ENGINE_SEMVER 3.11.0).

The review behind it: 494 of the lab's 496 CONFIRMED objects were
`sig.ent.security.threat-signal-story`, mostly fired on Correlix's own polling
traffic (INVARIANTS §42). Three stage deltas, each pinned here:

  [1] normalize: an evidence record whose stated verdict is not a fault (Pass,
      Unknown, NotApplicable, Error, or none at all) is written to corr_signals
      and counted, but never enters the window — a passing control such as
      exposure-telnet Pass ("telnet is not enabled") is never a node. The
      `security_signal(_clear)` kinds are retired from the evidence registry.
  [6] scoring: the `threat-signal-story` template is gone.
  [7] verdicts: the security plane never anchors a confirming pair (the D1
      exception for a dated detection is gone), so a detection beside unrelated
      telemetry on the same device confirms nothing.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

import main
import signals
from catalog import builtin_catalog
from engine import EngineConfig, run_window
from signals import (
    EntityType,
    ModalityClass,
    Observer,
    ObserverType,
    Severity,
    Signal,
    Source,
)
from verdicts import VerdictTier, plane_may_anchor

T0 = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
SPEC = signals.EVIDENCE_CLASSES["security"]


def envelope(status: str | None, *, kind: str = "security_exposure", nid: str = "f-1") -> dict:
    attrs = {"evidence_class": "exposure", "provider_source": "correlix-netrule",
             "control_id": "exposure-telnet", "raw_rule_id": "exposure-telnet",
             "scan_id": "scan-1"}
    if status is not None:
        attrs["status"] = status
    return {
        "schema_version": "1", "tenant_id": "acme", "ts": "2026-12-02T12:00:00Z",
        "kind": kind, "entity_id": "edge-r1", "entity_type": "device",
        "entity_tokens": ["edge-r1", "device:edge-r1"], "severity": "high",
        "native_id": f"security|{kind}|exposure|acme|exposure-telnet|edge-r1|{nid}",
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


def stored(ch: FakeCH) -> list[dict]:
    return [r for r in ch.rows
            if r["_table"] == "netops.corr_signals" and r.get("source") == "security"]


# ══ [1] a Pass verdict produces no node ══════════════════════════════════════

@pytest.mark.parametrize("status,reason", [
    ("Pass", "pass"), ("Unknown", "unknown"), ("NotApplicable", "notapplicable"),
    ("Error", "error"), (None, "unstated"), ("Bogus", "other"),
])
def test_a_non_failing_verdict_is_stored_but_never_a_node(rig, status, reason):
    before = main.EVIDENCE_EVENTS_WITHHELD[reason]
    not_ev = main.EVIDENCE_EVENTS_TOTAL["security|not_evidence"]
    drive(envelope(status))
    assert len(stored(rig)) == 1, "raw evidence is durable: corr_signals keeps the row"
    assert not main.WINDOW_BUFFER, f"a {status!r} verdict entered the window — it would be a node"
    assert main.EVIDENCE_EVENTS_WITHHELD[reason] == before + 1
    assert main.EVIDENCE_EVENTS_TOTAL["security|not_evidence"] == not_ev + 1


@pytest.mark.parametrize("status", ["Fail", "Warning", "fail", " WARNING "])
def test_a_failing_verdict_is_buffered(rig, status):
    drive(envelope(status))
    assert len(main.WINDOW_BUFFER) == 1


def test_a_clear_always_passes_the_verdict_gate(rig):
    drive(envelope(None, kind="security_exposure_clear"))
    assert len(main.WINDOW_BUFFER) == 1  # build_nodes skips it: never a node either


def test_the_passing_telnet_control_makes_no_exposure_node(rig):
    """The case the owner named: exposure-telnet Pass ("telnet is not enabled")."""
    drive(envelope("Pass"))
    snaps = run_window(list(main.WINDOW_BUFFER), builtin_catalog(), (), EngineConfig())
    assert snaps == []


def test_the_verdict_gate_is_registry_data_not_a_branch():
    assert SPEC.verdict_attr == "status"
    assert SPEC.evidence_verdicts == frozenset({"fail", "warning"})
    bgp = signals.EVIDENCE_CLASSES["bgp"]
    assert bgp.verdict_attr == ""  # states no verdict: every record is evidence
    assert signals.evidence_verdict_withheld(bgp, "bgp_peer_down", {}) == ""


def test_the_withheld_reasons_are_a_closed_vocabulary():
    for raw in ("x" * 300, "pass; drop table", chr(0x202E) + "pass"):
        assert signals.evidence_verdict_withheld(SPEC, "security_exposure",
                                                 {"status": raw}) == "other"
    assert signals.evidence_verdict_withheld(SPEC, "security_exposure", "not a dict") == "unstated"
    assert set(main.EVIDENCE_EVENTS_WITHHELD) == set(signals.EVIDENCE_WITHHELD_REASONS)


def test_the_counter_reaches_the_exposition():
    body = asyncio.run(main.metrics_exposition()).body.decode()
    for reason in signals.EVIDENCE_WITHHELD_REASONS:
        assert f'corr_evidence_not_evidence_total{{reason="{reason}"}}' in body
    assert 'corr_evidence_events_total{class="security",outcome="not_evidence"}' in body


# ══ [1] the security_signal kinds are retired ════════════════════════════════

def test_security_signal_is_no_longer_a_registered_kind(rig):
    assert "security_signal" not in signals.EVIDENCE_CLASS_BY_KIND
    assert "security_signal_clear" not in signals.EVIDENCE_CLASS_BY_KIND
    dl = main.DEADLETTER_COUNT
    drive(envelope("Fail", kind="security_signal"))
    assert main.DEADLETTER_COUNT == dl + 1
    assert stored(rig) == [] and not main.WINDOW_BUFFER


# ══ [6] + [7] a detection + unrelated telemetry confirms nothing ═════════════

def _sig(kind: str, modality: ModalityClass, observer: str, *, secs: int, source: Source,
         otype: ObserverType = ObserverType.DEVICE, path: str = "direct",
         attrs: dict | None = None, deviation: float = 0.0) -> Signal:
    return Signal(
        tenant_id="t1", ts=T0 + timedelta(seconds=secs), source=source, kind=kind,
        observer=Observer(observer_id=observer, observer_type=otype, collection_path=path),
        modality_class=modality, entity_type=EntityType.DEVICE, entity_id="br-r7",
        severity=Severity.HIGH, native_id=f"{observer}|{kind}|{secs}",
        entity_tokens=("br-r7",), deviation=deviation, attrs=attrs or {})


def test_the_threat_story_template_is_gone():
    ids = {t.id for t in builtin_catalog().templates}
    assert "sig.ent.security.threat-signal-story" not in ids
    for t in builtin_catalog().templates:
        assert all("security_signal" not in c.kinds() for c in t.requires), t.id


def test_a_dated_detection_never_anchors():
    det = _sig("security_signal", ModalityClass.SECURITY, "security:threatlane", secs=0,
               source=Source.SECURITY, otype=ObserverType.PLATFORM, path="via_aggregator",
               attrs={"evidence_class": "security", "evidence_subclass": "signal"})
    assert not plane_may_anchor(det)


@pytest.mark.parametrize("telemetry", [
    # The shape that used to CONFIRM threat-signal-story (the retired fixture).
    ("flow_volume_anomaly", ModalityClass.PASSIVE_FLOW, "flow-br-r7", Source.FLOW,
     ObserverType.FLOW_EXPORTER),
    # Device telemetry on the same box.
    ("device_cpu_high", ModalityClass.DEVICE_TELEMETRY, "snmp-br-r7", Source.METRIC,
     ObserverType.DEVICE),
])
def test_a_detection_beside_unrelated_telemetry_confirms_nothing(telemetry):
    kind, modality, observer, source, otype = telemetry
    window = [
        _sig("security_signal", ModalityClass.SECURITY, "security:threatlane", secs=0,
             source=Source.SECURITY, otype=ObserverType.PLATFORM, path="via_aggregator",
             attrs={"evidence_class": "security", "evidence_subclass": "signal",
                    "raw_rule_id": "threat.new-local-user"}),
        _sig(kind, modality, observer, secs=60, source=source, otype=otype, deviation=5.0),
    ]
    for snap in run_window(window, builtin_catalog(), (), EngineConfig()):
        assert snap.ranking.top_hypothesis != "sig.ent.security.threat-signal-story"
        assert snap.ranking.verdict_tier is not VerdictTier.CONFIRMED, (
            f"{kind} beside a detection confirmed {snap.ranking.top_hypothesis}")
