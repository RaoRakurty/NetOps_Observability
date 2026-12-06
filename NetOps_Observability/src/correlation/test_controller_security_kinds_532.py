# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Tracker 532 b — security never feeds the engine, on the controller lane.

Owner rule (2026-12-02, reaffirmed 2026-12-05): no security signal feeds the
correlation engine until the owner reopens it. ENGINE_SEMVER 3.12.0 enforced it at
the producer (security records go to netops.security.audit only) and at the generic
evidence intake (a `security_*` record dead-letters) — test_security_decouple_312.py.
The controller lane was not covered: vManage's failed AAA logins
(`system-aaa-login-fail`, and a failed login in its audit log) and its UTD / IPS /
zone-firewall / AAA-admin alarms reached the window as `controller_alarm`, at
vManage's severity, so a failed login (major → high) could open an object alone.

The connectors now type them with two closed kinds (nms/vmanage_kinds.go:
`security_login_failure`, `security_alarm`; the generic webhook accepts them too),
and stage [1] (`main.handle_controller_event`) keeps each record in corr_signals —
the event feed, where it was read before — but never puts it in the window, and
counts it per kind (`corr_controller_security_withheld_total{kind}`). Each kind's
significance row says the same: correlation_eligible=False, HIDDEN, rca NONE.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

import pytest

import controller_events as CE
import main
import significance as S
from significance import RcaRole, SemanticClass, Visibility

SECURITY_KINDS = ("security_login_failure", "security_alarm")


def event(kind: str, *, severity: str = "high", eid: str = "e-1", tenant: str = "acme") -> dict:
    """A controller event in the shape the Go connector writes for a security record
    (nms/vmanage_events.go / vmanage.go: supporting role, significance=security)."""
    return {
        "tenant_id": tenant, "integration_id": "i-lab", "source_system": "vmanage",
        "vendor": "cisco", "product": "Catalyst SD-WAN Manager", "event_id": eid,
        "event_time": "2026-12-06T09:00:00Z", "event_type": "system-aaa-login-fail",
        "normalized_event_type": kind, "severity": severity,
        "device_id": "10.255.255.20", "device_name": "vEdge-20",
        "message": "system-aaa-login-fail host-name=vEdge-20; user-name=bob",
        "evidence_role": "supporting",
        "correlation_hints": {"component": "System", "system_ip": "10.255.255.20",
                              "significance": "security"},
    }


@pytest.fixture
def lane(monkeypatch):
    """handle_controller_event with corr_signals captured, the REAL window entry
    (main.buffer_signal → WINDOW_BUFFER), the counter zeroed and an empty registry
    (an API-only device keeps the producer's claim)."""
    rows: list[dict] = []
    monkeypatch.setattr(main, "ch", object())
    monkeypatch.setattr(main, "CORR_SIGNALS_ENABLED", True)
    monkeypatch.setattr(main, "_tenant_registry", dict)

    async def _batch(row):
        rows.append(row)

    monkeypatch.setattr(main, "batch_signal", _batch)
    monkeypatch.setattr(CE, "SECURITY_WITHHELD", {k: 0 for k in CE.SECURITY_WITHHELD})
    main.WINDOW_BUFFER.clear()
    main._BUFFERED_IDS.clear()
    yield rows
    main.WINDOW_BUFFER.clear()
    main._BUFFERED_IDS.clear()


def test_the_closed_set_is_the_connectors():
    assert CE.CONTROLLER_SECURITY_KINDS == frozenset(SECURITY_KINDS)
    assert set(CE.SECURITY_WITHHELD) == set(SECURITY_KINDS)


@pytest.mark.parametrize("kind", SECURITY_KINDS)
@pytest.mark.parametrize("severity", ["crit", "high", "warn", "info"])
def test_a_security_record_is_stored_never_windowed_and_counted(lane, kind, severity):
    rows = lane
    asyncio.run(main.handle_controller_event(event(kind, severity=severity)))
    # 1. kept in corr_signals: the raw record is never dropped (the event feed reads it)
    assert len(rows) == 1 and rows[0]["kind"] == kind and rows[0]["tenant_id"] == "acme"
    # 2. never in the window: it can open nothing and join nothing, at any severity
    assert not main.WINDOW_BUFFER, "a security record must never enter the window"
    # 3. counted, per kind, and exported
    assert CE.SECURITY_WITHHELD[kind] == 1
    assert f'corr_controller_security_withheld_total{{kind="{kind}"}} 1' in main._metrics_text()


@pytest.mark.parametrize("kind", SECURITY_KINDS)
def test_a_security_clear_is_held_the_same_way(lane, kind):
    rows = lane
    asyncio.run(main.handle_controller_event(event(kind + "_clear", severity="info")))
    assert len(rows) == 1 and not main.WINDOW_BUFFER
    assert CE.SECURITY_WITHHELD[kind] == 1


def test_a_network_fault_on_the_same_lane_still_reaches_the_window(lane):
    """The rule is kind-keyed and closed: the controller's own fault kinds — and the
    generic, unclassified controller_alarm — are untouched."""
    rows = lane
    for i, kind in enumerate(("controller_control_connection_loss", "controller_alarm")):
        ev = event(kind, eid=f"n-{i}")
        ev["correlation_hints"] = {"component": "Control", "system_ip": "10.255.255.20"}
        asyncio.run(main.handle_controller_event(ev))
    assert [r["kind"] for r in rows] == ["controller_control_connection_loss", "controller_alarm"]
    assert sorted(s.kind for s in main.WINDOW_BUFFER) == ["controller_alarm",
                                                         "controller_control_connection_loss"]
    assert all(n == 0 for n in CE.SECURITY_WITHHELD.values())


def test_the_lookalike_names_are_not_security_kinds():
    """Only the exact closed set: a kind that merely contains "security" (the cloud
    lane's NETWORK change record) or the retired evidence-class kinds are not held
    by this rule (the latter dead-letter at the evidence intake, never reach here)."""
    for kind in ("security_policy_change", "security_posture", "security_exposure",
                 "controller_alarm", "login_activity"):
        sig = CE.controller_event_to_signal(event(kind), datetime.now(timezone.utc))
        assert sig is not None and CE.security_not_evidence(sig) == "", kind


@pytest.mark.parametrize("kind", SECURITY_KINDS)
def test_each_security_kind_has_a_registry_row_that_says_so(kind):
    row = S.REGISTRY[kind]
    assert row.correlation_eligible is False
    assert row.visibility is Visibility.HIDDEN
    assert row.rca is RcaRole.NONE
    assert row.cls is SemanticClass.CONTEXT
    reading = S.read(kind, {})
    assert reading.registered and not reading.correlation_eligible
    # its clear reads as a derived CLEAR, like every `<kind>_clear`
    assert S.read(kind + "_clear", {}).cls is SemanticClass.CLEAR


def test_no_template_reads_a_security_kind():
    from catalog import builtin_catalog
    for t in builtin_catalog().templates:
        for c in t.requires:
            assert not (c.kinds() & set(SECURITY_KINDS)), (t.id, c.kind)
