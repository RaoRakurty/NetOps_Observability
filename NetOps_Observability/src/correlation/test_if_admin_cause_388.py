# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Tracker 388 — a POLLED shutdown is an admin change, not a fault.

Tracker 385 made stage [5] exempt a lone `link_state_change` whose every
opening-severity signal is link_cause=admin. The metric lane stated no cause: a
polled shutdown is two state episodes on one port (ifAdminStatus 1→2 and
ifOperStatus 1→2, one `if_state_anomaly` node) with no link_cause, and beside the
admin trap / the port's traffic context it grounds at rank 1 — so every polled
`shutdown`, on every vendor (IF-MIB, OpenConfig via gNMI), opened an object as a
fault. Pinned here:

* stage [1] (if_admin_cause.py): ifAdminStatus down(2) stamps the admin sample and
  the port's not-up oper samples; admin up / unknown / unreadable stamps nothing;
  tenant-keyed; bounded.
* stage [5] (engine._admin_port_change_only): one port's link-state nodes (+ that
  port's traffic context), every opening signal admin → no object; one signal
  without the cause, another entity, or a fault kind → opens (fail-closed).
* handle_metric wiring: the episode the detector emits carries the stamp.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

import engine as E
import if_admin_cause as IAC
import main
from catalog import builtin_catalog
from engine import run_window
from if_admin_cause import ADMIN_METRIC, OPER_METRIC, InterfaceAdminCause
from signals import (
    EntityType,
    ModalityClass,
    Observer,
    ObserverType,
    Severity,
    Signal,
    Source,
)

T0 = datetime(2026, 11, 29, 10, 0, 0, tzinfo=timezone.utc)
PORT = "r1:ge-0/0/1"


def _ep(kind: str = "if_state_anomaly", eid: str = PORT, off: float = 0.0,
        sev: Severity = Severity.CRIT, cause: str | None = "admin", metric: str = OPER_METRIC,
        et: EntityType = EntityType.INTERFACE, source: Source = Source.METRIC) -> Signal:
    attrs = {"link_cause": cause} if cause else {}
    return Signal(
        tenant_id="t1", ts=T0 + timedelta(seconds=off), source=source, kind=kind,
        observer=Observer(observer_id="r1", observer_type=ObserverType.DEVICE,
                          collection_path="snmp_poll"),
        modality_class=ModalityClass.DEVICE_TELEMETRY, entity_type=et, entity_id=eid,
        severity=sev, native_id=f"t388|{kind}|{eid}|{metric}|{off}|{cause}",
        metric_name=metric, attrs=attrs)


def _polled_shutdown(cause_oper: str | None = "admin") -> list[Signal]:
    return [_ep(metric=ADMIN_METRIC, off=0.0),
            _ep(metric=OPER_METRIC, off=0.5, cause=cause_oper)]


# ══ stage [1]: the stamp ═══════════════════════════════════════════════════


@pytest.mark.parametrize("vendor_port", [
    "csr1:GigabitEthernet2",     # Cisco IOS-XE (IF-MIB)
    "mx1:ge-0/0/1",              # Juniper Junos (IF-MIB)
    "sros1:1/1/c1/1",            # Nokia SR OS (IF-MIB; its syslog states no cause)
    "eos1:Ethernet3",            # Arista EOS (IF-MIB; its syslog states no cause)
    "sonic1:Ethernet0",          # SONiC (net-snmp IF-MIB)
    "srl1:ethernet-1/1",         # Nokia SR Linux (gNMI admin-state → 2)
])
def test_admin_down_stamps_admin_and_the_ports_oper_down(vendor_port):
    c = InterfaceAdminCause()
    assert c.observe("t1", vendor_port, ADMIN_METRIC, 2.0) == "admin"
    assert c.observe("t1", vendor_port, OPER_METRIC, 2.0) == "admin"
    assert c.observe("t1", vendor_port, OPER_METRIC, 7.0) == "admin"   # lowerLayerDown
    assert c.counts()["stamped_admin"] == 1 and c.counts()["stamped_oper"] == 2


def test_admin_up_or_unknown_states_no_cause():
    c = InterfaceAdminCause()
    assert c.observe("t1", PORT, OPER_METRIC, 2.0) == ""        # admin never seen
    assert c.observe("t1", PORT, ADMIN_METRIC, 1.0) == ""
    assert c.observe("t1", PORT, OPER_METRIC, 2.0) == ""        # admin up: a fault shape
    assert c.observe("t1", PORT, ADMIN_METRIC, 3.0) == ""       # testing: not guessed
    assert c.observe("t1", PORT, OPER_METRIC, 2.0) == ""


def test_oper_up_beside_admin_down_is_not_stamped():
    c = InterfaceAdminCause()
    c.observe("t1", PORT, ADMIN_METRIC, 2.0)
    assert c.observe("t1", PORT, OPER_METRIC, 1.0) == ""


def test_no_shutdown_clears_the_remembered_cause():
    c = InterfaceAdminCause()
    c.observe("t1", PORT, ADMIN_METRIC, 2.0)
    c.observe("t1", PORT, ADMIN_METRIC, 1.0)
    assert c.observe("t1", PORT, OPER_METRIC, 2.0) == ""


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), 2.5, 0.0, 9.0, -1.0])
def test_an_unreadable_admin_value_is_forgotten_not_guessed(bad):
    c = InterfaceAdminCause()
    c.observe("t1", PORT, ADMIN_METRIC, 2.0)
    assert c.observe("t1", PORT, ADMIN_METRIC, bad) == ""
    assert c.observe("t1", PORT, OPER_METRIC, 2.0) == ""


def test_one_tenants_admin_state_never_answers_for_another():
    c = InterfaceAdminCause()
    c.observe("tenant-a", PORT, ADMIN_METRIC, 2.0)
    assert c.observe("tenant-b", PORT, OPER_METRIC, 2.0) == ""
    assert c.observe("tenant-a", PORT, OPER_METRIC, 2.0) == "admin"


def test_other_metrics_are_never_stamped():
    c = InterfaceAdminCause()
    c.observe("t1", PORT, ADMIN_METRIC, 2.0)
    assert c.observe("t1", PORT, "device_if_in_errors", 2.0) == ""


def test_the_memory_is_bounded_and_evictions_are_counted():
    c = InterfaceAdminCause(max_interfaces=3)
    for i in range(5):
        c.observe("t1", f"r1:p{i}", ADMIN_METRIC, 2.0)
    assert len(c) == 3 and c.evicted == 2
    assert c.observe("t1", "r1:p0", OPER_METRIC, 2.0) == ""      # evicted: no guess
    assert c.observe("t1", "r1:p4", OPER_METRIC, 2.0) == "admin"


@pytest.mark.parametrize("raw,on", [(None, True), ("1", True), ("0", False), ("off", False)])
def test_kill_switch(monkeypatch, raw, on):
    if raw is None:
        monkeypatch.delenv("CORR_IF_ADMIN_CAUSE", raising=False)
    else:
        monkeypatch.setenv("CORR_IF_ADMIN_CAUSE", raw)
    assert IAC.if_admin_cause_enabled() is on


# ══ stage [5]: one port's admin change opens nothing ══════════════════════


def test_a_polled_shutdown_opens_nothing():
    assert run_window(_polled_shutdown(), builtin_catalog(), ()) == []


def test_a_polled_shutdown_beside_the_ports_traffic_drop_opens_nothing():
    sigs = _polled_shutdown() + [_ep(kind="if_metric_anomaly", metric="device_if_in_octets",
                                     off=1.0, sev=Severity.WARN, cause=None)]
    assert run_window(sigs, builtin_catalog(), ()) == []


def test_a_polled_shutdown_beside_its_admin_trap_opens_nothing():
    trap = _ep(kind="link_state_change", source=Source.TRAP, sev=Severity.HIGH, off=0.2)
    assert run_window(_polled_shutdown() + [trap], builtin_catalog(), ()) == []


def test_a_lone_admin_oper_episode_opens_nothing():
    assert run_window([_ep()], builtin_catalog(), ()) == []


def test_oper_down_without_the_cause_still_opens():
    """Admin up (or unknown) and the port went down: a fault shape, fail-closed."""
    assert len(run_window(_polled_shutdown(cause_oper=None), builtin_catalog(), ())) == 1


def test_a_lone_oper_down_without_a_cause_still_opens():
    assert len(run_window([_ep(cause=None)], builtin_catalog(), ())) == 1


def test_a_fault_on_the_same_port_still_opens():
    errs = _ep(kind="if_errors", metric="device_if_in_errors", off=5.0, sev=Severity.HIGH, cause=None)
    assert len(run_window(_polled_shutdown() + [errs], builtin_catalog(), ())) == 1


def test_a_fault_elsewhere_on_the_box_folds_the_change_in():
    bgp = _ep(kind="bgp_adjacency_change", eid="r1", et=EntityType.DEVICE, off=10.0,
              sev=Severity.HIGH, cause=None, source=Source.TRAP)
    objs = run_window(_polled_shutdown() + [bgp], builtin_catalog(), ())
    assert len(objs) == 1


def test_the_component_rule_needs_one_entity():
    other = _ep(eid="r1:ge-0/0/2", metric=ADMIN_METRIC, off=1.0)
    nodes = tuple(_node(s) for s in _polled_shutdown() + [other])
    assert not E._admin_port_change_only(nodes, E._SEV_RANK[Severity.HIGH])
    assert E._admin_port_change_only(nodes[:2], E._SEV_RANK[Severity.HIGH])


def _node(sig: Signal) -> E.Node:
    return E.Node(key=f"{sig.entity_type.value}:{sig.entity_id}:{sig.kind}:{sig.native_id}",
                  entity_type=sig.entity_type, entity_id=sig.entity_id, kind=sig.kind,
                  signals=(sig,), onset=sig.ts, onset_uncertainty_s=0.0,
                  peak_severity=sig.severity)


def test_engine_semver_moved():
    assert E.ENGINE_SEMVER == "3.18.0"   # 3.14.0 (related pair), 3.15.0 (one fault), 3.16.0 (check doubt), 3.17.0 (check identity), 3.11.0 (security PR0), 3.12.0 (security decoupled), 3.13.0 (significance PR 4b) are later changes


# ══ handle_metric wiring: the emitted episode carries the stamp ═══════════


def test_handle_metric_stamps_the_episode(monkeypatch):
    seen: list[tuple[str, dict | None]] = []

    async def fake_feed(tenant, entity_id, metric, value, event_ts, **kw):
        seen.append((metric, kw.get("extra_attrs")))
        return False

    async def nothing(*_a, **_k):
        return None

    monkeypatch.setattr(main, "feed_episode_detector", fake_feed)
    monkeypatch.setattr(main, "_emit_proactive", nothing)
    monkeypatch.setattr(main, "emit", nothing)
    monkeypatch.setattr(main, "verified_tenant", lambda claim, *_a, **_k: "t1")
    monkeypatch.setattr(main, "IF_ADMIN_CAUSE", InterfaceAdminCause())
    monkeypatch.delenv("CORR_IF_ADMIN_CAUSE", raising=False)
    now = datetime.now(timezone.utc).isoformat()

    def ev(metric: str, value: float) -> dict:
        return {"device": "r1", "metric": metric, "value": value, "signal_family": "interface",
                "if_name": "ge-0/0/1", "index": "1", "collection_path": "snmp_poll",
                "ts": now, "vendor": "juniper", "tenant_id": "t1"}

    asyncio.run(main.handle_metric(ev(ADMIN_METRIC, 2)))
    asyncio.run(main.handle_metric(ev(OPER_METRIC, 2)))
    asyncio.run(main.handle_metric(ev("device_if_in_errors", 5)))
    by_metric = dict(seen)
    assert (by_metric[ADMIN_METRIC] or {}).get("link_cause") == "admin"
    assert (by_metric[OPER_METRIC] or {}).get("link_cause") == "admin"
    assert "link_cause" not in (by_metric.get("device_if_in_errors") or {})
