# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""What the engine decides for the BGP example shown in reports and tickets.

A ServiceNow example once said wan-r2 and prober-dal independently confirmed one
fault, and in the same ticket that nothing connected them. The engine never decides
that for the example's evidence: the example was hand-written and wrong. These
tests hold the real decisions the ticket fixtures now copy
(internal/ticketing/ticketing_claims_test.go).
"""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

import pytest

from engine import run_window
from signals import EntityType, ModalityClass, Observer, ObserverType, Severity, Signal, Source
from test_path_graph import CAT, T0, _two_device_path

TARGET = "10.60.10.10"


def bgp(tokens: tuple[str, ...] = ()) -> Signal:
    return Signal(
        tenant_id="acme", ts=T0, source=Source.SYSLOG, kind="bgp_adjacency_change",
        observer=Observer(observer_id="wan-r2", observer_type=ObserverType.DEVICE),
        modality_class=ModalityClass.CONTROL_PLANE, entity_type=EntityType.DEVICE,
        entity_id="wan-r2:192.0.2.5", severity=Severity.CRIT, native_id="b1",
        attrs={"peer": "192.0.2.5", "state": "down"}, entity_tokens=("wan-r2", "192.0.2.5", *tokens))


def link() -> Signal:
    return Signal(
        tenant_id="acme", ts=T0, source=Source.SYSLOG, kind="link_state_change",
        observer=Observer(observer_id="wan-r2", observer_type=ObserverType.DEVICE),
        modality_class=ModalityClass.CONTROL_PLANE, entity_type=EntityType.INTERFACE,
        entity_id="wan-r2:Gi0/1", severity=Severity.CRIT, native_id="l1",
        attrs={"state": "down"}, entity_tokens=("wan-r2",))


def probe(trusted: bool = True, tokens: tuple[str, ...] = ()) -> Signal:
    return Signal(
        tenant_id="acme", ts=T0 + timedelta(minutes=5), source=Source.PROBE, kind="probe_loss",
        observer=Observer(observer_id="prober-dal", observer_type=ObserverType.VANTAGE_AGENT),
        modality_class=ModalityClass.ACTIVE_PROBE, entity_type=EntityType.PATH,
        entity_id=f"prober-dal->{TARGET}", severity=Severity.CRIT, native_id="p1", value=100.0,
        attrs={"probe_intent": "customer_path", "vantage_type": "private_location",
               "probe_authority": "high" if trusted else "low", "agent_host": "prober-dal"},
        entity_tokens=("prober-dal", TARGET, *tokens))


def tiers(snaps) -> list[str]:
    return [s.ranking.verdict_tier.value for s in snaps]


@pytest.mark.parametrize("trusted", [False, True])
def test_an_unrelated_failed_check_never_joins_or_confirms_a_bgp_loss(trusted):
    snaps = run_window([bgp(), probe(trusted)], CAT, ())
    assert len(snaps) == 2, "nothing connects them: two cases"
    assert "confirmed" not in tiers(snaps)


def test_a_check_whose_measured_path_crosses_the_router_confirms():
    snaps = run_window([bgp(), probe()], CAT, (), paths=_two_device_path("acme", "wan-r2", TARGET))
    assert len(snaps) == 1 and tiers(snaps) == ["confirmed"]
    assert any(e.grounding.authoritative for e in snaps[0].edges)


def test_the_same_path_seen_by_an_untrusted_check_does_not_confirm():
    snaps = run_window([bgp(), probe(False)], CAT, (), paths=_two_device_path("acme", "wan-r2", TARGET))
    assert "confirmed" not in tiers(snaps)


def test_a_shared_label_alone_does_not_confirm():
    near = replace(probe(tokens=("site-dal",)), ts=T0 + timedelta(seconds=30))
    assert "confirmed" not in tiers(run_window([bgp(("site-dal",)), near], CAT, ()))


@pytest.mark.xfail(strict=True, reason=(
    "KNOWN DEFECT, fix awaits owner approval (confirmation policy). engine.run_window caps a "
    "case at suspected only when it has NO authoritative edge. Here the one such edge joins the "
    "router's own link and BGP events; the check is held by a shared label only, yet it supplies "
    "the independent half of the confirming pair."))
def test_an_edge_between_other_events_does_not_connect_the_confirming_pair():
    near = replace(probe(tokens=("site-dal",)), ts=T0 + timedelta(seconds=30))
    assert "confirmed" not in tiers(run_window([link(), bgp(("site-dal",)), near], CAT, ()))
