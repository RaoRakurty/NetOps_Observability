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

from cloud_producers import cloud_signal
from engine import UNRELATED_PAIR, run_window
from signals import (
    EntityType,
    ModalityClass,
    Observer,
    ObserverType,
    Severity,
    Signal,
    Source,
)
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


def near(tokens=("site-dal",)) -> Signal:
    """A check close enough in time for a shared label to join it to the case."""
    return replace(probe(tokens=tokens), ts=T0 + timedelta(seconds=30))


def test_an_edge_between_other_events_does_not_connect_the_confirming_pair():
    """The fixed defect: the strong link joins the router's own link and BGP events, and
    a check held by a shared label supplied the independent half of the pair."""
    snaps = run_window([link(), bgp(("site-dal",)), near()], CAT, ())
    assert len(snaps) == 1, "the label still groups them in one case"
    snap = snaps[0]
    assert any(e.grounding.authoritative for e in snap.edges)
    assert tiers(snaps) == ["suspected"]
    assert all(h.verdict_gate.coverage.independent_pair is None for h in snap.ranking.hypotheses
               if UNRELATED_PAIR in " ".join(h.verdict_gate.reasons))
    assert any(UNRELATED_PAIR in m for m in snap.ranking.evidence_missing)


def test_the_same_case_confirms_when_the_check_crosses_the_router():
    snaps = run_window([link(), bgp(("site-dal",)), near()], CAT, (), paths=_two_device_path("acme", "wan-r2", TARGET))
    assert tiers(snaps) == ["confirmed"]
    assert set(snaps[0].ranking.hypotheses[0].verdict_gate.coverage.independent_pair) == {"wan-r2", "prober-dal"}


def test_two_sources_on_one_device_still_confirm():
    """A valid confirmation the rule must keep: the router's log and the poller's
    counters describe the same interface."""
    counters = Signal(
        tenant_id="acme", ts=T0 + timedelta(seconds=20), source=Source.METRIC, kind="if_errors",
        observer=Observer(observer_id="snmp-1", observer_type=ObserverType.PLATFORM),
        modality_class=ModalityClass.DEVICE_TELEMETRY, entity_type=EntityType.INTERFACE,
        entity_id="wan-r2:Gi0/1", severity=Severity.HIGH, native_id="c1", value=900.0, deviation=6.0,
        entity_tokens=("wan-r2",))
    snaps = run_window([link(), counters], CAT, ())
    assert len(snaps) == 1 and tiers(snaps) == ["confirmed"]


def cloud(kind: str, rid: str, account: str, region: str) -> Signal:
    return cloud_signal("acme", T0, kind, resource_id=rid, account=account, region=region, severity=Severity.CRIT)


@pytest.mark.parametrize("a, b", [
    ("vpn:vpn-111:198.51.100.1", "vpn:vpn-999:203.0.113.9"),
    ("dxbgp:dxvif-1:p1", "dxbgp:dxvif-2:p1"),
    ("er:/subscriptions/s/circuits/a:BgpAvailability:AzurePrivatePeering",
     "er:/subscriptions/s/circuits/b:BgpAvailability:AzurePrivatePeering"),
    ("arn:aws:wafv2:us-east-1:1:regional/webacl/x/1", "arn:aws:wafv2:us-east-1:1:regional/webacl/y/2"),
])
def test_two_cloud_ids_that_start_with_the_same_word_are_not_one_resource(a, b):
    snaps = run_window([cloud("cloud_vpn_tunnel_down", a, "A", "us-east-1"),
                        cloud("cloud_vpn_tunnel_down", b, "B", "eu-west-1")], CAT, ())
    assert len(snaps) == 2, [[(e.grounding.ref, e.grounding.rank) for e in s.edges] for s in snaps]


def test_two_tunnels_of_one_vpn_are_related():
    snaps = run_window([cloud("cloud_vpn_tunnel_down", "vpn:vpn-111:198.51.100.1", "A", "us-east-1"),
                        cloud("cloud_vpn_tunnel_down", "vpn:vpn-111:198.51.100.2", "A", "us-east-1")], CAT, ())
    assert len(snaps) == 1 and all(e.grounding.authoritative and e.grounding.ref == "shared:vpn-111" for e in snaps[0].edges)


def test_an_access_point_beside_an_event_with_no_layer_does_not_stop_the_cycle():
    """`_direction` read the layer of an access point from a table that has none, for
    any partner kind the per-kind map lacks. The error ended the cycle for every tenant."""
    def ap(kind: str, off: int) -> Signal:
        return replace(link(), ts=T0 + timedelta(seconds=off), kind=kind, native_id=f"ap{off}",
                       entity_type=EntityType.ACCESS_POINT, entity_id="ap-7", entity_tokens=("ap-7",))
    snaps = run_window([ap("wireless_ap_disconnected", 0), ap("device_alarm", 5)], CAT, ())
    assert [len(s.nodes) for s in snaps] == [2]
