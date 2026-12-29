# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""ExpressRoute ARP (W1) and the identity every seam event must carry."""
from __future__ import annotations

import pytest

import azure
import azure_logs
from seam_state import SeamStateTracker

CIRCUIT = "/subscriptions/s/resourceGroups/g/providers/Microsoft.Network/expressRouteCircuits/c1"


class Bus:
    def __init__(self) -> None:
        self.events: list[dict] = []

    def send(self, topic: str, ev: dict) -> None:
        assert topic == "netops.cloud"
        self.events.append(ev)


def poll(monkeypatch, readings: list[tuple[str, float, float | None]]) -> list[dict]:
    """Polls of one circuit: (metric, latest average, the average before it)."""
    bus, st = Bus(), {}
    monkeypatch.setattr(azure, "SUBSCRIPTION", "sub-1")
    monkeypatch.setattr(azure, "REGION", "westeurope")
    monkeypatch.setattr(azure, "list_network_resources",
                        lambda tok, rtype: [CIRCUIT] if rtype.endswith("expressRouteCircuits") else [])
    for i, (metric, value, prev) in enumerate(readings):
        ts = f"2026-12-24T09:{i * 5:02d}:00Z"
        monkeypatch.setattr(azure, "_metric_series", lambda tok, rid, m, agg, dim="", ts=ts, metric=metric, value=value, prev=prev:
                            [{"dim_value": "AzurePrivatePeering", "value": value, "prev": prev, "ts": ts}]
                            if m == metric else [])
        azure.poll_seams("t", bus, "tenant-1", st, i * 300.0, ts)
    return bus.events


def kinds(events: list[dict]) -> list[str]:
    return [e["kind"] for e in events]


def test_arp_loss_and_recovery_are_arp_events(monkeypatch):
    """The recovery used to be published as a BGP session coming up, and the loss as a
    link error: neither was measured."""
    ev = poll(monkeypatch, [("ArpAvailability", 100.0, 100.0), ("ArpAvailability", 0.0, 0.0),
                            ("ArpAvailability", 100.0, 0.0)])
    assert kinds(ev) == ["cloud_arp_unresolved", "cloud_arp_unresolved_clear"]
    down, up = ev
    assert down["resource_id"] == up["resource_id"], "the recovery must close the same object"
    assert (down["severity"], up["severity"]) == ("crit", "info")


def test_one_low_arp_average_is_not_a_loss(monkeypatch):
    assert poll(monkeypatch, [("ArpAvailability", 100.0, 100.0), ("ArpAvailability", 40.0, 100.0),
                              ("ArpAvailability", 100.0, 40.0)]) == []


def test_a_low_arp_point_with_nothing_before_it_says_nothing(monkeypatch):
    assert poll(monkeypatch, [("ArpAvailability", 100.0, 100.0), ("ArpAvailability", 0.0, None)]) == []


def test_bgp_events_stay_bgp_events(monkeypatch):
    ev = poll(monkeypatch, [("BgpAvailability", 100.0, 100.0), ("BgpAvailability", 0.0, 0.0),
                            ("BgpAvailability", 100.0, 0.0)])
    assert kinds(ev) == ["cloud_bgp_session_down", "cloud_bgp_session_up"]


def test_an_event_names_tenant_account_region_resource_and_provider_time(monkeypatch):
    ev = poll(monkeypatch, [("ArpAvailability", 100.0, 100.0), ("ArpAvailability", 0.0, 0.0)])[0]
    assert (ev["tenant_id"], ev["account"], ev["region"]) == ("tenant-1", "sub-1", "westeurope")
    assert CIRCUIT in ev["resource_id"] and "AzurePrivatePeering" in ev["resource_id"]
    assert ev["ts"] == "2026-12-24T09:05:00Z", "the provider's time, not ours"
    assert ev["attrs"]["peering_type"] == "AzurePrivatePeering"


@pytest.mark.parametrize("letter, want", [("I", "ingress"), ("O", "egress")])
def test_the_azure_flow_direction_is_translated(letter, want):
    assert azure_logs._FLOW_DIRECTION[letter] == want


def test_the_tracker_state_survives_between_polls():
    assert SeamStateTracker.from_state(SeamStateTracker().to_state()) is not None
