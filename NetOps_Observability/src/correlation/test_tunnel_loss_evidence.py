# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""Measured SD-WAN tunnel loss as evidence (nms/vmanage_tunnel_loss.go writes the event)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from controller_events import controller_event_to_signal
from catalog import builtin_catalog
from engine import EngineConfig, run_window
from signals import EntityType, ModalityClass

T0 = datetime(2026, 7, 12, 18, 0, tzinfo=timezone.utc)
TUNNEL = "10.0.0.1/biz-internet|10.0.0.2/mpls"


def event(kind: str, s: float, tunnel: str = TUNNEL, severity: str = "warn"):
    sig = controller_event_to_signal({
        "tenant_id": "t1", "source_system": "vmanage", "integration_id": "i1", "controller_instance": "ci-1",
        "normalized_event_type": kind, "severity": severity, "device_id": "10.0.0.1", "peer_id": "10.0.0.2",
        "tunnel_id": tunnel, "event_id": f"{kind}-{tunnel}-{s}", "event_time": (T0 + timedelta(seconds=s)).isoformat(),
        "correlation_hints": {"tunnel_scheme": "tloc_pair", "loss_pct": "9.6", "interval_s": "600"},
    }, T0 + timedelta(seconds=s))
    assert sig is not None
    return sig


def verdict(sigs):
    return run_window(tuple(sigs), builtin_catalog(), seams=(), cfg=EngineConfig())


def test_the_loss_lands_on_the_tunnel_its_bfd_state_names():
    loss, bfd = event("tunnel_degraded", 0), event("controller_bfd_down", 5)
    assert loss.entity_type is EntityType.PATH and loss.entity_id == bfd.entity_id
    assert event("tunnel_degraded", 0, "10.0.0.3/mpls|10.0.0.4/mpls").entity_id != bfd.entity_id
    assert event("tunnel_degraded_clear", 60, severity="info").entity_id == loss.entity_id
    assert loss.attrs["correlation_hints"]["loss_pct"] == "9.6"


def test_the_controller_never_confirms_itself():
    """The loss and the BFD state come from one controller: one witness, one class."""
    loss, bfd = event("tunnel_degraded", 0), event("controller_bfd_down", 5)
    assert loss.observer.observer_id == bfd.observer.observer_id
    assert loss.modality_class is bfd.modality_class is ModalityClass.MANAGEMENT_PLANE
    for snap in verdict([loss, bfd]):
        assert all(h.verdict_gate.tier.value != "confirmed" for h in snap.ranking.hypotheses)


def test_a_loss_alone_opens_no_case():
    assert not list(verdict([event("tunnel_degraded", 0)]))
    assert not list(verdict([event("tunnel_degraded", 0), event("tunnel_degraded_clear", 600, severity="info")]))
