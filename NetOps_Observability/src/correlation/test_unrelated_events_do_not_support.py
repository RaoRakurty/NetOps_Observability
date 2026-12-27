# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Two devices at one site are not related by the site's name (3.20.0).

A case can hold events that share nothing but a site label. Such an event may not make a
cause "likely".

Nothing is hidden: the case, its events and its leading explanation stay.
"""
from __future__ import annotations

from dataclasses import replace

import pytest

import engine
from test_context_does_not_join_faults import CATALOG, CFG, TELEMETRY, ev, links

SITE = ("site:acme-1",)


def at_site(kind, entity, modality="control_plane", at=0.0, severity="high"):
    s = ev(kind, entity, modality, at, severity)
    return replace(s, entity_tokens=(*s.entity_tokens, *SITE))


def leading(*sigs, adjacency=None, name=None):
    [case] = engine.run_window(tuple(sigs), CATALOG, (), CFG, adjacency or links())
    assert len(case.nodes) == len(sigs)
    if name is None:
        return case.ranking.hypotheses[0]
    return next(h for h in case.ranking.hypotheses if h.template_id == name)


@pytest.mark.parametrize("kind", ["bgp_adjacency_change", "ospf_adjacency_change", "isis_adjacency_change"])
def test_an_event_of_an_unrelated_device_never_makes_a_cause_likely(kind):
    lost = at_site(kind, "r1")
    busy = at_site("device_resource_anomaly", "r9", TELEMETRY, 30)
    h = leading(lost, busy)
    assert h.confidence_label() == "suspected", h.template_id


@pytest.mark.parametrize("known,label", [((("r1", "r9"),), "likely"), ((), "suspected")],
                         ids=["a known link", "no known link"])
def test_a_related_event_of_another_device_does(known, label):
    """Two polled readings: one evidence plane, so the fault is not confirmed either way."""
    lost = at_site("bgp_state_anomaly", "r1", TELEMETRY)
    busy = at_site("device_resource_anomaly", "r9", TELEMETRY, 30)
    h = leading(lost, busy, adjacency=links(*known))
    assert (h.confidence_label(), h.coverage) == (label, 1.0)
