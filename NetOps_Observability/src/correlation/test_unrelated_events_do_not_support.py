# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Two devices at one site are not related by the site's name (3.20.0).

A case can hold events that share nothing but a site label. Such an event may not make a
cause "likely", and for the signatures whose events all come from one device or port it is
not one of the events the signature requires.

Nothing is hidden: the case, its events and its leading explanation stay.
"""
from __future__ import annotations

from dataclasses import replace

import pytest

import engine
import replay
import scoring
import signals
import verdicts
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


# ── the same port ────────────────────────────────────────────────────────────

LINK_FAULT = "sig.ent.access.local-link-fault"


def port_case(down_on, errors_on, kind="if_errors"):
    polled = at_site(kind, errors_on, TELEMETRY, 20)
    polled = replace(polled, observer=replace(polled.observer, observer_id="poller"))
    [case] = engine.run_window((at_site("link_state_change", down_on), polled), CATALOG, (), CFG, links())
    return case


@pytest.mark.parametrize("errors_on", ["r1:GigabitEthernet0/1", "r1:Gi0/1", "r1:gi0/1"])
@pytest.mark.parametrize("one_device_rule,tier", [(True, "suspected"), (False, "confirmed")])
def test_the_counters_of_that_port_are_the_same_devices_word(errors_on, one_device_rule, tier):
    """A log line and a poll may spell one port differently. They name one port, and one
    router reported both, so they are one witness (3.22.0)."""
    signals.set_origin_observer(one_device_rule)
    case = port_case("r1:GigabitEthernet0/1", errors_on)
    assert (case.ranking.top_hypothesis, case.ranking.verdict_tier.value) == (LINK_FAULT, tier)
    if one_device_rule:
        assert case.ranking.hypotheses[0].verdict_gate.reasons == (f"{verdicts.ONE_ORIGIN}: r1",)


@pytest.mark.parametrize("errors_on", ["r1:GigabitEthernet0/7", "r1:Gi0/11", "r1:TenGigabitEthernet0/1", "r1:Port-channel1"])
@pytest.mark.parametrize("kind", ["if_errors", "if_state_anomaly"])
def test_another_port_of_the_router_does_not_confirm_it(errors_on, kind):
    """One box, two ports: the case stays, with the same leading explanation and the reason.
    The one-device rule is off, so that only the port decides."""
    signals.set_origin_observer(False)
    case = port_case("r1:GigabitEthernet0/1", errors_on, kind)
    top = case.ranking.hypotheses[0]
    assert (top.template_id, case.ranking.verdict_tier.value, len(case.nodes)) == (LINK_FAULT, "suspected", 2)
    assert any("of another port" in m for m in case.ranking.evidence_missing), case.ranking.evidence_missing


def linked(a, b):
    """The inventory names both ports of the link."""
    (da, _, pa), (db, _, pb) = a.partition(":"), b.partition(":")
    return engine.TopologyAdjacency.from_links([{"a": da, "b": db, "a_if": pa, "b_if": pb}])


@pytest.mark.parametrize("others,known,tier", [
    (["r2:Gi0/2"], linked("r1:GigabitEthernet0/1", "r2:GigabitEthernet0/2"), "confirmed"),  # the far end
    (["r2:Gi0/9"], linked("r1:Gi0/1", "r2:Gi0/2"), "suspected"),     # another port of the linked router
    (["r2:Gi0/2"], linked("r1:Gi0/7", "r2:Gi0/2"), "suspected"),     # the far end of another link
    (["r2:Gi0/2"], links(("r1", "r2")), "suspected"),                # the ports are not known
    (["r9:Gi0/1"], linked("r1:Gi0/1", "r2:Gi0/2"), "suspected"),     # only the same site
    (["r1:Gi0/7", "r2:Gi0/2"], linked("r1:Gi0/1", "r2:Gi0/2"), "confirmed"),
    (["r1:Gi0/7", "r9:Gi0/1"], linked("r1:Gi0/1", "r2:Gi0/2"), "suspected"),
])
def test_a_port_of_another_device_confirms_only_as_the_far_end_of_the_link(others, known, tier):
    polled = [at_site("if_errors", o, TELEMETRY, 20 + i) for i, o in enumerate(others)]
    [case] = engine.run_window((at_site("link_state_change", "r1:Gi0/1"), *polled), CATALOG, (), CFG, known)
    assert (case.ranking.top_hypothesis, case.ranking.verdict_tier.value) == (LINK_FAULT, tier)


def test_the_reason_names_the_missing_far_end():
    polled = at_site("if_errors", "r2:Gi0/9", TELEMETRY, 20)
    [case] = engine.run_window((at_site("link_state_change", "r1:Gi0/1"), polled), CATALOG, (), CFG,
                               linked("r1:Gi0/1", "r2:Gi0/2"))
    assert case.ranking.hypotheses[0].verdict_gate.reasons == (scoring.FAR_PORT_CAP,)


def test_a_replay_reads_the_ports_the_case_was_judged_with():
    polled = at_site("if_errors", "r2:Gi0/2", TELEMETRY, 20)
    [case] = engine.run_window((at_site("link_state_change", "r1:Gi0/1"), polled), CATALOG, (), CFG,
                               linked("r1:Gi0/1", "r2:Gi0/2"))
    stored = replay.StoredObject.from_rows(case.to_object_row(1), case.to_edge_rows(1))
    assert stored.adjacency() == linked("r1:Gi0/1", "r2:Gi0/2")


# ── the events a signature requires ──────────────────────────────────────────

#: Both required events are read from the device itself, so their relation is always known.
#: Not here: signatures that may be seen from the other end of a link or by a check. With no
#: topology for them the rule would hide a warning-level fault (`_pattern_opens` needs every
#: required event).
ONE_DEVICE = {
    "sig.ent.spdc.fec-masking-highspeed": ("fec_corrected_rate_high", "prefec_ber_rising"),
    "sig.ent.spdc.high-power-module-thermal-throttle": ("dom_temperature_high", "fec_corrected_rate_high"),
    "sig.ent.spdc.optical-receive-degraded": ("dom_rx_power_low", "fec_corrected_rate_high"),
    "sig.ent.spdc.osfp-incompatible-part": ("transceiver_unsupported", "link_down_no_light"),
    "sig.ent.spdc.pcs-lane-deskew-failure": ("pcs_deskew_fault", "pcs_local_fault"),
}


@pytest.mark.parametrize("second,coverage", [("r1:Et1", 1.0), ("r9:Et1", 0.5)], ids=["related", "unrelated"])
@pytest.mark.parametrize("name", ONE_DEVICE)
def test_the_required_events_belong_together(name, second, coverage):
    first_kind, second_kind = ONE_DEVICE[name]
    h = leading(at_site(first_kind, "r1:Et1", TELEMETRY), at_site(second_kind, second, TELEMETRY, 20), name=name)
    assert h.coverage == coverage


@pytest.mark.parametrize("second", ["r1:Et1", "r9:Et1"], ids=["related", "unrelated"])
@pytest.mark.parametrize("name", ONE_DEVICE)
def test_a_warning_keeps_its_case(name, second):
    """The stricter rule closes no case: the same cases open with it and without it."""
    first_kind, second_kind = ONE_DEVICE[name]
    window = (at_site(first_kind, "r1:Et1", TELEMETRY, severity="warn"),
              at_site(second_kind, second, TELEMETRY, 20, "warn"))
    loose = CATALOG.model_copy(update={"templates": tuple(
        t.model_copy(update={"requires_related": False}) if t.id == name else t for t in CATALOG.templates)})
    before, after = (engine.run_window(window, c, (), CFG, links()) for c in (loose, CATALOG))
    assert [c.correlation_id for c in after] == [c.correlation_id for c in before]
    assert len(after) == 1 or second == "r9:Et1"
