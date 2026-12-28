# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""What may confirm a fault (3.22.0, owner 2026-12-28).

Another origin, the same condition, the same object. How busy a device, a port or an
application is raises a rank and never confirms. A log and a poll of one device are that
device speaking about itself. A port reading confirms no lost neighbor, and two BGP sessions
that fail together do not confirm each other.

Downgrade only: the case, its events and its leading explanation stay, and the reason is
written down.
"""
from __future__ import annotations

from dataclasses import replace

import pytest

import scoring
import signals
from catalog import builtin_catalog
from signals import EntityType, ModalityClass
from test_context_does_not_join_faults import TELEMETRY, ev
from verdicts import ONE_ORIGIN, VerdictTier

CATALOG = builtin_catalog(significance=True)
SIG = "sig.ent."
#: signature -> the event it requires.
SEVEN = {
    "fabric.isis-adjacency-flap": ("isis_adjacency_change", "r1"),
    "access.stp-topology-change": ("stp_topology_change", "r1:Gi1"),
    "access.fhrp-failover": ("fhrp_state_change", "r1"),
    "access.mac-flap": ("mac_flap", "r1"),
    "fabric.vtep-unreachable": ("vtep_state_change", "r1"),
    "fabric.evpn-l2-loop": ("evpn_mac_move", "r1"),
    "access.portsecurity-errdisable": ("errdisable_event", "r1:Gi1"),
}
ROUTING = {
    "wan-edge.bgp-peer-flap": ("bgp_adjacency_change", "r1"),
    "access.ospf-adjacency-flap": ("ospf_adjacency_change", "r1"),
}
BACKGROUND = [("if_metric_anomaly", "r2:Gi2"), ("if_util_high", "r2:Gi2"), ("device_resource_anomaly", "r2"),
              ("device_resource_saturation", "r2")]
PORT_FAULTS = ["if_errors", "if_discards", "if_crc", "if_state_anomaly"]


def lost_answers(at=30.0):
    sig = ev("probe_loss", "r9", "active_probe", at)
    return replace(sig, entity_type=EntityType.PATH, entity_id="hq->dc",
                   observer=replace(sig.observer, observer_id="prober-hq"))


def judge(name, *events):
    result = scoring.rank(CATALOG, tuple(events))
    return next(h for h in result.hypotheses if h.template_id == SIG + name)


@pytest.fixture(params=[True, False], ids=["one-device rule on", "one-device rule off"])
def either(request):
    signals.set_origin_observer(request.param)


@pytest.mark.usefixtures("either")
@pytest.mark.parametrize("name", [*SEVEN, *ROUTING])
@pytest.mark.parametrize("kind,where", BACKGROUND, ids=[k for k, _ in BACKGROUND])
def test_background_never_confirms_a_specific_fault(name, kind, where):
    """Seen on another device, so only the kind of evidence can decide."""
    required, entity = {**SEVEN, **ROUTING}[name]
    alone = judge(name, ev(required, entity))
    both = judge(name, ev(required, entity), ev(kind, where, TELEMETRY, 20))
    assert both.verdict_gate.tier is VerdictTier.SUSPECTED
    assert both.coverage >= alone.coverage, "the reading still counts for the rank"


@pytest.mark.usefixtures("either")
@pytest.mark.parametrize("name", [*SEVEN, *ROUTING])
@pytest.mark.parametrize("kind", PORT_FAULTS)
def test_errors_on_a_port_the_event_does_not_name_never_confirm(name, kind):
    required, entity = {**SEVEN, **ROUTING}[name]
    for port in ("r1:Gi7", "r2:Gi7") if ":" not in entity else ("r1:Gi7",):
        got = judge(name, ev(required, entity), ev(kind, port, TELEMETRY, 20))
        assert got.verdict_gate.tier is VerdictTier.SUSPECTED, port


@pytest.mark.parametrize("name,kind", [
    ("wan-edge.bgp-peer-flap", "device_resource_anomaly"), ("fabric.vtep-unreachable", "if_metric_anomaly"),
    ("access.fhrp-failover", "if_metric_anomaly"), ("access.mac-flap", "if_metric_anomaly")])
def test_the_reason_says_that_it_is_background(name, kind):
    required, entity = {**SEVEN, **ROUTING}[name]
    where = "r2" if kind == "device_resource_anomaly" else "r2:Gi2"
    got = judge(name, ev(required, entity), ev(kind, where, TELEMETRY, 20))
    assert f"{scoring.BACKGROUND_CAP}: {kind}" in got.verdict_gate.reasons


@pytest.mark.parametrize("name", ["access.fhrp-failover", "fabric.vtep-unreachable", *ROUTING])
def test_loss_measured_from_elsewhere_still_confirms(name):
    """The path relation is the engine's to check (test_confirmation_negatives.py)."""
    required, entity = {**SEVEN, **ROUTING}[name]
    assert judge(name, ev(required, entity), lost_answers()).verdict_gate.tier is VerdictTier.CONFIRMED


@pytest.mark.parametrize("name", ["fabric.isis-adjacency-flap", "access.stp-topology-change", "access.mac-flap",
                                  "fabric.evpn-l2-loop"])
def test_what_a_signature_does_not_ask_for_does_not_confirm_it(name):
    """Loss does not show which switch loops, or that an IS-IS neighbor was lost."""
    required, entity = SEVEN[name]
    got = judge(name, ev(required, entity), ev("if_metric_anomaly", "r1:Gi1", TELEMETRY, 20))
    assert got.verdict_gate.tier is VerdictTier.SUSPECTED


@pytest.mark.parametrize("collected", ["device_telemetry", "passive_flow"])
def test_a_log_and_a_poll_of_one_device_are_one_witness(collected):
    log, poll = ev("bgp_adjacency_change", "r1"), ev("bgp_state_anomaly", "r1", collected, 20)
    got = judge("wan-edge.bgp-peer-flap", log, replace(poll, observer=replace(poll.observer, observer_id="poller")))
    assert got.verdict_gate.tier is VerdictTier.SUSPECTED
    assert f"{ONE_ORIGIN}: r1" in got.verdict_gate.reasons


def session(device, peer, kind="bgp_adjacency_change", modality="control_plane", at=0.0):
    return replace(ev(kind, device, modality, at), entity_id=f"{device}:{peer}", entity_tokens=(device, peer))


@pytest.mark.parametrize("other,tier", [
    (("r2", "r1"), VerdictTier.CONFIRMED),      # the router at the other end of the same session
    (("r2", "r3"), VerdictTier.SUSPECTED),      # a session of the other router with a third one
    (("r1", "r3"), VerdictTier.SUSPECTED),      # another session of the first router
    (("r2", "192.0.2.1"), VerdictTier.SUSPECTED),  # an address: whose it is, is not known here
])
def test_two_bgp_events_confirm_one_session_only(other, tier):
    signals.set_origin_observer(False)
    second = session(*other, "bgp_state_anomaly", TELEMETRY, 20)
    got = judge("wan-edge.bgp-peer-flap", session("r1", "r2"),
                replace(second, observer=replace(second.observer, observer_id="poller")))
    assert got.verdict_gate.tier is tier
    if tier is VerdictTier.SUSPECTED:
        assert scoring.OTHER_SESSION_CAP in got.verdict_gate.reasons


def test_a_second_session_does_not_take_a_confirmation_away():
    got = judge("wan-edge.bgp-peer-flap", session("r1", "r2"), session("r5", "r6"),
                session("r2", "r1", "bgp_state_anomaly", TELEMETRY, 20))
    assert got.verdict_gate.tier is VerdictTier.CONFIRMED


def test_a_group_without_the_required_event_confirms_nothing():
    """The engine asks per group of related events. Loss beside a lost routing neighbor on
    another router says nothing about a VTEP that failed elsewhere."""
    template = CATALOG.get(SIG + "fabric.vtep-unreachable")
    group = (ev("ospf_adjacency_change", "r5"), lost_answers())
    assert scoring.confirm_within(template, group).tier is not VerdictTier.CONFIRMED


def test_no_signature_of_the_catalogue_is_confirmed_by_background_alone():
    """Every signature, not only the ones that were reviewed: take the evidence that meets its
    required clauses once, from one device, and add every background kind from another."""
    checked = 0
    for t in CATALOG.enabled_templates():
        optional = {k for c in t.requires if c.optional for k in c.kinds()} & scoring.BACKGROUND_KINDS
        required = [c for c in t.requires if not c.optional]
        if not optional or any(c.kinds() & scoring.BACKGROUND_KINDS for c in required):
            continue
        needed = []
        for i, c in enumerate(required):
            s = ev(sorted(c.kinds())[0], "r1", "control_plane", i)
            needed.append(replace(s, entity_type=c.entity_type or EntityType.DEVICE,
                                  attrs={**s.attrs, **(c.attrs or {})}))
        extra = [ev(k, "r2" if k.startswith("device") else "r2:Gi2", TELEMETRY, 20 + i)
                 for i, k in enumerate(sorted(optional))]
        extra += [replace(e, modality_class=ModalityClass.PASSIVE_FLOW) for e in extra]
        got = scoring.score_template(t, (*needed, *extra))
        assert got.verdict_gate.tier is not VerdictTier.CONFIRMED, t.id
        checked += 1
    assert checked >= 12, checked
