# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""A reading is a condition, not a part (owner 2026-12-26, engine 3.18.0).

Low light looks the same for dirt, a bend, a damaged fibre, a weak transmitter, a wrong
patch and a path that is too long. So no signature may name one of them from readings alone.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

import pytest

from catalog import builtin_catalog
from optical_reading import optical_reading
from producers import port_event_signal
from scoring import clause_matches, rank
from signals import (
    EntityType,
    ModalityClass,
    Observer,
    ObserverType,
    Severity,
    Signal,
    Source,
)

T0 = datetime(2026, 12, 26, 14, 0, tzinfo=timezone.utc)
CAT = builtin_catalog(significance=True)

#: What a port can measure about itself. None of these says which part is at fault.
READINGS = frozenset({
    "dom_rx_power_low", "dom_rx_power_abnormal", "optical_power_low", "dom_temperature_high", "dom_lane_bias_anomaly",
    "if_errors", "if_crc", "if_discards", "if_state_anomaly", "link_state_change", "link_flap", "link_down_no_light",
    "link_flap_on_insert", "fec_corrected_rate_high", "prefec_ber_rising", "hi_ber_indication", "pcs_local_fault",
    "pcs_remote_fault", "pcs_deskew_fault", "single_lane_rx_absent", "single_lane_tx_fail", "lane_divergence_high",
    "lane_group_dark", "lane_group_others_normal", "multiple_lanes_marginal", "rx_margin_low", "lane_rx_absent_subset",
    "probe_loss", "probe_rtt_anomaly", "synthetic_http_fail", "tunnel_flap", "bgp_adjacency_change",
})
#: A specific part or installation fault, in a title or in what the signature says may be wrong.
PART = re.compile(r"dirt|contaminat|broken fib|damaged fib|broken strand|failing optic|failing laser|defective|bad cable"
                  r"|polarity|wrong (?:cassette|patch|mpo|cable)|too few fib|cable length|too long|gender|mtu", re.IGNORECASE)
NOT_ESTABLISHED = re.compile(r"(?:not (?:been )?established|not (?:yet )?known|do(?:es)? not show)", re.IGNORECASE)


@pytest.mark.parametrize("t", CAT.templates, ids=lambda t: t.id)
def test_no_signature_names_a_part_from_readings_alone(t):
    needs = [set(c.kind.split("|")) for c in t.requires if not c.optional]
    if not all(alternatives & READINGS for alternatives in needs):
        return  # one required event says more than a reading
    claim = " ".join(s for s in re.split(r"(?<=[.])\s", f"{t.title}. {t.operator_phrase}") if not NOT_ESTABLISHED.search(s))
    assert not PART.search(claim), f"{t.id} says {PART.search(claim).group(0)!r} from readings alone"


def test_the_rule_above_catches_the_old_claims():
    for old in ("Dirty multifiber endface", "A dirty connector, a failing optic or damaged fibre corrupts frames", "Tunnel MTU blackhole", "A bad cable, optic or port would cause this."):
        assert PART.search(old), old


def reading(kind: str, port: str = "Et30", **attrs) -> Signal:
    return Signal(
        tenant_id="t1", ts=T0, source=Source.SYSLOG, kind=kind, modality_class=ModalityClass.DEVICE_TELEMETRY,
        observer=Observer(observer_id="leaf6", observer_type=ObserverType.DEVICE, collection_path="direct"),
        entity_type=EntityType.INTERFACE, entity_id=f"leaf6:{port}", severity=Severity.HIGH,
        native_id=f"{kind}|{port}", entity_tokens=("leaf6",), attrs=attrs)


def matching(evidence: list[Signal], cat) -> list[str]:
    """Signatures whose every required event is there."""
    return [t.id for t in cat.templates
            if all(any(clause_matches(c, s) for s in evidence) for c in t.requires if not c.optional)]


def test_low_light_alone_matches_no_signature_with_a_cause():
    assert [t for t in matching([reading("dom_rx_power_low")], CAT) if "spdc" in t] == []


@pytest.mark.parametrize("significance", [False, True])
@pytest.mark.parametrize("kind", sorted(k for k in READINGS if not k.startswith(("probe_", "synthetic_"))))
def test_one_port_reading_suggests_no_part_and_no_mechanism(kind, significance):
    """The ranking also lists explanations that still miss a required event. Low light alone
    led to "channel frequency misalignment", a dark link to "MPO polarity mismatch"."""
    cat = builtin_catalog(significance=significance)
    by_id = {t.id: t for t in cat.templates}
    evidence = reading(kind)
    for h in rank(cat, (evidence,)).hypotheses:
        if not h.required_met:
            continue  # a nearest competitor, shown as not observed
        t = by_id[h.template_id]
        assert not PART.search(t.title), (kind, t.title)
        if ".spdc." in t.id:
            assert all(clause_matches(c, evidence) for c in t.requires if c.anchor), (kind, t.id)


def test_every_port_signature_names_the_event_it_is_about():
    for t in CAT.templates:
        if ".spdc." in t.id:
            assert [c.kind for c in t.requires if c.anchor], t.id


def test_low_light_with_corrected_errors_names_the_condition_only():
    got = matching([reading("dom_rx_power_low"), reading("fec_corrected_rate_high")], CAT)
    assert "sig.ent.spdc.optical-receive-degraded" in got and "sig.ent.spdc.mpo-dirty-multifiber" not in got


def test_an_inspection_that_found_dirt_may_name_it():
    got = matching([reading("dom_rx_power_low"), reading("endface_contamination_suspected")], CAT)
    assert "sig.ent.spdc.mpo-dirty-multifiber" in got


@pytest.mark.parametrize(("lane", "strand"), [("single_lane_rx_absent", False), ("fiber_path_strand_fault", True)])
def test_a_dark_lane_is_a_broken_strand_only_after_a_fibre_test(lane, strand):
    got = matching([reading(lane), reading("lane_divergence_high")], CAT)
    assert ("sig.ent.spdc.mpo-broken-strand" in got) is strand


@pytest.mark.parametrize(("kind", "text", "want"), [
    ("dom_rx_power_low", "%SFF8472-3-THRESHOLD_VIOLATION: Te1/1/1: Rx power low alarm; Operating value: -31.5 dBm, Threshold value: -20.0 dBm.",
     {"rx_power_dbm": -31.5, "threshold_dbm": -20.0}),
    ("dom_rx_power_low", "Ethernet3 lane 2 receive power -14.2 dBm below low alarm threshold -11.9 dBm",
     {"lane": "2", "rx_power_dbm": -14.2, "threshold_dbm": -11.9}),
    ("dom_rx_power_low", "xe-0/0/3 Rx power low alarm, lane 0, power -18.42 dBm", {"lane": "0", "rx_power_dbm": -18.42}),
    ("dom_rx_power_low", "Low Rx power alarm on Ethernet1/1", {}),
    ("dom_rx_power_low", "Ethernet1/1 rx power low alarm 40 0x33 -999 dBm", {}),
    ("dom_temperature_high", "Et5: temperature high alarm; Operating value: 78.2 C, Threshold value: 75.0 C.",
     {"temperature_c": 78.2, "threshold_c": 75.0}),
    ("link_down_no_light", "Et5 lane 1 no light -40.0 dBm", {}),
])
def test_only_stated_numbers_are_taken(kind, text, want):
    assert optical_reading(kind, text) == want


def test_the_event_carries_the_reading_the_device_stated():
    sig = port_event_signal({"hostname": "leaf6", "timestamp": T0.isoformat(),
                             "message": "Ethernet3 lane 2 rx power low alarm: -14.2 dBm, threshold -11.9 dBm"}, "t1", T0)
    assert (sig.entity_id, sig.attrs["lane"], sig.attrs["rx_power_dbm"], sig.attrs["threshold_dbm"]) == (
        "leaf6:Ethernet3", "2", -14.2, -11.9)


def test_the_heat_steps_assume_no_errors() -> None:
    """Temperature alone leads to these steps, so they may not speak of "the errors"."""
    [raw] = [t for t in builtin_catalog().templates if str(t.id).endswith("high-power-module-thermal-throttle")]
    for step in raw.verdict.first_steps:
        assert "the errors" not in step, step
