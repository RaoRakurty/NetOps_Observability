# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""The event inventory against the code that produces events.

coverage.py decides which signatures can match from two hand-kept lists: what is
emitted and what is still uncollected. On 2026-12-24 eleven events the syslog port
rules had been emitting for months were still listed as uncollected, so five
working signatures were reported as impossible. These checks read the producers
themselves; neither list can drift from them silently again.
"""
from __future__ import annotations

import pytest

import derived_events
import synthetic_normalize
from catalog import builtin_catalog
from cloud_producers import CLOUD_KINDS
from coverage import (
    COLLECTION_PENDING,
    EMITTED_KINDS,
    INTENTIONAL_BLIND,
    NORMALIZATION_PENDING,
    consumed_kinds,
)
from producers import INTERFACE_METRIC_KINDS, RULES
from test_significance_registry import _go_controller_vocabulary

PENDING = frozenset(COLLECTION_PENDING) | frozenset(NORMALIZATION_PENDING)


def executable_kinds() -> dict[str, str]:
    """Every kind some code path here or in a Go connector can put on the spine,
    with the producer that does. An entity table or a signature is not a producer."""
    out: dict[str, str] = {}
    for r in RULES:
        if not r.shadow:
            out.setdefault(r.kind, f"parser rule {r.rule_id}")
    for k in synthetic_normalize.SEMANTIC_KINDS:
        out.setdefault(k, "synthetic_normalize")
    for k in derived_events.DERIVED_KINDS:
        out.setdefault(k, "derived_events")
    for k in INTERFACE_METRIC_KINDS.values():
        out.setdefault(k, "producers.INTERFACE_METRIC_KINDS")
    for k in _go_controller_vocabulary():
        out.setdefault(k, "a controller connector (nms/)")
    return out


def test_nothing_a_producer_emits_is_listed_as_uncollected():
    wrong = {k: p for k, p in executable_kinds().items() if k in PENDING}
    assert not wrong, f"declared uncollected, but emitted by: {wrong}. Remove the ledger entry."


def test_everything_a_signature_can_use_is_in_the_inventory():
    used = consumed_kinds(builtin_catalog())
    absent = {k: p for k, p in executable_kinds().items() if k in used and k not in EMITTED_KINDS}
    assert not absent, f"emitted and used by a signature, but not in producers.EMITTED_KINDS: {absent}"


def test_every_parser_rule_is_in_the_inventory():
    absent = {r.rule_id: r.kind for r in RULES if not r.shadow and r.kind not in EMITTED_KINDS}
    assert not absent, f"rules whose event is not in producers.EMITTED_KINDS: {absent}"
    assert not frozenset(INTENTIONAL_BLIND) - EMITTED_KINDS


# Emitted by the cloud collector (deployment/docker/cloud-ingest) under names no
# signature reads. Several mean the same as an event a blocked signature waits
# for: see docs/design/signature-roadmap-groups-b-e.md.
CLOUD_EVENTS_NO_SIGNATURE_READS = frozenset({
    "cloud_arp_unresolved_clear", "cloud_bgp_flap", "cloud_bgp_session_up", "cloud_flow_pair",
    "cloud_flow_volume", "cloud_link_error", "cloud_metric", "cloud_physical_link_down", "cloud_resource_health",
    "cloud_state_unknown", "cloud_vpn_packet_drop", "cloud_vpn_tunnel_down", "cloud_vpn_tunnel_up",
    "database_metric", "security_policy_change"})


def test_the_cloud_events_no_signature_reads_are_named():
    assert frozenset(CLOUD_KINDS) - EMITTED_KINDS == CLOUD_EVENTS_NO_SIGNATURE_READS
    assert not CLOUD_EVENTS_NO_SIGNATURE_READS & consumed_kinds(builtin_catalog())


def test_wireless_onboarding_is_not_claimed():
    """The engine can read onboarding episodes, but nothing publishes them: no
    connector writes netops.wireless_events. A consumer is not a producer."""
    for k in ("wireless_onboarding_auth_failure", "wireless_onboarding_dhcp_failure"):
        assert k in COLLECTION_PENDING and k not in EMITTED_KINDS


# ── readiness: an event that exists is not a signature that can match ────────

def test_readiness_never_skips_a_step():
    import signature_readiness as R
    rows = {r["id"]: r for r in R.rows()}
    for r in rows.values():
        assert r["satisfiable"] <= r["normalized"] <= r["telemetry"], r["id"]
        assert not (r["replayed"] and not r["satisfiable"]), r["id"]
        assert r["confirmable"] <= r["satisfiable"], r["id"]
        assert bool(r["gap"]) != r["satisfiable"], r["id"]
        assert r["production"] is None, "nothing in the repository proves production"
    can = ("wan-edge.routing-instability", "internet.dns-impairment", "wan-edge.tunnel-mtu-blackhole",
           "wan-edge.sdwan-tunnel-degraded", "wireless.rf-co-channel-interference")
    # engine 3.15.0: the corrected signatures and the W1 mappings
    can += ("wan-edge.congestion", "access.dns-local-resolver-failure", "app.tls-cert-expired",
            "cloud.region-degradation", "cloud.sg-nacl-block", "cloud.route-table-blackhole",
            "cloud.lb-probe-source-blocked", "security.nat-snat-exhaustion", "security.waf-rule-false-positive",
            "middle-mile.private-interconnect-missing-prefix", "middle-mile.expressroute-arp-unresolved")
    assert all(rows[f"sig.ent.{k}"]["satisfiable"] for k in can)


def test_the_coverage_document_is_what_the_code_says():
    import signature_readiness as R
    if not R.DOC.parent.is_dir():
        pytest.skip("the engine image ships without docs/")
    assert R.DOC.read_text(encoding="utf-8") == R.document(R.rows()), "run: python3 signature_readiness.py --write"
