# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""What every signature declares (`signature_readiness.contract`). The contract is read
from the catalogue, the event registry and the producers; nothing is written twice. A
signature that can match must answer every item, or be named here as an open gap: a new
one cannot add to these lists."""
from __future__ import annotations

import pytest

import signature_readiness as R
from catalog import builtin_catalog
from coverage import EMITTED_KINDS
from coverage_areas import AREAS
from significance import REGISTRY

CONTRACTS = {c["id"].removeprefix("sig.ent."): c for c in R.contracts()}
MATCHABLE = {k: c for k, c in CONTRACTS.items() if c["state"] != R.BLOCKED}

#: The signature names more than one event and nothing checks that they are related. The
#: verdict gate still asks for a relation before it confirms. For most of these a missing
#: topology link would hide a warning-level fault, so the rule is not set (3.20.0).
UNRELATED_EVENTS_COUNT = {
    "access.admin-link-change-induced", "access.dns-local-resolver-failure", "access.local-link-fault", "app.edge-dns-failure",
    "app.edge-firewall-reject", "app.edge-lb-5xx", "app.edge-waf-block", "app.lb-target-health-failure",
    "app.tls-cert-expired", "cloud.ipsec-tunnel-down", "cloud.private-connectivity-down", "cloud.region-degradation",
    "fabric.spine-leaf-path-degradation", "middle-mile.dia-egress-corroborated", "middle-mile.dx-optics-degrade",
    "middle-mile.ipsec-underlay-down", "middle-mile.lastmile-circuit-flap", "middle-mile.private-interconnect-bgp-down",
    "wan-edge.sdwan-tunnel-degraded", "wireless.ap-down-power"}

#: The signature has an exclusion, and no event the product produces can trigger it.
EXCLUSION_NEVER_FIRES = {
    "cloud.route-table-blackhole", "middle-mile.dx-optics-degrade", "middle-mile.private-interconnect-bgp-down",
    "wan-edge.sdwan-tunnel-degraded", "wireless.rf-co-channel-interference"}

#: Neither an exclusion nor a named look-alike.
NO_NEGATIVE = {"cloud.private-connectivity-down", "fabric.evpn-l2-loop", "middle-mile.dia-egress-corroborated",
               "middle-mile.expressroute-arp-unresolved", "wan-edge.controller-change-induced"}


def with_gap(text: str) -> set[str]:
    return {k for k, c in MATCHABLE.items() if text in c["gaps"]}


@pytest.mark.parametrize("name", sorted(CONTRACTS))
def test_every_signature_answers_the_items_that_have_no_exception(name):
    c = CONTRACTS[name]
    assert c["condition"] and c["applies_to"]["area"] and c["next_step"] and c["state"]
    assert c["required"] and all(r["any_of"] or r["not_produced"] for r in c["required"])
    assert c["max_claim"]["cause"] in ("possible", "none")
    if name in MATCHABLE:
        assert c["resource"], "the object of the fault"
        assert all(r["any_of"] for r in c["required"])
        assert c["timing"], "each event says how it is measured"


def test_the_open_gaps_are_the_named_ones():
    assert with_gap("no relationship between the required events") == UNRELATED_EVENTS_COUNT
    assert {k for k, c in MATCHABLE.items() if c["exclusion_never_fires"] and not c["excluded_by"]} == EXCLUSION_NEVER_FIRES
    assert with_gap("no look-alike named") == NO_NEGATIVE


def test_the_contract_is_what_the_engine_applies():
    """The same signature gets the relationship the engine asks for, not a text about it."""
    link = CONTRACTS["access.local-link-fault"]
    assert "if_errors" in link["confirmed_on"] and link["resource"] == ["interface"]
    assert link["excluded_by"] == ["link_state_change"] and link["max_claim"]["fault"] == "confirmed"
    assert CONTRACTS["wan-edge.congestion"]["relationship"] == "events joined by an observed relationship"
    assert CONTRACTS["access.ospf-adjacency-stuck"]["relationship"] == "one event"
    assert CONTRACTS["access.ospf-adjacency-stuck"]["max_claim"]["fault"] == "suspected"
    for t in builtin_catalog().enabled_templates():
        c = CONTRACTS[t.id.removeprefix("sig.ent.")]
        assert bool(t.context_story) == (c["max_claim"]["cause"] == "none")
        assert [r["anchor"] for r in c["required"]] == [x.anchor for x in t.requires if not x.optional]


def test_an_event_that_reports_no_end_says_so():
    assert CONTRACTS["access.mac-flap"]["ends_with"] == {"mac_flap": ""}
    assert "the end of the fault is not reported" in CONTRACTS["access.mac-flap"]["gaps"]
    assert CONTRACTS["access.ospf-adjacency-flap"]["ends_with"] == {"ospf_adjacency_change": "a clear event"}


# ── the parts of a network ───────────────────────────────────────────────────

def test_every_signature_is_in_a_part_of_the_network_and_no_other_name_is():
    assert {s for a in AREAS for s in a.signatures} == set(CONTRACTS)
    assert len({(a.layer, a.name) for a in AREAS}) == len(AREAS)


@pytest.mark.parametrize("area", AREAS, ids=lambda a: a.name)
def test_an_event_is_listed_only_where_it_is_produced_and_not_already_used(area):
    assert set(area.events) <= EMITTED_KINDS & set(REGISTRY)
    used = {k for s in area.signatures for r in CONTRACTS[s]["required"] for k in r["any_of"]}
    assert not used & set(area.events)


def test_a_part_claims_no_more_than_its_weakest_signature():
    by_id = {r["id"]: r for r in R.rows()}
    for a in AREAS:
        s = R.area_state(a, by_id)
        assert s != R.LIVE, "nothing in the repository proves a live validation"
        if s == R.REPLAY:
            assert not a.open and all(CONTRACTS[x]["evidence"] for x in a.signatures), a.name
        if s == R.BLOCKED:
            assert not a.events and not any(x in MATCHABLE for x in a.signatures), a.name
            assert a.open, f"{a.name}: say what is missing"
