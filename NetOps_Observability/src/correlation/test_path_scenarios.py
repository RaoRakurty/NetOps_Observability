# SPDX-FileCopyrightText: 2026 The Correlix Authors
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""The 21 stored scenarios with a path check, replayed the way production sees them.

A stored scenario lists events but no measured path. Each replay adds one trace per
check. Three shapes, because the shape decides the result:
  * network: the trace crosses the routers and interfaces of the scenario. A route
    table, a DNS zone or a file service answers no trace, so it is not on it.
  * every object: those are placed on the trace too. Only a path source that maps
    them could deliver this; it shows what such a source would add.
  * elsewhere: the trace crosses none of them. The path must then confirm nothing.
The table is `docs/design/confirmation-validation-2026-12-25.md`.
"""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

import coverage
import engine
from catalog import builtin_catalog
from path_graph import (
    Endpoint,
    PathDefinition,
    PathGraphView,
    PathHop,
    PathObservation,
    Provenance,
)
from signals import EntityType, ModalityClass
from synthetic_normalize import synthetic_app_signal
from test_fixtures import T0, signal_from_fixture

NETWORK = (EntityType.DEVICE, EntityType.INTERFACE)
NONE = ("no case", "")
C, S = "confirmed", "suspected"
# scenario: (network, every object, elsewhere)
EXPECTED = {
    # The tunnel's own name holds the application's address, so the two belong together in
    # every shape. The next one names no address: only a path that crosses the tunnel does.
    "dem-b-network-degradation-backend-healthy": ((C, "wan-edge.sdwan-tunnel-degraded"),) * 3,
    "tunnel-degraded-web-check-fails": ((S, "app.saas-experience-degraded"),
                                        (C, "wan-edge.sdwan-tunnel-degraded"),
                                        (S, "app.saas-experience-degraded")),
    # Stored as single warnings of one checking point, with no run of results: too little to
    # open a case. The same failure as the collector sends it opens one, in
    # test_tunnel_checks.py and in the engine-to-ticket chain (test_rca_chain.py "every-check").
    "checking-side-suspected": (NONE,) * 3,
    "dia-egress-corroborated-confirmed": ((C, "middle-mile.dia-egress-corroborated"),) * 2 + (NONE,),
    # Suspected since 3.22.0: the only other observation is how much traffic the port carries.
    "dia-egress-latency-suspected": ((S, "middle-mile.dia-egress-latency"),) * 3,
    "dx-optics-degrade-confirmed": ((C, "middle-mile.dx-optics-degrade"),) * 2 + (NONE,),
    "fhrp-failover-confirmed": ((C, "access.fhrp-failover"),) * 2 + (NONE,),
    "fhrp-split-brain-suspected": ((C, "access.fhrp-split-brain"),) * 2 + (NONE,),
    "interconnect-jumbo-mtu-mismatch-suspected": (NONE,) * 3,
    # Elsewhere: only the edge itself speaks, in its log and when it is polled. One witness (3.22.0).
    "lastmile-circuit-flap-confirmed": ((C, "middle-mile.lastmile-circuit-flap"),) * 2
                                       + ((S, "access.local-link-fault"),),
    "mtu-blackhole-fires": ((C, "wan-edge.tunnel-mtu-blackhole"),) * 3,
    "mtu-blackhole-same-controller-suspected": ((S, "wan-edge.tunnel-mtu-blackhole"),) * 3,
    "ospf-adjacency-flap-confirmed": ((C, "access.ospf-adjacency-flap"),) * 2 + (NONE,),
    "pmtud-blackhole-suspected": (NONE, (C, "access.pmtud-blackhole"), NONE),
    "private-connectivity-down-confirmed": ((C, "cloud.app-dependency-down"),
                                            (C, "cloud.private-connectivity-down"),
                                            (C, "cloud.app-dependency-down")),
    "private-endpoint-dns-mismatch-confirmed": (NONE, (C, "cloud.private-endpoint-dns-mismatch"), NONE),
    "private-interconnect-missing-prefix-confirmed":
        ((C, "middle-mile.private-interconnect-missing-prefix"),) * 2 + (NONE,),
    "route-table-blackhole-confirmed": (NONE, (C, "cloud.route-table-blackhole"), NONE),
    "sdwan-tunnel-controller-corroborated-d1-suspected":
        ((S, "wan-edge.sdwan-tunnel-controller-corroborated"),) * 3,
    "spine-leaf-path-degradation-confirmed": ((C, "fabric.spine-leaf-path-degradation"),) * 2 + (NONE,),
    "vtep-unreachable-confirmed": ((C, "fabric.vtep-unreachable"),) * 2 + (NONE,),
}


# No collector sends what these two rest on (`optical_power_low`, `size_dependent_loss`,
# `app_large_transfer_fail`: coverage.COLLECTION_PENDING), so the registry does not know the
# names and the running engine opens no case. The table keeps what the signature would say.
NOT_COLLECTED = {"dx-optics-degrade-confirmed", "pmtud-blackhole-suspected"}


def _is_path_check(s) -> bool:
    return s.modality_class is ModalityClass.ACTIVE_PROBE and s.entity_type is EntityType.PATH


def _events(path: Path):
    return [signal_from_fixture(x, i) for i, x in enumerate(json.loads(path.read_text())["signals"])]


def _replay(name: str, shape: str):
    return _replay_events(_events(Path(__file__).parent / "fixtures" / f"{name}.json"), shape)


def _replay_events(events, shape: str):
    on_path = sorted({
        s.entity_id.split(":")[0] if s.entity_type in NETWORK else s.entity_id
        for s in events if not _is_path_check(s) and (shape == "every object" or s.entity_type in NETWORK)})
    if shape == "elsewhere":
        on_path = ["another-router"]
    prov = Provenance(tenant_id=events[0].tenant_id, producer_id="p", provenance_id="pv",
                      data_class="live", environment="prod", run_id="r")
    out, endpoints, traces = [], [], []
    for s in events:
        if _is_path_check(s):
            dst, vantage = s.entity_id.split("->")[-1], s.observer.observer_id
            s = replace(s, entity_id=f"{vantage}->{dst}", path_id=f"{vantage}->{dst}",
                        attrs={**s.attrs, "probe_kind": "icmp"})
            hops = tuple(PathHop(i, "responding", f"10.9.0.{i}" if name_ else dst, name_, confidence="strong",
                                 evidence_ref=f"e{i}", observed_at=s.ts, tenant_id=s.tenant_id)
                         for i, name_ in enumerate([*on_path, ""], 1))
            end, pid = f"ep-{vantage}-{dst}", f"pd-{vantage}-{dst}"
            endpoints.append(Endpoint.from_dict({"endpoint_id": end, "tenant_id": s.tenant_id, "address": dst}))
            traces.append(PathObservation(
                observation_id=f"ob-{vantage}-{dst}", path_id=pid, tenant_id=s.tenant_id, observed_at=s.ts,
                vantage_id=vantage, hops=hops, prov=prov,
                definition=PathDefinition(path_id=pid, tenant_id=s.tenant_id, dst_endpoint_ref=end,
                                          protocol="icmp", vantage_id=vantage)))
        out.append(s)
    cases = engine.run_window(out, builtin_catalog(), (),
                              paths=PathGraphView(endpoints=tuple(endpoints), observations=tuple(traces)))
    if not cases:
        return NONE
    assert len(cases) == 1
    rank = cases[0].ranking
    return rank.verdict_tier.value, rank.top_hypothesis.removeprefix("sig.ent.")


def test_the_table_covers_every_stored_scenario_with_a_path_check():
    found = {p.stem for p in (Path(__file__).parent / "fixtures").glob("*.json")
             if "signals" in p.read_text() and any(_is_path_check(s) for s in _events(p))}
    assert found == set(EXPECTED)


@pytest.mark.parametrize("shape", ["network", "every object", "elsewhere"])
@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_path_scenario(name, shape):
    want = EXPECTED[name][("network", "every object", "elsewhere").index(shape)]
    assert _replay(name, shape) == (NONE if name in NOT_COLLECTED else want)


@pytest.mark.parametrize("shape", ["network", "every object", "elsewhere"])
@pytest.mark.parametrize("name", sorted(NOT_COLLECTED))
def test_a_scenario_nothing_collects_yet(name, shape, legacy_rules):
    assert _replay(name, shape) == EXPECTED[name][("network", "every object", "elsewhere").index(shape)]
    kinds = {s.kind for s in _events(Path(__file__).parent / "fixtures" / f"{name}.json")}
    assert kinds & set(coverage.COLLECTION_PENDING), "a collector sends it now: drop it from NOT_COLLECTED"


def test_the_private_circuit_opens_a_case_from_what_is_collected():
    """The same fault as the optics scenario, seen as corrupted frames, which are collected."""
    events = _events(Path(__file__).parent / "fixtures" / "dx-optics-degrade-confirmed.json")
    events = [replace(s, kind="if_crc") if s.kind == "optical_power_low" else s for s in events]
    assert _replay_events(events, "network") == (C, "middle-mile.dx-optics-degrade")
    assert _replay_events(events, "elsewhere") == NONE


def test_a_packet_size_fault_is_seen_as_a_web_page_that_does_not_load():
    """No check compares small packets with large ones, so the cause of the stored scenario
    cannot be seen. What the collectors do send of it: the small ping answers and the web
    page times out. That opens a case for the service, and the packet size is not named."""
    page = synthetic_app_signal({"kind": "http", "ok": False, "fail_class": "timeout", "vantage": "officeA",
                                 "target": "https://files.example.net", "host": "files.example.net"}, "t1", T0)
    assert page is not None and (page.kind, page.severity.value) == ("synthetic_timeout", "high")
    assert _replay_events([page], "elsewhere") == (S, "app.saas-experience-degraded")


def test_the_private_circuit_is_missing_its_link_to_the_application():
    """Why `private-connectivity-down` names the application's dependency: nothing says
    which application the circuit carries, so the circuit is not in the case. With that
    mapping the circuit leads, as suspected; a measured path over it confirms it."""
    events = _events(Path(__file__).parent / "fixtures" / "private-connectivity-down-confirmed.json")
    mapped = [replace(s, entity_tokens=(*s.entity_tokens, "Workday")) if s.kind == "cloud_change" else s for s in events]

    def verdict(signals):
        (case,) = engine.run_window(signals, builtin_catalog(), ())
        return case.ranking.top_hypothesis, case.ranking.verdict_tier.value, len(case.nodes)

    assert verdict(events) == ("sig.ent.cloud.app-dependency-down", C, 2)
    assert verdict(mapped) == ("sig.ent.cloud.private-connectivity-down", S, 3)
