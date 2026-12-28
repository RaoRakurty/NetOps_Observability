# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Traffic between two known devices (C7.3), and the topology vote on a fabric pair.

A flow counts only when BOTH endpoints resolve to devices. The order on a path DIRECTS a
same-layer fabric pair the engine couldn't direct before, and a directed edge REPLAYS
deterministically from the embedded orientation. The volume of the traffic directs nothing
(test_direction_tenant_isolation.py).
"""
from datetime import datetime, timedelta, timezone

from catalog import builtin_catalog
from directed_topology import DirectedTopology, frozen_oracle
from engine import TopologyAdjacency, run_window
from entity_resolver import EntityResolver
from flow_direction import flow_direction_sample
from path_direction import traceroute_direction_source
from signals import (
    EntityType,
    ModalityClass,
    Observer,
    ObserverType,
    Severity,
    Signal,
    Source,
)

T0 = datetime(2026, 6, 23, 10, 0, 0, tzinfo=timezone.utc)


# ── the sample resolver ─────────────────────────────────────────────────────────

def _resolver():
    return EntityResolver.from_rows(
        devices=[
            {"device": "leaf1", "mgmt_ip": "10.0.0.1"},
            {"device": "spine1", "mgmt_ip": "10.0.0.2"},
        ],
        interface_ips=[], ifindex=[],
    )


def test_flow_direction_sample_resolves_both_endpoints_or_abstains():
    r = _resolver()
    ev = {"SrcAddr": "10.0.0.1", "DstAddr": "10.0.0.2", "Bytes": "500", "SamplingRate": "10"}
    assert flow_direction_sample(ev, r) == ("leaf1", "spine1", 5000.0)   # ×rate
    # an unknown endpoint → abstain (None), never a guessed device
    assert flow_direction_sample({"SrcAddr": "10.0.0.1", "DstAddr": "203.0.113.9", "Bytes": "1"}, r) is None
    # same device (intra-device) → None
    assert flow_direction_sample({"SrcAddr": "10.0.0.1", "DstAddr": "10.0.0.1", "Bytes": "1"}, r) is None
    # no bytes → None
    assert flow_direction_sample({"SrcAddr": "10.0.0.1", "DstAddr": "10.0.0.2", "Bytes": "0"}, r) is None


# ── end-to-end: the vote directs a same-layer fabric pair ───────────────────────

def _dev_sig(kind, dev, off):
    return Signal(
        tenant_id="", ts=T0 + timedelta(seconds=off), source=Source.SYSLOG, kind=kind,
        observer=Observer(observer_id=dev, observer_type=ObserverType.DEVICE),
        modality_class=ModalityClass.CONTROL_PLANE, entity_type=EntityType.DEVICE,
        entity_id=dev, severity=Severity.HIGH, native_id=f"{dev}|{kind}|{off}",
        entity_tokens=(dev,), attrs={"onset_uncertainty_s": 1.0},
    )


def _fabric_window():
    # two NETWORK-layer (bgp) events on adjacent devices — SAME layer, so the layer
    # vote abstains; without a topo vote only onset remains (1 of 2) → no direction.
    return [_dev_sig("bgp_adjacency_change", "leaf1", 0),
            _dev_sig("bgp_adjacency_change", "spine1", 20)]


_ADJ = TopologyAdjacency.from_links([{"a": "leaf1", "b": "spine1"}])


def test_same_layer_fabric_pair_undirected_without_oracle():
    snaps = run_window(_fabric_window(), builtin_catalog(), (), adjacency=_ADJ)
    edges = [e for s in snaps for e in s.edges]
    assert len(edges) == 1
    assert edges[0].direction_basis == "none"   # onset alone (1 vote) → undirected
    assert all(s.orientations == () for s in snaps)


def test_the_path_vote_directs_the_fabric_pair_and_embeds_the_orientation():
    directed = DirectedTopology(sources=(("traceroute", traceroute_direction_source({("leaf1", "spine1")})),))
    snaps = run_window(_fabric_window(), builtin_catalog(), (), adjacency=_ADJ, directed=directed)
    assert len(snaps) == 1
    snap = snaps[0]
    e = snap.edges[0]
    # from_node = earlier-onset = leaf1; oracle says leaf1 upstream → agrees → 2 votes.
    assert e.from_node.startswith("device:leaf1") and e.direction_conf > 0
    assert "onset_order" in e.direction_basis and "topo_updown" in e.direction_basis
    # the orientation is embedded for replay (from, to, verdict, source), sorted.
    assert snap.orientations == (("leaf1", "spine1", "a_upstream", "traceroute"),)


def test_directed_edge_replays_deterministically_from_embedded_orientation():
    directed = DirectedTopology(sources=(("traceroute", traceroute_direction_source({("leaf1", "spine1")})),))
    cat = builtin_catalog()
    live = run_window(_fabric_window(), cat, (), adjacency=_ADJ, directed=directed)[0]

    # Replay: reconstruct ONLY from the embedded orientations (no live path), exactly
    # like replay.py does via StoredObject.directed(). Direction + content hash must match.
    replay_oracle = frozen_oracle(live.orientations)
    replayed = run_window(_fabric_window(), cat, (), adjacency=_ADJ, directed=replay_oracle)[0]
    assert replayed.edges[0].direction_basis == live.edges[0].direction_basis
    assert replayed.orientations == live.orientations
    assert replayed.content_hash() == live.content_hash()


def test_undirected_object_blob_is_byte_identical_to_pre_c7():
    # An object that used NO orientation embeds nothing → its hypotheses blob (hence
    # content_hash + replay pin) is unchanged from before C7 (no churn for the common case).
    no_oracle = run_window(_fabric_window(), builtin_catalog(), (), adjacency=_ADJ)[0]
    assert "orientations" not in no_oracle.hypotheses_blob()
