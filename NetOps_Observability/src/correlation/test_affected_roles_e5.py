# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""RCA v3 E5 — the blast radius says what each entity is.

Routing sessions are typed `device` by their producers with the id
'{device}:{peer}', so a BGP case listed 'r1:10.0.0.2' as an affected DEVICE and the
router itself nowhere. Wireless cases had no affected entity at all (no bucket for
any wireless type). E5 is a projection change only: sessions go to `sessions` and
their router to `devices`; access points, controllers, radios, WLANs and BSSIDs get
buckets; wireless clients and client sessions are never listed (personal data).
Node keys — and so every hash — do not move.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

import main
from engine import SESSION_KINDS, EngineConfig, run_window
from signals import EntityType
from test_archive_slice import CAT
from test_lane_soak import lane_signal

T0 = datetime(2026, 12, 20, 6, 0, 0, tzinfo=timezone.utc)


def _objects(sigs):
    return run_window(sigs, CAT, (), EngineConfig())


def _affected_union(snaps):
    out: dict[str, set] = {}
    for s in snaps:
        for k, v in s.affected().items():
            out.setdefault(k, set()).update(v)
    return out


@pytest.mark.parametrize("kind", sorted(SESSION_KINDS))
@pytest.mark.parametrize("eid,router", [("r1:10.0.0.2", "r1"), ("r1:2001:db8::1", "r1")])
def test_a_session_is_a_session_and_its_router_is_the_device(kind, eid, router):
    aff = _affected_union(_objects([lane_signal(kind, eid, offset_s=0, now=T0)]))
    assert aff.get("routing_sessions") == {eid}
    assert aff.get("devices") == {router}, "the router must be named, never the session id"


def test_a_device_fault_and_a_session_on_it_name_the_router_once():
    sigs = [lane_signal("bgp_adjacency_change", "r1:10.0.0.2", offset_s=0, now=T0),
            lane_signal("device_reboot", "r1", offset_s=5, now=T0)]
    for s in _objects(sigs):
        aff = s.affected()
        assert aff.get("devices", []).count("r1") <= 1
        assert "r1:10.0.0.2" not in aff.get("devices", [])


def test_a_device_kind_outside_the_session_set_is_unchanged():
    """Only the named session kinds are split: another device-typed id with a
    colon (a component) keeps today's projection."""
    aff = _affected_union(_objects([lane_signal("cpu_high", "r1:cpu0", offset_s=0, now=T0)]))
    assert aff.get("devices") == {"r1:cpu0"} and "routing_sessions" not in aff


def test_an_interface_is_unchanged():
    aff = _affected_union(_objects([lane_signal(
        "link_state_change", "r1:Gi0/1", offset_s=0, now=T0, entity_type=EntityType.INTERFACE)]))
    assert aff.get("interfaces") == {"r1:Gi0/1"} and "routing_sessions" not in aff


@pytest.mark.parametrize("etype,bucket,eid", [
    (EntityType.ACCESS_POINT, "access_points", "ap-0a1b2c"),
    (EntityType.WIRELESS_CONTROLLER, "wireless_controllers", "wlc-cluster-1"),
    (EntityType.RADIO, "radios", "ap-0a1b2c:radio0"),
    (EntityType.WLAN, "wlans", "corp-wifi"),
    (EntityType.BSSID, "bssids", "00:11:22:33:44:55"),
])
def test_the_wireless_estate_is_in_the_blast_radius(etype, bucket, eid):
    aff = _affected_union(_objects([lane_signal("ap_down", eid, offset_s=0, now=T0, entity_type=etype)]))
    assert aff.get(bucket) == {eid}


@pytest.mark.parametrize("etype", [EntityType.WIRELESS_CLIENT, EntityType.WIRELESS_SESSION])
def test_a_wireless_client_is_never_listed(etype):
    snaps = _objects([lane_signal("client_auth_failure", "aa:bb:cc:dd:ee:ff", offset_s=0, now=T0, entity_type=etype)])
    for s in snaps:
        assert "aa:bb:cc:dd:ee:ff" not in str(s.affected())


def test_the_projection_moves_no_hash(monkeypatch):
    """The same window with the E5 split switched off: identical node keys,
    content and material hashes and hypotheses — only `affected` differs."""
    import engine

    sigs = [lane_signal("bgp_adjacency_change", "r1:10.0.0.2", offset_s=0, now=T0),
            lane_signal("ap_down", "ap-0a1b2c", offset_s=3, now=T0, entity_type=EntityType.ACCESS_POINT),
            lane_signal("device_reboot", "r2", offset_s=5, now=T0)]
    new = sorted(_objects(sigs), key=lambda s: s.correlation_id)
    new_aff = [s.affected() for s in new]
    monkeypatch.setattr(engine, "_is_session_node", lambda n: False)
    old = sorted(_objects(sigs), key=lambda s: s.correlation_id)
    assert [s.correlation_id for s in new] == [s.correlation_id for s in old]
    for a, b in zip(new, old):
        assert a.content_hash() == b.content_hash()
        assert a.material_hash() == b.material_hash()
        assert [n.key for n in a.nodes] == [n.key for n in b.nodes]
        assert a.hypotheses_blob() == b.hypotheses_blob()
    assert any("routing_sessions" in a for a in new_aff)
    assert not any("routing_sessions" in s.affected() for s in old)


def test_a_seed_rebuilds_the_session_node_exactly():
    """Ownership-seed reconstruction maps `sessions` back to a device node with the
    same id; the router added under `devices` is a superset entity only."""
    assert main._SEED_BUCKET_TYPE["routing_sessions"] is EntityType.DEVICE
    # Wireless objects are rebuilt too since engine 3.22.0; clients are never stored, so never rebuilt.
    assert main._SEED_BUCKET_TYPE["access_points"] is EntityType.ACCESS_POINT
    assert not {"wireless_clients", "client_sessions"} & set(main._SEED_BUCKET_TYPE)


def test_a_session_kind_on_a_bare_router_id_stays_a_device():
    """A routing kind reported against the router itself (no peer in the id) is
    the device, not a session."""
    aff = _affected_union(_objects([lane_signal("bgp_state_anomaly", "r1", offset_s=0, now=T0)]))
    assert aff.get("devices") == {"r1"} and "routing_sessions" not in aff
