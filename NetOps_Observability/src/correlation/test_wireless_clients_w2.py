# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Governance policy 6 W2 (owner 2026-12-20): an object counts the wireless
clients that have their OWN failure evidence in it, outside every hash.

Devices ≠ clients ≠ sessions ≠ users. Pinned here:
  · positive — distinct identified clients with an onboarding failure are
    counted once each, however many sessions they failed;
  · negative — an AP outage alone, or a client signal of a kind that is not a
    client failure, counts no client; the row then has NO `counts` key;
  · session-scoped identities (randomized MAC) are never a client count: they
    are counted apart, as sessions whose client is not identified;
  · missing / unreadable identity method fails closed (session-scoped);
  · contradictory — one client, one signal identified and one not, is one
    identified client;
  · absent ≠ 0 — a count that would be zero is left out, never written as 0;
  · the history union keeps clients a closing window has aged out, and a cap
    makes the count a lower bound, never an invented one;
  · no hash moves — node keys, content / material hashes and the hypotheses
    blob are those of the same window with the projection switched off;
  · §3a — counts come from one tenant's window and one object's history.
"""
from __future__ import annotations

import asyncio
import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

import main
from catalog import builtin_catalog
from engine import (
    COUNTS_REV,
    WIRELESS_CLIENT_IMPACT_KINDS,
    AffectedHistory,
    EngineConfig,
    counts_from_clients,
    run_window,
)
from signals import (
    EntityType,
    ModalityClass,
    Observer,
    ObserverType,
    Severity,
    Signal,
    Source,
)
from wireless_onboarding import FAILURE_KIND_BY_PHASE

T0 = datetime(2026, 12, 22, 6, 0, 0, tzinfo=timezone.utc)
CAT = builtin_catalog()


def _sig(kind: str, etype: EntityType, eid: str, *, off: float = 0.0, tenant: str = "t1",
         method: str | None = "stable_mac", severity: Severity = Severity.HIGH,
         tokens: tuple[str, ...] = ("ap-0a1b2c",)) -> Signal:
    attrs: dict = {"terminal_phase": "authentication", "terminal_outcome": "failure"}
    if method is not None:
        attrs["identity_method"] = method
    return Signal(
        tenant_id=tenant, ts=T0 + timedelta(seconds=off), source=Source.CONTROLLER, kind=kind,
        observer=Observer(observer_id="catalyst_9800:int-1", observer_type=ObserverType.CONTROLLER,
                          collection_path="via_controller"),
        modality_class=ModalityClass.MANAGEMENT_PLANE, entity_type=etype, entity_id=eid,
        severity=severity, native_id=f"w2|{kind}|{eid}|{off}", entity_tokens=tokens, attrs=attrs,
    )


def _session(client: str, episode: str, off: float = 0.0, **kw) -> Signal:
    return _sig("wireless_onboarding_auth_failure", EntityType.WIRELESS_SESSION,
                f"{client}:{episode}", off=off, **kw)


def _objects(sigs):
    return run_window(sigs, CAT, (), EngineConfig())


def _merged_counts(snaps) -> dict:
    clients: dict[str, bool] = {}
    for s in snaps:
        for k, v in s.wireless_clients().items():
            clients[k] = clients.get(k, False) or v
    return counts_from_clients(clients)


def test_the_impact_kinds_are_the_onboarding_failure_kinds():
    assert WIRELESS_CLIENT_IMPACT_KINDS == frozenset(FAILURE_KIND_BY_PHASE.values())


def test_identified_clients_are_counted_once_each():
    sigs = [_session("wcl-a", "e1"), _session("wcl-a", "e2", off=10),
            _session("wcl-b", "e3", off=20)]
    assert _merged_counts(_objects(sigs)) == {"rev": COUNTS_REV, "wireless_clients_confirmed": 2}


def test_a_client_entity_with_a_failure_is_counted():
    sigs = [_sig("wireless_onboarding_dhcp_failure", EntityType.WIRELESS_CLIENT, "wcl-c")]
    assert _merged_counts(_objects(sigs)).get("wireless_clients_confirmed") == 1


@pytest.mark.parametrize("sig", [
    _sig("wireless_ap_down", EntityType.ACCESS_POINT, "ap-0a1b2c", severity=Severity.CRIT),
    # A client-typed signal of a kind that is not a client failure.
    _sig("client_roam", EntityType.WIRELESS_CLIENT, "wcl-d", severity=Severity.CRIT),
    # A failure kind on an entity that is not a client or a session.
    _sig("wireless_onboarding_auth_failure", EntityType.ACCESS_POINT, "ap-0a1b2c"),
])
def test_no_client_failure_counts_nothing_and_writes_no_key(sig):
    snaps = _objects([sig])
    assert snaps, "the window must still open an object"
    for s in snaps:
        assert s.counts() == {}
        assert "counts" not in s.to_object_row(1)


@pytest.mark.parametrize("method", ["randomized_mac", None, "", 7])
def test_a_session_scoped_or_unstated_identity_is_never_a_client(method):
    sigs = [_session("wcl-s1", "e1", method=method), _session("wcl-s1", "e2", off=10, method=method),
            _session("wcl-s2", "e3", off=20, method=method)]
    counts = _merged_counts(_objects(sigs))
    assert counts == {"rev": COUNTS_REV, "wireless_sessions_unattributed": 3}
    assert "wireless_clients_confirmed" not in counts, "absent, never 0"


def test_one_client_identified_on_one_signal_is_one_identified_client():
    sigs = [_session("wcl-x", "e1", method=None), _session("wcl-x", "e1", off=5)]
    assert _merged_counts(_objects(sigs)) == {"rev": COUNTS_REV, "wireless_clients_confirmed": 1}


def test_mixed_case_states_both_counts():
    sigs = [_session("wcl-a", "e1"), _session("wcl-r", "e2", off=10, method="randomized_mac")]
    assert _merged_counts(_objects(sigs)) == {
        "rev": COUNTS_REV, "wireless_clients_confirmed": 1, "wireless_sessions_unattributed": 1}


def test_the_row_carries_the_column_only_when_there_is_a_count():
    snaps = _objects([_session("wcl-a", "e1")])
    rows = [s.to_object_row(1) for s in snaps]
    assert any(json.loads(r["counts"]).get("wireless_clients_confirmed") == 1 for r in rows if "counts" in r)
    # A pass-through overrides the snapshot's own, and an empty one writes nothing.
    assert "counts" not in snaps[0].to_object_row(1, counts={})
    assert json.loads(snaps[0].to_object_row(1, counts={"rev": 1, "wireless_clients_confirmed": 4})["counts"]) == {
        "rev": 1, "wireless_clients_confirmed": 4}


def test_the_projection_moves_no_hash(monkeypatch):
    """The same window with the W2 projection switched off: identical object ids,
    node keys, content and material hashes, hypotheses blob and every other
    row column — only `counts` differs."""
    import engine

    sigs = [_sig("wireless_ap_down", EntityType.ACCESS_POINT, "ap-0a1b2c", severity=Severity.CRIT),
            _session("wcl-a", "e1", off=3), _session("wcl-b", "e2", off=6)]
    new = sorted(_objects(sigs), key=lambda s: s.correlation_id)
    new_rows = [s.to_object_row(1) for s in new]
    monkeypatch.setattr(engine, "wireless_client_impact", lambda nodes: {})
    old = sorted(_objects(sigs), key=lambda s: s.correlation_id)
    assert [s.correlation_id for s in new] == [s.correlation_id for s in old]
    for a, b, row in zip(new, old, new_rows):
        assert a.content_hash() == b.content_hash()
        assert a.material_hash() == b.material_hash()
        assert [n.key for n in a.nodes] == [n.key for n in b.nodes]
        assert a.hypotheses_blob() == b.hypotheses_blob()
        assert "wireless_clients" not in a.hypotheses_blob()
        rest = {k: v for k, v in row.items() if k != "counts"}
        assert rest == b.to_object_row(1)
    assert any("counts" in r for r in new_rows)


def test_history_keeps_aged_out_clients_and_upgrades_identity():
    h = AffectedHistory(0)
    h.note_clients({"wcl-a": True, "wcl-b:e1": False})
    h.note_clients({"wcl-c": False})
    h.note_clients({"wcl-c": True})       # later identified: stays identified
    assert h.counts_with({}) == {"rev": COUNTS_REV, "wireless_clients_confirmed": 2,
                                 "wireless_sessions_unattributed": 1}
    assert h.counts_with({"wcl-d": True})["wireless_clients_confirmed"] == 3
    # Order-independent.
    g = AffectedHistory(0)
    g.note_clients({"wcl-c": True})
    g.note_clients({"wcl-b:e1": False, "wcl-a": True})
    assert g.counts_with({}) == h.counts_with({})


def test_a_cap_makes_the_count_a_lower_bound_and_is_counted():
    h = AffectedHistory(2)
    h.note_clients({"wcl-a": True, "wcl-b": True, "wcl-c": True})
    assert h.truncated == 1
    assert h.counts_with({})["wireless_clients_confirmed"] == 2
    # A client already held is still upgraded past the cap.
    h.note_clients({"wcl-a": True})
    assert h.truncated == 1


def test_empty_history_and_no_clients_is_not_measured():
    assert AffectedHistory(0).counts_with({}) == {}
    assert counts_from_clients({}) == {}


def test_two_tenants_never_share_a_count():
    a = _objects([_session("wcl-a", "e1", tenant="t-a"), _session("wcl-b", "e2", off=5, tenant="t-a")])
    b = _objects([_session("wcl-z", "e9", tenant="t-b")])
    assert {s.tenant_id for s in a} == {"t-a"} and {s.tenant_id for s in b} == {"t-b"}
    assert _merged_counts(a)["wireless_clients_confirmed"] == 2
    assert _merged_counts(b)["wireless_clients_confirmed"] == 1


def test_counts_for_unions_the_registration_history():
    snap = _objects([_session("wcl-a", "e1")])[0]
    reg = {"affected_hist": AffectedHistory(0)}
    reg["affected_hist"].note_clients({"wcl-old": True, "wcl-r:e7": False})
    got = asyncio.run(main._counts_for(reg, snap))
    assert got == {"rev": COUNTS_REV, "wireless_clients_confirmed": 2, "wireless_sessions_unattributed": 1}
    # No accumulator (a registration built by hand): the row takes the snapshot's own.
    assert asyncio.run(main._counts_for({}, snap)) is None


def test_engine_cycle_writes_the_count_on_the_object_row():
    """End to end through main.engine_cycle against a stub ClickHouse: the
    corr_objects row carries `counts`; corr_current never does."""
    from test_lane_soak import run_broken_source_soak

    now = datetime.now(timezone.utc)

    def at(s: Signal, off: float) -> Signal:
        return replace(s, tenant_id="t-soak", ts=now + timedelta(seconds=off))

    batch = [at(_session("wcl-a", "e1"), -60), at(_session("wcl-b", "e2"), -55),
             at(_session("wcl-r", "e3", method="randomized_mac"), -50)]
    res = run_broken_source_soak([batch])
    obj = res["_stub"].rows.get("netops.corr_objects", [])
    cur = res["_stub"].rows.get("netops.corr_current", [])
    assert obj, "the client failures must open an object"
    merged: dict = {}
    for r in obj:
        for k, v in json.loads(r.get("counts", "{}")).items():
            if k != "rev":
                merged[k] = merged.get(k, 0) + v
    assert merged == {"wireless_clients_confirmed": 2, "wireless_sessions_unattributed": 1}
    assert all("counts" not in r for r in cur)
