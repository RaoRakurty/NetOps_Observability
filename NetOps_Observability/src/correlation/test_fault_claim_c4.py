# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""RCA claims C4-2 — the engine records the case's Fault claim.

WHAT IS UNDER TEST
    `claims.py` (the mirror of Go `rca.ClaimsFromMeta(meta).Fault.State`) and its
    three writers: `to_object_row` (corr_objects), the corr_current slice of it,
    and the heartbeat touch (`_current_row_fields`).

THE CLAIMS PINNED
    1. Parity with Go: the shared fixture `internal/rca/testdata/fault_claim_parity
       .json` gives the same claim in both languages (positive, negative,
       contradictory and missing evidence).
    2. The snapshot path (no blob) equals the blob path over every golden and
       signature fixture, so a touch states what the stored blob says.
    3. Every written row carries a claim from the closed vocabulary.
    4. When the tracker-195 cap shortens the stored ranking, history and the
       projection state the claim of the STORED blob, and a heartbeat touch of
       that version never states more.
    5. The column is outside the blob and every hash: no version moves.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

import claims
import main
from catalog import builtin_catalog
from engine import run_window
from golden_wire import GOLDEN_DIR, replay_fixture_through_engine
from test_fixtures import fixture_files, stored_windows
from test_heartbeat_touch_p3 import (  # noqa: F401
    OPENS_NOTHING,
    _elapse_heartbeat,
    _open_one,
    _sig,
    engine,
)

PARITY = (Path(__file__).resolve().parents[1]
          / "backend" / "internal" / "rca" / "testdata" / "fault_claim_parity.json")
GOLDEN = sorted(p.name for p in GOLDEN_DIR.glob("*.json"))
SIGNATURE_FIXTURES = list(fixture_files())


def _parity_cases() -> list[dict]:
    doc = json.loads(PARITY.read_text())
    assert doc["version"] == "claims/1", "the fixture is for another claim model version"
    return doc["cases"]


def _case_blob(c: dict) -> str | None:
    if "hypotheses_raw" in c:
        return c["hypotheses_raw"]
    if "hypotheses" in c:
        return json.dumps(c["hypotheses"])
    return None


# ── 1. parity with Go ────────────────────────────────────────────────────────

@pytest.mark.parametrize("case", _parity_cases(), ids=lambda c: c["name"])
def test_the_engine_rule_agrees_with_the_go_report(case: dict) -> None:
    assert claims.fault_claim_from_blob(case["verdict_tier"], _case_blob(case)) == case["want"]


def test_the_parity_fixture_covers_every_claim_and_every_evidence_class() -> None:
    cases = _parity_cases()
    assert {c["want"] for c in cases} == set(claims.FAULT_CLAIMS)
    names = " ".join(c["name"] for c in cases)
    for needle in ("pair", "floor", "context story", "contradicted", "malformed",
                   "missing blob", "empty ranking", "likely"):
        assert needle in names, f"the fixture lost its {needle!r} case"


@pytest.mark.parametrize("value", [None, 7, [], {"ranking": 3}, {"ranking": {"hypotheses": "x"}},
                                   {"ranking": {"hypotheses": [1, "a", None]}}])
def test_any_shape_it_cannot_read_is_no_evidence(value: object) -> None:
    blob = value if value is None else json.dumps(value)
    assert claims.fault_claim_from_blob("confirmed", blob) == claims.FAULT_OBSERVED


def test_a_type_confused_field_never_lifts_the_claim() -> None:
    """A pair that is not a list of strings, a confidence that is a bool: read as
    absent, so the claim can only fall (fail-closed)."""
    top = {"id": "h", "confidence": True, "satisfied": "x", "verdict": {
        "verdict_tier": "confirmed", "independent_pair": "a,b"}}
    assert claims.fault_claim("confirmed", [top]) == claims.FAULT_SUSPECTED
    top["verdict"]["independent_pair"] = ["a", 2]
    assert claims.fault_claim("confirmed", [top]) == claims.FAULT_SUSPECTED


def test_weaker_is_the_fail_closed_combination() -> None:
    O, S, C = claims.FAULT_OBSERVED, claims.FAULT_SUSPECTED, claims.FAULT_CONFIRMED
    assert claims.weaker(C, S) == S and claims.weaker(S, C) == S
    assert claims.weaker(C, O) == O and claims.weaker(C, C) == C
    assert claims.weaker(C, "bogus") == "bogus", "an unknown value is never stronger"


# ── 2 + 3. snapshot path == blob path, on real objects ──────────────────────

def _check_snapshot(snap, label: str) -> None:
    r = snap.ranking
    blob = snap.hypotheses_blob()
    doc = json.loads(blob)
    full = doc["ranking"]["hypotheses"]
    views = [claims.hypothesis_view(h) for h in r.hypotheses]
    for v, d in zip(views, full, strict=True):
        projected = {k: d[k] for k in v if k != "verdict"}
        projected["verdict"] = {k: d["verdict"][k] for k in v["verdict"]}
        assert v == projected, f"{label}: hypothesis_view drifted from to_dict"
    from_snap = claims.fault_claim_from_ranking(r.verdict_tier.value, r.hypotheses)
    assert from_snap == claims.fault_claim_from_blob(r.verdict_tier.value, blob), label
    row = snap.to_object_row(1, "open")
    assert row["fault_claim"] == from_snap and row["fault_claim"] in claims.FAULT_CLAIMS
    assert main._current_row_fields(snap, 1, "open")["fault_claim"] == from_snap


@pytest.mark.parametrize("fixture", GOLDEN)
def test_snapshot_claim_equals_blob_claim_on_every_golden_object(fixture, monkeypatch):
    _sigs, snaps, _rank = replay_fixture_through_engine(fixture, monkeypatch)
    if not snaps:
        assert fixture in OPENS_NOTHING
        pytest.skip(f"{fixture} forms no object")
    for snap in snaps:
        _check_snapshot(snap, fixture)


def test_snapshot_claim_equals_blob_claim_on_every_signature_shape() -> None:
    seen: set[str] = set()
    shapes: set[str] = set()
    for path in SIGNATURE_FIXTURES:
        for window in stored_windows(path):
            for snap in run_window(window, builtin_catalog(), ()):
                _check_snapshot(snap, path.stem)
                seen.add(snap.to_object_row(1, "open")["fault_claim"])
                shapes.add(path.stem)
    assert len(shapes) > 80, "too few scenarios open a case to say anything about every shape"
    assert claims.FAULT_CONFIRMED in seen and claims.FAULT_SUSPECTED in seen, \
        f"the signature corpus no longer reaches both claims: {seen}"


def test_the_claim_is_outside_every_hash(monkeypatch) -> None:
    """Changing the recorded claim never moves an object's identity or version."""
    _sigs, snaps, _rank = replay_fixture_through_engine(GOLDEN[0], monkeypatch)
    snap = snaps[0]
    before = (snap.content_hash(), snap.material_hash(), snap.hypotheses_blob())
    monkeypatch.setattr("engine.fault_claim_from_ranking", lambda *_a: "confirmed")
    assert snap.to_object_row(1, "open")["fault_claim"] == "confirmed"
    assert (snap.content_hash(), snap.material_hash(), snap.hypotheses_blob()) == before


# ── 4. the persist path, the cap and the touch ──────────────────────────────

def _rows(stub, table: str) -> list[dict]:
    return stub.rows.get(table, [])


def test_every_persisted_row_carries_the_ranking_claim(engine):  # noqa: F811
    stub, now = engine
    _open_one(now)
    obj = _rows(stub, "netops.corr_objects")[-1]
    cur = _rows(stub, "netops.corr_current")[-1]
    want = claims.fault_claim_from_blob(obj["verdict_tier"], obj["hypotheses"])
    assert obj["fault_claim"] == cur["fault_claim"] == want
    _elapse_heartbeat(now)
    main.buffer_signal(_sig("link_state_change", "core-1", offset_s=-10, now=now))
    asyncio.run(main.engine_cycle())
    touch = _rows(stub, "netops.corr_current")[-1]
    assert touch["version"] == obj["version"] and touch["fault_claim"] in claims.FAULT_CLAIMS


def test_a_capped_blob_states_the_stored_claim_and_the_touch_never_states_more(engine, monkeypatch):  # noqa: F811
    """The report reads the STORED blob. A cap that dropped the ranking leaves
    no evidence of a fault in it, so history and the projection must say
    observed — and a later touch of that version (built from the full ranking)
    must not lift it back."""
    stub, now = engine
    stored = '{"ranking":{"hypotheses":[]}}'
    monkeypatch.setattr(main, "hypotheses_cap_bytes", lambda: 1)
    monkeypatch.setattr(main, "bound_hypotheses_blob",
                        lambda blob: (stored, {"original_bytes": len(blob), "cap_bytes": 1,
                                               "applied": True}))
    _open_one(now)
    obj = _rows(stub, "netops.corr_objects")[-1]
    assert obj["hypotheses"] == stored
    assert obj["fault_claim"] == claims.FAULT_OBSERVED
    assert _rows(stub, "netops.corr_current")[-1]["fault_claim"] == claims.FAULT_OBSERVED
    (reg,) = main.OPEN_OBJECTS.values()
    assert reg["fault_claim_bounded"] == (obj["version"], claims.FAULT_OBSERVED)

    # The touch builds from the full ranking: force that to the strongest claim
    # and prove the stored one still bounds it.
    monkeypatch.setattr(main, "fault_claim_from_ranking", lambda *_a: claims.FAULT_CONFIRMED)
    _elapse_heartbeat(now)
    main.buffer_signal(_sig("link_state_change", "core-1", offset_s=-10, now=now))
    asyncio.run(main.engine_cycle())
    touch = _rows(stub, "netops.corr_current")[-1]
    assert len(_rows(stub, "netops.corr_objects")) == 1, "this must be a touch, not a version"
    assert touch["fault_claim"] == claims.FAULT_OBSERVED


def test_a_bound_recorded_for_another_version_does_not_cap_this_one(engine, monkeypatch):  # noqa: F811
    stub, now = engine
    _open_one(now)
    (reg,) = main.OPEN_OBJECTS.values()
    assert "fault_claim_bounded" not in reg
    reg["fault_claim_bounded"] = (99, claims.FAULT_OBSERVED)  # an older capped version
    monkeypatch.setattr(main, "fault_claim_from_ranking", lambda *_a: claims.FAULT_SUSPECTED)
    _elapse_heartbeat(now)
    main.buffer_signal(_sig("link_state_change", "core-1", offset_s=-10, now=now))
    asyncio.run(main.engine_cycle())
    touch = _rows(stub, "netops.corr_current")[-1]
    assert touch["fault_claim"] == claims.FAULT_SUSPECTED, \
        "a bound recorded for ANOTHER version must not cap this one"
