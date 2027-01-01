# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Significance PR 4c — stage [8]: the current/peak fold, the seven Problem columns,
the ownership seed and the replay compare (tracker 520, owner decisions 2026-12-05).

Proven here:
  * THE FOLD (`significance.fold_significance`, `main._significance_fold`): the peak
    never falls; problem_since / first_fault_at / first_impact_at are minima across
    versions; reclass_reason is evidence_added / evidence_aged / registry_revision and
    names the latest change of `current`; a version whose decision raised writes an
    empty current / basis and keeps the history.
  * THE WRITER: with the flag on every corr_objects AND corr_current row — new object,
    re-version, heartbeat touch, cap close, quiesce close — carries the seven columns;
    the touch row carries the same values as the version it refreshes (corr_current is
    latest-row-wins: a touch without them would blank the columns).
  * FLAG OFF IS UNCHANGED: the scripted persist sequence through a recording stub
    gives the same rows and dedup tokens as the pre-change (PR 4b) engine — the digest
    below was produced on that tree by significance_persist_script.py — no flag-off
    row carries a significance key, and `_seed_sql` is the pre-change string.
  * THE SEED (flag on only) reads and validates the columns and continues the fold
    across a handoff; one tenant's seed never registers another tenant's row.
  * §3a: two tenants with the same entity ids keep independent peaks.
  * REPLAY compares `current` and `basis`, and replays a flag-on object under the
    flag-on config when the caller passes none.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import Iterator
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

import claims
import engine
import main
import significance as S
import significance_offparity as O
import significance_persist_script as P
from catalog import builtin_catalog
from engine import EngineConfig, ObjectSnapshot, run_window
from replay import StoredObject, replay
from signals import Severity, Signal

OFF = EngineConfig(significance=False)
ON = EngineConfig(significance=True)
COLS = S.SIGNIFICANCE_COLUMNS
T = datetime(2026, 11, 30, 12, 0, 0, tzinfo=timezone.utc)

# The flag-off digests of `significance_persist_script.run_sequence`, produced on the
# PRE-change tree (train/2026-12-06b e4759ee44, the PR 4b engine, 3.13.0) — 29 and 58
# writes. Never regenerate them on a tree that carries this change.
# RE-FROZEN, 2026-12-24, ENGINE_SEMVER 3.13.0 -> 3.14.0 (related pair). CHECKED: with only
# the version string set back to "3.13.0" both earlier digests are reproduced exactly.
# RE-FROZEN again for 3.15.0 (one fault). CHECKED: with only the version string set back
# to "3.14.0" both digests (31d1f59d…, fc662abd…) are reproduced exactly.
# RE-FROZEN again for 3.16.0 (check doubt). CHECKED: with only the version string set back
# to "3.15.0" both digests (80556fe4…, cfa0b493…) are reproduced exactly.
# RE-FROZEN again for 3.17.0 (check identity). CHECKED: with only the version string set
# back to "3.16.0" both digests (2be0daf3…, a4164a50…) are reproduced exactly.
# RE-FROZEN again for 3.18.0 (recovery of a check). CHECKED: with only the version string
# set back to "3.17.0" both digests (70bcd1c9…, fc312eef…) are reproduced exactly.
# RE-FROZEN again for 3.19.0 (a check stores its whole identity). CHECKED: with only the version
# string set back to "3.18.0" both digests (ed7e2389…, bf568d6b…) are reproduced exactly.
# RE-FROZEN again for 3.20.0 (what one check must show). CHECKED: with only the version string
# set back to "3.19.0" both digests (abc25764…, a37b528f…) are reproduced exactly.
# RE-FROZEN again for 3.21.0 (the smallest rise that counts). CHECKED: with only the version
# string set back to "3.20.0" both digests (05439118…, 4d248484…) are reproduced exactly.
# RE-FROZEN again for 3.22.0 (what may confirm a fault). CHECKED in a copy: with the version
# string set back to "3.21.0" and CORR_ORIGIN_OBSERVER=0 (each stored event now names the device
# it comes from) both digests (2eac8deb…, 7657beb3…) are reproduced exactly.
# RE-FROZEN again for 3.23.0 (a CPU increase alone is no incident; the version that closes a case
# says why). CHECKED in a copy: with the version string set back to "3.22.0" and `with_closure`
# returning the payload unchanged both digests (18104e83…, 9bd6fd6b…) are reproduced exactly.
FLAG_OFF_SEQUENCE_DIGEST = "9fcb3233563cb82bd4a469849958878a2452eae5182b7fc804b7d6fc8a5bc543"
FLAG_OFF_SEQUENCE_DIGEST_TWO_TENANTS = "c254c8a5cc7fb35aa047e1b8cbc32226a1557bb90e2db4e36a4a91b2b38099eb"

# `_seed_sql(("t1", "t-2"))` with horizon 86400 s and cap 2000, copied from the
# pre-change tree.
FLAG_OFF_SEED_SQL = (
    "\n      SELECT tenant_id,\n             toString(correlation_id)              AS correlation_id,"
    "\n             version,\n             toUnixTimestamp64Milli(window_start)  AS window_start_ms,"
    "\n             toUnixTimestamp64Milli(window_end)    AS window_end_ms,\n             affected,"
    "\n             top_hypothesis,\n             verdict_tier,"
    "\n             toUnixTimestamp64Milli(created_at)    AS created_at_ms,"
    "\n             count() OVER ()                       AS open_total"
    "\n        FROM netops.corr_current FINAL\n       WHERE tenant_id IN ('t1', 't-2')"
    "\n         AND state = 'open'"
    "\n         AND created_at >= now64(3) - toIntervalSecond(86400.000)"
    "\n       ORDER BY created_at DESC, correlation_id\n       LIMIT 2000\n      FORMAT JSON\n    "
)


def st(current: str, basis: str = "", *, fault: float | None = None,
       impact: float | None = None, since: float | None = None) -> S.SignificanceState:
    def ts(v: float | None) -> datetime | None:
        return None if v is None else T + timedelta(seconds=v)
    return S.SignificanceState(current, basis, ts(fault), ts(impact), ts(since))


def run(window: list[Signal], cfg: EngineConfig) -> list[ObjectSnapshot]:
    return run_window(tuple(window), builtin_catalog(significance=cfg.significance), (), cfg)


def one(snaps: list[ObjectSnapshot]) -> ObjectSnapshot:
    assert len(snaps) == 1, [s.correlation_id for s in snaps]
    return snaps[0]


def hard_fault_snap(cfg: EngineConfig = ON) -> ObjectSnapshot:
    return one(run(O.expand(O.load_fixture("14-fault-beyond-planned-impact")["windows"]["a"]), cfg))


def ms(v: float) -> int:
    return engine._ch_dt(T + timedelta(seconds=v))


# ── the pure fold ────────────────────────────────────────────────────────────

def test_rules_rev_is_bumped_for_stage_8() -> None:
    assert S.SIGNIFICANCE_RULES_REV >= 2
    assert ON.config_hash() != OFF.config_hash() == "d92aacb66561"


def test_peak_never_falls() -> None:
    f = None
    seen = []
    for cur in ("under_watch", "problem", "under_watch", "needs_classification", "under_watch"):
        f = S.fold_significance(f, st(cur, "hard_fault" if cur == "problem" else ""), "e1")
        seen.append((f.current, f.peak))
    assert seen == [("under_watch", "under_watch"), ("problem", "problem"),
                    ("under_watch", "problem"), ("needs_classification", "problem"),
                    ("under_watch", "problem")]
    f = S.fold_significance(None, st("under_watch"), "e1")
    f = S.fold_significance(f, st("needs_classification"), "e1")
    assert f.peak == "needs_classification"


def test_the_three_timestamps_are_minima_across_versions() -> None:
    f = S.fold_significance(None, st("under_watch", fault=50), "e1")
    assert (f.first_fault_at, f.first_impact_at, f.problem_since) == (T + timedelta(seconds=50), None, None)
    f = S.fold_significance(f, st("problem", "measured_impact", fault=80, impact=60, since=180), "e1")
    assert f.first_fault_at == T + timedelta(seconds=50), "a window that slid past the first fault keeps it"
    assert f.first_impact_at == T + timedelta(seconds=60)
    assert f.problem_since == T + timedelta(seconds=180)
    f = S.fold_significance(f, st("problem", "hard_fault", fault=10, impact=90, since=10), "e1")
    assert (f.first_fault_at, f.first_impact_at, f.problem_since) == (
        T + timedelta(seconds=10), T + timedelta(seconds=60), T + timedelta(seconds=10))
    f = S.fold_significance(f, st("under_watch"), "e1")
    assert f.problem_since == T + timedelta(seconds=10), "problem_since stays once a Problem"


def test_reclass_reason_names_the_latest_change_of_current() -> None:
    f = S.fold_significance(None, st("under_watch"), "e1")
    assert f.reclass_reason == "", "the first evaluation is not a reclassification"
    f = S.fold_significance(f, st("problem", "hard_fault"), "e1")
    assert f.reclass_reason == "evidence_added"
    f = S.fold_significance(f, st("problem", "measured_impact"), "e1")
    assert f.reclass_reason == "evidence_added", "a basis change is not a change of current; the reason stays"
    f = S.fold_significance(f, st("under_watch"), "e1")
    assert f.reclass_reason == "evidence_aged"
    f = S.fold_significance(f, st("under_watch"), "e1")
    assert f.reclass_reason == "evidence_aged", "sticky: corr_current is latest-row-wins"
    f = S.fold_significance(f, st("problem", "hard_fault"), "e2")
    assert f.reclass_reason == "registry_revision", "another engine version evaluated the change"
    f = S.fold_significance(f, st("problem", "hard_fault"), "e3")
    assert f.reclass_reason == "registry_revision", "an engine change alone reclassifies nothing"
    assert set(S.ENGINE_RECLASS_REASONS) == {"evidence_added", "evidence_aged", "registry_revision"}
    assert set(S.ENGINE_RECLASS_REASONS) < set(S.RECLASS_REASONS)


def test_a_version_whose_decision_raised_keeps_the_history() -> None:
    f = S.fold_significance(None, st("problem", "hard_fault", fault=5, since=5), "e1")
    g = S.fold_significance(f, None, "e1")
    assert not g.evaluated and (g.current, g.basis, g.peak) == ("problem", "hard_fault", "problem")
    cols = main._significance_columns(g)
    assert cols["significance_current"] == cols["problem_basis"] == "", "not evaluated, never stale"
    assert cols["significance_peak"] == "problem" and cols["problem_since"] == ms(5)
    h = S.fold_significance(g, st("under_watch"), "e1")
    assert h.reclass_reason == "evidence_aged", "the next change still gets its reason"


def test_columns_are_the_seven_chschema_names_in_table_order() -> None:
    assert COLS == ("significance_current", "significance_peak", "problem_basis", "reclass_reason",
                    "problem_since", "first_fault_at", "first_impact_at")
    assert main.CORR_CURRENT_SIGNIFICANCE_FIELDS == COLS
    assert not set(COLS) & set(main.CORR_CURRENT_FIELDS), "CORR_CURRENT_FIELDS is pinned elsewhere"
    cols = main._significance_columns(S.fold_significance(None, st("under_watch"), "e1"))
    assert tuple(cols) == COLS
    assert cols["problem_since"] is None and cols["first_fault_at"] is None


# ── to_object_row and main._significance_fold ────────────────────────────────

def test_to_object_row_adds_the_columns_only_when_given() -> None:
    snap = hard_fault_snap()
    plain = snap.to_object_row(3)
    assert not set(COLS) & set(plain)
    cols = main._significance_columns(S.fold_significance(None, snap.significance, snap.engine_ver))
    with_sig = snap.to_object_row(3, significance=cols)
    assert list(with_sig)[:len(plain)] == list(plain)
    assert {k: with_sig[k] for k in plain} == plain, "every other column is byte-identical"
    assert {k: with_sig[k] for k in COLS} == cols
    with pytest.raises(KeyError):
        snap.to_object_row(3, significance={"significance_current": "problem"})


def test_fold_is_present_only() -> None:
    off = hard_fault_snap(OFF)
    reg: dict = {}
    assert off.significance is None
    assert main._significance_fold(reg, off) is None
    assert "sig" not in reg, "a flag-off registration never carries a fold"
    on = hard_fault_snap(ON)
    cols = main._significance_fold(reg, on)
    assert cols is not None and cols["significance_current"] == "problem"
    assert cols["problem_basis"] == "hard_fault" and cols["significance_peak"] == "problem"
    assert isinstance(reg["sig"], S.SignificanceFold)


def test_peak_never_falls_on_a_registration() -> None:
    snap = hard_fault_snap()
    reg: dict = {}
    first = main._significance_fold(reg, snap)
    aged = replace(snap, significance=S.SignificanceState("under_watch", "", None, None, None))
    later = main._significance_fold(reg, aged)
    assert first is not None and later is not None
    assert later["significance_current"] == "under_watch" and later["problem_basis"] == ""
    assert later["significance_peak"] == "problem"
    assert later["reclass_reason"] == "evidence_aged"
    assert later["problem_since"] == first["problem_since"] is not None
    assert later["first_fault_at"] == first["first_fault_at"] is not None


# ── flag-off identity (plan §5.3-5.5) ────────────────────────────────────────
# The scripted sequence runs in a fresh interpreter (significance_persist_script:
# the engine keeps per-tenant state no test resets), once per configuration.

@pytest.fixture(scope="module")
def seq_off() -> dict:
    return P.run_isolated(old_text=True)


@pytest.fixture(scope="module")
def seq_on() -> dict:
    return P.run_isolated(significance=True)


def _rows(seq: dict, table: str) -> list[dict]:
    return [r for t, _tok, r in seq["writes"] if t == table]


def _touches(seq: dict) -> list[dict]:
    """corr_current rows with no corr_objects row under the same token: the touch."""
    obj_toks = {tok.rsplit(":", 1)[0] for t, tok, _ in seq["writes"] if t == "netops.corr_objects"}
    return [r for t, tok, r in seq["writes"]
            if t == "netops.corr_current" and tok.rsplit(":", 1)[0] not in obj_toks]


# RCA claims C4-2 added ONE key to every Decision-plane row (`fault_claim`, the
# case's Fault claim; outside the blob and every hash). The pinned digests stay
# the PR 4b ones: the sequence is compared with that key removed, so any OTHER
# byte that moved still fails, and the key itself is checked on its own.
C4_ROW_KEYS = ("fault_claim",)
C4_ROW_TABLES = ("netops.corr_objects", "netops.corr_current")


def _digest_before_c4(seq: dict) -> str:
    h = hashlib.sha256()
    for table, token, row in seq["writes"]:
        if table in C4_ROW_TABLES:
            row = {k: v for k, v in row.items() if k not in C4_ROW_KEYS}
        h.update(json.dumps([table, token, row], sort_keys=True, default=str).encode())
        h.update(b"\n")
    return h.hexdigest()


def _assert_c4_keys(seq: dict) -> None:
    for table, _tok, row in seq["writes"]:
        if table in C4_ROW_TABLES:
            assert row.get("fault_claim") in claims.FAULT_CLAIMS, (table, row.get("fault_claim"))
        else:
            assert "fault_claim" not in row, f"{table} rows must not carry the claim"


@pytest.mark.usefixtures("legacy_rules")
def test_flag_off_persist_sequence_is_the_pre_change_rows_and_tokens(seq_off: dict) -> None:
    assert len(seq_off["writes"]) == 29
    assert _digest_before_c4(seq_off) == FLAG_OFF_SEQUENCE_DIGEST
    _assert_c4_keys(seq_off)
    for _table, _tok, row in seq_off["writes"]:
        assert not set(COLS) & set(row), "a flag-off row carries a significance key"


@pytest.mark.usefixtures("legacy_rules")
def test_flag_off_two_tenant_sequence_is_the_pre_change_one() -> None:
    two = P.run_isolated(tenants=("t1", "t2"), old_text=True)
    assert len(two["writes"]) == 58
    assert _digest_before_c4(two) == FLAG_OFF_SEQUENCE_DIGEST_TWO_TENANTS
    _assert_c4_keys(two)


def test_the_digest_still_catches_any_other_moved_byte(seq_off: dict) -> None:
    """MUTANT: the key-stripping comparison must not hide a change elsewhere."""
    table, tok, row = seq_off["writes"][0]
    moved = dict(seq_off, writes=[[table, tok, dict(row, top_confidence=-1)]] + seq_off["writes"][1:])
    assert _digest_before_c4(moved) != FLAG_OFF_SEQUENCE_DIGEST


def test_the_sequence_exercises_every_write_path(seq_off: dict) -> None:
    """The digest is only worth something if the script reaches each path the fold
    is wired into: a new object, a re-version, a heartbeat touch, a cap close and a
    quiesce close."""
    objs = _rows(seq_off, "netops.corr_objects")
    assert [(r["state"], r["version"]) for r in objs] == [
        ("open", 1), ("open", 2), ("open", 1), ("closed", 3), ("closed", 2)]
    assert len(_rows(seq_off, "netops.corr_current")) == len(objs) + 1
    assert len(_touches(seq_off)) == 1


def test_flag_off_seed_sql_is_the_pre_change_string(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(main, "CORR_OWNERSHIP_SEED_HORIZON_S", 86400.0)
    monkeypatch.setattr(main, "CORR_OWNERSHIP_SEED_MAX", 2000)
    assert main._seed_sql(("t1", "t-2")) == FLAG_OFF_SEED_SQL
    assert main._seed_sql(("t1", "t-2"), significance=False) == FLAG_OFF_SEED_SQL
    on = main._seed_sql(("t1", "t-2"), significance=True)
    assert on.replace(main._SEED_SIGNIFICANCE_COLUMNS, "") == FLAG_OFF_SEED_SQL, \
        "the flag-on query only adds columns; scope, horizon and cap are the same string"
    for col in ("significance_current", "significance_peak", "reclass_reason",
                "problem_since_ms", "first_fault_at_ms", "first_impact_at_ms", "engine_version"):
        assert col in on


# ── flag on: the writer ──────────────────────────────────────────────────────

def _sig_cols(row: dict) -> dict:
    return {k: row[k] for k in COLS}


def test_every_written_row_carries_the_columns_with_the_flag_on(seq_on: dict) -> None:
    objs = _rows(seq_on, "netops.corr_objects")
    cur = _rows(seq_on, "netops.corr_current")
    assert [(r["state"], r["version"]) for r in objs] == [
        ("open", 1), ("open", 2), ("open", 1), ("closed", 3), ("closed", 2)]
    for r in objs + cur:
        assert set(COLS) <= set(r), (r["state"], r["version"])
        assert r["engine_version"] == engine.engine_version(ON)
    core = [r for r in objs if r["correlation_id"] == objs[0]["correlation_id"]]
    v1, v2, closed = core
    assert (v1["significance_current"], v1["significance_peak"], v1["reclass_reason"]) == (
        "under_watch", "under_watch", "")
    assert v1["problem_since"] is None and v1["first_fault_at"] is not None
    assert (v2["significance_current"], v2["problem_basis"], v2["significance_peak"]) == (
        "problem", "hard_fault", "problem")
    assert v2["reclass_reason"] == "evidence_added"
    assert v2["problem_since"] is not None
    assert v2["first_fault_at"] == v1["first_fault_at"], "minimum across versions"
    assert closed["significance_peak"] == "problem", "a terminal row carries the peak"
    # Each corr_current row carries exactly what its corr_objects row carries.
    by_key = {(r["correlation_id"], r["version"], r["state"]): r for r in objs}
    for r in cur:
        if (r["correlation_id"], r["version"], r["state"]) in by_key:
            assert _sig_cols(r) == _sig_cols(by_key[(r["correlation_id"], r["version"], r["state"])])


def test_the_heartbeat_touch_carries_the_columns(seq_on: dict) -> None:
    """corr_current is latest-row-wins: the touch row IS the row Command Center reads
    afterwards, so it must carry the columns of the version it refreshes."""
    (touch,) = _touches(seq_on)
    cur = _rows(seq_on, "netops.corr_current")
    prior = [r for r in cur if r is not touch and r["correlation_id"] == touch["correlation_id"]
             and r["version"] == touch["version"]]
    assert prior
    assert set(touch) == set(prior[-1]), "the touch row's column set equals the version row's"
    assert _sig_cols(touch) == _sig_cols(prior[-1])
    assert touch["significance_current"] == "problem" and touch["significance_peak"] == "problem"


# In-process persist scenarios. Each test uses its OWN tenant names: the engine's
# per-tenant state outlives a test (see significance_persist_script).

@pytest.fixture
def persist(monkeypatch: pytest.MonkeyPatch) -> Iterator[P.RecordingCH]:
    stub = P.RecordingCH()
    monkeypatch.setattr(main, "ch", stub)
    monkeypatch.setattr(main, "OPEN_OBJECTS", {})
    monkeypatch.setattr(main, "ENGINE_CFG", ON)
    monkeypatch.setattr(main, "CORR_VERSION_HEARTBEAT_S", 900.0)
    monkeypatch.setattr(main, "CORR_HEARTBEAT_TOUCH_ONLY", True)
    monkeypatch.setattr(main, "CORR_VERSION_KEEPALIVE_S", 21600.0)
    main.WINDOW_BUFFER.clear()
    main._BUFFERED_IDS.clear()
    try:
        yield stub
    finally:
        main.WINDOW_BUFFER.clear()
        main._BUFFERED_IDS.clear()


def _live(tenant: str, kind: str, off: float, sev: Severity, now: datetime) -> Signal:
    return replace(P._sig(tenant, kind, "core-1", 0.0, sev), ts=now + timedelta(seconds=off),
                   native_id=f"live|{tenant}|{kind}|{off}|{sev.value}")


def _open_then_touch(stub: P.RecordingCH, tenant: str) -> list[dict]:
    """Open a Problem, then serve a heartbeat as a touch; returns the corr_current rows."""
    now = datetime.now(timezone.utc)
    main.buffer_signal(_live(tenant, "link_state_change", -60, Severity.CRIT, now))
    main.buffer_signal(_live(tenant, "device_resource_anomaly", -55, Severity.CRIT, now))
    asyncio.run(main.engine_cycle())
    (reg,) = [r for r in main.OPEN_OBJECTS.values() if r["snapshot"].tenant_id == tenant]
    reg["last_persist"] = now - timedelta(seconds=1000)
    t0 = main.VERSIONS_HEARTBEAT_TOUCHED
    main.buffer_signal(_live(tenant, "link_state_change", -10, Severity.CRIT, now))
    asyncio.run(main.engine_cycle())
    assert main.VERSIONS_HEARTBEAT_TOUCHED == t0 + 1, "the scenario must reach the touch"
    return [r for t, _, r in stub.writes if t == "netops.corr_current" and r["tenant_id"] == tenant]


def test_a_live_touch_row_keeps_the_columns(persist: P.RecordingCH) -> None:
    before, touch = _open_then_touch(persist, "touch-live")
    assert set(touch) == set(before)
    assert _sig_cols(touch) == _sig_cols(before)
    assert touch["significance_current"] == "problem"


def test_a_touch_without_the_dict_would_blank_the_columns(persist: P.RecordingCH,
                                                          monkeypatch: pytest.MonkeyPatch) -> None:
    """MUTANT: drop the dict on the touch path and the touch row lacks the seven keys —
    ClickHouse fills them with '' / NULL and, latest-row-wins, the Problem the version
    before it wrote disappears from corr_current. The test above catches exactly that."""
    real = main._touch_current

    async def no_sig(snap, version, state, content_hash, significance=None):  # type: ignore[no-untyped-def]
        await real(snap, version, state, content_hash)

    monkeypatch.setattr(main, "_touch_current", no_sig)
    before, touch = _open_then_touch(persist, "touch-mutant")
    assert set(COLS) <= set(before)
    assert not set(COLS) & set(touch), "without the dict the touch would blank the columns"


# ── §3a: two tenants, the same entity ids ────────────────────────────────────

def test_two_tenants_with_the_same_entity_keep_independent_peaks(persist: P.RecordingCH) -> None:
    now = datetime.now(timezone.utc)
    for t in ("iso-a", "iso-b"):
        main.buffer_signal(_live(t, "link_state_change", -60, Severity.WARN, now))
        main.buffer_signal(_live(t, "device_resource_anomaly", -58, Severity.WARN, now))
    asyncio.run(main.engine_cycle())
    main.buffer_signal(_live("iso-a", "link_state_change", -20, Severity.CRIT, now))
    asyncio.run(main.engine_cycle())

    regs = {r["snapshot"].tenant_id: r for r in main.OPEN_OBJECTS.values()}
    assert set(regs) == {"iso-a", "iso-b"} and regs["iso-a"] is not regs["iso-b"]
    assert regs["iso-a"]["sig"].peak == "problem"
    assert regs["iso-b"]["sig"].peak == "under_watch", "tenant a's Problem never raises b's peak"
    rows = [r for t, _, r in persist.writes if t in ("netops.corr_objects", "netops.corr_current")]
    a = [r for r in rows if r["tenant_id"] == "iso-a"]
    b = [r for r in rows if r["tenant_id"] == "iso-b"]
    assert a and b
    assert {r["correlation_id"] for r in a}.isdisjoint({r["correlation_id"] for r in b})
    assert a[-1]["significance_peak"] == "problem" and a[-1]["problem_since"] is not None
    assert all(r["significance_peak"] == "under_watch" and r["problem_since"] is None for r in b)

# ── the ownership seed ───────────────────────────────────────────────────────

SEED_CID = "6f1c2a3e-0000-4000-8000-00000000c4c4"


def _seed_row(tenant: str, cid: str = SEED_CID, **sig: object) -> dict:
    return {
        "tenant_id": tenant, "correlation_id": cid, "version": 4,
        "window_start_ms": ms(-300), "window_end_ms": ms(300),
        "affected": json.dumps({"devices": ["core-1"]}), "created_at_ms": ms(0),
        "top_hypothesis": "", "verdict_tier": "undetermined", **sig,
    }


def _full_sig() -> dict:
    return {"significance_current": "under_watch", "significance_peak": "problem",
            "reclass_reason": "evidence_aged", "problem_since_ms": ms(10),
            "first_fault_at_ms": str(ms(5)), "first_impact_at_ms": None,
            "engine_version": "3.13.0+cfg.0123456789ab"}


@pytest.fixture
def seed_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(main, "OPEN_OBJECTS", {})


def test_seed_continues_the_fold_with_the_flag_on(seed_env: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(main, "ENGINE_CFG", ON)
    assert main._seed_register(_seed_row("t1", **_full_sig()), T, frozenset({"t1"}))
    f = main.OPEN_OBJECTS[SEED_CID]["sig"]
    assert (f.current, f.peak, f.reclass_reason, f.engine_ver, f.evaluated) == (
        "under_watch", "problem", "evidence_aged", "3.13.0+cfg.0123456789ab", False)
    assert f.problem_since == T + timedelta(seconds=10)
    assert f.first_fault_at == T + timedelta(seconds=5), "a quoted 64-bit integer reads too"
    assert f.first_impact_at is None
    # The first adopted version folds onto it: another engine version → registry_revision.
    snap = hard_fault_snap()
    cols = main._significance_fold(main.OPEN_OBJECTS[SEED_CID], snap)
    assert cols is not None
    assert cols["significance_current"] == "problem" and cols["significance_peak"] == "problem"
    assert cols["reclass_reason"] == "registry_revision"
    assert cols["problem_since"] == ms(10), "the seeded minimum survives the handoff"


def test_seed_validates_every_column(seed_env: None, monkeypatch: pytest.MonkeyPatch) -> None:
    """Zero trust: a ClickHouse row is input."""
    monkeypatch.setattr(main, "ENGINE_CFG", ON)
    bad = {"significance_current": "problem", "significance_peak": "<script>",
           "reclass_reason": "because", "problem_since_ms": "yesterday",
           "first_fault_at_ms": True, "first_impact_at_ms": -5, "engine_version": "x" * 500}
    assert main._seed_register(_seed_row("t1", **bad), T, frozenset({"t1"}))
    f = main.OPEN_OBJECTS[SEED_CID]["sig"]
    assert (f.current, f.peak, f.reclass_reason, f.engine_ver) == ("problem", "problem", "", "")
    assert f.problem_since is f.first_fault_at is f.first_impact_at is None
    assert main._seed_significance({"significance_current": 3}) is None
    assert main._seed_significance({}) is None, "a pre-4c / flag-off row seeds no fold"


@pytest.mark.usefixtures("legacy_rules")
def test_seed_reads_nothing_with_the_flag_off(seed_env: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(main, "ENGINE_CFG", OFF)
    assert main.ENGINE_CFG.significance is False
    assert main._seed_register(_seed_row("t1", **_full_sig()), T, frozenset({"t1"}))
    assert "sig" not in main.OPEN_OBJECTS[SEED_CID]


def test_one_tenants_seed_never_reads_another_tenants_rows(seed_env: None,
                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    """§3a: the query is scoped to the owned tenants, and a row outside the scope is
    refused before any column of it is read."""
    monkeypatch.setattr(main, "ENGINE_CFG", ON)
    sql = main._seed_sql(("tenant-a",), significance=True)
    assert "WHERE tenant_id IN ('tenant-a')" in sql and "tenant-b" not in sql
    other = "6f1c2a3e-0000-4000-8000-00000000b0b0"
    assert not main._seed_register(_seed_row("tenant-b", other, **_full_sig()), T,
                                   frozenset({"tenant-a"}))
    assert other not in main.OPEN_OBJECTS
    assert main._seed_register(_seed_row("tenant-a", **{**_full_sig(), "significance_peak": "under_watch"}),
                               T, frozenset({"tenant-a"}))
    assert main.OPEN_OBJECTS[SEED_CID]["sig"].peak == "under_watch"
    assert set(main.OPEN_OBJECTS) == {SEED_CID}


# ── replay ───────────────────────────────────────────────────────────────────

def _stored(snap: ObjectSnapshot, blob: str | None = None) -> StoredObject:
    row = snap.to_object_row(1)
    if blob is not None:
        row["hypotheses"] = blob
    return StoredObject.from_rows(row, snap.to_edge_rows(1))


def _window() -> list[Signal]:
    return O.expand(O.load_fixture("14-fault-beyond-planned-impact")["windows"]["a"])


def test_stored_significance_reads_the_block() -> None:
    assert _stored(hard_fault_snap(OFF)).significance() is None
    assert _stored(hard_fault_snap(ON)).significance() == {"current": "problem", "basis": "hard_fault"}
    blob = json.loads(hard_fault_snap(ON).hypotheses_blob())
    blob["significance"] = ["problem"]
    assert _stored(hard_fault_snap(ON), json.dumps(blob)).significance() == {
        "current": "['problem']", "basis": ""}


def test_a_flag_on_object_replays_clean_under_the_flag_on_config() -> None:
    report = replay(_stored(hard_fault_snap(ON)), _window())
    assert report.engine_pin_match, report.differences
    assert report.clean, report.differences


def test_a_flag_off_object_replays_clean_and_compares_nothing() -> None:
    report = replay(_stored(hard_fault_snap(OFF)), _window())
    assert report.engine_pin_match and report.clean, report.differences


def test_replay_names_a_moved_current_or_basis() -> None:
    snap = hard_fault_snap(ON)
    blob = json.loads(snap.hypotheses_blob())
    blob["significance"] = {"current": "under_watch", "basis": ""}
    report = replay(_stored(snap, json.dumps(blob, separators=(",", ":"), sort_keys=True)), _window())
    assert not report.clean
    assert "significance.current: stored 'under_watch' vs replay 'problem'" in report.differences
    assert "significance.basis: stored '' vs replay 'hard_fault'" in report.differences


def test_an_explicit_config_is_never_overridden() -> None:
    report = replay(_stored(hard_fault_snap(ON)), _window(), cfg=OFF)
    assert not report.engine_pin_match
    assert "significance: stored problem/hard_fault, replay none" in report.differences
    report = replay(_stored(hard_fault_snap(OFF)), _window(), cfg=ON)
    assert "significance: none stored, replay problem/hard_fault" in report.differences


@pytest.mark.parametrize("process_flag", [False, True])
def test_replay_catalog_follows_the_stored_object_not_the_process_flag(process_flag: bool) -> None:
    # PR 4c + 4d together: stage [6] reads `catalog.significance`, and replay builds
    # its catalog from the config it chose for the stored object, never from the
    # replaying process's CORR_SIGNIFICANCE. So a flag-on object replays with a
    # flag-on catalog and a flag-off object with a flag-off one, and run_window
    # never sees a config/catalog mismatch.
    import signals
    was = signals.significance_enabled()
    signals.set_significance(process_flag)
    try:
        before = engine.significance_catalog_mismatch_total()
        on = replay(_stored(hard_fault_snap(ON)), _window())
        off = replay(_stored(hard_fault_snap(OFF)), _window())
        assert on.clean and on.catalog_pin_match, on.differences
        assert off.clean and off.catalog_pin_match, off.differences
        assert engine.significance_catalog_mismatch_total() == before
    finally:
        signals.set_significance(was)
