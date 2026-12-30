# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""A case whose fault lasts stays open. On 2026-12-29 one closed 25 minutes into an outage of
16 hours: a tunnel that stays down sends nothing, and a quiet case was closed by the clock."""
from __future__ import annotations

import asyncio
import json
import os
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

import main
from engine import AffectedHistory, EngineConfig, run_window
from network_state import NetworkState
from shared_cause_shadow import SharedCauseShadow
from signals import EntityType
from test_affected_monotone_187 import (
    lifecycle,  # noqa: F401 — the fixture: a cycle over an empty window
)
from test_archive_slice import CAT
from test_lane_soak import lane_signal

A, B = "10.0.0.1/net-one|10.0.0.2/net-one", "10.0.0.1/net-one|10.0.0.3/net-one"
LONG_AGO = 10_000


@pytest.fixture()
def quiet(lifecycle, monkeypatch, tmp_path):  # noqa: F811
    """One open case about tunnel A that nothing has mentioned for hours. Returns a function
    that runs one cycle with the given state of the network and says what became of it."""
    ch, touched = lifecycle, []
    now = datetime.now(timezone.utc)
    lost = [replace(lane_signal(kind, A, offset_s=s, now=now - timedelta(seconds=LONG_AGO), entity_type=EntityType.PATH),
                    attrs={"tunnel_id": f"{A}@ci"})
            for s, kind in ((0, "controller_bfd_down"), (5, "controller_tunnel_state"))]
    (snap,) = run_window(tuple(lost), CAT, (), EngineConfig())
    history = AffectedHistory()
    history.note(snap.affected())
    reg = {"version": 1, "hash": "h", "material": "m", "last_seen": now - timedelta(seconds=LONG_AGO), "last_persist": now,
           "last_version": now, "snapshot": snap, "opened_at": now, "affected_hist": history}
    main.OPEN_OBJECTS[snap.correlation_id] = reg
    monkeypatch.setattr(main, "CORR_QUIESCE_S", 900.0)
    monkeypatch.setattr(main, "CORR_HOLD_WHILE_DOWN", True)
    monkeypatch.setattr(main, "NETWORK_STATE", NetworkState(tmp_path / "facts.json"))
    monkeypatch.setattr(main, "QUIET_STILL_DOWN", {"held": 0, "closed": 0})
    tenant = snap.tenant_id
    inserted = ch.insert_detailed

    async def insert(table, rows, dedup_token=""):
        rows = list(rows)
        if table == "netops.corr_current":
            touched.append((dedup_token, rows[0]["state"]))
        return await inserted(table, rows, dedup_token)

    monkeypatch.setattr(ch, "insert_detailed", insert)

    def cycle(*rows, as_of=now):
        state = main.NETWORK_STATE
        state.path.write_text(json.dumps({"as_of": as_of.isoformat(), "facts": [
            {"tenant_id": tenant, "fact": "tunnel", **r} for r in rows]}), encoding="utf-8")
        os.utime(state.path, (state._mtime + 10, state._mtime + 10))
        asyncio.run(main.engine_cycle())
        return "open" if snap.correlation_id in main.OPEN_OBJECTS else "closed"

    cycle.reg, cycle.touched, cycle.versions, cycle.now = reg, touched, ch.objects, now
    return cycle


DOWN = {"tunnel": A, "state": "down"}


def test_a_lasting_fault_keeps_its_case(quiet):
    assert quiet(DOWN) == "open"
    assert main.QUIET_STILL_DOWN == {"held": 1, "closed": 0}
    assert quiet.versions == [] and [s for _, s in quiet.touched] == ["open"]      # its row stays current, no new version


def test_it_closes_once_the_network_says_it_works(quiet):
    assert quiet(DOWN) == "open"
    quiet.reg["last_seen"] -= timedelta(seconds=901)
    assert quiet({"tunnel": A, "state": "up"}) == "closed"
    assert [r["state"] for r in quiet.versions] == ["closed"] and main.QUIET_STILL_DOWN["closed"] == 0


@pytest.mark.parametrize("rows", [(), ({"tunnel": B, "state": "down"},), ({"tunnel": A, "state": "at rest"},),
                                  ({**DOWN, "tenant_id": "someone-else"},)],
                         ids=["nothing-known", "another-tunnel", "shut-on-purpose", "another-tenant"])
def test_it_closes_when_its_own_fault_is_not_reported_down(quiet, rows):
    assert quiet(*rows) == "closed" and main.QUIET_STILL_DOWN["held"] == 0


def test_an_old_reading_holds_nothing(quiet):
    assert quiet(DOWN, as_of=quiet.now - timedelta(hours=1)) == "closed"


def test_every_hold_is_a_write_of_its_own(quiet):
    """The store drops a repeated token. Then the row would age and the daily sweep close it."""
    for _ in range(3):
        assert quiet(DOWN) == "open"
        quiet.reg["last_seen"] -= timedelta(seconds=901)
    tokens = [t for t, _ in quiet.touched]
    assert len(tokens) == 3 == len(set(tokens))


def test_a_long_hold_writes_a_version_in_time(quiet):
    """An open case without a new version falls out of the horizons (CORR_VERSION_KEEPALIVE_S)."""
    quiet.reg["last_version"] -= timedelta(seconds=main.CORR_VERSION_KEEPALIVE_S)
    assert quiet(DOWN) == "open"
    assert [(r["state"], r["version"]) for r in quiet.versions] == [("open", 2)] and quiet.reg["version"] == 2


def test_a_tunnel_that_left_the_last_picture_still_counts(quiet):
    """The last picture holds only the newest events. The case remembers all it ever named."""
    quiet.reg["affected_hist"].note({"paths": [f"{B}@ci"]})
    assert quiet({"tunnel": B, "state": "down"}) == "open"


def test_off_nothing_is_asked(quiet, monkeypatch):
    monkeypatch.setattr(main, "CORR_HOLD_WHILE_DOWN", False)
    assert quiet(DOWN) == "closed" and main.QUIET_STILL_DOWN == {"held": 0, "closed": 0}


def test_in_shadow_the_closing_is_counted(quiet, monkeypatch):
    monkeypatch.setattr(main, "CORR_HOLD_WHILE_DOWN", False)
    monkeypatch.setattr(main, "SHARED_CAUSE_SHADOW", SharedCauseShadow(main.NETWORK_STATE, enabled=True))
    assert quiet(DOWN) == "closed" and main.QUIET_STILL_DOWN == {"held": 0, "closed": 1}


def test_a_failure_of_the_question_closes_as_before(quiet, monkeypatch):
    def broken(*_a, **_k):
        raise RuntimeError("no answer")
    monkeypatch.setattr(main.NETWORK_STATE, "still_down", broken)
    assert quiet(DOWN) == "closed" and main.NETWORK_STATE.errors == 1


def test_the_counters_are_exported():
    text = main._metrics_text()
    for outcome in ("held", "closed"):
        assert f'corr_quiet_case_still_down_total{{outcome="{outcome}"}}' in text
    assert "# TYPE corr_network_state_errors_total counter" in text
