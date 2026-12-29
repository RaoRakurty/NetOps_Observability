# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""A trace or a routing pair gives a direction to its owner's devices only (CLAUDE.md 3a).

Two tenants often use the same private addresses, and may use the same device names. The
trace and routing files hold every tenant's rows, so the engine must read them per owner.
"""
from __future__ import annotations

import asyncio
import json
from dataclasses import replace
from datetime import datetime, timezone

import pytest

import main
from directed_topology import Verdict
from test_prune_buffer_156 import mk

ACME, GLOBEX = "acme", "globex"
TRACE = {"hops": ["10.0.0.1", "10.0.0.2"]}
PAIR = {"from": "core", "to": "edge"}


@pytest.fixture
def directions(monkeypatch, tmp_path):
    """directions(traces, pairs)[tenant]: the answer for that tenant's core and edge, through
    the epoch preparation the engine runs. Both tenants use the same names and addresses."""
    monkeypatch.setattr(main, "OPEN_OBJECTS", {})
    for name, value in (("_probe_paths", []), ("_probe_paths_mtime", -1.0), ("_routing_dir", []),
                        ("_routing_dir_mtime", -1.0), ("_er_mtime", -1.0), ("_resolver_cache", {}),
                        ("_resolver_cache_mtime", -2.0), ("_FLOW_DIR", {})):
        monkeypatch.setattr(main, name, value)
    main.WINDOW_BUFFER.clear()
    main._BUFFERED_IDS.clear()

    def file(name, content):
        path = tmp_path / name
        path.write_text(json.dumps(content))
        return str(path)

    def ask(traces, pairs, tenants=(ACME, GLOBEX)):
        monkeypatch.setattr(main, "ENTITY_RESOLVER_FILE", file("resolver.json", {"devices": [
            {"tenant_id": t, "device": name, "mgmt_ip": ip}
            for t in tenants for name, ip in (("core", "10.0.0.1"), ("edge", "10.0.0.2"))]}))
        monkeypatch.setattr(main, "PROBE_PATHS_FILE", file("paths.json", traces))
        monkeypatch.setattr(main, "ROUTING_DIRECTION_FILE", file("routing.json", pairs))
        now = datetime.now(timezone.utc)
        for i, t in enumerate(tenants):
            main.WINDOW_BUFFER.append(replace(mk(i, 0), tenant_id=t, ts=now))

        async def prepare():
            epoch = await main._begin_epoch(now)
            try:
                return {t: ctx[2].orient("core", "edge").verdict if ctx[2] else Verdict.UNKNOWN
                        for t, ctx in epoch.ctx.items()}
            finally:
                main._close_epoch(epoch)
        return asyncio.run(prepare())

    yield ask
    main.WINDOW_BUFFER.clear()
    main._BUFFERED_IDS.clear()


def test_a_trace_directs_only_its_owners_devices(directions):
    assert directions([{**TRACE, "tenant_id": ACME}], []) == {
        ACME: Verdict.A_UPSTREAM, GLOBEX: Verdict.UNKNOWN}


def test_a_routing_pair_directs_only_its_owners_devices(directions):
    assert directions([], [{**PAIR, "tenant_id": ACME}]) == {
        ACME: Verdict.A_UPSTREAM, GLOBEX: Verdict.UNKNOWN}


def test_two_tenants_with_opposite_traces_each_keep_their_own_answer(directions):
    assert directions([{**TRACE, "tenant_id": ACME}, {"hops": TRACE["hops"][::-1], "tenant_id": GLOBEX}], []) == {
        ACME: Verdict.A_UPSTREAM, GLOBEX: Verdict.B_UPSTREAM}


@pytest.mark.parametrize("owner", [{}, {"tenant_id": ""}, {"tenant_id": "global"}, {"tenant_id": None}])
def test_a_row_without_an_owner_belongs_to_the_platform_only(directions, owner):
    """Never to every tenant. An export written before the owner was recorded reads like this."""
    assert set(directions([{**TRACE, **owner}], [{**PAIR, **owner}]).values()) == {Verdict.UNKNOWN}


def test_the_platform_scope_still_reads_its_own_rows(directions):
    assert directions([TRACE], [], tenants=("",)) == {"": Verdict.A_UPSTREAM}


@pytest.mark.parametrize("bad", [7, ["acme"], {"t": "acme"}, True])
def test_a_malformed_owner_directs_nobody(directions, bad):
    assert directions([{**TRACE, "tenant_id": bad}, "not a row"], [{**PAIR, "tenant_id": bad}, 3],
                      tenants=("", ACME)) == {"": Verdict.UNKNOWN, ACME: Verdict.UNKNOWN}


def test_traffic_volume_gives_no_direction(directions, monkeypatch):
    """A download makes the server's side send most of the bytes. That says nothing about
    which of two devices broke the other, for the owner of the flows or for anyone else."""
    for owner in (ACME, ""):
        monkeypatch.setattr(main, "_FLOW_DIR", {owner: {("core", "edge"): 1e9}})
        assert directions([], []) == {ACME: Verdict.UNKNOWN, GLOBEX: Verdict.UNKNOWN}
