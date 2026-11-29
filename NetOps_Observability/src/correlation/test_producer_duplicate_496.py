# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""Tracker 496: a PRODUCER-side duplicate must not write a second corr_signals row.

Measured on the lab, 2026-11-24 20:59:56: one threat-detection scan's 15
security findings were consumed TWICE, 85 ms apart — first 9 of them, then all
15 — and corr_signals (plain MergeTree) kept 9 duplicate rows. The security
producer (internal/secbus) is at-least-once by contract: when the bus bridge
accepts part of a batch and then errors, it retries the WHOLE batch, so the same
deterministic signal_id arrives again as a NEW Kafka message. The batcher's
commit guard only covers redelivery of UNCOMMITTED offsets and is cleared on
every commit, so a duplicate arriving after the commit used to land.
"""
from __future__ import annotations

import asyncio

import pytest

import main

TABLE = "netops.corr_signals"


class _FakeCH:
    def __init__(self) -> None:
        self.rows: list[dict] = []

    async def insert(self, table, rows, dedup_token=""):
        self.rows.extend(rows)
        return True


def _row(sig: str, tenant: str = "t1", **extra) -> dict:
    return {"signal_id": sig, "tenant_id": tenant, **extra}


@pytest.fixture
def fake(monkeypatch):
    f = _FakeCH()
    monkeypatch.setattr(main, "ch", f)
    return f


def test_partial_publish_then_full_retry_after_commit_writes_each_finding_once(fake):
    """The measured shape: 9 of 15 delivered and committed, then the producer
    retries all 15 as new messages. 15 rows, not 24."""
    before = main.BATCH_ROWS_LANDED_DEDUPED

    async def scenario():
        b = main.CHBatcher()
        ids = [f"sec-{i:02d}" for i in range(15)]
        for sig in ids[:9]:                      # the partially accepted publish
            await b.add(TABLE, _row(sig, ingest_ts="20:59:56.164"))
        await b.flush()
        b.note_committed()                       # their offsets committed
        for sig in ids:                          # the producer's full retry
            await b.add(TABLE, _row(sig, ingest_ts="20:59:56.249"))
        await b.flush()
        return ids

    ids = asyncio.run(scenario())
    got = [r["signal_id"] for r in fake.rows]
    assert sorted(got) == ids, f"producer retry duplicated rows: {sorted(got)}"
    assert len(got) == len(set(got)) == 15
    assert main.BATCH_ROWS_LANDED_DEDUPED - before == 9


def test_pre_fix_shape_is_what_the_commit_guard_alone_lets_through(fake, monkeypatch):
    """Regression witness: with the landed guard disabled (bound 0) the same
    sequence writes the 9 duplicates the lab recorded — the commit guard alone
    does not cover a producer duplicate after a commit."""
    monkeypatch.setattr(main, "CORR_BATCH_LANDED_GUARD_MAX", 0)

    async def scenario():
        b = main.CHBatcher()
        for i in range(9):
            await b.add(TABLE, _row(f"sec-{i:02d}"))
        await b.flush()
        b.note_committed()
        for i in range(15):
            await b.add(TABLE, _row(f"sec-{i:02d}"))
        await b.flush()

    asyncio.run(scenario())
    assert len(fake.rows) == 24


def test_same_signal_id_in_another_tenant_still_lands(fake):
    """§3a: the guard is tenant-qualified; one tenant's landed id never
    suppresses another tenant's row."""
    async def scenario():
        b = main.CHBatcher()
        await b.add(TABLE, _row("sig-X", tenant="t1"))
        await b.flush()
        b.note_committed()
        await b.add(TABLE, _row("sig-X", tenant="t2"))
        await b.flush()

    asyncio.run(scenario())
    assert [(r["tenant_id"], r["signal_id"]) for r in fake.rows] == [("t1", "sig-X"), ("t2", "sig-X")]


def test_rows_without_a_signal_id_are_not_remembered_across_commits(fake):
    """Content-hash identities are only a replay guard inside one commit window;
    identical content written again after a commit is genuinely new data for a
    table without a deterministic id."""
    async def scenario():
        b = main.CHBatcher()
        await b.add("netops.other", {"tenant_id": "t1", "v": 1})
        await b.flush()
        b.note_committed()
        await b.add("netops.other", {"tenant_id": "t1", "v": 1})
        await b.flush()

    asyncio.run(scenario())
    assert len(fake.rows) == 2


def test_the_landed_guard_is_bounded_and_evicts_oldest_first(fake, monkeypatch):
    monkeypatch.setattr(main, "CORR_BATCH_LANDED_GUARD_MAX", 3)

    async def scenario():
        b = main.CHBatcher()
        for i in range(5):
            await b.add(TABLE, _row(f"s{i}"))
        await b.flush()
        b.note_committed()
        assert len(b._landed[TABLE]) == 3
        await b.add(TABLE, _row("s0"))   # evicted -> lands again (bounded memory)
        await b.add(TABLE, _row("s4"))   # still remembered -> deduped
        await b.flush()

    asyncio.run(scenario())
    assert [r["signal_id"] for r in fake.rows] == ["s0", "s1", "s2", "s3", "s4", "s0"]


def test_landed_dedup_counter_is_on_metrics():
    text = main._metrics_text()
    line = next(ln for ln in text.splitlines()
                if ln.startswith('corr_signal_batch{event="rows_landed_deduped"}'))
    assert int(line.rsplit(" ", 1)[1]) >= 0
