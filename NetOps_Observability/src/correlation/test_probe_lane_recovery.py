# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""The recovery of a check through the real probe handler: what is stored and what the
engine's window gets (3.18.0)."""
from __future__ import annotations

from datetime import datetime

import pytest

from check_recovery import LOSS_CLEAR, MONITORING_STATUS, CheckRecovery
from test_group_a_events import _now, lane  # noqa: F401 - the fixture


def result(s: float, ok: bool, **more) -> dict:
    return {"kind": "icmp", "prober": "prober-dal", "target": "10.60.10.10", "ok": ok, "rtt_ms": 0.0, "interval_s": 30,
            "loss_pct": 0.0 if ok else 100.0, "ts": _now(s), "tenant_id": "t_a",
            "probe_intent": "customer_path", "vantage_type": "private_location", **more}


@pytest.fixture()
def fresh(lane, monkeypatch):  # noqa: F811
    main, send = lane
    window: list = []
    monkeypatch.setattr(main, "CHECK_RECOVERY", CheckRecovery())
    monkeypatch.setattr(main, "buffer_signal", window.append)
    return main, lambda handler, events: (window, send(handler, events)[1])


def test_a_recovery_is_stored_and_trusted_like_the_failure(fresh):
    main, run = fresh
    out, stored = run(main.handle_probe, [result(0, False), *(result(s, True) for s in (30, 60, 90, 120))])
    assert stored.count("probe_loss") == 1 and stored.count(LOSS_CLEAR) == 1
    clear = next(s for s in out if s.kind == LOSS_CLEAR)
    fault = next(s for s in out if s.kind == "probe_loss")
    assert clear.entity_id == fault.entity_id and clear.tenant_id == fault.tenant_id
    assert clear.attrs["probe_authority"] == fault.attrs["probe_authority"]


def test_results_that_never_arrive_recover_nothing(fresh):
    main, run = fresh
    _, stored = run(main.handle_probe, [result(0, False), result(30, True), result(60, True)])
    assert LOSS_CLEAR not in stored


def test_another_tenants_result_is_not_this_checks(fresh):
    main, run = fresh
    run(main.handle_probe, [result(0, False), *(result(s, True, tenant_id="t_b") for s in (30, 60, 90))])
    # The other tenant's own first healthy run is its own row, never an answer to t_a.
    assert main.CHECK_RECOVERY.health()["failing"] == 1


def test_a_status_about_the_check_is_stored_and_never_windowed(fresh):
    main, run = fresh
    run(main.handle_probe, [result(0, False)])
    (silent,) = main.CHECK_RECOVERY.silent(lambda tenant: datetime.fromisoformat(_now(3600)))
    assert silent.kind == MONITORING_STATUS
    out, stored = run(main.handle_probe, [result(3700, False)])  # it reports again
    assert MONITORING_STATUS in stored and MONITORING_STATUS not in {s.kind for s in out}
