# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""The reading-test cases come from this engine, and each rests on recorded events."""
from __future__ import annotations

import json
import os
from pathlib import Path

from reading_cases import build, cases

GOLDEN = Path(__file__).resolve().parents[1] / "backend" / "internal" / "rca" / "testdata" / "reading_cases.golden.json"
# Kinds whose event is a state, not a reading: a value would say nothing more.
STATES = ("link_state_change", "lb_target_unhealthy", "synthetic_http_fail", "bgp_adjacency_change",
          "vtep_state_change", "ospf_adjacency_change", "active_verification_healthy",
          "wireless_ap_down", "firewall_deny", "pcs_deskew_fault", "pcs_local_fault")


def test_the_cases_are_what_the_engine_stores():
    got = json.dumps(build(), indent=1, sort_keys=True) + "\n"
    if os.environ.get("RCA_UPDATE_READING") == "1":
        GOLDEN.write_text(got)
    assert GOLDEN.read_text() == got, "review the change, then rerun with RCA_UPDATE_READING=1"


def test_every_condition_and_every_pair_has_an_event():
    for name, doc in build().items():
        assert len(doc["cases"]) == 1, name
        case = doc["cases"][0]
        kinds = {s["kind"] for s in case["signals"]}
        observers = {s["observer_id"] for s in case["signals"]}
        blob = json.loads(case["object"]["hypotheses"])
        for hyp in blob["ranking"]["hypotheses"]:
            for clause in hyp["satisfied"]:
                assert kinds & set(clause.split("|")), (name, hyp["id"], clause)
            assert set(hyp["verdict"].get("independent_pair") or ()) <= observers, name


def test_a_reading_has_its_value_and_one_device_is_one_observer():
    for name, (events, traces) in cases().items():
        for e in events:
            if not e.kind.removesuffix("_clear").startswith(STATES):
                assert e.metric_name and e.value != e.baseline, (name, e.kind)
            device = e.entity_id.split(":")[0]
            if e.observer.observer_id.startswith(device):
                assert e.observer.observer_id == device, (name, "one device must not count as two observers")
        for check, _, routers, *_ in traces:
            assert check in events and routers, name
