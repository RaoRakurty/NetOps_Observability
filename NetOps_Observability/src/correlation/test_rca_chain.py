# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""From collected events to the ticket (owner review 2026-12-25, sections 2 and 3).

Each case enters through the real producers, runs through the whole engine, and its
stored rows become `rca_chain.golden.json`. The backend's `rca_chain_test.go` reads
that file and checks the report, the drawn path and the ticket. So neither half can
pass against an input that the other half does not produce.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from chain_rows import run_rows
from path_graph import Endpoint, PathGraphView
from test_check_identity import APP, CAT, check, traced
from test_confirmation_negatives import bgp_loss
from test_group_a_events import at

GOLDEN = (Path(__file__).resolve().parents[1] / "backend" / "testdata" / "rca_chain.golden.json")
P443, P8443 = f"{APP}:443", f"{APP}:8443"

# name: (events, traces). A trace is (id, second, reached, port, protocol, routers).
CASES = {
    "same-service": ([bgp_loss(0), *check(20, P443)],
                     [("own", 40, False, 443, "tcp", ("edge", "wan-r2"))]),
    "other-port-traced": ([bgp_loss(0), *check(20, P443)],
                          [("other", 40, False, 8443, "tcp", ("edge", "wan-r2"))]),
    "icmp-traced": ([bgp_loss(0), *check(20, P443)],
                    [("other", 40, False, None, "icmp", ("edge", "wan-r2"))]),
    "left-before-the-fault": ([bgp_loss(70), *check(80, P443)],
                              [("old", 0, True, 443, "tcp", ("edge", "wan-r2")),
                               ("new", 60, False, 443, "tcp", ("edge", "wan-r3"))]),
    # The reviewer's times: trace over R2, R2 fails, trace over R3, the check fails.
    "moved-after-the-fault": ([bgp_loss(60), *check(80, P443)],
                              [("old", 0, True, 443, "tcp", ("edge", "wan-r2")),
                               ("new", 70, False, 443, "tcp", ("edge", "wan-r3"))]),
    "alternating-paths": ([bgp_loss(0), *check(100, P443)],
                          [(f"t{i}", i * 30, i % 2 == 0, 443, "tcp", ("edge", "wan-r2" if i % 2 == 0 else "wan-r3"))
                           for i in range(7)]),
    "two-services": ([bgp_loss(0), *check(20, P443), *check(20, P8443)],
                     [("own", 40, False, 443, "tcp", ("edge", "wan-r2")),
                      ("other", 41, False, 8443, "tcp", ("edge", "wan-r3"))]),
}


def build() -> dict:
    out = {}
    for name, (events, traces) in CASES.items():
        obs = tuple(traced(oid, s, *via, proto=proto, port=port) for oid, s, _, port, proto, via in traces)
        view = PathGraphView(observations=obs, endpoints=(
            Endpoint.from_dict({"endpoint_id": f"ep-{APP}", "tenant_id": "t1", "address": APP}),))
        out[name] = {
            "cases": run_rows(events, view, CAT),
            "traces": [{"id": oid, "at": at(s).isoformat(), "reached": reached, "port": port or 0, "protocol": proto,
                        "routers": list(via)} for oid, s, reached, port, proto, via in traces],
        }
    return out


def test_the_backend_reads_what_this_engine_writes():
    got = json.dumps(build(), indent=1, sort_keys=True) + "\n"
    if os.environ.get("RCA_UPDATE_CHAIN") == "1":
        GOLDEN.write_text(got)
    assert GOLDEN.read_text() == got, "review the change, then rerun with RCA_UPDATE_CHAIN=1"


def test_only_the_trace_of_the_failed_service_at_the_failure_confirms():
    tiers = {name: sorted({c["object"]["verdict_tier"] for c in doc["cases"]}) for name, doc in build().items()}
    assert tiers.pop("same-service") == ["confirmed"]
    assert tiers.pop("two-services") == ["confirmed"]
    assert all("confirmed" not in t for t in tiers.values()), tiers
