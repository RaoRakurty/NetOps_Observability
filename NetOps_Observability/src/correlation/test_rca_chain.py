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

from chain_rows import _read_back, run_rows
from check_recovery import CheckRecovery
from episodes import EpisodeDetector
from path_graph import Endpoint, PathGraphView
from producers import probe_signals, syslog_control_signal
from test_check_identity import APP, CAT, V, check, traced
from test_confirmation_negatives import bgp_loss
from test_group_a_events import at
from test_tunnel_checks import CONTROL, REMOTE, healthy, rounds

GOLDEN = (Path(__file__).resolve().parents[1] / "backend" / "testdata" / "rca_chain.golden.json")
P443, P8443 = f"{APP}:443", f"{APP}:8443"


def tunnel_checks(*failing: str) -> list:
    """Eight checks of one place, minute by minute; `failing` stop answering."""
    return [s for s in rounds(healthy(tenant="t1"), failing).window if not s.kind.endswith("_clear")]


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
    # Owner review 2026-12-27: what a failed ping behind a tunnel may say, and what not.
    "one-remote-check": (tunnel_checks(REMOTE[0]), []),
    "every-check": (tunnel_checks(CONTROL, *REMOTE), []),
}


def after_the_case(target: str, passes: tuple[int, ...], silent_at: int = 0, vantage: str = V) -> list[dict]:
    """What the later read finds after "same-service" when this check fails at 20 s and then
    passes at `passes`: rows the real producer wrote, in the shape that read returns."""
    memory, detector, out = CheckRecovery(), EpisodeDetector(), []
    for s, ok in [(20, False), *((p, True) for p in passes)]:
        ev = {"kind": "tcp", "prober": vantage, "target": target, "ok": ok, "rtt_ms": 0.0, "interval_s": 30,
              "loss_pct": 0.0 if ok else 100.0, "ts": at(s).isoformat()}
        out += [x for x in probe_signals(ev, detector, "t1", at(s), recovery=memory) if s > 20]
    if silent_at:
        out += memory.silent(lambda tenant: at(silent_at))
    return [_later(x) for x in out]


def _later(sig) -> dict:
    row = _read_back(sig.to_ch_row())
    keep = ("kind", "modality_class", "entity_type", "entity_id", "severity", "metric_name", "attrs")
    return {**{k: row.get(k, "") for k in keep}, "seen_at": row["ts"][:19].replace("T", " ")}


def bgp_back(s: int) -> list[dict]:
    sig = syslog_control_signal({
        "hostname": "wan-r2", "timestamp": at(s).isoformat(), "severity": "notice", "tenant_id": "",
        "appname": "%BGP-5-ADJCHANGE",
        "message": "peer 192.0.2.5 (AS 65001) old state OpenConfirm event RecvKeepAlive new state Established",
    }, "t1", at(s))
    assert sig is not None and sig.kind.endswith("_clear")
    return [_later(sig)]


# What is read after "same-service".
LATER = {
    "service-back": lambda: after_the_case(P443, (50, 80, 110)),
    "two-passes-only": lambda: after_the_case(P443, (50, 80)),
    "other-port-back": lambda: after_the_case(P8443, (50, 80, 110)),
    "other-place-back": lambda: after_the_case(P443, (50, 80, 110), vantage="prober-aus"),
    "check-silent": lambda: after_the_case(P443, (), silent_at=600),
    "all-back": lambda: after_the_case(P443, (50, 80, 110)) + bgp_back(100),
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
    out["same-service"]["later"] = {name: rows() for name, rows in LATER.items()}
    return out


def test_the_backend_reads_what_this_engine_writes():
    got = json.dumps(build(), indent=1, sort_keys=True) + "\n"
    if os.environ.get("RCA_UPDATE_CHAIN") == "1":
        GOLDEN.write_text(got)
    assert GOLDEN.read_text() == got, "review the change, then rerun with RCA_UPDATE_CHAIN=1"


def test_the_check_says_what_happened_after_the_case():
    kinds = {name: [r["kind"] for r in rows()] for name, rows in LATER.items()}
    assert kinds == {
        "service-back": ["probe_loss_clear"], "two-passes-only": [], "other-port-back": ["probe_loss_clear"],
        "other-place-back": ["probe_loss_clear"], "check-silent": ["probe_monitoring_status"],
        "all-back": ["probe_loss_clear", "bgp_adjacency_change_clear"]}


def test_only_the_trace_of_the_failed_service_at_the_failure_confirms():
    tiers = {name: sorted({c["object"]["verdict_tier"] for c in doc["cases"]}) for name, doc in build().items()}
    assert tiers.pop("same-service") == ["confirmed"]
    assert tiers.pop("two-services") == ["confirmed"]
    assert all("confirmed" not in t for t in tiers.values()), tiers
