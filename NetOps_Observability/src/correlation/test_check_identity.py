# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Which stored trace belongs to a failed check, and at which moment (owner review
2026-12-25, sections 2 and 3). Events enter through the real producer and run through
the whole engine. The report half is `internal/rca/check_identity_test.go`.
"""
from __future__ import annotations

from dataclasses import replace

import pytest

from aggregation import AggPlane
from engine import run_window
from episodes import EpisodeDetector
from path_graph import Endpoint, PathDefinition, PathGraphView
from producers import probe_port, probe_signals
from signals import Signal
from test_confirmation_negatives import APP, bgp_loss, trace
from test_group_a_events import CAT, at

V6 = "2001:db8:60::10"
V = "prober-dal"


def check(s: float, target: str = f"{APP}:443", kind: str = "tcp", vantage: str = V, *, ok: bool = False,
          rtt: float = 0.0, detector: EpisodeDetector | None = None, tenant: str = "t1", **more) -> list[Signal]:
    ev = {"kind": kind, "prober": vantage, "target": target, "ok": ok, "rtt_ms": rtt,
          "loss_pct": 0.0 if ok else 100.0, "ts": at(s).isoformat(), **more}
    return [replace(x, attrs={**x.attrs, "probe_authority": "high"})
            for x in probe_signals(ev, detector or EpisodeDetector(), tenant, at(s))]


def traced(oid: str, s: float, *devices: str, proto: str = "tcp", port: int | None = 443, dst: str = APP,
           vantage: str = V, context: str = "", direction: str = "forward", tenant: str = "t1"):
    o = trace(oid, s, *devices, dst=dst, vantage=vantage, direction=direction)
    pid = f"pd-{tenant}-{vantage}-{dst}-{direction}-{proto}-{port}-{context}"
    d = PathDefinition(path_id=pid, tenant_id=tenant, dst_endpoint_ref=f"ep-{dst}", protocol=proto, dst_port=port,
                       vantage_id=vantage, direction=direction, network_context=context)
    return replace(o, path_id=pid, definition=d, tenant_id=tenant, prov=replace(o.prov, tenant_id=tenant),
                   hops=tuple(replace(h, tenant_id=tenant) for h in o.hops))


def cases(signals, *traces):
    ends = {(t.tenant_id, t.definition.dst_endpoint_ref[3:]) for t in traces}
    view = PathGraphView(observations=traces, endpoints=tuple(
        Endpoint.from_dict({"endpoint_id": f"ep-{d}", "tenant_id": t, "address": d}) for t, d in sorted(ends)))
    return run_window(signals, CAT, (), paths=view)


def verdict(signals, *traces) -> str:
    """The verdict of the case that holds the router, or "apart" when no check joins it."""
    for c in cases(signals, *traces):
        names = {n.entity_id for n in c.nodes}
        if "wan-r2" in names and any("->" in n for n in names):
            return c.ranking.verdict_tier.value
    return "apart"


ON_R2 = traced("on", -60, "edge", "wan-r2")


# ── section 2: which trace ───────────────────────────────────────────────────

def test_the_check_and_the_trace_of_the_same_service_confirm():
    assert verdict([bgp_loss(0), *check(20)], ON_R2) == "confirmed"


@pytest.mark.parametrize("name,signals,traces", [
    ("443 failed, only 8443 was traced across the router", check(20),
     [traced("a", -60, "edge", "wan-r2", port=8443)]),
    ("443 failed, 443 goes another way, 8443 crosses the router", check(20),
     [traced("a", -60, "edge", "wan-r2", port=8443), traced("b", -60, "edge", "wan-r3")]),
    ("TCP failed, an ICMP trace crosses the router", check(20), [traced("a", -60, "edge", "wan-r2", proto="icmp", port=None)]),
    ("ICMP failed, a TCP trace crosses the router", check(20, APP, "icmp"), [ON_R2]),
    ("TCP failed, UDP of the same port crosses the router", check(20), [traced("a", -60, "edge", "wan-r2", proto="udp")]),
    ("the check names no port", check(20, APP), [ON_R2]),
    ("the trace names no port", check(20), [traced("a", -60, "edge", "wan-r2", port=None)]),
    ("the trace holds port 0", check(20), [traced("a", -60, "edge", "wan-r2", port=0)]),
    ("another monitoring location", check(20, vantage="prober-nyc"), [ON_R2]),
    ("the return path", check(20), [traced("a", -60, "wan-r2", direction="reverse")]),
    ("one address in two VRFs", check(20), [traced("a", -60, "edge", "wan-r2", context="vrf-a"),
                                            traced("b", -60, "edge", "wan-r2", context="vrf-b")]),
])
def test_a_trace_of_something_else_confirms_nothing(name, signals, traces):
    assert verdict([bgp_loss(0), *signals], *traces) != "confirmed", name


@pytest.mark.parametrize("name,signals,traces", [
    ("ICMP", check(20, APP, "icmp"), [traced("a", -60, "edge", "wan-r2", proto="icmp", port=None)]),
    ("a web check names its port by its scheme", check(20, f"https://{APP}/health", "http"), [ON_R2]),
    ("a web check on its own port", check(20, f"https://{APP}:8443/", "http"), [traced("a", -60, "edge", "wan-r2", port=8443)]),
    ("IPv6", check(20, f"[{V6}]:443"), [traced("a", -60, "edge", "wan-r2", dst=V6)]),
    ("IPv6 web check", check(20, f"https://[{V6}]/", "http"), [traced("a", -60, "edge", "wan-r2", dst=V6)]),
    ("IPv6 written another way", check(20, "[2001:DB8:60:0:0:0:0:10]:443"), [traced("a", -60, "edge", "wan-r2", dst=V6)]),
    ("one VRF", check(20), [traced("a", -60, "edge", "wan-r2", context="vrf-a")]),
])
def test_the_same_service_is_recognized(name, signals, traces):
    assert verdict([bgp_loss(0), *signals], *traces) == "confirmed", name


@pytest.mark.parametrize("order", [1, -1])
def test_two_services_that_fail_together_stay_two_records(order):
    both = [*check(20), *check(20, f"{APP}:8443")][::order]
    assert len({s.signal_id for s in both}) == 2
    assert verdict([bgp_loss(0), *both], ON_R2, traced("b", -60, "edge", "wan-r3", port=8443)) == "confirmed"
    assert verdict([bgp_loss(0), *both], traced("a", -60, "edge", "wan-r4"),
                   traced("b", -60, "edge", "wan-r4", port=8443)) == "apart"


def test_a_check_that_names_the_stored_path_uses_that_path_only():
    """An explicit path id wins over the path its name would suggest."""
    elsewhere = traced("b", -60, "edge", "wan-r3", port=8443)
    (sig,) = check(20)
    named = replace(sig, path_id=ON_R2.path_id)
    assert verdict([bgp_loss(0), named], ON_R2, elsewhere) == "confirmed"
    assert verdict([bgp_loss(0), replace(sig, path_id=elsewhere.path_id)], ON_R2, elsewhere) != "confirmed"


def test_another_tenants_trace_confirms_nothing():
    assert verdict([bgp_loss(0), *check(20)], traced("a", -60, "edge", "wan-r2", tenant="t2")) != "confirmed"


def _response_times(target: str, *values: tuple[float, float], det: EpisodeDetector) -> list[Signal]:
    out = []
    for s, rtt in values:
        out += check(s, target, ok=True, rtt=rtt, detector=det)
    return out


def test_two_services_keep_two_response_time_baselines():
    """443 answers in 20 ms and 8443 in 200 ms. Neither is slow, and 443 at 90 ms is."""
    det, calm, slow = EpisodeDetector(), [], []
    for i in range(110):
        calm += _response_times(f"{APP}:8443", (i * 30 + 1, 200 + i % 5), det=det)
        (slow if i >= 80 else calm).extend(
            _response_times(f"{APP}:443", (i * 30, (90 if i >= 80 else 20) + i % 3), det=det))
    assert calm == []
    assert [s.kind for s in slow] == ["probe_rtt_anomaly"]


def test_two_services_that_fail_in_one_minute_both_reach_the_engine():
    """The noise reduction folds repeats of one check, never two services."""
    plane = AggPlane(horizon_s=3600, lateness_s=300)
    sent = [*check(1), *check(2, f"{APP}:8443"), *check(3, APP, "icmp"), *check(4)]
    kept = [s for s in sent if plane.observe(s) is not None]
    assert [(s.attrs["probe_kind"], s.attrs.get("dst_port")) for s in kept] == [("tcp", 443), ("tcp", 8443), ("icmp", None)]


@pytest.mark.parametrize("kind,target,want", [
    ("tcp", "h:443", 443), ("tcp", "h", 0), ("tcp", "h:0", 0), ("tcp", "h:99999", 0), ("tcp", "h:x", 0),
    ("icmp", "h:443", 0), ("dns", "h", 0), ("stamp", "h:862", 0), ("http", "https://h/a:b", 443), ("http", "http://h", 80),
    ("http", "h", 0), ("tls", "[2001:db8::1]:8443", 8443), ("tcp", "2001:db8::1", 0), ("https", "https://[2001:db8::1]:444/", 444),
])
def test_a_port_is_read_and_never_guessed(kind, target, want):
    assert probe_port(kind, target) == want


def test_a_slow_response_names_its_service_and_joins_its_trace():
    det = EpisodeDetector()
    calm = [(i * 30 - 3000, 20 + i % 3) for i in range(80)]
    assert _response_times(f"{APP}:443", *calm, det=det) == []
    slow = _response_times(f"{APP}:443", *((i * 30 - 600, 220 + i % 3) for i in range(24)), det=det)
    onset = next(s for s in slow if s.kind == "probe_rtt_anomaly")
    assert (onset.attrs["probe_kind"], onset.attrs["dst_port"], onset.attrs["target"]) == ("tcp", 443, f"{APP}:443")
    start = onset.ts.timestamp() - at(0).timestamp()
    near = traced("on", start - 60, "edge", "wan-r2")
    assert verdict([bgp_loss(start - 5), onset], near) == "confirmed"
    assert verdict([bgp_loss(start - 5), onset], replace(traced("x", start - 60, "edge", "wan-r2", port=8443))) != "confirmed"


# ── section 3: which moment ──────────────────────────────────────────────────

def r2(oid, s):
    return traced(oid, s, "edge", "wan-r2")


def r3(oid, s):
    return traced(oid, s, "edge", "wan-r3")


@pytest.mark.parametrize("name,fails,traces,want", [
    ("A: failed on the original path, then rerouted", [5], [r2("a", -60), r3("b", 30)], "confirmed"),
    ("A: failed before and after the reroute", [5, 90], [r2("a", -60), r3("b", 30)], "confirmed"),
    ("A: rerouted, and back after the repair", [5], [r2("a", -60), r3("b", 30), r2("c", 600)], "confirmed"),
    ("B: traffic had moved before the check failed (review)", [80], [r2("a", 0 - 1), r3("b", 70)], "suspected"),
    ("B: moved, and the first later trace is seconds old", [400], [r2("a", -60), r3("b", 399)], "suspected"),
    ("B: every failure came after the move", [80, 140, 200], [r2("a", -60), r3("b", 70), r3("c", 130)], "suspected"),
    ("still on the faulted path when it failed", [80], [r2("a", -60), r2("b", 70)], "confirmed"),
    ("C: paths alternate before the failure", [20], [r2("a", -120), r3("b", -60)], "suspected"),
    ("C: paths alternate during the failure", [20], [r2("a", -60), r3("b", 60), r2("c", 120), r3("d", 180)], "suspected"),
    ("D: no trace since the fault, long after it", [700], [r2("a", -60)], "suspected"),
    ("D: only a much later trace", [20], [r2("a", 700)], "suspected"),
    ("the first trace starts right after the failure", [20], [r2("a", 50)], "confirmed"),
    ("the check failed long before the fault", [-700], [r2("a", -760)], "suspected"),
])
def test_only_the_path_of_the_failed_packets_counts(name, fails, traces, want):
    signals = [bgp_loss(0), *(x for s in fails for x in check(s))]
    got = verdict(signals, *traces)
    assert got == want if want == "confirmed" else got != "confirmed", (name, got)


@pytest.mark.parametrize("order", [1, -1])
def test_the_order_of_arrival_changes_nothing(order):
    signals = [bgp_loss(0), *check(80), *check(81, f"{APP}:8443")][::order]
    traces = [r2("a", -1), r3("b", 70), traced("c", 70, "edge", "wan-r3", port=8443)][::order]
    assert verdict(signals, *traces) != "confirmed"


def test_what_stays_unknown_is_said():
    (case,) = [c for c in cases([bgp_loss(0), *check(80)], r2("a", -1), r3("b", 70))
               if any(n.entity_id == "wan-r2" for n in c.nodes)]
    text = " ".join(case.ranking.evidence_missing)
    assert "had left wan-r2 before the check failed" in text
