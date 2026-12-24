# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Coverage Group A (owner-approved 2026-12-24): events read from telemetry the
platform already collects, replayed through the real engine.

Each signature gets the scenario it was written for and one that looks similar but
is not it. Five of the eight can match. For the other three the event alone is not
enough — the signature's own conditions exclude what the collectors report — and
the tests at the end pin exactly why, so the gap is a measured fact and not a
guess. No signature was changed.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

import derived_events as D
from catalog import builtin_catalog
from controller_events import controller_event_to_signal
from engine import EngineConfig, run_window
from episodes import EpisodeDetector
from producers import probe_signals, syslog_control_signal
from signals import (
    EntityType,
    ModalityClass,
    Observer,
    ObserverType,
    ProbeAuthority,
    Severity,
    Signal,
    Source,
)
from scoring import score_template
from synthetic_normalize import synthetic_app_signal, synthetic_dns_latency_signal

T0 = datetime(2026, 12, 24, 9, 0, 0, tzinfo=timezone.utc)
CAT = builtin_catalog()


def at(s: float) -> datetime:
    return T0 + timedelta(seconds=s)


def template(sid: str):
    return next(t for t in CAT.templates if t.id == sid)


def score(sid: str, *sigs: Signal):
    return score_template(template(sid), tuple(sigs))


def bgp_line(s: float, state: str, peer: str = "10.0.0.2") -> Signal:
    old, new = ("Established", "Idle") if state == "down" else ("OpenConfirm", "Established")
    sig = syslog_control_signal({
        "hostname": "wan-r2", "timestamp": at(s).isoformat(), "severity": "notice", "tenant_id": "",
        "appname": "%BGP-5-ADJCHANGE",
        "message": f"peer {peer} (AS 65001) old state {old} event X new state {new}",
    }, "t1", at(s))
    assert sig is not None
    return sig


def tunnel(s: float, clear: bool = False, device: str = "10.255.0.60", tid: str = "t-60-20") -> Signal:
    sig = controller_event_to_signal({
        "tenant_id": "t1", "source_system": "vmanage", "integration_id": "i1",
        "normalized_event_type": "controller_bfd_down" + ("_clear" if clear else ""),
        "severity": "info" if clear else "high", "device_id": device, "tunnel_id": tid,
        "event_time": at(s).isoformat(), "event_id": f"{device}-{s}-{clear}",
    }, at(s))
    assert sig is not None
    return sig


def web(s: float, prober: str = "prober-dal", target: str = "https://crm.example.com/", **kw) -> dict:
    return {"kind": "http", "prober": prober, "target": target, "ok": True, "rtt_ms": 80.0,
            "loss_pct": 0.0, "ts": at(s).isoformat(), **kw}


def feed(det: D.SessionFlaps, *sigs: Signal) -> list[Signal]:
    return [f for f in map(det.observe, sigs) if f is not None]


# ── session flaps ────────────────────────────────────────────────────────────

def bgp_flap() -> tuple[list[Signal], list[Signal]]:
    raw = [bgp_line(0, "down"), bgp_line(30, "up"), bgp_line(120, "down"), bgp_line(150, "up"), bgp_line(240, "down")]
    return raw, feed(D.SessionFlaps(), *raw)


def test_three_separate_losses_are_a_flap():
    raw, out = bgp_flap()
    assert [s.kind for s in out] == ["bgp_peer_flap"]
    f = out[0]
    assert (f.severity, f.value, f.attrs["losses"]) == (Severity.WARN, 3.0, 3)
    # Never a second witness: the same observer and evidence class as the log line.
    assert (f.observer, f.modality_class, f.entity_id) == (raw[-1].observer, raw[-1].modality_class, raw[-1].entity_id)
    assert f.signal_id != raw[-1].signal_id


@pytest.mark.parametrize("name,sigs", [
    ("one loss reported three times", [(0, "down"), (1, "down"), (2, "down")]),
    ("one loss and a recovery", [(0, "down"), (30, "up")]),
    ("two losses", [(0, "down"), (30, "up"), (60, "down")]),
    ("three losses over an hour", [(0, "down"), (30, "up"), (1800, "down"), (1830, "up"), (3600, "down")]),
    ("an old log re-read", [(100, "down"), (130, "up"), (0, "down"), (130, "up"), (0, "down"), (200, "down")]),
])
def test_what_is_not_a_flap(name, sigs):
    assert feed(D.SessionFlaps(), *[bgp_line(s, st) for s, st in sigs]) == [], name


def test_two_peers_or_two_reporters_never_add_up():
    a = [bgp_line(s, st, p) for s, st, p in ((0, "down", "10.0.0.2"), (30, "up", "10.0.0.2"), (60, "down", "10.0.0.3"),
                                             (90, "up", "10.0.0.3"), (120, "down", "10.0.0.2"))]
    assert feed(D.SessionFlaps(), *a) == []
    # Both ends of one tunnel report the same two losses.
    ends = [tunnel(s, c, d) for d in ("10.255.0.60", "10.255.0.20") for s, c in ((0, False), (30, True), (60, False))]
    assert feed(D.SessionFlaps(), *ends) == []


def test_state_is_per_tenant():
    from dataclasses import replace
    seq = [bgp_line(0, "down"), bgp_line(30, "up"), bgp_line(60, "down"), bgp_line(90, "up"), bgp_line(120, "down")]
    mixed = [replace(s, tenant_id="t1" if i < 3 else "t2") for i, s in enumerate(seq)]
    assert feed(D.SessionFlaps(), *mixed) == []


def test_state_is_bounded():
    det = D.SessionFlaps(max_keys=10)
    feed(det, *[bgp_line(i, "down", f"10.0.1.{i}") for i in range(50)])
    assert len(det._s) == 10


# ── interface load ───────────────────────────────────────────────────────────

def load(samples, speed=1000.0, metric="device_if_in_octets"):
    det = D.InterfaceLoad()
    if speed is not None:
        det.observe_speed("t1", "wan-r2:Gi1", "snmp_poll", speed, T0)
    # percent of a 1 Gb/s link → bytes per second
    return det, [h for h in (det.observe_rate("t1", "wan-r2:Gi1", "snmp_poll", metric, p * 1e9 / 800, at(s))
                             for s, p in samples) if h]


def test_a_link_full_for_five_minutes_is_high_and_says_so_again():
    _, out = load([(s, 95) for s in range(0, 661, 60)])
    assert [int((h.ts - T0).total_seconds()) for h in out] == [300, 600]
    assert out[0].pct == pytest.approx(95) and out[0].direction == "in"


@pytest.mark.parametrize("name,samples,speed", [
    ("a burst", [(0, 95), (60, 96), (120, 40), (180, 95), (240, 95)], 1000.0),
    ("busy, not full", [(s, 85) for s in range(0, 900, 60)], 1000.0),
    ("no speed reported", [(s, 95) for s in range(0, 900, 60)], None),
    ("speed zero", [(s, 95) for s in range(0, 900, 60)], 0.0),
    ("polling stopped in between", [(0, 95), (3000, 95)], 1000.0),
])
def test_what_is_not_a_full_link(name, samples, speed):
    assert load(samples, speed)[1] == [], name


def test_an_impossible_reading_is_a_wrong_speed():
    det, out = load([(s, 95) for s in range(0, 900, 60)], speed=100.0)  # 950 % of 100 Mb/s
    assert out == [] and det.implausible == 15


# ── slow lookups ─────────────────────────────────────────────────────────────

def test_a_slow_lookup_is_its_own_finding():
    sig = synthetic_dns_latency_signal(web(0, dns_ms=2400.0), "t1", T0)
    assert sig is not None
    assert (sig.kind, sig.value, sig.severity) == ("dns_latency_high", 2400.0, Severity.WARN)
    assert synthetic_app_signal(web(0, dns_ms=2400.0), "t1", T0) is None  # the page itself loaded


@pytest.mark.parametrize("ev", [
    web(0, dns_ms=40.0), web(0), web(0, dns_ms="2400"), web(0, dns_ms=True),
    web(0, ok=False, fail_class="dns", dns_ms=5000.0), {**web(0, dns_ms=2400.0), "kind": "icmp"},
])
def test_what_is_not_a_slow_lookup(ev):
    assert synthetic_dns_latency_signal(ev, "t1", T0) is None


# ── the signatures, replayed ─────────────────────────────────────────────────

def verdict(*sigs: Signal):
    snaps = run_window(tuple(sorted(sigs, key=lambda s: s.ts)), CAT, seams=(), cfg=EngineConfig())
    return snaps


def ranked(snaps) -> list[str]:
    return [h.template_id for s in snaps for h in s.ranking.hypotheses if h.confidence_rank >= 0.3]


def test_routing_instability_matches_a_flapping_bgp_session():
    raw, flap = bgp_flap()
    snaps = verdict(*raw, *flap)
    assert len(snaps) == 1
    assert "sig.ent.wan-edge.routing-instability" in ranked(snaps)
    assert snaps[0].ranking.verdict_tier.value != "confirmed", "one router's own log confirms nothing"
    # Look-alike: one loss that stays lost is not instability.
    assert "sig.ent.wan-edge.routing-instability" not in ranked(verdict(bgp_line(0, "down")))


def test_dns_impairment_matches_a_slow_resolver():
    evs = [web(s, prober=p, dns_ms=2400.0, ok=False, fail_class="reset")
           for s, p in ((0, "prober-dal"), (20, "prober-fra"))]
    sigs = [x for e in evs for x in (synthetic_dns_latency_signal(e, "t1", T0), synthetic_app_signal(e, "t1", T0)) if x]
    s = score("sig.ent.internet.dns-impairment", *sigs)
    assert s.missing == () and s.contradictions == () and s.confidence_rank > 0.9
    # Look-alike: the same failure with normal lookups.
    fast = [synthetic_app_signal({**e, "dns_ms": 20.0}, "t1", T0) for e in evs]
    assert score("sig.ent.internet.dns-impairment", *fast).confidence_rank < 0.3


def tunnel_flap() -> tuple[list[Signal], list[Signal]]:
    raw = [tunnel(0), tunnel(30, True), tunnel(120), tunnel(150, True), tunnel(240)]
    return raw, feed(D.SessionFlaps(), *raw)


def test_sdwan_tunnel_degraded_matches_a_flapping_tunnel_with_loss():
    raw, flap = tunnel_flap()
    assert [f.kind for f in flap] == ["tunnel_flap"]
    loss = probe_signals({"kind": "icmp", "prober": "prober-dal", "target": "10.255.0.60", "ok": False,
                          "loss_pct": 40.0, "ts": at(200).isoformat()}, EpisodeDetector(), "t1", at(200))
    s = score("sig.ent.wan-edge.sdwan-tunnel-degraded", *raw, *flap, *loss)
    assert s.missing == () and s.contradictions == ()
    # The controller and the probe are not the two measurements this signature needs.
    assert s.verdict_gate.tier.value != "confirmed"
    snaps = verdict(*raw, *flap, *loss)
    assert "sig.ent.wan-edge.sdwan-tunnel-degraded" in ranked(snaps)
    # Look-alikes: loss alone, and a flap nobody felt.
    assert score("sig.ent.wan-edge.sdwan-tunnel-degraded", *loss).missing
    assert score("sig.ent.wan-edge.sdwan-tunnel-degraded", *raw, *flap).missing


def test_tunnel_mtu_blackhole_needs_the_application_failure():
    raw, flap = tunnel_flap()
    fail = synthetic_app_signal(web(200, ok=False, fail_class="reset"), "t1", at(200))
    s = score("sig.ent.wan-edge.tunnel-mtu-blackhole", *flap, fail)
    assert s.missing == () and s.contradictions == ()
    assert score("sig.ent.wan-edge.tunnel-mtu-blackhole", *raw, *flap).missing


def airtime(s: float, radio: str = "ap-1:radio1", clear: bool = False) -> Signal:
    sig = controller_event_to_signal({
        "tenant_id": "t1", "source_system": "catalyst_9800", "integration_id": "w1",
        "normalized_event_type": "wireless_channel_util_high" + ("_clear" if clear else ""),
        "severity": "info" if clear else "warn", "device_id": radio,
        "event_time": at(s).isoformat(), "event_id": f"{radio}-{s}-{clear}"}, at(s))
    assert sig is not None
    return sig


def test_co_channel_interference_matches_a_busy_radio():
    busy = airtime(0)
    assert busy.entity_type is EntityType.RADIO
    s = score("sig.ent.wireless.rf-co-channel-interference", busy)
    assert s.missing == () and s.contradictions == ()
    assert s.verdict_gate.tier.value != "confirmed", "one controller confirms nothing"
    assert verdict(busy) == () or not verdict(busy), "a busy channel alone opens no case"
    assert score("sig.ent.wireless.rf-co-channel-interference", airtime(0, clear=True)).missing


# ── the three that the event alone does not unblock ──────────────────────────

def test_wan_congestion_cannot_match_what_the_probes_report():
    """It asks for loss on a SEGMENT at 3 sigma. Probes report loss on a PATH, and a
    loss reading has no baseline, so its deviation is always 0."""
    util = Signal(tenant_id="t1", ts=T0, source=Source.METRIC, kind="if_util_high",
                  observer=Observer(observer_id="wan-r2", observer_type=ObserverType.DEVICE, collection_path="snmp_poll"),
                  modality_class=ModalityClass.DEVICE_TELEMETRY, entity_type=EntityType.INTERFACE,
                  entity_id="wan-r2:Gi1", severity=Severity.WARN, native_id="u1")
    loss = probe_signals({"kind": "icmp", "prober": "p", "target": "10.0.0.9", "ok": False, "loss_pct": 30.0,
                          "ts": T0.isoformat()}, EpisodeDetector(), "t1", T0)
    assert loss[0].entity_type is EntityType.PATH and loss[0].deviation == 0.0
    s = score("sig.ent.wan-edge.congestion", util, *loss)
    assert s.missing == ("probe_loss|probe_latency_departure",)


def test_tls_and_local_resolver_are_ruled_out_by_the_failed_check_itself():
    """Both need a failed web check and exclude packet loss. A failed web check is
    ALSO reported as 100 % loss, so the evidence they need rules them out."""
    ev = web(0, ok=False, fail_class="reset")
    http = synthetic_app_signal(ev, "t1", T0)
    loss = probe_signals(ev, EpisodeDetector(), "t1", T0)
    assert http.kind == "synthetic_http_fail" and [x.kind for x in loss] == ["probe_loss"] and loss[0].value == 100.0
    for sid in ("sig.ent.app.tls-cert-expired", "sig.ent.access.dns-local-resolver-failure"):
        assert "probe_loss" in score(sid, http, *loss).contradictions, sid


def test_a_slow_lookup_names_the_service_never_the_resolver():
    """The local-resolver signature needs the resolver as a device; no check records
    which resolver answered."""
    sig = synthetic_dns_latency_signal(web(0, dns_ms=2400.0), "t1", T0)
    assert sig.entity_type is EntityType.SERVICE
    assert score("sig.ent.access.dns-local-resolver-failure", sig).missing


# ── through the real intake handlers ─────────────────────────────────────────

class _CH:
    def __init__(self) -> None:
        self.rows: list[dict] = []

    async def insert(self, table: str, rows, dedup_token="") -> None:
        self.rows += [{"_table": table, **r} for r in rows]


@pytest.fixture
def lane(monkeypatch):
    """main with an in-memory store, a window that records, and fresh detectors."""
    import main
    ch, window = _CH(), []
    monkeypatch.setattr(main, "ch", ch)
    monkeypatch.setattr(main, "CORR_SIGNALS_ENABLED", True)
    monkeypatch.setattr(main, "buffer_signal", window.append)
    monkeypatch.setattr(main, "SESSION_FLAPS", D.SessionFlaps())
    monkeypatch.setattr(main, "IF_LOAD", D.InterfaceLoad())
    monkeypatch.setattr(main, "COUNTER_RATES", main.CounterRates())

    def run(handler, events):
        import asyncio

        async def go():
            for e in events:
                await handler(e)
            await main.SIGNAL_BATCH.flush()
        asyncio.run(go())
        stored = [r["kind"] for r in ch.rows if r["_table"] == "netops.corr_signals"]
        return [s for s in window if s.kind in D.DERIVED_KINDS | {"dns_latency_high"}], stored
    return main, run


def _now(s: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=900 - s)).isoformat()


def _metric(s: float, metric: str, value: float, tenant: str = "t_a") -> dict:
    return {"device": "edge-9", "if_name": "Gi1", "signal_family": "interface", "metric": metric, "value": value,
            "collection_path": "snmp_poll", "observer_type": "device", "modality_class": "device_telemetry",
            "tenant_id": tenant, "ts": _now(s)}


def _traffic(pct: float, tenant: str = "t_a") -> list[dict]:
    """A 1 Gb/s port polled every minute for ten minutes at `pct` of its speed."""
    out = [_metric(0, "device_if_speed", 1000, tenant)]
    return out + [_metric(i * 60, "device_if_in_octets", 1e6 + i * 60 * pct * 1e9 / 800, tenant) for i in range(11)]


def test_the_metric_lane_turns_counters_and_speed_into_a_full_link(lane):
    main, run = lane
    out, stored = run(main.handle_metric, _traffic(95))
    assert [s.kind for s in out] == ["if_util_high"]
    s = out[0]
    assert (s.tenant_id, s.entity_id, s.entity_type) == ("t_a", "edge-9:Gi1", EntityType.INTERFACE)
    assert s.value == pytest.approx(95, abs=0.5) and "if_util_high" in stored


def test_an_idle_link_and_the_speed_itself_say_nothing(lane):
    main, run = lane
    out, stored = run(main.handle_metric, _traffic(30))
    assert out == [] and "if_util_high" not in stored


def test_one_tenants_speed_is_never_used_for_anothers_traffic(lane):
    main, run = lane
    out, _ = run(main.handle_metric, [_metric(0, "device_if_speed", 1000, "t_a"), *_traffic(95, "t_b")[1:]])
    assert out == []


def test_the_switch_turns_every_derived_event_off(lane, monkeypatch):
    main, run = lane
    monkeypatch.setattr(D, "ENABLED", False)
    assert run(main.handle_metric, _traffic(95))[0] == []
    assert main._session_flap(tunnel(0)) is None


def test_the_controller_lane_emits_a_tunnel_flap(lane):
    main, run = lane
    evs = [{"tenant_id": "t_a", "source_system": "vmanage", "integration_id": "i1",
            "normalized_event_type": "controller_bfd_down" + ("_clear" if up else ""),
            "severity": "high", "device_id": "edge-9", "tunnel_id": "tun-1", "event_time": _now(s), "event_id": str(s)}
           for s, up in ((0, False), (30, True), (120, False), (150, True), (240, False))]
    out, stored = run(main.handle_controller_event, evs)
    assert [(s.kind, s.tenant_id, s.entity_type) for s in out] == [("tunnel_flap", "t_a", EntityType.PATH)]
    assert stored.count("tunnel_flap") == 1


def test_the_syslog_lane_emits_a_bgp_flap(lane, monkeypatch):
    main, run = lane
    monkeypatch.setattr(main, "verified_tenant", lambda claimed, identity, lane, **kw: "t_a")
    evs = [{"hostname": "edge-9", "appname": "%BGP-5-ADJCHANGE", "severity": "notice", "timestamp": _now(s),
            "message": f"neighbor 10.0.0.2 {'Up' if up else 'Down'}"}
           for s, up in ((0, False), (30, True), (120, False), (150, True), (240, False))]
    out, _ = run(main.handle_syslog, evs)
    assert [s.kind for s in out] == ["bgp_peer_flap"]


def test_the_probe_lane_emits_a_slow_lookup_beside_a_healthy_check(lane):
    main, run = lane
    ev = {**web(0, dns_ms=2400.0), "ts": _now(0), "tenant_id": "t_a",
          "probe_intent": "customer_path", "vantage_type": "private_location"}
    out, stored = run(main.handle_probe, [ev])
    assert [s.kind for s in out] == ["dns_latency_high"] and stored == ["dns_latency_high"]
    # The same fail-closed trust classification as every other probe event.
    assert out[0].attrs["probe_authority"] in {a.value for a in ProbeAuthority}
