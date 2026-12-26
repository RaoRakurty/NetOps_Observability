# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Replays of the signatures corrected in engine 3.15.0 (owner approved 2026-12-24).

Every event is made by the producer that makes it in the product, then judged by
the real engine. Each signature gets the fault it names, the same events without a
relationship, and at least one look-alike that must not be named.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from catalog import builtin_catalog
from cloud_producers import cloud_signal_from_event
from derived_events import DNS_FAILURE_RATE, ResolverHealth, resolver_signal
from engine import run_window
from episodes import EpisodeDetector
from lb_normalize import normalize_lb_event
from main import classify_probe
from path_graph import (
    Confidence,
    DataClass,
    Endpoint,
    PathDefinition,
    PathGraphView,
    PathHop,
    PathObservation,
    Provenance,
)
from producers import probe_signals, syslog_control_signal
from scoring import INDICATIVE_CAP
from signals import (
    EntityType,
    ModalityClass,
    Observer,
    ObserverType,
    Severity,
    Signal,
    Source,
)
from synthetic_normalize import (
    DNS_HIGH_MS,
    synthetic_app_signal,
    synthetic_dns_latency_signal,
)

T0 = datetime(2026, 12, 24, 9, 0, tzinfo=timezone.utc)
CAT = builtin_catalog()
TARGET = "10.60.10.10"
ACCOUNT, REGION = "111122223333", "us-east-1"


def at(s: float) -> datetime:
    return T0 + timedelta(seconds=s)


def check(s: float = 0, prober: str = "prober-dal", target: str = TARGET, **kw) -> tuple[Signal, ...]:
    """One check result → everything the engine receives for it."""
    ev = {"kind": "icmp", "prober": prober, "target": target, "ok": True, "loss_pct": 0.0,
          "ts": at(s).isoformat(), "probe_intent": "customer_path", "vantage_type": "private_location", **kw}
    out = list(probe_signals(ev, EpisodeDetector(), "t1", at(s)))
    if ev["kind"] != "icmp":
        out += [x for x in (synthetic_app_signal(ev, "t1", at(s)),
                            synthetic_dns_latency_signal(ev, "t1", at(s))) if x is not None]
    for sig in out:
        classify_probe(ev, sig)
    return tuple(out)


def failed(s: float = 0, kind: str = "http", fail_class: str = "timeout", **kw) -> tuple[Signal, ...]:
    return check(s, kind=kind, ok=False, loss_pct=100.0, fail_class=fail_class, **kw)


def port(kind: str = "if_util_high", name: str = "Gi0/1", device: str = "wan-r2") -> Signal:
    return Signal(
        tenant_id="t1", ts=T0, source=Source.METRIC, kind=kind,
        observer=Observer(observer_id=device, observer_type=ObserverType.DEVICE, collection_path="snmp_poll"),
        modality_class=ModalityClass.DEVICE_TELEMETRY, entity_type=EntityType.INTERFACE,
        entity_id=f"{device}:{name}", severity=Severity.HIGH, native_id=f"{kind}|{device}|{name}",
        entity_tokens=(device,))


def cloud(kind: str, resource: str, s: float = 0, tokens: tuple[str, ...] = (), **kw) -> Signal:
    return cloud_signal_from_event(
        {"kind": kind, "resource_id": resource, "account": ACCOUNT, "region": REGION, "severity": "high",
         "value": 100.0, "ts": at(s).isoformat(), "entity_tokens": list(tokens), **kw}, "t1", at(s))


def path(*via: str, prober: str = "prober-dal", target: str = TARGET, protocol: str = "icmp",
         port: int | None = None) -> PathGraphView:
    """The stored path from `prober` to `target`, as the path store exports it: its id
    is a hash the check does not know."""
    prov = Provenance(tenant_id="t1", producer_id=prober, provenance_id="pv-1",
                      data_class=DataClass.LIVE.value, environment="prod", run_id="run-1")
    refs = [(v, f"10.0.0.{i}") for i, v in enumerate(via, 1)] + [("", target)]
    hops = tuple(PathHop(i, "responding", addr, ref, confidence=Confidence.STRONG.value,
                         evidence_ref=f"ev-{i}", observed_at=T0, tenant_id="t1")
                 for i, (ref, addr) in enumerate(refs, 1))
    return PathGraphView(
        endpoints=(Endpoint.from_dict({"endpoint_id": "ep-1", "tenant_id": "t1", "address": target}),),
        observations=(PathObservation(
            observation_id="ob-1", path_id="pd-0011223344", tenant_id="t1", observed_at=T0,
            vantage_id=prober, hops=hops, prov=prov,
            definition=PathDefinition(path_id="pd-0011223344", tenant_id="t1", dst_endpoint_ref="ep-1",
                                      protocol=protocol, dst_port=port, vantage_id=prober)),))


def judge(signals, paths: PathGraphView | None = None) -> list[tuple[str, str]]:
    """(leading cause, tier) of every case the engine opens."""
    flat = [x for s in signals for x in (s if isinstance(s, tuple) else (s,))]
    snaps = run_window(flat, CAT, (), **({"paths": paths} if paths else {}))
    return sorted((s.ranking.top_hypothesis.removeprefix("sig.ent."), s.ranking.verdict_tier.value) for s in snaps)


WEB, WEB_HOST = "https://crm.example.com/", "crm.example.com"


def loss(**kw) -> tuple[Signal, ...]:
    return check(loss_pct=40.0, **kw)


def bgp_down() -> Signal:
    sig = syslog_control_signal({
        "hostname": "wan-r2", "timestamp": T0.isoformat(), "severity": "notice", "tenant_id": "",
        "appname": "%BGP-5-ADJCHANGE",
        "message": "peer 10.0.0.2 (AS 12076) old state Established event X new state Idle"}, "t1", T0)
    assert sig is not None
    return sig


# ── a check and the path it measured ─────────────────────────────────────────


@pytest.mark.parametrize("stored, joined", [
    (path("wan-r2"), True),
    (path("wan-r2", prober="prober-nyc"), False),         # another vantage's path
    (path("wan-r2", protocol="tcp"), False),              # the TCP path is another object
    (path("wan-r2", target="10.60.10.11"), False),        # another destination
    (path("core-r9"), False),                             # the path does not cross the router
])
def test_a_check_joins_the_stored_path_it_measured_and_no_other(stored, joined):
    """The store names a path with a hash and the check with `vantage->destination`, so
    before 3.15.0 no real check ever joined its own measured path."""
    assert (len(judge([port(), loss()], stored)) == 1) is joined


def test_a_web_check_joins_the_tcp_path_and_a_dns_check_joins_none():
    down = cloud("cloud_nat_port_exhaustion", "nat-1")
    web = [s for s in failed(target=WEB) if s.kind == "probe_loss"]
    assert len(judge([down, *web], path("nat-1", target=WEB_HOST, protocol="tcp", port=443))) == 1
    assert len(judge([down, *web], path("nat-1", target=WEB_HOST, protocol="tcp", port=8443))) == 2
    assert len(judge([down, *web], path("nat-1", target=WEB_HOST, protocol="tcp"))) == 2
    assert len(judge([down, *web], path("nat-1", target=WEB_HOST, protocol="icmp"))) == 2
    dns = [s for s in failed(kind="dns", target=WEB_HOST) if s.kind == "probe_loss"]
    assert len(judge([down, *dns], path("nat-1", target=WEB_HOST, protocol="tcp", port=443))) == 2


# ── WAN edge congestion ──────────────────────────────────────────────────────

CONGESTION = "wan-edge.congestion"


def test_a_full_port_that_drops_packets_on_the_measured_path_is_confirmed():
    assert judge([port(), port("if_discards"), loss()], path("wan-r2")) == [(CONGESTION, "confirmed")]


def test_loss_across_the_router_does_not_say_which_port():
    assert judge([port(), loss()], path("wan-r2")) == [(CONGESTION, "suspected")]
    assert judge([port(), port("if_discards", "Gi0/9"), loss()], path("wan-r2")) == [(CONGESTION, "suspected")]


def test_path_loss_alone_never_names_congestion():
    assert CONGESTION not in dict(judge([loss()], path("wan-r2")))


def test_loss_on_a_path_that_does_not_cross_the_router_never_names_congestion():
    got = judge([port(), port("if_discards"), loss()], path("core-r9"))
    assert "confirmed" not in dict(got).values() and CONGESTION not in dict(got)


def test_no_answer_at_all_is_not_congestion():
    got = judge([port(), port("if_discards"), failed(kind="icmp")], path("wan-r2"))
    assert "confirmed" not in dict(got).values()


def test_drops_on_the_sites_own_port_do_not_confirm_the_provider():
    """They used to: `if_discards` was the provider signature's second witness."""
    got = judge([port("if_discards"), loss()], path("wan-r2"))
    assert got and "confirmed" not in dict(got).values()


# ── cloud region ─────────────────────────────────────────────────────────────

REGION_DOWN = "cloud.region-degradation"


def notice(category: str = "issue", status: str = "open") -> Signal:
    return cloud("provider_event", "tgw-1", attrs={"category": category, "status": status})


def test_an_open_provider_incident_names_the_region_but_never_confirms():
    """The provider's notice is a management-plane statement; it supports, it does not measure."""
    assert judge([notice(), loss()], path("tgw-1")) == [(REGION_DOWN, "suspected")]


@pytest.mark.parametrize("category, status", [("scheduledChange", "open"), ("issue", "closed"), ("", "")])
def test_planned_work_or_a_closed_incident_does_not_name_the_region(category, status):
    assert REGION_DOWN not in dict(judge([notice(category, status), loss()], path("tgw-1")))


def test_loss_alone_never_names_the_region():
    assert REGION_DOWN not in dict(judge([loss()], path("tgw-1")))


# ── certificate ──────────────────────────────────────────────────────────────

CERT = "app.tls-cert-expired"


@pytest.mark.parametrize("reason", ["expired", "not_yet_valid", "name_mismatch", "untrusted"])
def test_a_check_that_read_a_bad_certificate_names_it(reason):
    assert judge([failed(target=WEB, fail_class="tls", tls_error=reason)]) == [(CERT, "suspected")]


@pytest.mark.parametrize("why", [
    {"fail_class": "tls", "tls_error": "handshake"},
    {"fail_class": "tls"},                                # an older collector gives no reason
    {"fail_class": "tls", "tls_error": "made-up"},
    {"fail_class": "http", "status_code": 500},
    {"fail_class": "timeout"},
])
def test_a_failed_web_check_without_a_certificate_reason_is_not_a_certificate_fault(why):
    assert CERT not in dict(judge([failed(target=WEB, **why)]))


def test_a_path_that_loses_packets_is_not_a_certificate_fault():
    got = judge([failed(target=WEB, fail_class="tls", tls_error="expired"),
                 check(target=WEB_HOST, loss_pct=60.0)])
    assert CERT not in dict(got)


# ── local resolver ───────────────────────────────────────────────────────────

RESOLVER = "access.dns-local-resolver-failure"


def lookups(*names: str, fail_class: str = "dns", server: str = "10.1.1.53") -> list[Signal]:
    health, out = ResolverHealth(), []
    for i, name in enumerate(names):
        sigs = failed(i, kind="dns", target=name, fail_class=fail_class, dns_server=server)
        out += sigs
        ev = {"kind": "dns", "ok": False, "fail_class": fail_class, "dns_server": server}
        bad = health.observe(ev, name, "t1", "prober-dal", at(i), DNS_HIGH_MS)
        if bad:
            out.append(resolver_signal(next(s for s in sigs if s.kind != "probe_loss"), server, bad))
    return out


@pytest.mark.parametrize("fail_class", ["dns", "timeout"])
def test_names_of_several_domains_failing_through_one_resolver_name_it(fail_class):
    got = judge(lookups("a.example.com", "b.example.net", fail_class=fail_class))
    assert got == [(RESOLVER, "suspected")]


@pytest.mark.parametrize("sigs", [
    lookups("a.example.com"),
    lookups("a.example.com", "b.example.com"),                              # one domain
    lookups("a.example.com", "b.example.net", fail_class="nxdomain"),       # it answered
    list(failed(target=WEB, fail_class="dns")),                             # a web check names no resolver
    list(failed(target=WEB, fail_class="http", status_code=503)),
])
def test_one_name_one_domain_or_an_answer_never_names_the_resolver(sigs):
    assert RESOLVER not in dict(judge(sigs))


def test_loss_to_the_resolver_is_a_path_fault_first():
    got = judge([*lookups("a.example.com", "b.example.net"), check(target="10.1.1.53", loss_pct=60.0)])
    assert RESOLVER not in dict(got)


def observe(health: ResolverHealth, s: float, name: str, ok: bool = False, tenant: str = "t1", **kw):
    ev = {"kind": "dns", "ok": ok, "fail_class": "" if ok else "timeout", "dns_server": "10.1.1.53", **kw}
    return health.observe(ev, name, tenant, "p", at(s), DNS_HIGH_MS)


def test_the_resolver_finding_needs_half_the_names_inside_the_window():
    h = ResolverHealth()
    for i, n in enumerate(("a.example.com", "b.example.net", "c.example.org", "d.example.edu", "e.example.io")):
        assert observe(h, i, n, ok=True) == ()
    assert observe(h, 10, "a.example.com") == () and observe(h, 11, "b.example.net") == ()
    assert observe(h, 12, "c.example.org") == ("a.example.com", "b.example.net", "c.example.org")
    assert observe(h, 5000, "a.example.com") == (), "the earlier failures are out of the window"


def test_one_tenants_failures_never_count_for_another():
    h = ResolverHealth()
    assert observe(h, 0, "a.example.com", tenant="t1") == ()
    assert observe(h, 1, "b.example.net", tenant="t2") == ()


def test_the_finding_is_not_a_second_witness():
    sigs = lookups("a.example.com", "b.example.net")
    found = next(s for s in sigs if s.kind == DNS_FAILURE_RATE)
    assert {s.observer.observer_id for s in sigs} == {found.observer.observer_id}
    assert found.kind == "dns_failure_rate"
    assert (found.entity_type, found.entity_id) == (EntityType.DEVICE, "10.1.1.53")


# ── W1: seven mappings from cloud telemetry already collected ────────────────

ICMP = failed(kind="icmp")
#: mapping → (cloud event, the check, destination, path protocol, signature, tier when related)
W1 = {
    "cloud route count drop": (cloud("cloud_route_count_drop", "dxvif-1"), ICMP, TARGET, "icmp",
                               "middle-mile.private-interconnect-missing-prefix", "suspected"),
    "NAT ports used up": (cloud("cloud_nat_port_exhaustion", "nat-1"), failed(target=WEB), WEB_HOST, "tcp",
                          "security.nat-snat-exhaustion", "confirmed"),
    "rejected flows": (cloud("cloud_flow_log", "eni-1"), ICMP, TARGET, "icmp",
                       "cloud.sg-nacl-block", "suspected"),
    "blackhole drops": (cloud("cloud_gateway_blackhole_drop", "tgw-1"), ICMP, TARGET, "icmp",
                        "cloud.route-table-blackhole", "suspected"),
    "no-route drops": (cloud("cloud_gateway_no_route_drop", "tgw-1"), ICMP, TARGET, "icmp",
                       "cloud.route-table-blackhole", "suspected"),
    "WAF blocks": (cloud("cloud_waf_log", "acl-1"), failed(target=WEB, fail_class="http", status_code=403),
                   WEB_HOST, "tcp", "security.waf-rule-false-positive", "suspected"),
}


@pytest.mark.parametrize("name", W1)
def test_w1_the_mapping_names_its_fault_when_the_failed_check_crosses_the_resource(name):
    event, result, target, proto, sid, tier = W1[name]
    assert judge([event, result], path(event.entity_id, target=target, protocol=proto)) == [(sid, tier)]


@pytest.mark.parametrize("name", W1)
def test_w1_without_a_relationship_nothing_is_confirmed_and_the_check_stays_apart(name):
    event, result, *_ = W1[name]
    got = judge([event, result])
    assert len(got) == 2 and "confirmed" not in dict(got).values()


@pytest.mark.parametrize("name", ["cloud route count drop", "rejected flows", "blackhole drops",
                                  "no-route drops", "WAF blocks"])
def test_w1_a_count_says_so_in_the_verdict(name):
    event, result, target, proto, _sid, _ = W1[name]
    snap = run_window([event, *result], CAT, (), paths=path(event.entity_id, target=target, protocol=proto))[0]
    assert any(r.startswith(INDICATIVE_CAP) and event.kind in r
               for r in snap.ranking.hypotheses[0].verdict_gate.reasons)


@pytest.mark.parametrize("why", [{"fail_class": "http", "status_code": 500},
                                 {"fail_class": "http", "status_code": 404}, {"fail_class": "timeout"}])
def test_w1_waf_blocks_beside_another_failure_are_not_a_false_positive(why):
    got = judge([cloud("cloud_waf_log", "acl-1"), failed(target=WEB, **why)],
                path("acl-1", target=WEB_HOST, protocol="tcp"))
    assert "security.waf-rule-false-positive" not in dict(got)


def test_w1_waf_blocks_alone_are_not_a_false_positive():
    assert "security.waf-rule-false-positive" not in dict(judge([cloud("cloud_waf_log", "acl-1")]))


ARP = "middle-mile.expressroute-arp-unresolved"
ARP_DOWN = cloud("cloud_arp_unresolved", "er:c1:ArpAvailability:P", tokens=("c1",))


def test_w1_expressroute_arp_and_the_routers_own_bgp_loss_name_the_layer_2_fault():
    assert judge([ARP_DOWN, bgp_down()], path("wan-r2", ARP_DOWN.entity_id)) == [(ARP, "suspected")]


def test_w1_an_unrelated_bgp_loss_stays_another_case():
    got = judge([ARP_DOWN, bgp_down()])
    assert len(got) == 2 and "confirmed" not in dict(got).values()


def test_w1_arp_recovery_opens_nothing():
    assert judge([cloud("cloud_arp_unresolved_clear", "er:c1:ArpAvailability:P")]) == []


def test_w1_events_keep_tenant_account_region_resource_time_and_observer():
    s = cloud("cloud_gateway_blackhole_drop", "tgw-1", 30, attrs={"direction": "egress"})
    assert (s.tenant_id, s.entity_id, s.ts) == ("t1", "tgw-1", at(30))
    assert ACCOUNT in s.observer.observer_id and REGION in s.observer.observer_id
    assert s.attrs["direction"] == "egress" and s.attrs["resource_id"] == "tgw-1"


PROBE_BLOCKED = "cloud.lb-probe-source-blocked"


def unhealthy() -> Signal:
    sig = normalize_lb_event({"app_name": "portal", "lb_name": "alb-1", "reason": "target_group_unhealthy",
                              "ts": T0.isoformat()}, "t1", T0)
    assert sig is not None
    return sig


def test_w1_rejected_flows_at_the_backend_of_an_unhealthy_target_name_a_blocked_health_check():
    assert judge([unhealthy(), cloud("cloud_flow_log", "eni-1")], path("portal", "eni-1")) == [(PROBE_BLOCKED, "suspected")]


def test_w1_rejected_flows_elsewhere_say_nothing_about_the_health_check():
    assert PROBE_BLOCKED not in dict(judge([unhealthy(), cloud("cloud_flow_log", "eni-1")]))


def test_every_corrected_signature_is_replayed_here():
    """signature_readiness credits these replays; each must be named above."""
    import signature_readiness as R
    text = Path(__file__).read_text(encoding="utf-8")
    assert not [s for s in R.REPLAYED_HERE["test_signature_corrections.py"] if s.removeprefix("sig.ent.") not in text]


def test_w1_a_configuration_change_does_not_make_a_count_confirm():
    """The change is a second witness of something, not of which prefix is gone."""
    count, change = cloud("cloud_route_count_drop", "dxvif-1"), cloud("cloud_change", "dxvif-1")
    got = judge([count, change, ICMP], path("dxvif-1"))
    assert got and "confirmed" not in dict(got).values()
