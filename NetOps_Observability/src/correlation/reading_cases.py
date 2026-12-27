# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""The events of the fifteen reading-test cases (docs/design/rca-comprehension-test.md),
as an engineer could read them, and what this engine makes of them.

Only events are written here. The verdict, the leading cause and the links come from
`run_window`; the expected answers are kept outside the
repository. Until 2026-12-25 the cases stated their own verdict, and
one named a congested port that no event had recorded. Test support: no service
imports it.
"""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone

from chain_rows import run_rows
from path_graph import (
    Endpoint,
    PathDefinition,
    PathGraphView,
    PathHop,
    PathObservation,
    Provenance,
)
from signals import (
    EntityType,
    ModalityClass,
    Observer,
    ObserverType,
    Severity,
    Signal,
    Source,
)

DAY = datetime(2026, 7, 12, tzinfo=timezone.utc)
# lane: (evidence class, kind of observer, source)
LANES = {
    "log": (ModalityClass.CONTROL_PLANE, ObserverType.DEVICE, Source.SYSLOG),
    "counter": (ModalityClass.DEVICE_TELEMETRY, ObserverType.DEVICE, Source.METRIC),
    "check": (ModalityClass.ACTIVE_PROBE, ObserverType.VANTAGE_AGENT, Source.PROBE),
    "cloud": (ModalityClass.MANAGEMENT_PLANE, ObserverType.CLOUD_API, Source.METRIC),
    "cloud-metric": (ModalityClass.DEVICE_TELEMETRY, ObserverType.CLOUD_API, Source.METRIC),
    "users": (ModalityClass.PASSIVE_FLOW, ObserverType.FLOW_EXPORTER, Source.METRIC),
    "controller": (ModalityClass.MANAGEMENT_PLANE, ObserverType.CONTROLLER, Source.METRIC),
    # a check the platform runs on a case (verification_producer.py)
    "verify": (ModalityClass.ACTIVE_VERIFICATION, ObserverType.PLATFORM, Source.VERIFICATION),
    "app": (ModalityClass.DEVICE_TELEMETRY, ObserverType.PLATFORM, Source.METRIC),
}


def ev(hms: str, lane: str, observer: str, kind: str, obj: str, etype: str = "device", sev: str = "high",
       value: float = 0.0, baseline: float = 0.0, metric: str = "", **attrs) -> Signal:
    """One recorded event: when, by whom, what, on which object, and its reading."""
    h, m, s = (int(x) for x in hms.split(":"))
    modality, otype, source = LANES[lane]
    if modality is ModalityClass.ACTIVE_PROBE:
        attrs = {"probe_authority": "high", "probe_scope": "customer_path", "probe_intent": "customer_path",
                 "probe_kind": "icmp", **attrs}
    return Signal(
        tenant_id="t1", ts=DAY.replace(hour=h, minute=m, second=s), source=source, kind=kind,
        observer=Observer(observer_id=observer, observer_type=otype), modality_class=modality,
        entity_type=EntityType(etype), entity_id=obj, severity=Severity(sev), native_id=f"{observer}|{kind}|{obj}|{hms}",
        metric_name=metric, value=value, baseline=baseline, path_id=obj if "->" in obj else "",
        entity_tokens=tuple(obj.split("->")) if "->" in obj else (), attrs=attrs)


def loss(hms: str, frm: str, to: str, pct: float = 38.0, **attrs) -> Signal:
    return ev(hms, "check", frm, "probe_loss", f"{frm}->{to}", "path", "crit", pct, 0.0, "loss_pct", target=to, **attrs)


def crossing(check: Signal, *routers: str, before: int = 0) -> PathObservation:
    """The trace of this check across these routers, at its failure or `before` seconds
    earlier. It reached the target then, or when the check still got an answer."""
    at = check.ts - timedelta(seconds=before)
    lost = not before and check.metric_name == "loss_pct" and check.value >= 100
    vantage, dst = check.entity_id.split("->")
    prov = Provenance(tenant_id="t1", producer_id=vantage, provenance_id="pv", data_class="live", environment="prod", run_id="r")
    hops = tuple(PathHop(i, "responding", f"10.9.{i}.1" if r else dst, r, confidence="strong", evidence_ref=f"e{i}",
                         observed_at=at, tenant_id="t1") for i, r in enumerate([*routers, *([] if lost else [""])], 1))
    return PathObservation(
        observation_id=f"trace-{vantage}-{at:%H%M}", path_id=f"pd-{vantage}-{dst}", tenant_id="t1", observed_at=at,
        vantage_id=vantage, hops=hops, prov=prov,
        definition=PathDefinition(path_id=f"pd-{vantage}-{dst}", tenant_id="t1", dst_endpoint_ref=f"ep-{dst}",
                                  protocol=check.attrs["probe_kind"], dst_port=check.attrs.get("dst_port"), vantage_id=vantage))


def rows(events: list[Signal], *traces: PathObservation) -> list[dict]:
    ends = tuple({t.definition.dst_endpoint_ref: Endpoint.from_dict({"endpoint_id": t.definition.dst_endpoint_ref, "tenant_id": "t1",
                                     "address": t.definition.dst_endpoint_ref[3:]}) for t in traces}.values())
    return run_rows(events, PathGraphView(observations=traces, endpoints=ends))


def _link(hms: str, dev: str, port: str, state: str) -> Signal:
    down = state == "down"
    return ev(hms, "log", dev, "link_state_change" + ("" if down else "_clear"), f"{dev}:{port}", "interface",
              "crit" if down else "info", interface=port, state=state)


def _denied(device: str, rule: str, prober: str, frm: str, to: str, port: int) -> tuple:
    """A failed check, its trace, and the record of the device that denied exactly that
    connection. Nothing in the product collects such a record yet (Group B)."""
    check = loss("19:42:00", prober, to, 100.0, probe_kind="tcp", dst_port=port)
    check = replace(check, attrs={**check.attrs, "target": f"{to}:{port}"})
    deny = ev("19:41:59", "log", device, "firewall_deny", device, action="DENY", srcaddr=frm, dstaddr=to,
              dstport=str(port), protocol="tcp", rule=rule)
    return [deny, check], [(check, frm, ("site-router", device), 600), (check, frm, ("site-router", device))]


def cases() -> dict[str, tuple]:
    """name: (events, [(check, source address, routers its trace crossed, seconds before
    the failure when it is an earlier trace)])"""
    circuit = loss("19:42:00", "prober-nyc", "10.60.10.10")
    ports = loss("19:21:00", "prober-lon", "10.8.0.20")
    web = loss("19:45:00", "prober-fra", "10.60.7.7")
    fabric = loss("19:21:00", "prober-par", "10.9.0.4")
    branch = loss("19:12:00", "prober-mad", "10.22.0.10")
    slow = ev("19:40:00", "check", "prober-nyc", "probe_rtt_anomaly", "prober-nyc->10.70.1.1", "path", "high",
              180.0, 22.0, "rtt_ms", target="10.70.1.1")
    return {
        "r01": ([_link("19:40:00", "wan-r4", "Gi0/0/1", "down"),
                 ev("19:41:00", "counter", "wan-r4", "if_errors", "wan-r4:Gi0/0/1", "interface", "high", 412, 2, "errors_per_min"),
                 circuit], [(circuit, "10.1.1.5", ("wan-r4",))]),
        "r02": ([ev("19:40:00", "app", "lb-1", "lb_target_unhealthy", "checkout", "app", "crit"),
                 ev("19:42:00", "users", "lb-1", "lb_5xx", "checkout", "app", "crit", 18.0, 0.2, "error_pct"),
                 ev("19:43:00", "check", "prober-fra", "synthetic_http_fail", "checkout", "app", "crit",
                    probe_kind="https", target="https://checkout/")], []),
        "r03": ([_link("19:20:00", "wan-r6", "Et1/1", "down"), _link("19:20:10", "wan-r6", "Et1/2", "down"), ports,
                 _link("19:30:00", "wan-r6", "Et1/1", "up")], [(ports, "10.1.1.6", ("wan-r6",))]),
        "r04": ([ev("19:40:00", "log", "wan-r2", "bgp_adjacency_change", "wan-r2:192.0.2.5", sev="crit", peer="192.0.2.5", state="down"),
                 web], [(web, "10.1.1.7", ("wan-r2",))]),
        "r05": ([ev("19:20:00", "log", "leaf-3", "vtep_state_change", "leaf-3", vtep="10.255.0.9", state="down"), fabric,
                 ev("19:26:00", "log", "leaf-3", "vtep_state_change_clear", "leaf-3", sev="info", vtep="10.255.0.9", state="up")],
                [(fabric, "10.1.1.8", ("leaf-3",))]),
        "r06": ([ev("19:10:00", "log", "pe-7", "ospf_adjacency_change", "pe-7", peer="10.0.0.9", state="down"), branch],
                [(branch, "10.1.1.9", ("pe-7",))]),
        "r07": ([ev("19:38:00", "counter", "wan-r4", "if_util_high", "wan-r4:Gi0/0/1", "interface", "warn", 96, metric="if_util_pct[out]",
                    direction="out", threshold_pct=90),
                 slow], [(slow, "10.1.1.5", ("wan-r4",))]),
        "r08": ([ev("19:41:00", "counter", "spine-2", "dom_rx_power_low", "spine-2:Et49", "interface", "high", -11.8, -3.1, "rx_power_dbm"),
                 ev("19:42:00", "counter", "spine-2", "fec_corrected_rate_high", "spine-2:Et49", "interface", "high", 5200, 40, "corrected_per_s"),
                 ev("19:49:00", "counter", "spine-2", "dom_rx_power_low_clear", "spine-2:Et49", "interface", "info", -3.2, -3.1, "rx_power_dbm"),
                 ev("19:50:00", "counter", "spine-2", "fec_corrected_rate_high_clear", "spine-2:Et49", "interface", "info", 41, 40, "corrected_per_s")], []),
        "r09": ([ev("19:40:00", "counter", "leaf-9", "dom_temperature_high", "leaf-9:Et12", "interface", "high", 78, 45, "module_temp_c"),
                 ev("19:41:00", "counter", "leaf-9", "fec_corrected_rate_high", "leaf-9:Et12", "interface", "high", 91000, 1200, "fec_corrected_per_s")], []),
        "r10": ([ev("19:40:00", "counter", "core-9", "device_resource_anomaly", "core-9", "device", "high", 97, 30, "cpu_pct"),
                 ev("19:52:00", "verify", "verifier:api", "active_verification_healthy", "core-9", "device", "info",
                    metric="reachability", check="reachability", verify_method="tcp", verify_status="pass")], []),
        "r11": ([ev("19:42:00", "counter", "agg-5", "if_discards", "agg-5:Et1", "interface", "high", 3100, 12, "discards_per_min")], []),
        "r12": ([ev("19:00:00", "controller", "wlc-1", "wireless_ap_down", "ap-floor3-12", "access_point", "high")], []),
        "r13": _denied("fw-dc-02", "block-crm", "prober-dal", "10.1.1.5", "10.60.10.10", 443),
        "r14": _denied("fw-br-07", "deny-any", "prober-osl", "10.7.1.5", "10.62.0.8", 8443),
        # Until 3.18.0 a third denial. Low light (r08) then stopped naming a possible cause,
        # so the set needed another case that has one.
        "r15": ([ev("19:44:00", "log", "leaf-12", "pcs_deskew_fault", "leaf-12:Et7", "interface", "high", interface="Et7"),
                 ev("19:44:02", "log", "leaf-12", "pcs_local_fault", "leaf-12:Et7", "interface", "high", interface="Et7")], []),
    }


def build() -> dict:
    out = {}
    for name, (events, traces) in cases().items():
        obs = [crossing(t[0], *t[2], before=t[3] if len(t) > 3 else 0) for t in traces]
        out[name] = {"cases": rows(events, *obs), "traces": [{
            "id": o.observation_id, "vantage": o.vantage_id, "destination": check.entity_id.split("->")[1], "source": src,
            "protocol": check.attrs["probe_kind"], "port": check.attrs.get("dst_port", 0), "at": o.observed_at.isoformat(),
            "reached": o.hops[-1].observed_address == check.entity_id.split("->")[1],
            "hops": [{"address": h.observed_address, "name": h.resolved_entity_ref} for h in o.hops if h.resolved_entity_ref],
        } for o, (check, src, *_) in zip(obs, traces, strict=True)]}
    return out
