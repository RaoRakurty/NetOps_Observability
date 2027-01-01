# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""A tunnel that an edge lost or got back, read from the edge's own history over SNMP.

A customer whose devices are only polled sends no trap and no log line, so without this a lost
tunnel never reaches the engine. The collector reads the history an edge keeps of its sessions
(src/backend/collectors/sdwan_bfd_history.go) and the api gives each change the tunnel's id
(src/backend/internal/tunnelview/changes.go). The event is the one the edge would have sent as a
trap: the same kind, the same tunnel and the edge's own time. Trap, log line and poll of one loss
are one device's word, so they never confirm each other.

CORR_POLLED_TUNNELS, default OFF. Off, the records are counted and nothing else.

§3a: the caller has checked the tenant against the inventory entry of the device.
"""
from __future__ import annotations

import os
import re
from collections import OrderedDict
from collections.abc import Mapping
from datetime import datetime, timedelta

from producers import parse_event_ts
from signals import (
    DeadLetter,
    EntityType,
    ModalityClass,
    Observer,
    ObserverType,
    Severity,
    Signal,
    Source,
)

FAMILY = "overlay_tunnel"
#: The edge keeps telling a change for ten minutes, and one that could not be delivered goes with
#: a later cycle. Older than this it is history.
MAX_AGE_S = 1800.0
FUTURE_SKEW_S = 150.0
MAX_REMEMBERED = 100_000

_TLOC = r"(?:\d{1,3}\.){3}\d{1,3}/[a-z0-9][a-z0-9-]{0,47}"
_TUNNEL = re.compile(rf"{_TLOC}\|{_TLOC}")
_COLOR = re.compile(r"[a-z0-9][a-z0-9-]{0,47}")

#: What the edge wrote → the engine's kind, its severity, and the word for the state. An
#: on-demand tunnel that went to sleep is down on purpose, like one an operator shut (RFC 5880, 6.8.16).
_KINDS: dict[str, tuple[str, Severity, str]] = {
    "down": ("controller_bfd_down", Severity.WARN, "down"),
    "up": ("controller_bfd_down_clear", Severity.INFO, "up"),
    "admin-down": ("bfd_admin_down", Severity.INFO, "admin_down"),
    "inactive": ("bfd_admin_down", Severity.INFO, "admin_down"),
}
_BASIS = {"admin-down": "admin_down", "inactive": "ondemand_idle_timeout"}


def enabled() -> bool:
    return os.environ.get("CORR_POLLED_TUNNELS", "0").strip().lower() in ("1", "true", "on", "yes")


class PolledTunnels:
    OUTCOMES = ("used", "off", "repeated", "invalid", "time_out_of_bounds", "tenant_refused")

    def __init__(self) -> None:
        self.counts = dict.fromkeys(self.OUTCOMES, 0)
        self._seen: OrderedDict[tuple[str, str], None] = OrderedDict()

    def signal(self, ev: Mapping[str, object], tenant: str, now: datetime) -> Signal | None:
        """The event as evidence, or None: counted under the reason. The api sends an event again
        when it did not hear that it arrived, and after its own restart."""
        device, tunnel, state = (str(ev.get(k) or "").strip() for k in ("device", "tunnel_id", "state"))
        ts = parse_event_ts(ev.get("ts"))
        if not device or not _TUNNEL.fullmatch(tunnel) or state not in _KINDS or ts is None:
            self.counts["invalid"] += 1
            return None
        if not timedelta(seconds=-FUTURE_SKEW_S) <= now - ts <= timedelta(seconds=MAX_AGE_S):
            self.counts["time_out_of_bounds"] += 1
            return None
        if not enabled():
            self.counts["off"] += 1
            return None
        kind, severity, word = _KINDS[state]
        native = f"{device}|poll_bfd|{tunnel}|{word}|{int(ts.timestamp() * 1000)}"
        if (tenant, native) in self._seen:
            self.counts["repeated"] += 1
            return None
        attrs = {"state": word, "tunnel_id": tunnel, "tunnel_scheme": "tloc_pair", "read_from": "the device's own history"}
        for k in ("local_color", "remote_color"):
            if _COLOR.fullmatch(v := str(ev.get(k) or "")):
                attrs[k] = v
        if state in _BASIS:
            attrs["admin_basis"] = _BASIS[state]
        try:
            sig = Signal(
                tenant_id=tenant, ts=ts, source=Source.METRIC, kind=kind,
                observer=Observer(observer_id=device, observer_type=ObserverType.DEVICE, collection_path="snmp_poll", clock_quality="unknown"),
                modality_class=ModalityClass.CONTROL_PLANE, entity_type=EntityType.PATH, entity_id=tunnel,
                severity=severity, native_id=native, entity_tokens=(device, tunnel), metric_name="sdwan_bfd",
                value=1.0 if state == "up" else 0.0, attrs=attrs)
        except DeadLetter:
            self.counts["invalid"] += 1
            return None
        self._seen[tenant, native] = None
        if len(self._seen) > MAX_REMEMBERED:
            self._seen.popitem(last=False)
        self.counts["used"] += 1
        return sig

    def refused(self) -> None:
        self.counts["tenant_refused"] += 1

    def metrics_lines(self) -> tuple[str, ...]:
        return (
            "# HELP corr_polled_tunnels_enabled Tunnel changes read from an edge's own history are evidence (CORR_POLLED_TUNNELS).",
            "# TYPE corr_polled_tunnels_enabled gauge",
            f"corr_polled_tunnels_enabled {int(enabled())}",
            "# HELP corr_polled_tunnel_changes_total Tunnel changes received from polled edges, by what became of them.",
            "# TYPE corr_polled_tunnel_changes_total counter",
            *(f'corr_polled_tunnel_changes_total{{outcome="{k}"}} {n}' for k, n in self.counts.items()),
        )
