# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Events derived from telemetry the platform already collects (coverage Group A).

Stage [1]. Signatures name conditions no single record states: a session that is
flapping, a link that is full. The records that show them already reach this
engine; what was missing is the step that reads several of them together. Three
pure, bounded, event-time detectors:

  * ``SessionFlaps`` — a BGP session or an overlay tunnel lost at least
    ``FLAP_LOSSES`` separate times within ``FLAP_WINDOW_S``. A record that names only
    the device cannot be counted: losses of three tunnels are not one tunnel lost
    three times. A loss counts only
    after the session was reported back, by the SAME reporter over the SAME lane:
    a trap and its syslog twin, or the two ends of one tunnel, describe one loss
    and must not add up to a flap. A source that never reports recoveries can
    therefore never show a flap here — silence is not a recovery.
  * ``InterfaceLoad`` — an interface at or above ``UTIL_HIGH_PCT`` of its reported
    speed, without a break, for ``UTIL_HOLD_S``.
  * ``ResolverHealth`` — a DNS resolver that did not answer, or answered slowly, for
    names of at least two unrelated domains, as one collector saw it.

What a derived event may do: it copies the observer and evidence class of the
record it was read from, so it is never a second witness for the same fault, and
it is WARN, below the engine's open floor, so it opens no case alone.

``CORR_DERIVED_EVENTS=0`` switches both off. Replay never runs this module: the
derived events are archived signals like any other.
"""
from __future__ import annotations

import os
from collections import OrderedDict, deque
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta

from signals import EntityType, Severity, Signal

ENABLED = os.environ.get("CORR_DERIVED_EVENTS", "1").strip().lower() not in ("0", "false", "no", "off")
FLAP_LOSSES = max(2, int(os.environ.get("CORR_FLAP_LOSSES", "3")))
FLAP_WINDOW_S = max(1.0, float(os.environ.get("CORR_FLAP_WINDOW_S", "600")))
UTIL_HIGH_PCT = float(os.environ.get("CORR_IF_UTIL_HIGH_PCT", "90"))
UTIL_HOLD_S = max(0.0, float(os.environ.get("CORR_IF_UTIL_HOLD_S", "300")))
#: A reading above this is a wrong speed (a tunnel's nominal bandwidth, a stale
#: value), not a busy link: it is counted and never judged.
UTIL_IMPLAUSIBLE_PCT = 120.0
#: Longest gap between two samples that still counts as "without a break", and how
#: long a speed reading is believed.
UTIL_GAP_S = 900.0
SPEED_TTL_S = 3600.0
MAX_KEYS = 100_000

BGP_PEER_FLAP = "bgp_peer_flap"
TUNNEL_FLAP = "tunnel_flap"
IF_UTIL_HIGH = "if_util_high"

#: The loss each flap is counted from. The recovery is the lane's own `<kind>_clear`.
FLAP_OF: dict[str, str] = {
    "bgp_adjacency_change": BGP_PEER_FLAP,
    "controller_tunnel_state": TUNNEL_FLAP,
    "controller_bfd_down": TUNNEL_FLAP,
    "tunnel_down": TUNNEL_FLAP,
}
DNS_FAILURE_RATE = "dns_failure_rate"
DNS_WINDOW_S = 600.0
DNS_MIN_DOMAINS = 2
DERIVED_KINDS: frozenset[str] = frozenset({BGP_PEER_FLAP, TUNNEL_FLAP, IF_UTIL_HIGH, DNS_FAILURE_RATE})

LOAD_METRICS: dict[str, str] = {"device_if_in_octets": "in", "device_if_out_octets": "out"}
SPEED_METRIC = "device_if_speed"


@dataclass
class _Session:
    down: bool = False
    last: datetime | None = None
    losses: deque[datetime] = field(default_factory=lambda: deque(maxlen=64))


def _names_session(sig: Signal) -> bool:
    """The record says WHICH session or tunnel it is about, and not only on which device. An
    event about a path whose tunnel is not known carries the device in the place of the path."""
    device = (sig.observer.observer_id, str(sig.attrs.get("origin_device") or ""))
    return (sig.entity_type is EntityType.PATH and sig.entity_id not in device) or any(
        str(sig.attrs.get(k) or "").strip() not in ("", "::", "0.0.0.0")
        for k in ("peer", "neighbor", "peer_id", "tunnel_id", "tunnel"))


class SessionFlaps:
    """Counts separate losses of one session as one reporter saw them."""

    def __init__(self, max_keys: int = MAX_KEYS) -> None:
        self._s: OrderedDict[tuple[str, ...], _Session] = OrderedDict()
        self._max = max_keys
        self.emitted = 0
        self.unnamed = 0  # losses that do not say which session was lost

    def observe(self, sig: Signal) -> Signal | None:
        clear = sig.kind.endswith("_clear")
        base = sig.kind.removesuffix("_clear")
        flap = FLAP_OF.get(base)
        if flap is None:
            return None
        state = str(sig.attrs.get("state") or "")
        if state == "up":
            clear = True
        if not _names_session(sig):
            self.unnamed += not clear
            return None
        # A BGP event's entity is the DEVICE; the neighbour is only in the tokens. All
        # of them name the session, or one loss on each of three neighbours would
        # read as one session lost three times.
        session = "|".join(sig.entity_tokens)
        key = (sig.tenant_id, base, sig.entity_id, sig.source.value, sig.observer.observer_id, session)
        s = self._s.get(key)
        if s is None:
            if clear:
                return None  # nothing was lost yet
            s = self._s[key] = _Session()
            if len(self._s) > self._max:
                self._s.popitem(last=False)
        self._s.move_to_end(key)
        if s.last is not None and sig.ts < s.last:
            return None  # an older record re-read: not a new transition
        s.last = sig.ts
        if clear:
            s.down = False
            return None
        if s.down:
            return None  # still the same loss
        s.down = True
        s.losses.append(sig.ts)
        floor = sig.ts - timedelta(seconds=FLAP_WINDOW_S)
        while s.losses and s.losses[0] < floor:
            s.losses.popleft()
        if len(s.losses) < FLAP_LOSSES:
            return None
        self.emitted += 1
        return replace(
            sig, kind=flap, severity=Severity.WARN, stored_signal_id=None,
            native_id=f"{flap}|{sig.source.value}|{sig.entity_id}|{session}|{int(sig.ts.timestamp() * 1000)}",
            metric_name=flap, value=float(len(s.losses)),
            attrs={**{k: v for k, v in sig.attrs.items() if k != "state"},
                   "derived_from": base, "losses": len(s.losses), "window_s": FLAP_WINDOW_S,
                   "first_loss": s.losses[0].isoformat()})

    def metric_lines(self) -> tuple[str, ...]:
        """The counters' exposition lines; the names are owned by the module that counts."""
        return (
            ("# HELP corr_session_flaps_total Sessions and tunnels one source reported lost at least "
             "three times in ten minutes, each time after a recovery."),
            "# TYPE corr_session_flaps_total counter",
            f"corr_session_flaps_total {self.emitted}",
            ("# HELP corr_session_losses_unnamed_total Losses whose record names only the device, not the "
             "session or tunnel, so that they cannot be counted as a flap."),
            "# TYPE corr_session_losses_unnamed_total counter",
            f"corr_session_losses_unnamed_total {self.unnamed}",
        )


@dataclass
class _Load:
    since: datetime
    last: datetime
    said: datetime | None = None


@dataclass(frozen=True)
class LoadHigh:
    pct: float
    speed_mbps: float
    direction: str
    since: datetime
    ts: datetime


class InterfaceLoad:
    """An interface's traffic against its reported speed, one direction at a time."""

    def __init__(self, max_keys: int = MAX_KEYS) -> None:
        self._speed: OrderedDict[tuple[str, str, str], tuple[float, datetime]] = OrderedDict()
        self._run: OrderedDict[tuple[str, str, str, str], _Load] = OrderedDict()
        self._max = max_keys
        self.emitted = 0
        self.implausible = 0

    def observe_speed(self, tenant: str, entity: str, path: str, mbps: float, ts: datetime) -> None:
        key = (tenant, entity, path)
        self._speed[key] = (mbps, ts)
        self._speed.move_to_end(key)
        if len(self._speed) > self._max:
            self._speed.popitem(last=False)

    def observe_rate(self, tenant: str, entity: str, path: str, metric: str,
                     bytes_per_s: float, ts: datetime) -> LoadHigh | None:
        direction = LOAD_METRICS.get(metric)
        speed = self._speed.get((tenant, entity, path))
        if direction is None or speed is None or speed[0] <= 0 \
                or abs((ts - speed[1]).total_seconds()) > SPEED_TTL_S:
            return None  # without a speed there is no utilisation
        key = (tenant, entity, path, direction)
        pct = bytes_per_s * 8 / (speed[0] * 1e6) * 100
        if pct > UTIL_IMPLAUSIBLE_PCT:
            self.implausible += 1
            self._run.pop(key, None)
            return None
        run = self._run.get(key)
        if pct < UTIL_HIGH_PCT:
            self._run.pop(key, None)
            return None
        if run is None or (ts - run.last).total_seconds() > UTIL_GAP_S:
            self._run[key] = _Load(since=ts, last=ts)
            self._run.move_to_end(key)
            if len(self._run) > self._max:
                self._run.popitem(last=False)
            return None if UTIL_HOLD_S > 0 else self._say(key, pct, speed[0], direction, ts)
        if ts <= run.last:
            return None
        run.last = ts
        if (ts - run.since).total_seconds() < UTIL_HOLD_S or (
                run.said is not None and (ts - run.said).total_seconds() < UTIL_HOLD_S):
            return None
        return self._say(key, pct, speed[0], direction, ts)

    def _say(self, key: tuple[str, str, str, str], pct: float, speed: float,
             direction: str, ts: datetime) -> LoadHigh:
        run = self._run[key]
        run.said = ts
        self.emitted += 1
        return LoadHigh(pct=pct, speed_mbps=speed, direction=direction, since=run.since, ts=ts)


def _domain(name: str) -> str:
    """The last two labels. Names under one public suffix of two labels (co.uk) count
    as one domain, so this can only withhold a finding, never invent one."""
    return ".".join(name.lower().rstrip(".").split(".")[-2:])


class ResolverHealth:
    """Whether a DNS resolver, and not one name, is at fault.

    Reads DNS checks that declare the server they ask (`dns_server`). A server that
    answers "no such name" has answered: that is the name's fault, not the server's.
    The finding needs bad results for names of `DNS_MIN_DOMAINS` domains, and at least
    half of the names tried in the window."""

    def __init__(self, max_keys: int = 10_000, max_names: int = 256) -> None:
        self._names: OrderedDict[tuple[str, str, str], OrderedDict[str, tuple[datetime, bool]]] = OrderedDict()
        self._max, self._max_names = max_keys, max_names
        self.emitted = 0

    def observe(self, ev: dict, name: str, tenant: str, prober: str, ts: datetime,
                slow_ms: float) -> tuple[str, ...]:
        """The names this resolver failed for, when that is a finding; else ()."""
        server = ev.get("dns_server")
        if ev.get("kind") != "dns" or not isinstance(server, str) or not server or not name:
            return ()
        ok, ms = bool(ev.get("ok")), ev.get("dns_ms")
        slow = isinstance(ms, (int, float)) and not isinstance(ms, bool) and ms >= slow_ms
        bad = slow or (not ok and ev.get("fail_class") in ("dns", "timeout"))
        if not bad and not ok and ev.get("fail_class") not in ("nxdomain", "no_answer"):
            return ()  # the check says nothing about the server
        key = (tenant, prober, server)
        names = self._names.setdefault(key, OrderedDict())
        self._names.move_to_end(key)
        if len(self._names) > self._max:
            self._names.popitem(last=False)
        if name in names and ts < names[name][0]:
            return ()
        names[name] = (ts, bad)
        names.move_to_end(name)
        if len(names) > self._max_names:
            names.popitem(last=False)
        floor = ts - timedelta(seconds=DNS_WINDOW_S)
        for old in [n for n, (t, _) in names.items() if t < floor]:
            del names[old]
        failed = sorted(n for n, (_, b) in names.items() if b)
        if not bad or len({_domain(n) for n in failed}) < DNS_MIN_DOMAINS or len(failed) * 2 < len(names):
            return ()
        self.emitted += 1
        return tuple(failed)


def resolver_signal(sig: Signal, server: str, failed: tuple[str, ...]) -> Signal:
    """The finding, on the resolver. `sig` is the check that completed it: same
    observer and class, so it is never a second witness for that check."""
    return replace(
        sig, kind=DNS_FAILURE_RATE, severity=Severity.WARN, stored_signal_id=None,
        entity_type=EntityType.DEVICE, entity_id=server, service_id=None,
        entity_tokens=(server, *(f"host:{n}" for n in failed[:16])),
        native_id=f"{DNS_FAILURE_RATE}|{sig.observer.observer_id}|{server}|{int(sig.ts.timestamp() * 1000)}",
        metric_name=DNS_FAILURE_RATE, value=float(len(failed)),
        attrs={**{k: v for k, v in sig.attrs.items() if k not in ("app_name", "app_id", "reason")},
               "derived_from": sig.kind, "names": ", ".join(failed[:16]), "window_s": DNS_WINDOW_S})
