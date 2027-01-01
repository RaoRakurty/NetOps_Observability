# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""controller_events.py — NMS controller-event producer (P4).

Turns a normalized ControllerEvent (from the Go connector framework, arriving on
the netops.controller_events topic) into a correlation Signal on the
MANAGEMENT_PLANE modality. This is the seam where vendor-controller intelligence
becomes RCA evidence — WITHOUT any change to the correlation engine itself: a
controller event is just another Signal, and because management_plane is its own
modality, the independence gate automatically caps a lone controller witness at
"suspected" (controller-alone-cannot-confirm, for free).

Vendor-neutral by construction: this maps the NORMALIZED kinds
(controller_tunnel_state, controller_bfd_down, controller_policy_change, …), not
per-vendor payloads — the Go transformers already normalized those. So one code
path covers Meraki / vManage / Catalyst / NDFC / Versa / Prime alike.
"""
from __future__ import annotations

from datetime import datetime

from signals import (
    ORIGIN_DEVICE_ATTR,
    EntityType,
    ModalityClass,
    Observer,
    ObserverType,
    Severity,
    Signal,
    Source,
    cap_label,
    cap_text,
    origin_observer_enabled,
)
from timenorm import parse_any_timestamp

# Normalized controller event_type → the entity axis it scopes. Anything not
# listed scopes to the device.
_ENTITY_BY_KIND = {
    "controller_tunnel_state": EntityType.PATH,
    "controller_bfd_down": EntityType.PATH,
    # measured loss of an SD-WAN tunnel (nms/vmanage_tunnel_loss.go): same id as its BFD state
    "tunnel_degraded": EntityType.PATH,
    "controller_control_connection_loss": EntityType.DEVICE,
    "controller_device_unreachable": EntityType.DEVICE,
    "controller_policy_change": EntityType.DEVICE,
    "controller_health_score": EntityType.SITE,
    "controller_alarm": EntityType.DEVICE,
    "controller_topology_context": EntityType.DEVICE,
    "controller_inventory_context": EntityType.DEVICE,
    # ── canonical kinds a controller relays (source-equivalence E2a). Bound to
    # the SAME entity shapes the device's own traps / syslog produce
    # (events.yaml), so a relayed observation lands on the same node kind the
    # templates expect: an interface is "<device>:<ifname>", a routing session
    # "<device>:<peer>" (both shaped in controller_event_to_signal).
    "link_state_change": EntityType.INTERFACE,
    "bgp_adjacency_change": EntityType.DEVICE,
    "ospf_adjacency_change": EntityType.DEVICE,
    "isis_adjacency_change": EntityType.DEVICE,      # E2b (other connectors)
    "routing_adjacency_change": EntityType.DEVICE,   # E2b (EIGRP / generic routing peer)
    "device_restart": EntityType.DEVICE,
    "transceiver_unsupported": EntityType.DEVICE,
    # ── wireless (#128 Phase 3): device_id carries the CANONICAL wireless
    # entity id (ap-<id> / ap-<id>:radioN / wlc-<id>:<member>) stamped by the
    # Go synthesis (nms/wireless_events.go), so binding is direct and the
    # rank-1 containment grounding works from the id structure alone.
    "wireless_ap_down": EntityType.ACCESS_POINT,
    "wireless_ap_join_flap": EntityType.ACCESS_POINT,
    "wireless_radio_down": EntityType.RADIO,
    "wireless_wlc_member_failover": EntityType.WIRELESS_CONTROLLER,
    "wireless_channel_util_high": EntityType.RADIO,
    "wireless_interference": EntityType.RADIO,
    "wireless_noise_high": EntityType.RADIO,
    "wireless_coverage_low_rssi": EntityType.RADIO,
    "wireless_radar_event": EntityType.RADIO,
    "wireless_retry_rate_high": EntityType.RADIO,
}

# Tracker 442: a wireless recovery is `<fault kind>_clear` (nms/wireless_events.go).
# An api older than that change, or a replayed record, still carries the retired
# spelling, which was its own kind and so a LIVE node; it folds onto the clear here.
_RETIRED_RECOVERY_KINDS = {
    "wireless_ap_up": "wireless_ap_down_clear",
    "wireless_radio_up": "wireless_radio_down_clear",
}

# Routing-session kinds bind to "<device>:<peer>" when the peer is known.
_SESSION_KINDS = frozenset({"bgp_adjacency_change", "ospf_adjacency_change",
                            "isis_adjacency_change", "routing_adjacency_change"})

_SEVERITY = {"info": Severity.INFO, "warn": Severity.WARN, "high": Severity.HIGH, "crit": Severity.CRIT,
             # Vendor words a connector may leak past the Go canonicaliser
             # (nms/normalize.go canonicalSeverities). Before 2026-10-24 vManage
             # emitted these and "major" fell to WARN — below the open floor, so a
             # polled outage could never open an incident on its own.
             "critical": Severity.CRIT, "major": Severity.HIGH, "error": Severity.HIGH,
             "minor": Severity.WARN, "medium": Severity.WARN, "warning": Severity.WARN,
             "low": Severity.INFO}


#: Controller events whose `event_time` was present but unparseable, so the
#: ingest time was used instead (exported on /healthz). P6-A, 2026-11-07.
TS_FALLBACKS = 0

# Tracker 387 on the controller lane (P-424934, 2026-11-11). Owner rule: only an
# ESTABLISHED session going down is a session failure. The connector stamps what
# a relayed BGP transition means (`correlation_hints.bgp_transition_class`, from
# the trap receiver's own classifier, internal/bgpfsm, pinned to
# collectors/testdata/bgp_transition_classes.json). These classes may not build a
# session-failure signal: counted here, kept in corr_signals, never windowed
# (main.handle_controller_event). The keys are producers.BGP_NOT_A_SESSION_FAILURE's
# (the trap lane's), asserted equal by test_controller_bgp_never_established.py.
BGP_NOT_A_SESSION_FAILURE: dict[str, int] = {"never_established": 0, "progressing": 0}


def bgp_not_a_session_failure(sig: Signal) -> str:
    """The transition class when `sig` is a relayed BGP down whose session was
    never established, else "". Absent, "unknown" or any other class leaves the
    reading as it was — an older connector, or a report that cannot tell, still
    reaches the window (the trap lane's rule, producers.trap_control_signal)."""
    if sig.kind != "bgp_adjacency_change":
        return ""
    hints = sig.attrs.get("correlation_hints")
    if not isinstance(hints, dict):
        return ""
    cls = str(hints.get("bgp_transition_class") or "")
    return cls if cls in BGP_NOT_A_SESSION_FAILURE else ""


def _bgp_class(sig: Signal) -> str:
    hints = sig.attrs.get("correlation_hints")
    return str(hints.get("bgp_transition_class") or "") if isinstance(hints, dict) else ""


def bgp_prior_state_unknown(sig: Signal) -> bool:
    """A relayed BGP down that does not say what the session's state was before: the
    connector said "unknown", or said nothing. Any other word is a statement."""
    return sig.kind == "bgp_adjacency_change" and _bgp_class(sig) in ("", "unknown")


def bgp_reports_up(sig: Signal) -> bool:
    """A relayed report that the session came up."""
    return sig.kind == "bgp_adjacency_change_clear" and _bgp_class(sig) == "session_up"


#: Tracker 388(c): the link causes a controller connector may STATE — the syslog
#: rules' vocabulary (parser_rules.py `link_cause`). The connector knows the
#: vendor's event names (nms/vmanage_kinds.go LinkCause); stage [1] only lifts a
#: stated cause into the clause-testable `link_cause` attr (signals.CLAUSE_ATTR_KEYS)
#: and never infers one. Closed set, link kinds only, fail-closed: an absent,
#: unknown-word or non-string hint states nothing, so the signal opens as a fault.
CONTROLLER_LINK_CAUSES: frozenset[str] = frozenset({"admin", "fault", "unknown"})
_LINK_CAUSE_KINDS: frozenset[str] = frozenset({"link_state_change"})


def controller_link_cause(kind: str, hints: dict) -> str:
    """The link cause a controller event states, or "" when it states none."""
    if kind.removesuffix("_clear") not in _LINK_CAUSE_KINDS:
        return ""
    raw = hints.get("link_cause")
    if not isinstance(raw, str):
        return ""
    cause = raw.strip().lower()
    return cause if cause in CONTROLLER_LINK_CAUSES else ""


#: Owner 2026-11-25 (ENGINE_SEMVER 3.9.0): the resource a controller connector
#: STATES for a CPU / memory threshold event (nms/vmanage_kinds.go Resource).
#: Stage [1] lifts it into the signal's `resource` attr — the key the resource
#: dwell (resource_dwell.threshold_resource) holds on — for the resource kind
#: only. Closed set, fail-closed: anything else states nothing, and the event
#: is then not a threshold alarm (it passes the dwell unheld, as before).
CONTROLLER_RESOURCES: frozenset[str] = frozenset({"cpu", "memory"})
_RESOURCE_KINDS: frozenset[str] = frozenset({"device_resource_anomaly"})
#: The SD-WAN node roles a connector may state (nms/vmanage_kinds.go vmNodeRole).
CONTROLLER_NODE_ROLES: frozenset[str] = frozenset({"controller", "edge"})


def controller_resource(kind: str, hints: dict) -> str:
    """The resource a controller threshold event states, or "" when none."""
    if kind.removesuffix("_clear") not in _RESOURCE_KINDS:
        return ""
    raw = hints.get("resource")
    if not isinstance(raw, str):
        return ""
    res = raw.strip().lower()
    return res if res in CONTROLLER_RESOURCES else ""


def controller_node_role(hints: dict) -> str:
    """The SD-WAN role a connector states for the event's node, or ""."""
    raw = hints.get("node_role")
    if not isinstance(raw, str):
        return ""
    role = raw.strip().lower()
    return role if role in CONTROLLER_NODE_ROLES else ""


def count_bgp_not_a_session_failure(cls: str) -> None:
    """Count one relayed transition that built no session-failure signal."""
    if cls in BGP_NOT_A_SESSION_FAILURE:
        BGP_NOT_A_SESSION_FAILURE[cls] += 1


# Security on the controller lane (tracker 532 b). Owner rule (2026-12-02,
# reaffirmed 2026-12-05): no security signal feeds the correlation engine. 3.12.0
# enforced it at the producer (security records go to netops.security.audit only)
# and at the generic evidence intake (a `security_*` record dead-letters); this
# lane was not covered, and vManage's failed AAA logins and UTD / IPS /
# zone-firewall alarms reached the window as controller_alarm — at vManage's
# severity, so a failed login could open an object alone. The connectors now type
# them with these closed kinds (nms/vmanage_kinds.go), and the lane keeps each one
# in corr_signals (the event feed, where it was read before) but never puts it in
# a window (main.handle_controller_event): never a node, never part of an object,
# never evidence. Counted per kind. A `<kind>_clear` is held the same way.
CONTROLLER_SECURITY_KINDS: frozenset[str] = frozenset({"security_login_failure", "security_alarm"})

#: Security records kept in corr_signals and withheld from the window, per kind
#: (the keys are CONTROLLER_SECURITY_KINDS: bounded labels). Exported on /metrics
#: as corr_controller_security_withheld_total{kind}.
SECURITY_WITHHELD: dict[str, int] = {k: 0 for k in sorted(CONTROLLER_SECURITY_KINDS)}


def security_not_evidence(sig: Signal) -> str:
    """The security kind `sig` carries ("" when it is not one): such a signal is
    stored but never windowed (owner rule: security never feeds the engine)."""
    base = sig.kind.removesuffix("_clear")
    return base if base in CONTROLLER_SECURITY_KINDS else ""


def count_security_withheld(kind: str) -> None:
    """Count one controller security record kept out of the window."""
    if kind in SECURITY_WITHHELD:
        SECURITY_WITHHELD[kind] += 1


def security_withheld_metric_lines() -> list[str]:
    lines = [
        ("# HELP corr_controller_security_withheld_total Controller-relayed security records (failed "
         "logins, security-service alarms) kept in corr_signals but never windowed — security never "
         "feeds the engine (tracker 532 b), by kind."),
        "# TYPE corr_controller_security_withheld_total counter",
    ]
    lines += [f'corr_controller_security_withheld_total{{kind="{k}"}} {n}'
              for k, n in sorted(SECURITY_WITHHELD.items())]
    return lines


def _parse_ts(raw: object, fallback: datetime) -> datetime:
    """The controller's event time, or `fallback` (ingest time) — never a guess.

    P6-A (2026-11-07): the old strptime ladder took at most 6 fractional digits,
    so Go's RFC3339Nano times (7–9 digits — nms/model.go EventTime) SILENTLY fell
    back to ingest time, and a numeric µs/ns epoch RAISED (year out of range),
    quarantining the event. The ingest lane's own parser (timenorm — RFC3339 with
    any fraction or offset, epoch s/ms/µs/ns by magnitude) is the one truth now;
    a present-but-unparseable value is counted, not silent.
    """
    if raw is None or raw == "" or isinstance(raw, bool):
        return fallback
    if isinstance(raw, (int, float)) and raw <= 0:
        return fallback
    parsed = parse_any_timestamp(raw, reference=fallback)
    if parsed is None:
        global TS_FALLBACKS
        TS_FALLBACKS += 1
        return fallback
    return parsed[0]


def _bounded_hints(hints: object) -> object:
    """Bound the free-form `correlation_hints` blob (audit PIPE-MED-11).

    It is the ONE field the normalized-event contract deliberately leaves open, so
    it is the one a vendor payload can make arbitrarily large — and it was passed
    through verbatim into attrs. A dict is bounded key-by-key (string values capped
    at the free-text class, and the KEY COUNT bounded, since keys become JSON
    object members in a ClickHouse String); anything else is stringified and capped.
    Truncation is recorded by cap_text's counter/log, never silent (§10)."""
    if isinstance(hints, dict):
        out: dict = {}
        for k in sorted(hints)[:_MAX_HINT_KEYS]:
            v = hints[k]
            key = cap_label(k, where="controller", field_name="correlation_hints.key")
            # Label class, not free text: a hint is an IDENTIFIER the RCA joins on
            # ("which BFD session", "which policy id"), and the whole attrs blob
            # has a 4 KB budget that 32 free-text values would blow on its own.
            out[key] = (cap_label(v, where="controller", field_name=f"correlation_hints.{key}")
                        if isinstance(v, str) else v)
        if len(hints) > _MAX_HINT_KEYS:
            out["_hints_truncated"] = len(hints) - _MAX_HINT_KEYS
        return out
    if isinstance(hints, (list, tuple)):
        return [cap_label(v, where="controller", field_name="correlation_hints[]")
                if isinstance(v, str) else v for v in hints[:_MAX_HINT_KEYS]]
    return cap_text(hints, where="controller", field_name="correlation_hints")


# A hints blob is CONTEXT, not a payload channel: 16 identifier-sized keys is
# generous for "which BFD session / which policy id" and fits inside the 4 KB
# ATTRS_MAX_BYTES budget alongside the fixed fields, so the model-level attrs
# shrinker stays a backstop rather than routine.
_MAX_HINT_KEYS = 16


def controller_event_to_signal(ev: dict, ingest_ts: datetime) -> Signal | None:
    """Map one normalized controller event → a management-plane Signal.

    Returns None if the event lacks the identity needed to correlate (no tenant,
    or no device/site/tunnel to bind to) — we never emit an unbindable signal.
    """
    tenant = str(ev.get("tenant_id") or "").strip()
    if not tenant:
        return None
    kind = str(ev.get("normalized_event_type") or "controller_alarm").strip()
    kind = _RETIRED_RECOVERY_KINDS.get(kind, kind)
    source_system = str(ev.get("source_system") or "controller").strip()

    device = str(ev.get("device_id") or ev.get("device_name") or "").strip()
    site = str(ev.get("site_id") or "").strip()
    tunnel = str(ev.get("tunnel_id") or "").strip()
    peer = str(ev.get("peer_id") or "").strip()
    iface = str(ev.get("interface_name") or "").strip()
    instance = str(ev.get("controller_instance") or "").strip()
    raw_hints = ev.get("correlation_hints")
    hints: dict = raw_hints if isinstance(raw_hints, dict) else {}

    # Bind to the most specific entity available. A recovery (`<kind>_clear`)
    # binds to the SAME entity as its fault; build_nodes then skips it as a
    # clear, so it never becomes evidence or opens an object.
    entity_type = _ENTITY_BY_KIND.get(kind.removesuffix("_clear"), EntityType.DEVICE)
    if entity_type == EntityType.PATH:
        # A tloc-pair tunnel id is the SAME for both ends of one session
        # (nms/sdwan_tunnel.go), so both reports land on one node. Scoped by the
        # controller instance: two overlays in one tenant may reuse system-ips
        # (two vManage fabrics), and their tunnels must never merge.
        if tunnel and instance and hints.get("tunnel_scheme") == "tloc_pair":
            tunnel = f"{tunnel}@{instance}"
        entity_id = tunnel or device
    elif entity_type == EntityType.SITE:
        entity_id = site or device
    elif entity_type == EntityType.INTERFACE:
        # "<device>:<ifname>" like the trap/syslog link rules; an alarm that
        # names no interface still binds to its device, as a device entity.
        if device and iface:
            entity_id = f"{device}:{iface}"
        else:
            entity_type, entity_id = EntityType.DEVICE, device or site
    elif kind.removesuffix("_clear") in _SESSION_KINDS and device and peer:
        entity_id = f"{device}:{peer}"  # one routing session, like the trap rules
    else:
        entity_id = device or site
    if not entity_id:
        return None  # nothing to correlate against

    ts = _parse_ts(ev.get("event_time"), ingest_ts)
    ts_ms = int(ts.timestamp() * 1000)
    severity = _SEVERITY.get(str(ev.get("severity") or "warn").lower(), Severity.WARN)

    # The controller is the witness; the collection path is via_controller so the
    # independence/fate-sharing analysis knows this did NOT come straight from the
    # device (it came through the vendor's management plane).
    observer = Observer(
        observer_id=f"{source_system}:{ev.get('integration_id') or ''}",
        observer_type=ObserverType.CONTROLLER,
        collection_path="via_controller",
        clock_quality="unknown",
    )

    link_cause = controller_link_cause(kind, hints)
    resource = controller_resource(kind, hints)
    node_role = controller_node_role(hints)
    tokens = tuple(t for t in (device, site, tunnel, iface, peer) if t)
    return Signal(
        tenant_id=tenant,
        ts=ts,
        source=Source.CONTROLLER,
        kind=kind,
        observer=observer,
        modality_class=ModalityClass.MANAGEMENT_PLANE,
        entity_type=entity_type,
        entity_id=entity_id,
        severity=severity,
        native_id=f"{source_system}|{kind}|{entity_id}|{ev.get('event_id') or ts_ms}",
        entity_tokens=tokens or (entity_id,),
        site=site,
        metric_name=kind,
        attrs={
            # Untrusted-string caps (audit PIPE-MED-11): a controller event is a
            # vendor payload the Go connector normalized in SHAPE but not in SIZE,
            # and every field below lands in a ClickHouse String / OpenSearch doc.
            "source_system": cap_label(source_system, where="controller", field_name="source_system"),
            "vendor": cap_label(ev.get("vendor") or "", where="controller", field_name="vendor"),
            "product": cap_label(ev.get("product") or "", where="controller", field_name="product"),
            # Decision 12 (owner 2026-12-19): the vendor's free-text message is not
            # kept on the signal. It can carry what the tenant's hiding rules hide,
            # and no stage reads it; the event itself stays in log search.
            "evidence_role": cap_label(ev.get("evidence_role") or "supporting",
                                       where="controller", field_name="evidence_role"),
            "authority": "vendor_controller",
            "event_type": cap_label(ev.get("event_type") or "", where="controller", field_name="event_type"),
            "interface_name": cap_label(iface, where="controller", field_name="interface_name"),
            "tunnel_id": cap_label(tunnel, where="controller", field_name="tunnel_id"),
            "peer_id": cap_label(peer, where="controller", field_name="peer_id"),
            # Context for the verdict's independence rule (NMS-first plan T2);
            # it does not change the observer, so verdicts are unchanged today.
            "controller_instance": cap_label(instance, where="controller", field_name="controller_instance"),
            # E1 (CORR_ORIGIN_OBSERVER): the device whose own state the controller
            # relays — canonicalised at the window entry. Absent with the flag off.
            **({ORIGIN_DEVICE_ATTR: cap_label(device, where="controller", field_name="origin_device")}
               if device and origin_observer_enabled() else {}),
            **({"correlation_hints": _bounded_hints(ev["correlation_hints"])}
               if ev.get("correlation_hints") else {}),
            # Tracker 388(c): a cause the connector STATED (closed vocabulary).
            **({"link_cause": link_cause} if link_cause else {}),
            # Owner 2026-11-25 (3.9.0): the threshold's resource (the dwell key)
            # and the node's stated SD-WAN role (closed vocabularies).
            **({"resource": resource} if resource else {}),
            **({"node_role": node_role} if node_role else {}),
        },
    )
