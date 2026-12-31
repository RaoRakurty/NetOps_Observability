# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Significance registry — stage [1]: what each signal kind MEANS (significance PR 3).

Owner decisions 2026-12-05 (tracker 520, all eight approved as recommended; design of
record: the "Finalized design" of the significance review). This module is the typed,
per-kind registry the design asks for: ONE row for every kind the engine can receive,
saying what the kind is (protocol truth) and how it is handled (operational policy).
No text heuristic anywhere: a kind is looked up by its exact name, a variant by a
closed attrs key (`signals.CLAUSE_ATTR_KEYS`), and a kind with no row is UNKNOWN.

PR 3 added the registry and a SHADOW of the design's stage [5] decision (the counters
at the bottom: "would open an object", "would be a Problem"). PR 4b (ENGINE_SEMVER
3.13.0) made the decision real, and since 2026-12-27 it is always on: `decide` is
the opening rule, ANDed with the existing stage [5] gates in `engine.run_window`, and
the Problem basis an opened object carries (`SignificanceState`). In a running engine
the registry digest and `SIGNIFICANCE_RULES_REV` join the engine config hash and
`build_nodes` also skips kinds whose own row is CLEAR (`CLEAR_ROW_KINDS`, D14). Under
the older rules, which only replay uses, nothing here reaches an object: every snapshot is byte-identical to 3.12.0
except the ENGINE_SEMVER leaf (test_significance_adversarial.py). The shadow counters
keep counting either way.

THE FIELDS (design "Registry → Fields per row")
  protocol truth (code, never tenant-editable): `cls`, `required_attrs`,
      `prerequisite`, `lifecycle` (the clear rule) and `rca`.
  operational policy (PR 9 makes these tenant-editable): `visibility`,
      `correlation_eligible`, `problem`, `notify`, `maintenance`, `dwell`.
  The five visibility flags that replace a "noise" class: visibility,
  correlation_eligible, problem, rca, notify.
  provenance and evidence: `authority` (the lanes that may state the kind, as
  `signals.Source` values), `severity` (where its normalized severity comes from),
  `scope` (blast-radius unit), `evidence` (RFC / MIB / vendor document),
  `confidence` (mapping confidence), `fixture_status` + `fixture`.
  Origin key (every row, design): (tenant, origin_device, canonical entity key) —
  `ORIGIN_KEY`, the E1 origin-observer identity.

CLEARS. The engine's lifecycle convention is structural: `build_nodes` skips every
`<kind>_clear`, so a clear is never a node, evidence or a witness. A `<kind>_clear`
whose base kind has a row resolves to a derived CLEAR row (design row 12, "lifecycle
clear"); one whose base has no row is UNKNOWN like any other unmapped kind. Two
recovery kinds arrive under names that are NOT `_clear` (`cloud_bgp_session_up`,
`cloud_vpn_tunnel_up`, coverage audit D14): they have explicit CLEAR rows here. With
CORR_SIGNIFICANCE on, `build_nodes` skips them like any `_clear` (`CLEAR_ROW_KINDS`);
the kind rename itself stays separate (tracker 528).

TOTALITY is CI-enforced (`test_significance_registry.py`): every kind any lane can put
on the spine — `coverage.EMITTED_KINDS`, the syslog / trap / port rule table and its
clear kinds, the cloud lane's `CLOUD_KINDS`, the controller lane's entity table and the
connectors' closed vocabulary (`nms/generic.go genericKinds`, `nms/wireless_events.go`)
with their clears, the A4 proactive checks and the wireless onboarding episodes — must
resolve to a registered row, and every row must declare its fixture.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, fields, replace
from datetime import datetime
from enum import Enum
from typing import Protocol

from signals import (
    CLAUSE_ATTR_KEYS,
    ModalityClass,
    ProbeAuthority,
    Severity,
    Signal,
    Source,
    clause_attr,
    probe_authority_of,
    significance_enabled,
)

# ── vocabularies ─────────────────────────────────────────────────────────────


class SemanticClass(str, Enum):
    """The design's semantic classes. CLEAR is design row 12's "lifecycle clear":
    it ends its base kind's condition and is never a node."""

    FAULT = "fault"
    DEGRADATION = "degradation"
    ACTIVITY = "activity"
    CONTEXT = "context"
    UNKNOWN = "unknown"
    CLEAR = "clear"


class Lifecycle(str, Enum):
    """What ends the condition a kind reports (the design's "lifecycle and clear rule")."""

    CLEAR_KIND = "clear_kind"      # a `<kind>_clear` report ends it
    EPISODE = "episode"            # CUSUM clear: 3 samples |z| < 1σ (episodes.py)
    DWELL_WATCH = "dwell_watch"    # A4: fires after a dwell, `<kind>_clear` when good again
    STATE_REPORT = "state_report"  # each report states the current state; the next one supersedes it
    POINT = "point"                # a point event; nothing to end
    RECOVERY = "recovery"          # this kind IS the end of another kind's condition


class Visibility(str, Enum):
    SHOWN = "shown"
    SHOWN_AT_HIGH = "shown_at_high"  # shown at high and above, collapsed below (design row 27)
    COLLAPSED = "collapsed"
    HIDDEN = "hidden"


class ProblemEligibility(str, Enum):
    ALWAYS = "always"
    CONDITIONAL = "conditional"
    NEVER = "never"


class RcaRole(str, Enum):
    """How a kind may take part in RCA. ANCHOR means MAY anchor — the stage [7] gate
    (witness independence, trusted authority, support planes) still decides."""

    ANCHOR = "anchor"
    SUPPORT = "support"
    CONTEXT = "context"
    NONE = "none"


class Notify(str, Enum):
    POLICY = "policy"   # by tenant ticket / page policy
    NEVER = "never"


class Maintenance(str, Enum):
    """What a covering maintenance window changes (design "Maintenance and change").
    A window never means "not a fault"; it changes notification policy only."""

    HOLD = "hold"                              # ticket/page held while planned; released if still bad at window end
    HOLD_UNLESS_IMPACT_UNEXPECTED = "hold_unless_impact_unexpected"  # not held when the window expects no impact
    PROVIDER_WINDOW = "provider_window"        # a provider's scheduled-change event is itself the window
    NONE = "none"                              # never notifies, nothing to hold


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FixtureStatus(str, Enum):
    RECORDED = "recorded"    # a payload recorded from a real device / controller
    SYNTHETIC = "synthetic"  # a test-constructed signal or payload
    OWED = "owed"            # no fixture yet; stated, not hidden


#: Signals sharing this key are one observation (design: every row). The E1
#: origin-observer identity (`signals.ORIGIN_DEVICE_ATTR`), canonicalised per tenant.
ORIGIN_KEY: tuple[str, ...] = ("tenant_id", "origin_device", "canonical_entity_key")

#: The lanes a row may name as its authority.
_SOURCES: frozenset[str] = frozenset(s.value for s in Source)

# ── the row ──────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Variant:
    """An attribute-conditioned reading of a kind ("kind plus attribute condition").
    Read through `signals.clause_attr` over the closed `CLAUSE_ATTR_KEYS` only, so a
    variant can never key on free text. A `None` field inherits the row's value."""

    attr: str
    values: frozenset[str]
    reason: str
    cls: SemanticClass | None = None
    visibility: Visibility | None = None
    problem: ProblemEligibility | None = None
    rca: RcaRole | None = None
    notify: Notify | None = None
    maintenance: Maintenance | None = None


@dataclass(frozen=True)
class KindRow:
    kind: str
    cls: SemanticClass
    lifecycle: Lifecycle
    prerequisite: str
    severity: str
    authority: tuple[str, ...]
    visibility: Visibility
    correlation_eligible: bool
    problem: ProblemEligibility
    rca: RcaRole
    notify: Notify
    maintenance: Maintenance
    scope: str
    evidence: str
    confidence: Confidence
    fixture_status: FixtureStatus
    fixture: str = ""
    fixture_names: str = ""          # the token a synthetic fixture must contain ("" = the kind)
    required_attrs: tuple[str, ...] = ()
    dwell: str = ""
    impact_bearing: bool = False     # measured-impact Problem basis (design)
    sustained_state: bool = False    # an A4 "still bad, for long enough" check
    #: A step a healthy protocol also takes (spanning tree settles, a gateway takes over).
    #: However severe the parser rates it, it opens a case only within a fault pattern.
    transition: bool = False
    #: The severity says how UNUSUAL the reading is for this check, not how bad it is. It
    #: opens a case alone only at high and only when it lasted; below high it stays an event.
    relative: bool = False
    variants: tuple[Variant, ...] = ()
    note: str = ""

    def to_dict(self) -> dict:
        out: dict = {}
        for f in fields(self):
            v = getattr(self, f.name)
            if f.name == "variants":
                v = [{k: (sorted(x) if isinstance(x, frozenset) else
                          x.value if isinstance(x, Enum) else x)
                      for k, x in ((g.name, getattr(var, g.name)) for g in fields(var))}
                     for var in v]
            elif isinstance(v, Enum):
                v = v.value
            elif isinstance(v, tuple):
                v = list(v)
            out[f.name] = v
        return out


@dataclass(frozen=True)
class Reading:
    """One signal read through its row (and the variant its attrs select)."""

    kind: str
    registered: bool
    cls: SemanticClass
    visibility: Visibility
    problem: ProblemEligibility
    rca: RcaRole
    notify: Notify
    maintenance: Maintenance
    correlation_eligible: bool
    impact_bearing: bool
    sustained_state: bool
    transition: bool = False
    relative: bool = False
    variant: str = ""   # "<attr>=<value>" when a variant applied


class RegistryError(ValueError):
    """The registry table is malformed (raised at import: fail closed, never silent)."""


# ── row presets (policy defaults per class; protocol truth is stated per row) ──

_DEVICE_LANES = (Source.SYSLOG.value, Source.TRAP.value)


def _row(kind: str, cls: SemanticClass, **kw: object) -> KindRow:
    return KindRow(kind=kind, cls=cls, **kw)  # type: ignore[arg-type]


#: Policy defaults per class. Protocol truth (class, prerequisite, lifecycle, rca) and
#: the provenance fields are stated on every row; a row overrides any default.
_CLASS_DEFAULTS: Mapping[SemanticClass, Mapping[str, object]] = {
    SemanticClass.FAULT: {
        "lifecycle": Lifecycle.CLEAR_KIND, "visibility": Visibility.SHOWN,
        "correlation_eligible": True, "problem": ProblemEligibility.ALWAYS, "rca": RcaRole.ANCHOR,
        "notify": Notify.POLICY, "maintenance": Maintenance.HOLD},
    SemanticClass.DEGRADATION: {
        "lifecycle": Lifecycle.EPISODE, "visibility": Visibility.SHOWN,
        "correlation_eligible": True, "problem": ProblemEligibility.CONDITIONAL,
        "rca": RcaRole.ANCHOR, "notify": Notify.POLICY, "maintenance": Maintenance.HOLD},
    SemanticClass.ACTIVITY: {
        "lifecycle": Lifecycle.POINT, "prerequisite": "", "visibility": Visibility.HIDDEN,
        "correlation_eligible": True, "problem": ProblemEligibility.NEVER, "rca": RcaRole.CONTEXT,
        "notify": Notify.NEVER, "maintenance": Maintenance.NONE},
    SemanticClass.CONTEXT: {
        "lifecycle": Lifecycle.POINT, "prerequisite": "", "visibility": Visibility.COLLAPSED,
        "correlation_eligible": True, "problem": ProblemEligibility.NEVER, "rca": RcaRole.CONTEXT,
        "notify": Notify.NEVER, "maintenance": Maintenance.NONE},
    SemanticClass.UNKNOWN: {
        "lifecycle": Lifecycle.POINT, "prerequisite": "", "visibility": Visibility.SHOWN_AT_HIGH,
        "correlation_eligible": True, "problem": ProblemEligibility.CONDITIONAL,
        "rca": RcaRole.NONE, "notify": Notify.POLICY, "maintenance": Maintenance.HOLD,
        "note": ("unclassified alarm (design row 27): opens only at normalized crit; a Problem "
                 "only where tenant policy promotes it, else the Needs-classification queue "
                 "(owner decision 3)")},
}


def _preset(cls: SemanticClass, kind: str, kw: Mapping[str, object]) -> KindRow:
    return _row(kind, cls, **{**_CLASS_DEFAULTS[cls], **kw})


def _fault(kind: str, **kw: object) -> KindRow:
    return _preset(SemanticClass.FAULT, kind, kw)


def _degradation(kind: str, **kw: object) -> KindRow:
    return _preset(SemanticClass.DEGRADATION, kind, kw)


def _activity(kind: str, **kw: object) -> KindRow:
    return _preset(SemanticClass.ACTIVITY, kind, kw)


def _context(kind: str, **kw: object) -> KindRow:
    return _preset(SemanticClass.CONTEXT, kind, kw)


def _unknown(kind: str, **kw: object) -> KindRow:
    return _preset(SemanticClass.UNKNOWN, kind, kw)


_ADMIN = Variant(
    attr="link_cause", values=frozenset({"admin"}), cls=SemanticClass.ACTIVITY,
    visibility=Visibility.COLLAPSED, problem=ProblemEligibility.NEVER, rca=RcaRole.CONTEXT,
    notify=Notify.NEVER, maintenance=Maintenance.NONE,
    reason="link shut by an operator (design row 2, tracker 385/388): a change, the change "
           "half of admin-link-change-induced, never a fault")

_T = "src/correlation/"

# ── THE TABLE ────────────────────────────────────────────────────────────────
# Rows in kind order. A design-row number in `note` ("row N") points at the design's
# representative table; every other row is this PR's reading, with its confidence.

_ROWS: tuple[KindRow, ...] = (
    _context(
        "active_verification_healthy", rca=RcaRole.SUPPORT,
        severity="fixed at info (verification_producer)", authority=(Source.VERIFICATION.value,),
        scope="device", evidence="RCA spec item 8: a read-only ssh/snmp check answered healthy",
        confidence=Confidence.HIGH, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_active_verification.py", fixture_names="VERIFICATION_HEALTHY_KIND",
        note="refuting evidence, read by scoring's refutes_kinds path; not an observation of a condition"),
    _context(
        "active_verification_result", rca=RcaRole.SUPPORT,
        severity="verification_producer (check outcome)", authority=(Source.VERIFICATION.value,),
        scope="device", evidence="RCA spec item 8: a read-only ssh/snmp check found the fault state",
        confidence=Confidence.HIGH, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_template_index_167.py",
        note="corroborating evidence about a hypothesis (scoring corroborates_kinds)"),
    _degradation(
        "app_error_rate_high", prerequisite="", impact_bearing=True,
        severity="lb_normalize threshold map", authority=(Source.METRIC.value,), scope="app",
        evidence="LB / proxy / ingress error-rate telemetry (#98 P5)", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_lb_normalize.py",
        dwell="persistence 120 s (P) for the measured-impact basis"),
    _degradation(
        "app_latency_high", prerequisite="", impact_bearing=True,
        severity="lb_normalize threshold map", authority=(Source.METRIC.value,), scope="app",
        evidence="LB / proxy / ingress latency telemetry (#98 P5)", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_lb_normalize.py",
        dwell="persistence 120 s (P) for the measured-impact basis"),
    _context(
        "app_identity", correlation_eligible=False, visibility=Visibility.HIDDEN, rca=RcaRole.NONE,
        severity="fixed at info (app_producers)", authority=(Source.APP_IDENTITY.value,), scope="app",
        evidence="#81 P5 fused application identity", confidence=Confidence.HIGH,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_app_identity.py",
        note="enrichment only: build_nodes never makes it a node"),
    _activity(
        "bfd_admin_down", severity="fixed at info (vManage event, polled session, BFD-STD diag 7, NX-OS)",
        authority=(Source.CONTROLLER.value, *_DEVICE_LANES, Source.METRIC.value), scope="session",
        evidence="RFC 5880 §4.1 / §6.2: AdminDown is deliberate, not a failure",
        confidence=Confidence.HIGH, fixture_status=FixtureStatus.SYNTHETIC,
        fixture="telemetry-catalog/test_config_change_rules.py",
        note="row 4 (significance PR 1 rule)"),
    _fault(
        "bfd_session_flap", prerequisite="session was Up; diag not AdminDown (bfd_admin_down is its own kind)",
        severity="trap/syslog pack map; warn unless the vendor calls it critical (D3)",
        authority=_DEVICE_LANES, scope="session", evidence="RFC 5880 §6.2 (BFD-STD-MIB bfdSessDown)",
        confidence=Confidence.HIGH, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_trap_packs_387.py", note="row 3 (BFD Down)"),
    _fault(
        "bgp_adjacency_change",
        prerequisite="session was Established (stage [1]: trap / controller transition class, "
                     "peer-state memory; never-established and progressing are withheld)",
        severity="pack map / connector canonical severity (D3)",
        authority=(*_DEVICE_LANES, Source.CONTROLLER.value), scope="session",
        evidence="RFC 4271 §8.2.2 (BGP4-MIB / CISCO-BGP4-MIB backward transition)",
        confidence=Confidence.HIGH, fixture_status=FixtureStatus.RECORDED,
        fixture="src/backend/collectors/testdata/bgp_transition_classes.json",
        note="row 5 (BGP session lost)"),
    _context(
        "bgp_bogon_seen", severity="BGP evaluator rule severity", authority=(Source.BGP.value,),
        scope="prefix", evidence="routing-observatory rule (internal/bgpwatch)",
        confidence=Confidence.LOW, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_bgp_grounding.py", note="no template reads it"),
    _degradation(
        "bgp_origin_change", lifecycle=Lifecycle.POINT, prerequisite="", rca=RcaRole.SUPPORT,
        severity="BGP evaluator rule severity", authority=(Source.BGP.value,), scope="prefix",
        evidence="routing-observatory rule (internal/bgpwatch): origin AS changed",
        confidence=Confidence.LOW, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_bgp_grounding.py",
        note="may be planned (a re-homing) or a hijack: never a Problem alone"),
    _fault(
        "bgp_peer_down", problem=ProblemEligibility.CONDITIONAL, rca=RcaRole.SUPPORT,
        prerequisite="peer was up in the observatory's view",
        severity="BGP evaluator rule severity", authority=(Source.BGP.value,), scope="session",
        evidence="routing-observatory rule (internal/bgpwatch)", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_bgp_grounding.py",
        note="an external view of a peer; the device's own session report is bgp_adjacency_change"),
    _degradation(
        "bgp_route_churn", lifecycle=Lifecycle.POINT, prerequisite="", rca=RcaRole.SUPPORT,
        severity="syslog rule (NBR_RESET / MAXPFX)", authority=(Source.SYSLOG.value,), scope="session",
        evidence="IOS %BGP-5-NBR_RESET / %BGP-4-MAXPFX", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_syslog_coverage_184.py"),
    _degradation(
        "bgp_rpki_invalid", lifecycle=Lifecycle.POINT, prerequisite="", rca=RcaRole.SUPPORT,
        severity="BGP evaluator rule severity", authority=(Source.BGP.value,), scope="prefix",
        evidence="RFC 6811 origin validation (routing-observatory rule)", confidence=Confidence.LOW,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_bgp_grounding.py"),
    _fault(
        "bgp_session_not_established", lifecycle=Lifecycle.DWELL_WATCH, sustained_state=True,
        problem=ProblemEligibility.CONDITIONAL, rca=RcaRole.NONE,
        prerequisite="configured and not shut (bgpPeerAdminStatus stop(1) opens no watch; no "
                     "admin statement = fail-open, D8), past the 600 s restart grace (D5)",
        severity="A4 check (proactive.py)", authority=(Source.METRIC.value, Source.SYSLOG.value),
        scope="session", evidence="RFC 4271 §8 FSM (peer parked in Idle / Active)",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_proactive_checks_a4.py", dwell="A4 dwell 300 s (P)",
        note=("row 6: a Problem and a configuration ticket, never an RCA document (no "
              "template in either catalog, owner decision 4); promotable since PR 5c on the "
              "polled lane only (D7; the syslog twin stays shadow): Idle <-> Active is ONE "
              "run, re-asserted every 300 s while held (D4); attrs.never_established for "
              "the ticket wording")),
    _fault(
        "bgp_state_anomaly", lifecycle=Lifecycle.EPISODE,
        prerequisite="peer has been established in this process (bgp_session_admission)",
        severity="CUSUM peak z (producers.severity_for)", authority=(Source.METRIC.value,),
        scope="session", evidence="BGP4-MIB bgpPeerState / FSM transition counters (polled)",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_bgp_never_established_metric_495.py",
        note="the polled twin of bgp_adjacency_change"),
    _activity(
        "bgp_transit_change", visibility=Visibility.COLLAPSED,
        severity="BGP evaluator rule severity", authority=(Source.BGP.value,), scope="prefix",
        evidence="routing-observatory rule (internal/bgpwatch): upstream transit changed",
        confidence=Confidence.LOW, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_bgp_grounding.py"),
    _fault(
        "bgp_visibility_loss", problem=ProblemEligibility.CONDITIONAL, rca=RcaRole.SUPPORT,
        prerequisite="prefix was visible", severity="BGP evaluator rule severity",
        authority=(Source.BGP.value,), scope="prefix",
        evidence="routing-observatory rule (internal/bgpwatch): prefix withdrawn from collectors",
        confidence=Confidence.LOW, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_bgp_grounding.py"),
    _context(
        "clock_skew", correlation_eligible=False, visibility=Visibility.HIDDEN, rca=RcaRole.NONE,
        severity="fixed (producers.clock_skew_signal)", authority=(Source.SYSLOG.value, Source.CLOUD.value),
        scope="device", evidence="log-time standard S5/R5", confidence=Confidence.HIGH,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_clock_skew.py",
        note="META finding: recorded to corr_signals, never buffered into the window"),
    _activity(
        "cloud_audit", visibility=Visibility.COLLAPSED,
        severity="cloud lane (provider audit record)", authority=(Source.CLOUD.value,),
        scope="cloud_resource", evidence="CloudTrail / Azure Activity Log / GCP Audit Logs",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_dem_experience_fixtures.py",
        note="the change half of the cloud change-induced templates"),
    _fault(
        "cloud_bgp_flap", lifecycle=Lifecycle.POINT, problem=ProblemEligibility.CONDITIONAL,
        prerequisite="session was up", severity="cloud-ingest seam transition",
        authority=(Source.CLOUD.value,), scope="cloud_resource",
        evidence="provider BGP session status (#105 P0 seam kinds)", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_seam_kinds.py",
        maintenance=Maintenance.PROVIDER_WINDOW),
    _fault(
        "cloud_bgp_session_down", problem=ProblemEligibility.CONDITIONAL, lifecycle=Lifecycle.STATE_REPORT,
        prerequisite="peer was up", severity="cloud-ingest seam transition",
        authority=(Source.CLOUD.value,), scope="cloud_resource",
        evidence="AWS Direct Connect / Azure ExpressRoute per-peer BGP availability / GCP Interconnect",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_seam_kinds.py", maintenance=Maintenance.PROVIDER_WINDOW,
        note="row 20: a Problem when every peer of the group is down or impact is measured, "
             "else 'redundancy reduced'"),
    _fault(
        "cloud_arp_unresolved", lifecycle=Lifecycle.CLEAR_KIND, problem=ProblemEligibility.CONDITIONAL,
        prerequisite="ARP was resolved", severity="cloud-ingest seam transition",
        authority=(Source.CLOUD.value,), scope="cloud_resource",
        evidence="Azure ExpressRoute ArpAvailability below 99 % at two consecutive points",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_seam_kinds.py", maintenance=Maintenance.PROVIDER_WINDOW,
        note="the metric averages both links of a circuit: one failed link reads about 50 %"),
    _row(
        "cloud_arp_unresolved_clear", SemanticClass.CLEAR, lifecycle=Lifecycle.RECOVERY, prerequisite="",
        severity="cloud-ingest seam transition", authority=(Source.CLOUD.value,),
        visibility=Visibility.HIDDEN, correlation_eligible=False,
        problem=ProblemEligibility.NEVER, rca=RcaRole.NONE, notify=Notify.NEVER,
        maintenance=Maintenance.NONE, scope="cloud_resource",
        evidence="Azure ExpressRoute ArpAvailability back at 99 % or more", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_seam_kinds.py",
        note="ends cloud_arp_unresolved; it says nothing about the BGP session"),
    _row(
        "cloud_bgp_session_up", SemanticClass.CLEAR, lifecycle=Lifecycle.RECOVERY, prerequisite="",
        severity="cloud-ingest seam transition", authority=(Source.CLOUD.value,),
        visibility=Visibility.HIDDEN, correlation_eligible=False,
        problem=ProblemEligibility.NEVER, rca=RcaRole.NONE, notify=Notify.NEVER,
        maintenance=Maintenance.NONE, scope="cloud_resource",
        evidence="provider BGP session status", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_seam_kinds.py",
        note="ends cloud_bgp_session_down. Coverage audit D14: it arrives under a non-`_clear` "
             "name; build_nodes skips it (CLEAR_ROW_KINDS, PR 4b), and "
             "keeps it only when an older case is replayed. The rename (cloud-ingest, Go cloud_security.go and the "
             "engine together) is tracker 528"),
    _activity(
        "cloud_change", visibility=Visibility.COLLAPSED,
        severity="cloud lane (provider change record)", authority=(Source.CLOUD.value,),
        scope="cloud_resource", evidence="provider config / route / security-group change",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_cloud_producers.py",
        note="the change half of the cloud change-induced templates"),
    _degradation(
        "cloud_dns_log", lifecycle=Lifecycle.POINT, prerequisite="",
        severity="cloud log rollup (cloud_log_parsers)", authority=(Source.CLOUD.value,), scope="service",
        evidence="Route 53 resolver / Azure DNS query logs, aggregated per (name, rcode)",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_cloud_log_parsers.py"),
    _degradation(
        "cloud_flow_log", lifecycle=Lifecycle.POINT, prerequisite="",
        severity="cloud log rollup (cloud_log_parsers)", authority=(Source.CLOUD.value,), scope="app",
        evidence="VPC / VNet flow logs: SG / NACL REJECT rollup", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_cloud_log_parsers.py"),
    _context(
        "cloud_flow_pair", severity="cloud log rollup", authority=(Source.CLOUD.value,),
        scope="cloud_resource", evidence="VPC / VNet flow logs: top-K ACCEPT pair volume",
        confidence=Confidence.HIGH, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_cloud_log_parsers.py", note="observed traffic, not a condition"),
    _context(
        "cloud_flow_volume", severity="cloud log rollup", authority=(Source.CLOUD.value,),
        scope="cloud_resource", evidence="VPC / VNet flow logs: ACCEPT volume per interface",
        confidence=Confidence.HIGH, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_cloud_log_parsers.py", note="traffic volume is context (owner 2026-11-24)"),
    _degradation(
        "cloud_gateway_blackhole_drop", lifecycle=Lifecycle.POINT, prerequisite="",
        severity="cloud-ingest seam metric", authority=(Source.CLOUD.value,), scope="cloud_resource",
        evidence="Transit Gateway PacketDropCountBlackhole", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_seam_kinds.py"),
    _degradation(
        "cloud_gateway_no_route_drop", lifecycle=Lifecycle.POINT, prerequisite="",
        severity="cloud-ingest seam metric", authority=(Source.CLOUD.value,), scope="cloud_resource",
        evidence="Transit Gateway PacketDropCountNoRoute", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_seam_kinds.py"),
    _fault(
        "cloud_health", lifecycle=Lifecycle.STATE_REPORT, problem=ProblemEligibility.CONDITIONAL,
        prerequisite="", severity="cloud lane (stated health)", authority=(Source.CLOUD.value,),
        scope="app", evidence="the workload's own health lane (cloud_enrich.go)",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_cloud_producers.py",
        note="a status kind: the up / degraded / down state rides in attrs no clause reads"),
    _degradation(
        "cloud_link_error", lifecycle=Lifecycle.POINT, prerequisite="",
        severity="cloud-ingest seam metric", authority=(Source.CLOUD.value,), scope="cloud_resource",
        evidence="Direct Connect / ExpressRoute physical error counters", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_seam_kinds.py"),
    _fault(
        "cloud_lb_log", lifecycle=Lifecycle.POINT, prerequisite="",
        problem=ProblemEligibility.CONDITIONAL,
        maintenance=Maintenance.HOLD_UNLESS_IMPACT_UNEXPECTED, impact_bearing=True,
        severity="cloud log rollup (cloud_log_parsers)", authority=(Source.CLOUD.value,), scope="app",
        evidence="ALB / App Gateway / Front Door access logs: 5xx rollup", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_cloud_log_parsers.py",
        dwell="persistence 120 s (P) for the measured-impact basis",
        note="LB 5xx from logs: impact-bearing, a Problem only by persistence (design)"),
    _context(
        "cloud_metric", severity="cloud lane (raw provider metric)", authority=(Source.CLOUD.value,),
        scope="cloud_resource", evidence="CloudWatch / Azure Monitor sample", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_cloud_producers.py",
        note="a raw sample, not an episode (cloud_resource_anomaly is the episode)"),
    _fault(
        "cloud_nat_port_exhaustion", lifecycle=Lifecycle.POINT, problem=ProblemEligibility.CONDITIONAL,
        prerequisite="", severity="cloud-ingest seam metric", authority=(Source.CLOUD.value,),
        scope="cloud_resource", evidence="NAT gateway ErrorPortAllocation", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_seam_kinds.py"),
    _fault(
        "cloud_physical_link_down", lifecycle=Lifecycle.STATE_REPORT, problem=ProblemEligibility.CONDITIONAL,
        prerequisite="link was up", severity="cloud-ingest seam transition",
        authority=(Source.CLOUD.value,), scope="cloud_resource",
        evidence="Direct Connect ConnectionState / ExpressRoute port status", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_seam_kinds.py",
        maintenance=Maintenance.PROVIDER_WINDOW, note="redundant links: a Problem by group or impact"),
    _degradation(
        "cloud_resource_anomaly", prerequisite="",
        severity="CUSUM peak z (producers.severity_for)", authority=(Source.METRIC.value,),
        scope="cloud_resource", evidence="CloudWatch / Azure Monitor canonical metric episode",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_series_admission_p6.py", dwell="CUSUM onset / clear"),
    _fault(
        "cloud_resource_health", lifecycle=Lifecycle.STATE_REPORT, problem=ProblemEligibility.CONDITIONAL,
        prerequisite="", severity="cloud lane (stated health)", authority=(Source.CLOUD.value,),
        scope="cloud_resource", evidence="AWS Health / Azure Resource Health status",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.OWED,
        note="a status kind: the stated state rides in attrs no clause reads"),
    _degradation(
        "cloud_route_count_drop", lifecycle=Lifecycle.POINT, prerequisite="",
        severity="cloud-ingest seam metric", authority=(Source.CLOUD.value,), scope="cloud_resource",
        evidence="provider route-table / BGP received-route count", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_seam_kinds.py"),
    _context(
        "cloud_state_unknown", severity="cloud-ingest freshness budget", authority=(Source.CLOUD.value,),
        scope="cloud_resource", evidence="#105 P0: a state past its freshness budget",
        confidence=Confidence.HIGH, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_seam_kinds.py", note="we do not know the state: never an 'up', never a fault"),
    _degradation(
        "cloud_vpn_packet_drop", lifecycle=Lifecycle.POINT, prerequisite="",
        severity="cloud-ingest seam metric", authority=(Source.CLOUD.value,), scope="cloud_resource",
        evidence="VPN gateway tunnel packet-drop counters", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_seam_kinds.py"),
    _fault(
        "cloud_vpn_tunnel_down", lifecycle=Lifecycle.STATE_REPORT, problem=ProblemEligibility.CONDITIONAL,
        prerequisite="tunnel was up", severity="cloud-ingest seam transition",
        authority=(Source.CLOUD.value,), scope="cloud_resource",
        evidence="AWS VPN TunnelState / Azure VPN connection status", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_seam_kinds.py",
        maintenance=Maintenance.PROVIDER_WINDOW, note="two tunnels per connection: by group or impact"),
    _row(
        "cloud_vpn_tunnel_up", SemanticClass.CLEAR, lifecycle=Lifecycle.RECOVERY, prerequisite="",
        severity="cloud-ingest seam transition", authority=(Source.CLOUD.value,),
        visibility=Visibility.HIDDEN, correlation_eligible=False,
        problem=ProblemEligibility.NEVER, rca=RcaRole.NONE, notify=Notify.NEVER,
        maintenance=Maintenance.NONE, scope="cloud_resource",
        evidence="AWS VPN TunnelState / Azure VPN connection status", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_seam_kinds.py",
        note="ends cloud_vpn_tunnel_down. Coverage audit D14: a non-`_clear` name; "
             "build_nodes skips it (CLEAR_ROW_KINDS, PR 4b), and keeps it only when an older "
             "case is replayed. The rename is tracker 528"),
    _degradation(
        "cloud_waf_log", lifecycle=Lifecycle.POINT, prerequisite="", rca=RcaRole.SUPPORT,
        severity="cloud log rollup (cloud_log_parsers)", authority=(Source.CLOUD.value,),
        scope="cloud_resource", evidence="AWS WAF / Azure WAF BLOCK rollup per (ACL, rule)",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_cloud_log_parsers.py"),
    _activity(
        "controller_activity", severity="fixed at info (nms/vmanage_kinds.go)",
        authority=(Source.CONTROLLER.value,), scope="device",
        evidence="vManage typed events: OMP policy, FIB updates, data-block housekeeping, a session "
                 "mid-transition; audit-log entries that are not a change (tracker 532 c / f)",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC,
        fixture="src/backend/nms/vmanage_kinds_test.go"),
    _unknown(
        "controller_alarm", severity="connector canonical severity (nms/normalize.go)",
        authority=(Source.CONTROLLER.value,), scope="device",
        evidence="any controller alarm missing from its connector's keyed table (significance PR 1)",
        confidence=Confidence.HIGH, fixture_status=FixtureStatus.RECORDED,
        fixture="src/backend/nms/testdata/vmanage_20.6/alarms.json"),
    _fault(
        "controller_bfd_down", rca=RcaRole.SUPPORT, prerequisite="session was Up",
        severity="connector canonical severity / trap pack map",
        authority=(Source.CONTROLLER.value, *_DEVICE_LANES, Source.METRIC.value), scope="path",
        evidence="vManage bfd-state-change / BFD_Node_Down; Viptela BFD trap; the edge's bfdHistoryListTable (polled_tunnels.py)", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_controller_events.py",
        note="row 3 relayed: a controller relay counts for detection; management plane supports, "
             "never anchors (stage [7] D1)"),
    _fault(
        "controller_control_connection_loss", prerequisite="connection / OMP peer was up",
        severity="connector canonical severity / pack map (D3)",
        authority=(Source.CONTROLLER.value, *_DEVICE_LANES), scope="device",
        evidence="vManage control-connection-state-change, OMP_Node_Down; Viptela control trap",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.RECORDED,
        fixture="src/backend/nms/testdata/vmanage_20.6/events_control_connection.json",
        note="row 11 (OMP peer down); row 12 (up) is its clear"),
    _fault(
        "controller_device_unreachable", rca=RcaRole.SUPPORT, prerequisite="device was reachable",
        severity="connector canonical severity", authority=(Source.CONTROLLER.value,), scope="device",
        evidence="controller reachability state (vManage / Prime / Catalyst Center)",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_controller_events.py"),
    _context(
        "controller_health_score", severity="connector canonical severity",
        authority=(Source.CONTROLLER.value,), scope="site",
        evidence="controller site health score", confidence=Confidence.LOW,
        fixture_status=FixtureStatus.OWED, note="no connector emits it today"),
    _context(
        "controller_inventory_context", visibility=Visibility.HIDDEN,
        severity="connector canonical severity", authority=(Source.CONTROLLER.value,), scope="device",
        evidence="controller inventory record", confidence=Confidence.LOW,
        fixture_status=FixtureStatus.OWED, note="no connector emits it today"),
    _activity(
        "controller_policy_change", visibility=Visibility.COLLAPSED,
        severity="connector canonical severity", authority=(Source.CONTROLLER.value,), scope="device",
        evidence="vManage / NDFC policy or template push", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_controller_events.py",
        note="the change half (management plane, support only)"),
    _context(
        "controller_topology_context", visibility=Visibility.HIDDEN,
        severity="connector canonical severity", authority=(Source.CONTROLLER.value,), scope="device",
        evidence="controller topology record", confidence=Confidence.LOW,
        fixture_status=FixtureStatus.OWED, note="no connector emits it today"),
    _fault(
        "controller_tunnel_state", rca=RcaRole.SUPPORT, prerequisite="tunnel was up",
        severity="connector canonical severity", authority=(Source.CONTROLLER.value,), scope="path",
        evidence="Versa / vManage tunnel state", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_controller_events.py"),
    _fault(
        "tunnel_degraded", rca=RcaRole.SUPPORT, prerequisite="tunnel carries its measurements",
        severity="fixed at warn (nms/vmanage_tunnel_loss.go)", authority=(Source.CONTROLLER.value,), scope="path",
        evidence="vManage application-route statistics: loss over 2 % in a 10-minute bucket",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_tunnel_loss_evidence.py",
        note="the controller settles a bucket 30 minutes late: dated correctly, never in time to open a "
             "live case. Same witness as the tunnel's BFD state"),
    _context(
        "database_metric", severity="cloud lane (raw provider metric)", authority=(Source.CLOUD.value,),
        scope="cloud_resource", evidence="RDS / Azure SQL metric sample", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_cloud_producers.py"),
    _unknown(
        "device_alarm", severity="pack severity map; opens alone only on emerg/alert/crit (D3)",
        authority=_DEVICE_LANES, scope="device",
        evidence="generic-alarm net (#80 §4): a device alarm no typed rule recognised",
        confidence=Confidence.HIGH, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_alarm_identity_198.py"),
    _activity(
        "device_config_change", visibility=Visibility.COLLAPSED,
        severity="fixed at info (syslog CONFIG_I / config traps)", authority=_DEVICE_LANES,
        scope="device",
        evidence="IOS/EOS %SYS-5-CONFIG_I, NX-OS VSHD CONFIG_I, Junos UI_COMMIT; CISCO-CONFIG-MAN-MIB "
                 "ciscoConfigManEvent destination running(3) / startup(4)",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_config_change_symptom.py",
        note="row 25 (config written; the change half). A config READ is trap.config.read, "
             "known_benign, and never reaches the window (row 26)"),
    _context(
        "device_cpu_context", severity="capped at warn (resource_dwell.recast_busy_poll)",
        authority=(Source.METRIC.value, *_DEVICE_LANES, Source.CONTROLLER.value), scope="device",
        evidence="busy-poll data plane (catalog.BUSY_POLL_PLATFORMS)", confidence=Confidence.HIGH,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_resource_dwell_489.py",
        note="row 14 on a busy-poll model"),
    _degradation(
        "device_resource_anomaly", prerequisite="",
        severity="CUSUM peak z / threshold trap and syslog pack map / connector severity (D3)",
        authority=(Source.METRIC.value, *_DEVICE_LANES, Source.CONTROLLER.value), scope="device",
        evidence="HOST-RESOURCES / CISCO-PROCESS-MIB, vendor threshold traps, vManage cpu-usage",
        confidence=Confidence.HIGH, fixture_status=FixtureStatus.RECORDED,
        fixture="src/backend/nms/testdata/vmanage_20.6/events.json",
        dwell="threshold dwell 300 s (resource_dwell.py); CUSUM onset / clear on the metric lane",
        variants=(Variant(
            attr="node_role", values=frozenset({"controller"}), rca=RcaRole.SUPPORT,
            reason="controller CPU / memory (row 13): a Problem only with A4 saturation or with "
                   "control loss; supports, does not anchor"),),
        note="row 14 (edge CPU / memory): a Problem only via A4 + policy; anchors as a second plane"),
    _degradation(
        "device_resource_saturation", lifecycle=Lifecycle.DWELL_WATCH, sustained_state=True,
        prerequisite="held past the A4 dwell", severity="A4 check (proactive.py)",
        authority=(Source.METRIC.value,), scope="device",
        evidence="A4 heartbeat: CPU / memory pinned high", confidence=Confidence.HIGH,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_proactive_checks_a4.py",
        dwell="A4 dwell (P)", note="the sustained-critical-degradation basis; shadow until PR 5"),
    _fault(
        "device_restart",
        prerequisite="reason crash / power / watchdog / unknown; an operator reload is activity "
                     "(row 22) but no lane stamps the reason yet",
        severity="trap pack map / connector canonical severity",
        authority=(Source.TRAP.value, Source.CONTROLLER.value), scope="device",
        evidence="SNMPv2-MIB coldStart / warmStart, vManage system-reboot-*", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_controller_canonical_e2a.py",
        note="row 21; a restart outside a window's scope is a Problem"),
    _degradation(
        "dom_lane_bias_anomaly", lifecycle=Lifecycle.POINT, prerequisite="",
        severity="port rule severity", authority=(Source.SYSLOG.value,), scope="interface",
        evidence="transceiver DOM laser bias (#94 port intelligence)", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_port_events.py"),
    _degradation(
        "dom_rx_power_low", lifecycle=Lifecycle.POINT, prerequisite="",
        severity="port rule severity", authority=(Source.SYSLOG.value,), scope="interface",
        evidence="transceiver DOM rx power below threshold", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_port_events.py"),
    _degradation(
        "dom_temperature_high", lifecycle=Lifecycle.POINT, prerequisite="",
        severity="port rule severity", authority=(Source.SYSLOG.value,), scope="interface",
        evidence="transceiver DOM temperature above threshold", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_port_events.py"),
    _degradation(
        "evpn_mac_move", lifecycle=Lifecycle.POINT, prerequisite="",
        severity="syslog rule severity", authority=(Source.SYSLOG.value,), scope="device",
        evidence="EVPN MAC mobility (RFC 7432 §15)", confidence=Confidence.LOW,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_producers.py",
        note="provisional (design: EVPN moves not finalized)"),
    _degradation(
        "fec_corrected_rate_high", lifecycle=Lifecycle.POINT, prerequisite="",
        severity="port rule severity", authority=(Source.SYSLOG.value,), scope="interface",
        evidence="FEC corrected-codeword rate (IEEE 802.3 Clause 91)", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "fixtures/fx_fec_masking_i.json"),
    _degradation(
        "fhrp_state_change", lifecycle=Lifecycle.POINT, prerequisite="",
        severity="syslog / trap rule severity", authority=_DEVICE_LANES, scope="device",
        evidence="HSRP (RFC 2281) / VRRP (RFC 5798) role change", confidence=Confidence.LOW,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_producers.py",
        transition=True, note="a failover is redundancy used, not the cause; provisional"),
    _context(
        "flow_volume_anomaly", severity="capped at warn (producers.episode_signal)",
        authority=(Source.FLOW.value,), scope="interface", lifecycle=Lifecycle.EPISODE,
        evidence="flow export volume episode", confidence=Confidence.HIGH,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_flow_app_attribution.py",
        note="traffic volume is context (owner 2026-11-24, ENGINE_SEMVER 3.7.0)"),
    _fault(
        "hi_ber_indication", lifecycle=Lifecycle.POINT, problem=ProblemEligibility.CONDITIONAL,
        prerequisite="", severity="port rule severity", authority=(Source.SYSLOG.value,),
        scope="interface", evidence="PCS hi_ber (IEEE 802.3 Clause 82)", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "fixtures/fx_uncorrectable_j.json"),
    _degradation(
        "if_crc", prerequisite="", severity="CUSUM peak z (σ floor)", authority=(Source.METRIC.value,),
        scope="interface", evidence="IF-MIB / EtherLike dot3StatsFCSErrors", confidence=Confidence.HIGH,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_structure_gate_157.py",
        dwell="CUSUM onset / clear", note="row 15: a Problem when sustained critical or with a link fault"),
    _degradation(
        "if_discards", prerequisite="", severity="CUSUM peak z (σ floor)", authority=(Source.METRIC.value,),
        scope="interface", evidence="IF-MIB ifIn/OutDiscards", confidence=Confidence.HIGH,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_traffic_judgement_37_volume.py",
        dwell="CUSUM onset / clear", note="row 15"),
    _degradation(
        "if_errors", prerequisite="", severity="CUSUM peak z (σ floor)", authority=(Source.METRIC.value,),
        scope="interface", evidence="IF-MIB ifIn/OutErrors", confidence=Confidence.HIGH,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_e2e_rca.py",
        dwell="CUSUM onset / clear", note="row 15"),
    _context(
        "if_metric_anomaly", lifecycle=Lifecycle.EPISODE, severity="capped at warn (producers.episode_signal)",
        authority=(Source.METRIC.value,), scope="interface",
        evidence="IF-MIB ifHC In/Out Octets rate episode", confidence=Confidence.HIGH,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_traffic_judgement_37_volume.py",
        note="traffic volume is context (owner 2026-11-24, ENGINE_SEMVER 3.7.0)"),
    _fault(
        "if_state_anomaly", lifecycle=Lifecycle.EPISODE,
        prerequisite="port was up (the CUSUM baseline); cause not admin",
        severity="CUSUM peak z (σ-floor exempt state)", authority=(Source.METRIC.value,),
        scope="interface", evidence="IF-MIB ifOperStatus / ifAdminStatus, OpenConfig oper-status",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_if_admin_cause_388.py", variants=(_ADMIN,),
        note="row 1 on the polled lane; link_cause=admin from the polled ifAdminStatus (tracker 388)"),
    _fault(
        "igp_state_anomaly", lifecycle=Lifecycle.EPISODE, prerequisite="adjacency was Full / Up",
        severity="CUSUM peak z (σ-floor exempt state)", authority=(Source.METRIC.value,),
        scope="session", evidence="OSPF-MIB ospfNbrState / ISIS-MIB isisISAdjState (polled)",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_metric_intake.py", note="row 7 on the polled lane"),
    _activity(
        "ipsec_rekey", severity="fixed at info (nms/vmanage_kinds.go)",
        authority=(Source.CONTROLLER.value,), scope="path",
        evidence="vManage tunnel-ipsec-rekey (scheduled SA rekey)", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.RECORDED, fixture="src/backend/nms/testdata/vmanage_20.6/events.json",
        note="row 9; a FAILED rekey shows as the tunnel's own loss"),
    _fault(
        "ipsec_tunnel_status", lifecycle=Lifecycle.STATE_REPORT, prerequisite="tunnel was up",
        severity="cloud lane (gateway status)", authority=(Source.CLOUD.value,), scope="cloud_resource",
        evidence="strongSwan / cloud VPN gateway IKE / IPsec SA state", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "fixtures/cloud-ipsec-tunnel-down-confirmed.json",
        note="a status kind: the stated state rides in attrs no clause reads"),
    _fault(
        "ipsec_underlay_status", lifecycle=Lifecycle.STATE_REPORT, problem=ProblemEligibility.CONDITIONAL,
        prerequisite="peer address was reachable", severity="cloud lane (gateway off-tunnel check)",
        authority=(Source.CLOUD.value,), scope="cloud_resource",
        evidence="the gateway's off-tunnel reachability check (owner 2026-07-13)",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "fixtures/ipsec-underlay-down-confirmed.json"),
    _fault(
        "isis_adjacency_change", prerequisite="adjacency was Up",
        severity="pack map / connector canonical severity (D3)",
        authority=(*_DEVICE_LANES, Source.CONTROLLER.value), scope="session",
        evidence="ISO/IEC 10589 / RFC 1195 (ISIS-MIB isisAdjacencyChange)", confidence=Confidence.HIGH,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_engine.py"),
    _fault(
        "isis_adjacency_not_up", lifecycle=Lifecycle.DWELL_WATCH, sustained_state=True,
        problem=ProblemEligibility.CONDITIONAL, prerequisite="adjacency was Up; held past the A4 dwell",
        severity="A4 check (proactive.py)", authority=(Source.METRIC.value, Source.SYSLOG.value),
        scope="session", evidence="ISO/IEC 10589 adjacency state", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_proactive_checks_a4.py",
        dwell="A4 dwell (P)", note="shadow until PR 5"),
    _context(
        "lb_4xx_high", severity="lb_normalize threshold map", authority=(Source.METRIC.value,), scope="app",
        evidence="LB 4xx rate: client / auth / config indicator", confidence=Confidence.HIGH,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_lb_normalize.py",
        note="never outage-confirming (coverage.INTENTIONAL_BLIND)"),
    _fault(
        "lb_5xx", lifecycle=Lifecycle.POINT, problem=ProblemEligibility.CONDITIONAL, impact_bearing=True,
        maintenance=Maintenance.HOLD_UNLESS_IMPACT_UNEXPECTED, prerequisite="",
        severity="lb_normalize threshold map", authority=(Source.METRIC.value,), scope="app",
        evidence="LB / proxy 5xx rate (#98 P5)", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_lb_normalize.py",
        dwell="persistence 120 s (P) for the measured-impact basis",
        note="impact-bearing: a Problem by persistence (design)"),
    _fault(
        "lb_target_unhealthy", lifecycle=Lifecycle.STATE_REPORT, problem=ProblemEligibility.CONDITIONAL,
        prerequisite="target was healthy", severity="lb_normalize threshold map",
        authority=(Source.METRIC.value,), scope="app", evidence="LB target-group health",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_lb_normalize.py", note="one target of a pool is redundancy reduced"),
    _fault(
        "link_down_no_light", lifecycle=Lifecycle.POINT, prerequisite="port was up",
        severity="port rule severity", authority=(Source.SYSLOG.value,), scope="interface",
        evidence="link down with no rx light (#94 port intelligence)", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "fixtures/fx_mpo_polarity_a.json"),
    _degradation(
        "link_flap_on_insert", lifecycle=Lifecycle.POINT, prerequisite="",
        severity="port rule severity", authority=(Source.SYSLOG.value,), scope="interface",
        evidence="link flaps on transceiver insertion (#94)", confidence=Confidence.LOW,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_port_events.py"),
    _fault(
        "link_state_change", prerequisite="port was up; cause not admin",
        severity="pack map (D3): %LINK-3-UPDOWN opens, untagged LINEPROTO down is warn",
        authority=(*_DEVICE_LANES, Source.CONTROLLER.value), scope="interface",
        evidence="IF-MIB linkDown (RFC 2863), vendor UPDOWN syslog, vManage interface-state-change",
        confidence=Confidence.HIGH, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_link_cause_syslog_388.py", variants=(_ADMIN,),
        note="row 1 (link down); row 2 is the admin variant"),
    _activity(
        "lldp_neighbor_change", visibility=Visibility.COLLAPSED,
        severity="syslog rule severity", authority=(Source.SYSLOG.value,), scope="interface",
        evidence="LLDP (IEEE 802.1AB) / CDP neighbour add or remove", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_producers.py",
        note="a neighbour loss beside a link fault is the fault's context"),
    _activity(
        "login_activity", severity="fixed at info (nms/vmanage_kinds.go)",
        authority=(Source.CONTROLLER.value,), scope="device",
        evidence="vManage system-login-change / system-logout-change", confidence=Confidence.HIGH,
        fixture_status=FixtureStatus.RECORDED, fixture="src/backend/nms/testdata/vmanage_20.6/events.json",
        note="row 23; often Correlix's own config-sync session"),
    _degradation(
        "mac_flap", lifecycle=Lifecycle.POINT, prerequisite="",
        severity="syslog rule severity", authority=(Source.SYSLOG.value,), scope="device",
        evidence="IOS %SW_MATM-4-MACFLAP_NOTIF / NX-OS L2FM MAC move", confidence=Confidence.LOW,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_producers.py",
        note="provisional (design: MAC flap not finalized)"),
    _fault(
        "ospf_adjacency_change", prerequisite="neighbour was Full (to 2-Way reads unknown, tracker 444)",
        severity="pack map / connector canonical severity (D3)",
        authority=(*_DEVICE_LANES, Source.CONTROLLER.value), scope="session",
        evidence="RFC 2328 §10.1 (OSPF-MIB ospfNbrStateChange)", confidence=Confidence.HIGH,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_positional_state_380.py",
        note="row 7 (Full to lower); row 8 (2-Way) never emits a fault"),
    _fault(
        "ospf_adjacency_not_full", lifecycle=Lifecycle.DWELL_WATCH, sustained_state=True,
        problem=ProblemEligibility.CONDITIONAL, prerequisite="neighbour was Full; held past the A4 dwell",
        severity="A4 check (proactive.py)", authority=(Source.METRIC.value, Source.SYSLOG.value),
        scope="session", evidence="RFC 2328 §10.1 neighbour states", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_proactive_checks_a4.py",
        dwell="A4 dwell (P)",
        note=("promotable since PR 5b on the polled lane only (D7; the syslog twin stays "
              "shadow): 2-Way bad only where the collector says Full is required (C21, "
              "PR 5b.1; unknown role = healthy, O1), 600 s restart grace from a "
              "device_restart or a sysUpTime below it (D5, PR 5b.1), re-asserted every "
              "300 s while held (D4); template capped at suspected")),
    _fault(
        "pcs_deskew_fault", lifecycle=Lifecycle.POINT, prerequisite="",
        severity="port rule severity", authority=(Source.SYSLOG.value,), scope="interface",
        evidence="PCS lane deskew failure (IEEE 802.3 Clause 82)", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "fixtures/fx_pam4_skew_e.json"),
    _fault(
        "pcs_local_fault", lifecycle=Lifecycle.POINT, prerequisite="",
        severity="port rule severity", authority=(Source.SYSLOG.value,), scope="interface",
        evidence="PCS local fault (IEEE 802.3 Clause 46)", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_port_events.py"),
    _fault(
        "pcs_remote_fault", lifecycle=Lifecycle.POINT, prerequisite="",
        severity="port rule severity", authority=(Source.SYSLOG.value,), scope="interface",
        evidence="PCS remote fault (IEEE 802.3 Clause 46)", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.OWED),
    _degradation(
        "prefec_ber_rising", lifecycle=Lifecycle.POINT, prerequisite="",
        severity="port rule severity", authority=(Source.SYSLOG.value,), scope="interface",
        evidence="pre-FEC BER rising (IEEE 802.3 Clause 91)", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_port_events.py"),
    _fault(
        "probe_loss", lifecycle=Lifecycle.POINT, problem=ProblemEligibility.CONDITIONAL,
        impact_bearing=True, maintenance=Maintenance.HOLD_UNLESS_IMPACT_UNEXPECTED,
        prerequisite="not a debug or self probe (never windowed); low-authority probes never confirm",
        severity="probe lane classification", authority=(Source.PROBE.value,), scope="path",
        evidence="STAMP (RFC 8762) / TWAMP / ICMP loss", confidence=Confidence.HIGH,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_engine.py",
        dwell="persistence 120 s (P) for the measured-impact basis",
        note="row 16. Coverage audit D13 (fixed in PR 4d): sig.ent.wan-edge.congestion "
             "requires if_util_high; that clause "
             "is its anchor (catalog.SIGNIFICANCE_ANCHORS), so a lone probe_loss no longer ranks it"),
    _degradation(
        "probe_rtt_anomaly", lifecycle=Lifecycle.POINT, prerequisite="not a debug or self probe",
        impact_bearing=True, relative=True,
        severity="CUSUM peak z of this check's own history", authority=(Source.PROBE.value,),
        scope="path", evidence="STAMP / TWAMP round-trip departure", confidence=Confidence.HIGH,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_e2e_rca.py",
        dwell="3 slow results in a row over 120 s (P), check_recovery.lasting", note="row 17"),
    _context(
        "provider_event", lifecycle=Lifecycle.STATE_REPORT, visibility=Visibility.SHOWN,
        rca=RcaRole.SUPPORT,  # an open incident names the region (3.15.0); it never confirms
        maintenance=Maintenance.PROVIDER_WINDOW, severity="cloud lane (provider category / status)",
        authority=(Source.CLOUD.value,), scope="service",
        evidence="AWS Health event (issue / scheduledChange / accountNotification)",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC,
        fixture="src/backend/cloud_security_test.go",
        note="a provider's scheduled change counts as a declared window for that resource (design)"),
    _fault(
        "routing_adjacency_change", prerequisite="adjacency was up",
        severity="syslog rule severity / connector canonical severity",
        authority=(Source.SYSLOG.value, Source.CONTROLLER.value), scope="session",
        evidence="EIGRP %DUAL-5-NBRCHANGE and other routing-peer transitions", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_positional_state_380.py"),
    # Tracker 532 b: controller-relayed SECURITY records. Owner rule (2026-12-02,
    # reaffirmed 2026-12-05): no security signal feeds the engine — the controller lane
    # keeps them in corr_signals and never windows them (controller_events.py
    # CONTROLLER_SECURITY_KINDS), so these rows only say so.
    _context(
        "security_alarm", correlation_eligible=False, visibility=Visibility.HIDDEN, rca=RcaRole.NONE,
        severity="vendor severity, kept for the record (nms/vmanage.go)",
        authority=(Source.CONTROLLER.value,), scope="device",
        evidence="vManage UTD / IPS / file-reputation / zone-firewall alarms, aaa_Admin_Password_Change "
                 "(rules in the recorded 20.6 vocabulary)",
        confidence=Confidence.HIGH, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_controller_security_kinds_532.py",
        note="a security signal: stored, never windowed (owner rule)"),
    _context(
        "security_login_failure", correlation_eligible=False, visibility=Visibility.HIDDEN,
        rca=RcaRole.NONE, severity="vendor severity, kept for the record (nms/vmanage_events.go)",
        authority=(Source.CONTROLLER.value,), scope="device",
        evidence="vManage system-aaa-login-fail event; failed login in the vManage audit log",
        confidence=Confidence.HIGH, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_controller_security_kinds_532.py",
        note="a security signal: stored, never windowed (owner rule)"),
    _activity(
        "security_policy_change", visibility=Visibility.COLLAPSED,
        severity="cloud lane (provider change record)", authority=(Source.CLOUD.value,),
        scope="cloud_resource", evidence="security-group / NSG / firewall-policy change",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC,
        fixture="src/backend/cloud_signals_test.go",
        note="a NETWORK change record (the change half), not a security verdict"),
    _degradation(
        "stp_topology_change", lifecycle=Lifecycle.POINT, prerequisite="",
        severity="syslog / trap rule severity", authority=_DEVICE_LANES, scope="device",
        evidence="IEEE 802.1D topologyChange / BRIDGE-MIB", confidence=Confidence.LOW,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_producers.py",
        transition=True, note="provisional (design: STP change not finalized)"),
    _fault(
        "synthetic_cert_expired", lifecycle=Lifecycle.STATE_REPORT, problem=ProblemEligibility.CONDITIONAL,
        rca=RcaRole.SUPPORT, prerequisite="", severity="synthetic_normalize reason map",
        authority=(Source.PROBE.value,), scope="app", evidence="synthetic TLS check: certificate expired",
        confidence=Confidence.HIGH, fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_golden_wire.py"),
    _context(
        "synthetic_cert_expiring", severity="synthetic_normalize reason map",
        authority=(Source.PROBE.value,), scope="app",
        evidence="synthetic TLS check: certificate within its warning window",
        confidence=Confidence.HIGH, fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_golden_wire.py",
        note="ahead of a fault, not a fault"),
)

# The synthetic application-experience failures (synthetic_normalize.SEMANTIC_KINDS)
# share one reading: an external check that carries traffic failed, so the kind is
# impact-bearing and a Problem by persistence (design, measured impact).
_SYNTHETIC_FAILURES: tuple[tuple[str, SemanticClass, str], ...] = (
    ("synthetic_dns_fail", SemanticClass.FAULT, "synthetic DNS resolution failed"),
    ("synthetic_http_4xx", SemanticClass.DEGRADATION, "synthetic HTTP check answered 4xx to a known-good request"),
    ("synthetic_http_5xx", SemanticClass.FAULT, "synthetic HTTP check answered 5xx"),
    ("synthetic_http_fail", SemanticClass.FAULT, "synthetic HTTP check failed"),
    ("synthetic_http_latency_high", SemanticClass.DEGRADATION, "synthetic HTTP check over its latency budget"),
    ("synthetic_icmp_loss", SemanticClass.FAULT, "synthetic ICMP loss"),
    ("synthetic_tcp_connect_fail", SemanticClass.FAULT, "synthetic TCP connect failed"),
    ("synthetic_tcp_probe_fail", SemanticClass.FAULT, "synthetic TCP probe failed"),
    ("synthetic_timeout", SemanticClass.FAULT, "synthetic check timed out"),
    ("synthetic_tls_fail", SemanticClass.FAULT, "synthetic TLS handshake failed"),
)
_SYNTHETIC_FIXTURE = {
    "synthetic_http_fail": _T + "fixtures/dem-b-network-degradation-backend-healthy.json",
    "synthetic_http_latency_high": _T + "test_parser_provenance_w1b.py",
    "synthetic_tcp_probe_fail": _T + "test_parser_provenance_w1b.py",
    "synthetic_dns_fail": _T + "test_synthetic_app_experience.py",
    "synthetic_http_5xx": _T + "test_synthetic_app_experience.py",
}

_ROWS += tuple(
    _row(kind, cls, lifecycle=Lifecycle.POINT, prerequisite="not a debug or self probe",
         severity="synthetic_normalize reason map", authority=(Source.PROBE.value,),
         visibility=Visibility.SHOWN, correlation_eligible=True,
         problem=ProblemEligibility.CONDITIONAL, rca=RcaRole.ANCHOR, notify=Notify.POLICY,
         maintenance=Maintenance.HOLD_UNLESS_IMPACT_UNEXPECTED, scope="app",
         evidence=f"external Digital-Experience check (synthetics.go): {what}",
         confidence=Confidence.HIGH, fixture_status=FixtureStatus.SYNTHETIC,
         fixture=_SYNTHETIC_FIXTURE.get(kind, _T + "test_golden_wire.py"),
         impact_bearing=True, dwell="persistence 120 s (P) for the measured-impact basis",
         note="impact-bearing (design: synthetic failure); probes never confirm at low authority")
    for kind, cls, what in _SYNTHETIC_FAILURES
)

# Coverage Group A (derived_events.py, synthetic_normalize.py): conditions read from
# records the lanes already carry. All warn: none opens a case alone.
_ROWS += (
    _degradation(
        "bgp_peer_flap", lifecycle=Lifecycle.POINT, rca=RcaRole.SUPPORT,
        prerequisite="the same reporter saw the session lost, back and lost again",
        severity="fixed at warn (derived_events.py)", authority=(Source.SYSLOG.value, Source.TRAP.value,), scope="session",
        evidence="RFC 4271 session transitions: 3 separate losses in 600 s (P)",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_group_a_events.py"),
    _degradation(
        "tunnel_flap", lifecycle=Lifecycle.POINT, rca=RcaRole.SUPPORT,
        prerequisite="the controller reported the tunnel lost, back and lost again",
        severity="fixed at warn (derived_events.py)", authority=(Source.CONTROLLER.value,), scope="tunnel",
        evidence="controller tunnel / BFD transitions: 3 separate losses in 600 s (P)",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_group_a_events.py"),
    _degradation(
        "if_util_high", lifecycle=Lifecycle.POINT, rca=RcaRole.SUPPORT,
        prerequisite="",
        severity="fixed at warn (derived_events.py)", authority=(Source.METRIC.value,), scope="interface",
        evidence="IF-MIB octet rate against ifHighSpeed: 90 % held 300 s (P)",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_group_a_events.py"),
    _degradation(
        "dns_latency_high", lifecycle=Lifecycle.POINT, rca=RcaRole.SUPPORT, impact_bearing=True,
        prerequisite="",
        severity="fixed at warn (synthetic_normalize.py)", authority=(Source.PROBE.value,), scope="service",
        evidence="lookup time inside a web check: 1 s (P)",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_group_a_events.py"),
    _degradation(
        "dns_failure_rate", lifecycle=Lifecycle.POINT, rca=RcaRole.SUPPORT,
        prerequisite="the DNS checks declare the resolver they ask",
        severity="fixed at warn (derived_events.py)", authority=(Source.PROBE.value,), scope="resolver",
        evidence="DNS checks: no answer or 1 s and more for names of 2 domains in 600 s (P)",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_signature_corrections.py"),
)

# A tunnel and a health check as the device that runs them tells them. Below the open floor:
# one lost tunnel is no case, many of them are (common_cause.py).
_ROWS += (
    _fault(
        "tunnel_down", rca=RcaRole.SUPPORT, prerequisite="the tunnel was up",
        severity="pack rule: warn", authority=_DEVICE_LANES, scope="tunnel",
        evidence="FortiOS log 37138 tunnel-down, 37136 dpd_failure; Versa sdwan-datapath-down, ipsec-ike-down; PAN-OS tunnel-status-down",
        confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture="telemetry-catalog/vendor-packs/fortinet_sdwan.yaml"),
    _activity(
        "tunnel_closed", severity="pack rule: info", authority=_DEVICE_LANES, scope="tunnel",
        evidence="FortiOS log 37138 tunnel-down with advpnsc=1 and no lost far end (an idle shortcut)",
        confidence=Confidence.LOW, fixture_status=FixtureStatus.SYNTHETIC,
        fixture="telemetry-catalog/vendor-packs/fortinet_sdwan.yaml",
        note="no published line of an idle shortcut was found: read from the vendor's description"),
    _fault(
        "path_check_failed", rca=RcaRole.SUPPORT, prerequisite="the check passed before",
        severity="pack rule: warn", authority=_DEVICE_LANES, scope="interface",
        evidence="FortiOS logs 22931 / 22933 (alive, dead) and 22921 (its static route); PAN-OS path-monitor-failure", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture="telemetry-catalog/vendor-packs/fortinet_sdwan.yaml",
        note="the member or the server that the check probes: never an anchor"),
    _degradation(
        "path_check_degraded", rca=RcaRole.SUPPORT, prerequisite="a target is set for the check",
        severity="pack rule: warn", authority=_DEVICE_LANES, scope="interface",
        evidence="FortiOS logs 22923 (out of its target), 22925 (the measured values); Versa sdwan-datapath-sla-not-met", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture="telemetry-catalog/vendor-packs/fortinet_sdwan.yaml"),
)

_ROWS += (
    _activity(
        "tloc_change", visibility=Visibility.COLLAPSED, severity="fixed at info (nms/vmanage_kinds.go)",
        authority=(Source.CONTROLLER.value,), scope="device",
        evidence="vManage control-connection-tloc-ip-change (NAT address / port moved)",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC,
        fixture="src/backend/nms/vmanage_kinds_test.go",
        fixture_names="control-connection-tloc-ip-change",
        note="row 10: degradation on churn ≥ 3 / 600 s (P) is not built; shown on churn is PR 4+"),
    _fault(
        "transceiver_unsupported", lifecycle=Lifecycle.POINT, problem=ProblemEligibility.CONDITIONAL,
        prerequisite="", severity="port rule severity / connector canonical severity",
        authority=(Source.SYSLOG.value, Source.CONTROLLER.value), scope="interface",
        evidence="IOS %PHY-4-UNSUPPORTED_TRANSCEIVER, vManage Unsupported_SFP_Detected",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_port_events.py", note="the port may still pass traffic"),
    _fault(
        "vtep_state_change", prerequisite="VTEP / NVE peer was up", severity="syslog rule severity",
        authority=(Source.SYSLOG.value,), scope="device",
        evidence="NX-OS NVE peer state (VXLAN, RFC 7348)", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_producers.py"),
    _fault(
        "wireless_ap_down", rca=RcaRole.SUPPORT, prerequisite="AP was joined",
        severity="connector canonical severity", authority=(Source.CONTROLLER.value,),
        scope="access_point", evidence="WLC AP join state (nms/wireless_events.go)",
        confidence=Confidence.MEDIUM, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "test_wireless_correlation.py"),
    _degradation(
        "wireless_ap_join_flap", lifecycle=Lifecycle.POINT, prerequisite="", rca=RcaRole.SUPPORT,
        severity="connector canonical severity", authority=(Source.CONTROLLER.value,),
        scope="access_point", evidence="WLC AP join flap (nms/wireless_events.go)",
        confidence=Confidence.LOW, fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "fixtures/wireless-capwap-instability-d1-suspected.json",
        note="provisional (design: wireless flap counts not finalized)"),
    _degradation(
        "wireless_channel_util_high", prerequisite="", rca=RcaRole.SUPPORT,
        severity="connector canonical severity", authority=(Source.CONTROLLER.value,), scope="radio",
        evidence="WLC RRM channel utilisation: busy at 80 %, clear below 70 % (P)", confidence=Confidence.LOW,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_wireless_correlation.py"),
    _degradation(
        "wireless_coverage_low_rssi", prerequisite="", rca=RcaRole.SUPPORT,
        severity="connector canonical severity", authority=(Source.CONTROLLER.value,), scope="radio",
        evidence="WLC RRM coverage hole", confidence=Confidence.LOW,
        fixture_status=FixtureStatus.SYNTHETIC,
        fixture=_T + "fixtures/wireless-rf-coverage-hole-suspected.json",
        note="no producer yet (coverage.COLLECTION_PENDING)"),
    _degradation(
        "wireless_interference", prerequisite="", rca=RcaRole.SUPPORT,
        severity="connector canonical severity", authority=(Source.CONTROLLER.value,), scope="radio",
        evidence="WLC RRM interference", confidence=Confidence.LOW,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_wireless_correlation.py",
        note="no producer yet (coverage.COLLECTION_PENDING)"),
    _degradation(
        "wireless_noise_high", prerequisite="", rca=RcaRole.SUPPORT,
        severity="connector canonical severity", authority=(Source.CONTROLLER.value,), scope="radio",
        evidence="WLC RRM noise floor", confidence=Confidence.LOW,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "fixtures/wireless-rf-non-wifi-suspected.json",
        note="no producer yet (coverage.COLLECTION_PENDING)"),
)

# Wireless onboarding failures (wireless_onboarding.FAILURE_KIND_BY_PHASE): one
# client's failed attempt is design row 18 — a degradation, collapsed, never a
# Problem alone. A site-wide storm (row 19) has no producer.
_ROWS += tuple(
    _degradation(
        kind, lifecycle=Lifecycle.POINT, prerequisite="", visibility=Visibility.COLLAPSED,
        problem=ProblemEligibility.NEVER, rca=RcaRole.SUPPORT, maintenance=Maintenance.NONE,
        notify=Notify.NEVER,
        severity="high on a terminal failure, warn when degraded (wireless_onboarding.episode_signal)",
        authority=(Source.CONTROLLER.value,), scope="wireless_session",
        evidence=f"client onboarding episode: {phase}", confidence=Confidence.LOW,
        fixture_status=FixtureStatus.SYNTHETIC if fixture else FixtureStatus.OWED, fixture=fixture,
        dwell="per-client episode", note="row 18 (one client); row 19 (site storm) has no producer")
    for kind, phase, fixture in (
        ("wireless_onboarding_assoc_failure", "association / discovery / first data", ""),
        ("wireless_onboarding_auth_failure", "authentication", _T + "test_wireless_onboarding.py"),
        ("wireless_onboarding_dhcp_failure", "addressing", _T + "test_wireless_onboarding.py"),
        ("wireless_onboarding_dns_failure", "name resolution", _T + "test_wireless_correlation.py"),
        ("wireless_onboarding_key_failure", "key exchange", ""),
    )
)

_ROWS += (
    _activity(
        "wireless_radar_event", visibility=Visibility.COLLAPSED,
        severity="connector canonical severity", authority=(Source.CONTROLLER.value,), scope="radio",
        evidence="DFS radar detection forcing a channel move", confidence=Confidence.LOW,
        fixture_status=FixtureStatus.OWED, note="no connector emits it today"),
    _fault(
        "wireless_radio_down", rca=RcaRole.SUPPORT, problem=ProblemEligibility.CONDITIONAL,
        prerequisite="radio was up", severity="connector canonical severity",
        authority=(Source.CONTROLLER.value,), scope="radio",
        evidence="WLC radio oper state (nms/wireless_events.go)", confidence=Confidence.MEDIUM,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_wireless_correlation.py",
        note="the AP's other radio usually still serves"),
    _degradation(
        "wireless_retry_rate_high", prerequisite="", rca=RcaRole.SUPPORT,
        severity="connector canonical severity", authority=(Source.CONTROLLER.value,), scope="radio",
        evidence="WLC radio retry rate", confidence=Confidence.LOW,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_wireless_correlation.py",
        note="no producer yet (coverage.COLLECTION_PENDING)"),
    _fault(
        "wireless_wlc_member_failover", lifecycle=Lifecycle.POINT, rca=RcaRole.SUPPORT,
        problem=ProblemEligibility.CONDITIONAL, prerequisite="",
        severity="connector canonical severity", authority=(Source.CONTROLLER.value,),
        scope="wireless_controller", evidence="WLC HA / N+1 member failover", confidence=Confidence.LOW,
        fixture_status=FixtureStatus.SYNTHETIC, fixture=_T + "test_wireless_correlation.py",
        note="a failover is redundancy used; a Problem by impact"),
)

# ── registry construction (validated at import: fail closed) ──────────────────


def _validate(rows: Iterable[KindRow]) -> dict[str, KindRow]:
    out: dict[str, KindRow] = {}
    for r in rows:
        if r.kind in out:
            raise RegistryError(f"duplicate significance row for kind {r.kind!r}")
        if not r.kind or r.kind != r.kind.strip() or r.kind.lower() != r.kind:
            raise RegistryError(f"malformed kind {r.kind!r}")
        if not r.authority or any(a not in _SOURCES for a in r.authority):
            raise RegistryError(f"{r.kind}: authority must name signals.Source values, got {r.authority}")
        if not (r.severity and r.scope and r.evidence):
            raise RegistryError(f"{r.kind}: severity, scope and evidence must be stated")
        if (r.fixture_status is FixtureStatus.OWED) == bool(r.fixture):
            raise RegistryError(f"{r.kind}: a fixture path is required unless the fixture is owed, "
                                "and an owed fixture names none")
        if r.cls is SemanticClass.CLEAR and r.correlation_eligible:
            raise RegistryError(f"{r.kind}: a clear is never correlation-eligible (build_nodes skips it)")
        for v in r.variants:
            if v.attr not in CLAUSE_ATTR_KEYS:
                raise RegistryError(f"{r.kind}: variant attr {v.attr!r} is not in signals.CLAUSE_ATTR_KEYS")
            if not v.values or "" in v.values:
                raise RegistryError(f"{r.kind}: a variant needs non-empty values")
        out[r.kind] = r
    return out


REGISTRY: Mapping[str, KindRow] = _validate(_ROWS)

#: The reading of a kind with no row: UNKNOWN, opening only at crit (design).
UNKNOWN_READING = Reading(
    kind="", registered=False, cls=SemanticClass.UNKNOWN, visibility=Visibility.SHOWN_AT_HIGH,
    problem=ProblemEligibility.CONDITIONAL, rca=RcaRole.NONE, notify=Notify.POLICY,
    maintenance=Maintenance.HOLD, correlation_eligible=True, impact_bearing=False,
    sustained_state=False)


def registry_digest(rows: Mapping[str, KindRow] | None = None) -> str:
    """sha256 over the canonical JSON of every row, in kind order. Stable across
    processes and dict order; any edit to any field moves it. PR 4 joins it to the
    engine config hash; until then it is exported only."""
    table = REGISTRY if rows is None else rows
    canon = json.dumps([table[k].to_dict() for k in sorted(table)],
                       sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


REGISTRY_DIGEST: str = registry_digest()

#: Kinds whose OWN row is a lifecycle clear although the name does not end in
#: `_clear` (coverage audit D14: `cloud_bgp_session_up`, `cloud_vpn_tunnel_up`).
#: With CORR_SIGNIFICANCE on, `engine.build_nodes` skips them like any `_clear`.
CLEAR_ROW_KINDS: frozenset[str] = frozenset(
    k for k, r in REGISTRY.items() if r.cls is SemanticClass.CLEAR)

_CLEAR_SUFFIX = "_clear"


def row_for(kind: str) -> KindRow | None:
    """The kind's own row, or None (UNKNOWN). Exact name only."""
    return REGISTRY.get(kind)


def is_registered(kind: str) -> bool:
    """True when `kind` resolves to a row: its own, or a `<base>_clear` whose base has one."""
    return kind in REGISTRY or (kind.endswith(_CLEAR_SUFFIX) and kind[: -len(_CLEAR_SUFFIX)] in REGISTRY)


def _base_reading(row: KindRow) -> Reading:
    return Reading(kind=row.kind, registered=True, cls=row.cls, visibility=row.visibility,
                   problem=row.problem, rca=row.rca, notify=row.notify,
                   maintenance=row.maintenance, correlation_eligible=row.correlation_eligible,
                   impact_bearing=row.impact_bearing, sustained_state=row.sustained_state,
                   transition=row.transition, relative=row.relative)


#: One immutable reading per row, built once: the common read is a dict lookup.
_READINGS: Mapping[str, Reading] = {k: _base_reading(r) for k, r in REGISTRY.items()}
#: Kinds whose reading can depend on attrs (variants or required attributes).
_ATTR_DEPENDENT: frozenset[str] = frozenset(
    k for k, r in REGISTRY.items() if r.variants or r.required_attrs or r.transition)
_CLEAR_READING = Reading(
    kind="", registered=True, cls=SemanticClass.CLEAR, visibility=Visibility.HIDDEN,
    problem=ProblemEligibility.NEVER, rca=RcaRole.NONE, notify=Notify.NEVER,
    maintenance=Maintenance.NONE, correlation_eligible=False, impact_bearing=False,
    sustained_state=False)


#: The severity digit of a Cisco-style message tag, `%SPANTREE-2-ROOTGUARD_BLOCK`.
_TAG_CRITICAL = re.compile(r"%?[A-Z0-9_]{1,40}-[0-2]-[A-Z0-9_]{1,60}")


def _device_says_critical(tag: object) -> bool:
    return isinstance(tag, str) and _TAG_CRITICAL.fullmatch(tag[:110].rstrip(":")) is not None


def read(kind: str, attrs: Mapping[str, object] | None = None) -> Reading:
    """Read one (kind, attrs) through the registry. Total: never raises.

    A row's variants apply in table order, first match wins, through
    `signals.clause_attr` (bounded, fail-closed). `<base>_clear` with a registered
    base is a CLEAR. Anything else unregistered is UNKNOWN."""
    reading = _READINGS.get(kind)
    if reading is None:
        if kind.endswith(_CLEAR_SUFFIX) and kind[: -len(_CLEAR_SUFFIX)] in REGISTRY:
            return replace(_CLEAR_READING, kind=kind)
        return replace(UNKNOWN_READING, kind=kind)
    if kind not in _ATTR_DEPENDENT:
        return reading
    row = REGISTRY[kind]
    a: Mapping[str, object] = attrs if isinstance(attrs, Mapping) else {}
    if row.transition and _device_says_critical(a.get("tag")):
        # Root guard blocks a port, a loop is found: the device's own word that this one
        # is no routine step.
        return replace(reading, transition=False, variant="device severity 0 to 2")
    if row.required_attrs and any(
            not (isinstance(a.get(k), str) and str(a.get(k)).strip()) for k in row.required_attrs):
        return replace(UNKNOWN_READING, kind=kind, registered=True)
    if row.variants and a:
        probe = _AttrView(a)
        for v in row.variants:
            val = clause_attr(probe, v.attr)  # type: ignore[arg-type]
            if val and val in v.values:
                return replace(
                    reading, variant=f"{v.attr}={val}",
                    cls=v.cls or reading.cls, visibility=v.visibility or reading.visibility,
                    problem=v.problem or reading.problem, rca=v.rca or reading.rca,
                    notify=v.notify or reading.notify,
                    maintenance=v.maintenance or reading.maintenance)
    return reading


@dataclass(frozen=True)
class _AttrView:
    """The one field `signals.clause_attr` reads, so a bare attrs mapping is read by
    exactly the same bounded predicate the scorer uses."""

    attrs: Mapping[str, object]


def read_signal(sig: Signal) -> Reading:
    return read(sig.kind, sig.attrs if isinstance(sig.attrs, dict) else None)


# ── the design's decision rules, evaluated in SHADOW ─────────────────────────

_SEV_RANK: Mapping[Severity, int] = {Severity.INFO: 0, Severity.WARN: 1, Severity.HIGH: 2, Severity.CRIT: 3}

#: Measured impact: an impact-bearing kind persisting this long (design, provisional) over at
#: least this many results that follow one another. Stage [1] follows the results
#: (check_recovery.lasting) and names the start of the run on the signal; this module only
#: reads it. The distance between two signals is no persistence: nobody knows what lay between.
IMPACT_PERSISTENCE_S: float = 120.0
IMPACT_RESULTS: int = 3
SUSTAINED_ATTR = "sustained_since"
#: The first slow result of a path that is slow again and again (intermittent.py, off by default).
INTERMITTENT_ATTR = "intermittent_since"


def sustained_since(s: Signal) -> datetime | None:
    """When the unbroken run began that made this result one of a lasting fault, or the first
    slow result of a pattern that comes back."""
    return _past_instant(s, SUSTAINED_ATTR) or _past_instant(s, INTERMITTENT_ATTR)


def lasting_impairment(s: Signal) -> bool:
    """A service measurement that is over its limit and stays there, or comes back again and
    again: an operational fault at warning too, whether or not a signature explains it and
    however many places see it. A response time is over a limit only when the check states one:
    without it the severity says how unusual the answer was, and that alone is no limit."""
    if not isinstance(s.attrs, dict) or not (SUSTAINED_ATTR in s.attrs or INTERMITTENT_ATTR in s.attrs):
        return False
    r = impairment(s)
    return r is not None and r.impact_bearing and sustained_since(s) is not None \
        and (not r.relative or s.attrs.get("over_latency_budget") == "yes")


def at_high(severity: Severity) -> bool:
    return _SEV_RANK.get(severity, 0) >= _SEV_RANK[Severity.HIGH]


def opening_eligible(reading: Reading, severity: Severity, sustained: bool = False) -> bool:
    """The design's opening-eligible node test (stage [5], decision 1):
    a fault at warn or above (its prerequisite is met: stage [1] withholds what fails
    it, a variant reads what the attrs say); a degradation at high or above (its dwell
    is stage [1]'s, already applied) that is not a routine protocol transition, and that
    lasted when its severity only says how unusual it is; or an unknown at normalized crit."""
    if not reading.correlation_eligible:
        return False
    rank = _SEV_RANK.get(severity, 0)
    if reading.cls is SemanticClass.FAULT:
        return rank >= _SEV_RANK[Severity.WARN]
    if reading.cls is SemanticClass.DEGRADATION:
        return rank >= _SEV_RANK[Severity.HIGH] and not reading.transition \
            and (sustained or not reading.relative)
    if reading.cls is SemanticClass.UNKNOWN:
        return rank >= _SEV_RANK[Severity.CRIT]
    return False


def impairment(s: Signal) -> Reading | None:
    """The signal's reading when it reports an impairment at warn or above: a fault or a
    degradation that may take part in correlation. None for activity, context, an unknown
    kind, an administrative change (its variant reads as activity) and a debug-only probe."""
    if _SEV_RANK.get(s.severity, 0) < _SEV_RANK[Severity.WARN] or _debug_probe(s):
        return None
    r = read_signal(s)
    return r if r.correlation_eligible and r.cls in _FAULTISH else None


class NodeLike(Protocol):
    """What the shadow reads of an engine node (engine.Node satisfies it)."""

    @property
    def kind(self) -> str: ...
    @property
    def signals(self) -> tuple[Signal, ...]: ...
    @property
    def peak_severity(self) -> Severity: ...


#: The Problem bases, in the order they are tried (first match names the basis).
PROBLEM_BASES: tuple[str, ...] = ("hard_fault", "measured_impact", "sustained_degradation")
#: A component the shadow would open that has no basis: an unknown at crit waits for
#: tenant policy (owner decision 3, "Needs classification"); anything else is Under watch.
SHADOW_OUTCOMES: tuple[str, ...] = (*PROBLEM_BASES, "needs_classification", "under_watch")


@dataclass(frozen=True)
class ShadowDecision:
    opens: bool
    outcome: str  # one of SHADOW_OUTCOMES, "" when it would not open


#: Bumped by each significance sub-PR that changes what `decide` or the registry's
#: consumers produce. Joins the engine config hash, with REGISTRY_DIGEST, only while
#: CORR_SIGNIFICANCE is on (engine.EngineConfig.config_hash). 1 = PR 4b (the stage
#: [5] opening rule, the Problem basis, D14). 2 = PR 4c (stage [8]). 3 = PR 4d (stage
#: [6]: zero-required hypotheses hidden, conditional first steps, the D13 anchor).
#: 4 = PR 5b (the OSPF polled A4 check promotable, its capped flag-on template, and
#: `first_fault_at` of a sustained row read from `attrs.dwell_onset`). 5 = PR 5c (the
#: BGP polled A4 check promotable — restart grace, admin-status gate, no template).
#: 6 = owner 2026-12-27: warning-level events that complete a fault pattern open a case, and
#: a routine protocol transition (`KindRow.transition`) opens none alone at any severity.
#: 7 = owner review 2026-12-27: persistence is a run of results and no longer a time span; a
#: lasting service fault opens a case at warning; a reading that is only unusual must last.
SIGNIFICANCE_RULES_REV: int = 7

#: `SignificanceState.current` values (design: "Problems · Under watch · Needs
#: classification"). The basis is one of PROBLEM_BASES when current is "problem",
#: else "".
SIGNIFICANCE_CURRENT: tuple[str, ...] = ("under_watch", "needs_classification", "problem")


@dataclass(frozen=True)
class SignificanceState:
    """What stage [5] decided about one object at one evaluation (significance PR 4).

    `current` / `basis` are embedded in the snapshot's hypotheses blob and material
    hash (present-only: a flag-off object has no state and no key). The three
    timestamps are the design's new ones — first fault, first impact and when the
    object became a Problem — derived from this window's own signals; they reach
    the corr_objects columns in PR 4c, where the peak and the minima across versions
    are folded."""

    current: str
    basis: str = ""
    first_fault_at: datetime | None = None
    first_impact_at: datetime | None = None
    problem_since: datetime | None = None

    def blob(self) -> dict:
        return {"current": self.current, "basis": self.basis}


@dataclass(frozen=True)
class Decision:
    """`decide`'s answer: whether the component opens, its outcome (one of
    SHADOW_OUTCOMES, "" when it does not open) and the three timestamps."""

    opens: bool
    outcome: str
    first_fault_at: datetime | None = None
    first_impact_at: datetime | None = None
    problem_since: datetime | None = None

    def state(self) -> SignificanceState:
        """The snapshot's state. Only meaningful when `opens`."""
        if self.outcome in PROBLEM_BASES:
            return SignificanceState("problem", self.outcome, self.first_fault_at,
                                     self.first_impact_at, self.problem_since)
        current = "needs_classification" if self.outcome == "needs_classification" else "under_watch"
        return SignificanceState(current, "", self.first_fault_at, self.first_impact_at, None)


#: A storm-noise aggregate object (engine, storm mode) is a counter standing in for
#: a flood of below-floor singletons — never a Problem.
STORM_AGGREGATE_STATE = SignificanceState("under_watch")


# ── stage [8]: current / peak across versions (significance PR 4c) ───────────

#: The seven Problem columns on netops.corr_objects / netops.corr_current (PR 4a,
#: chschema/corr_schema.go), in table order. Empty string / NULL = not evaluated.
SIGNIFICANCE_COLUMNS: tuple[str, ...] = (
    "significance_current", "significance_peak", "problem_basis", "reclass_reason",
    "problem_since", "first_fault_at", "first_impact_at",
)

#: Design "Current and peak": why significance_current changed. The engine writes the
#: first three; `refuted` and `planned_maintenance` are reserved for PR 6 (tenant
#: policy / maintenance windows), and an operator's reclassification is stored
#: outside the engine and applied at read time.
RECLASS_REASONS: tuple[str, ...] = (
    "evidence_added", "evidence_aged", "registry_revision", "refuted", "planned_maintenance",
)
ENGINE_RECLASS_REASONS: tuple[str, ...] = RECLASS_REASONS[:3]


def significance_rank(current: str) -> int:
    """The order `significance_peak` rises in: under_watch < needs_classification <
    problem. Anything else (``""`` = not evaluated, a value read back from storage
    that this build does not know) ranks below every real value."""
    try:
        return SIGNIFICANCE_CURRENT.index(current)
    except ValueError:
        return -1


@dataclass(frozen=True)
class SignificanceFold:
    """One object's significance across its persisted versions (stage [8]).

    `current` / `basis` / `engine_ver` are the LAST EVALUATED state (kept across a
    version whose decision raised, so the next change still gets a reason);
    `evaluated` says whether THIS version had a state at all — the columns then
    read empty, never a stale value presented as this version's. `peak` only rises;
    the three timestamps are minima across versions; `reclass_reason` names the
    most recent change of `current` and stays until the next one (corr_current is
    latest-row-wins, so a per-version-only reason would vanish on the next touch)."""

    current: str = ""
    basis: str = ""
    peak: str = ""
    reclass_reason: str = ""
    problem_since: datetime | None = None
    first_fault_at: datetime | None = None
    first_impact_at: datetime | None = None
    engine_ver: str = ""
    evaluated: bool = False


def fold_significance(prev: SignificanceFold | None, state: SignificanceState | None,
                      engine_ver: str) -> SignificanceFold:
    """Fold one version's stage [5] state into the object's history. Pure.

    * peak never falls (`significance_rank`);
    * problem_since / first_fault_at / first_impact_at are the earliest across
      versions (a window that slid past the first fault keeps the first fault);
    * a change of `current` against the last evaluated one gets a reason:
      `registry_revision` when the engine version that evaluated it differs (a
      seed from a replica on another engine, a redeploy), else `evidence_added`
      when it rose and `evidence_aged` when it fell. The first evaluation, and one
      after a never-evaluated history, has no reason.
    * `state is None` (the decision raised, counted at stage [5]) changes nothing
      but `evaluated`."""
    p = prev if prev is not None else SignificanceFold()
    if state is None:
        return replace(p, evaluated=False)
    cur = state.current
    peak = cur if significance_rank(cur) > significance_rank(p.peak) else p.peak
    reason = p.reclass_reason
    if p.current in SIGNIFICANCE_CURRENT and cur != p.current:
        if p.engine_ver and p.engine_ver != engine_ver:
            reason = "registry_revision"
        elif significance_rank(cur) > significance_rank(p.current):
            reason = "evidence_added"
        else:
            reason = "evidence_aged"
    return SignificanceFold(
        current=cur, basis=state.basis, peak=peak, reclass_reason=reason,
        problem_since=_earliest(p.problem_since, state.problem_since),
        first_fault_at=_earliest(p.first_fault_at, state.first_fault_at),
        first_impact_at=_earliest(p.first_impact_at, state.first_impact_at),
        engine_ver=engine_ver, evaluated=True)

_FAULTISH: frozenset[SemanticClass] = frozenset({SemanticClass.FAULT, SemanticClass.DEGRADATION})


def _hard(r: Reading, rank: int) -> bool:
    return (r.cls is SemanticClass.FAULT and rank >= _SEV_RANK[Severity.HIGH]
            and r.problem is ProblemEligibility.ALWAYS)


def _sustained(r: Reading, rank: int) -> bool:
    return r.sustained_state and r.cls in _FAULTISH and rank >= _SEV_RANK[Severity.HIGH]


def _unknown_crit(r: Reading, rank: int) -> bool:
    return r.cls is SemanticClass.UNKNOWN and rank >= _SEV_RANK[Severity.CRIT]


def _fault_seen(r: Reading, rank: int) -> bool:
    """A fault observation for `first_fault_at`: an opening-eligible fault."""
    return r.correlation_eligible and r.cls is SemanticClass.FAULT and rank >= _SEV_RANK[Severity.WARN]


#: Bound on the `attrs.dwell_onset` string read (an ISO-8601 instant is ~32 chars).
_DWELL_ONSET_MAX = 64


def _dwell_onset(s: Signal) -> datetime | None:
    """The onset an A4 signal names in `attrs.dwell_onset` (significance PR 5a, D3:
    the signal is stamped at the FIRE time)."""
    return _past_instant(s, "dwell_onset")


def _past_instant(s: Signal, attr: str) -> datetime | None:
    """Untrusted attrs: only a bounded, timezone-aware ISO instant no later than the
    signal's own time is believed."""
    raw = s.attrs.get(attr) if isinstance(s.attrs, dict) else None
    if not isinstance(raw, str) or not raw or len(raw) > _DWELL_ONSET_MAX:
        return None
    try:
        onset = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if onset.tzinfo is None or onset > s.ts:
        return None
    return onset


def _fault_time(r: Reading, s: Signal) -> datetime:
    """When the fault a signal reports began, for `first_fault_at`. A sustained-state
    (A4) row is stamped when its dwell was satisfied, so its fault began at the
    `dwell_onset` it names (PR 5b); every other row at its own time."""
    if r.sustained_state:
        onset = _dwell_onset(s)
        if onset is not None:
            return onset
    return s.ts


def _debug_probe(s: Signal) -> bool:
    """A debug-only probe never counts toward a decision (design: 'debug and
    self-probes never count'). Stage [1] keeps them out of the live window; this
    holds the rule for any window handed to the pure engine."""
    return probe_authority_of(s) is ProbeAuthority.DEBUG_ONLY


def _earliest(a: datetime | None, b: datetime | None) -> datetime | None:
    if a is None:
        return b
    if b is None:
        return a
    return min(a, b)


def decide(nodes: Sequence[NodeLike], has_edge: bool, open_floor: int,
           pattern: bool = False) -> Decision:
    """The design's stage [5] opening rule + Problem basis over one component. Pure.

    Opening: the existing singleton rule still applies (a no-edge component below the
    open floor opens nothing), AND the component holds an opening-eligible node, or its
    events complete a fault pattern or two sources agree (`pattern`, judged by
    engine._pattern_opens and engine._two_sources_agree). A
    `lasting_impairment` opens by itself, without a neighbour and without a signature.
    Problem (first basis that holds):
      hard_fault            a fault at high or above whose row is always Problem-eligible
                            (a controller relay counts for detection);
      measured_impact       an impact-bearing kind shown to last: ≥ 3 results in a row over
                            ≥ 120 s (P), as stage [1] stamped it (`sustained_since`);
      sustained_degradation an A4 sustained-state kind at high or above.
    Promoted unknown needs tenant policy (PR 9), so an unknown at crit is
    needs_classification; everything else is under_watch. Debug-only probes are
    skipped.

    Timestamps (from this window's signals): `first_fault_at` = the earliest
    opening-eligible fault (for a sustained-state A4 row, the `attrs.dwell_onset` it
    names — PR 5b — so the fault time is the onset and `problem_since` the fire
    time); `first_impact_at` = the earliest signal of an impact
    that was measured (the start of its run); `problem_since` (a Problem only) = the
    earliest moment any holding basis held — a hard or sustained signal's own time,
    or the first signal that named a lasting run."""
    peak = max((_SEV_RANK.get(n.peak_severity, 0) for n in nodes), default=0)
    lasting = any(lasting_impairment(s) for n in nodes if read(n.kind).impact_bearing for s in n.signals)
    if not has_edge and peak < open_floor and not lasting:
        return Decision(False, "")
    eligible = pattern or lasting
    hard = impact = sustained = unknown_crit = False
    fault_at: datetime | None = None
    hard_at: datetime | None = None
    sustained_at: datetime | None = None
    impact_at: datetime | None = None
    impact_since: datetime | None = None
    for n in nodes:
        sigs: Sequence[Signal] = n.signals
        if sigs and sigs[0].modality_class is ModalityClass.ACTIVE_PROBE:
            sigs = [s for s in sigs if not _debug_probe(s)]
            if not sigs:
                continue
        # A node is one kind. When its reading cannot depend on attrs (no variant, no
        # required attribute) every signal reads alike, and each test below is
        # monotone in severity, so the node's peak decides it: O(nodes), not O(signals)
        # — the timestamps then take the node's first signal that passes the test.
        if n.kind in _ATTR_DEPENDENT:
            pairs = [(read_signal(s), s) for s in sigs]
        else:
            r0 = read(n.kind)
            pairs = [(r0, s) for s in sigs] if r0.impact_bearing else []
            if sigs is n.signals:
                sev = n.peak_severity
            else:
                sev = max((s.severity for s in sigs), key=lambda v: _SEV_RANK.get(v, 0))
            rank = _SEV_RANK.get(sev, 0)
            eligible = eligible or opening_eligible(r0, sev)
            if r0.correlation_eligible:
                if _hard(r0, rank):
                    hard = True
                    hard_at = _earliest(hard_at, next(
                        s.ts for s in sigs if _hard(r0, _SEV_RANK.get(s.severity, 0))))
                if _sustained(r0, rank):
                    sustained = True
                    sustained_at = _earliest(sustained_at, next(
                        s.ts for s in sigs if _sustained(r0, _SEV_RANK.get(s.severity, 0))))
                unknown_crit = unknown_crit or _unknown_crit(r0, rank)
                if _fault_seen(r0, rank) and r0.sustained_state:
                    # PR 5b: an A4 row's fault began at its dwell onset.
                    fault_at = _earliest(fault_at, min(
                        _fault_time(r0, s) for s in sigs
                        if _fault_seen(r0, _SEV_RANK.get(s.severity, 0))))
                elif _fault_seen(r0, rank):
                    fault_at = _earliest(fault_at, next(
                        s.ts for s in sigs if _fault_seen(r0, _SEV_RANK.get(s.severity, 0))))
        for r, s in pairs:
            rank = _SEV_RANK.get(s.severity, 0)
            run = sustained_since(s) if r.impact_bearing else None
            if opening_eligible(r, s.severity, run is not None):
                eligible = True
            if not r.correlation_eligible:
                continue
            if _hard(r, rank):
                hard = True
                hard_at = _earliest(hard_at, s.ts)
            if _sustained(r, rank):
                sustained = True
                sustained_at = _earliest(sustained_at, s.ts)
            unknown_crit = unknown_crit or _unknown_crit(r, rank)
            if _fault_seen(r, rank):
                fault_at = _earliest(fault_at, _fault_time(r, s))
            if run is not None and r.cls in _FAULTISH:
                impact = True
                impact_at = _earliest(impact_at, run)
                impact_since = _earliest(impact_since, s.ts)
    if not eligible:
        return Decision(False, "")
    since: datetime | None = None
    for holds, at in ((hard, hard_at), (impact, impact_since), (sustained, sustained_at)):
        if holds:
            since = _earliest(since, at)
    if hard:
        outcome = "hard_fault"
    elif impact:
        outcome = "measured_impact"
    elif sustained:
        outcome = "sustained_degradation"
    elif unknown_crit:
        return Decision(True, "needs_classification", fault_at, impact_at, None)
    else:
        return Decision(True, "under_watch", fault_at, impact_at, None)
    return Decision(True, outcome, fault_at, impact_at, since)


def shadow_decide(nodes: Sequence[NodeLike], has_edge: bool, open_floor: int) -> ShadowDecision:
    """PR 3's shadow view of `decide`: whether the component would open, and its
    outcome. Kept so the shadow counters (and their tests) read exactly what the
    engine decides with the flag on."""
    d = decide(nodes, has_edge, open_floor)
    return ShadowDecision(d.opens, d.outcome)


@dataclass
class ShadowCounters:
    """Process counters for the shadow (observability only: nothing reads them back).
    Counted where a cohort touches a component, like the engine's other stage [5]
    counters, so they are a rate of evaluations, not a count of objects."""

    components: dict[tuple[str, str], int] = field(default_factory=dict)
    outcomes: dict[str, int] = field(default_factory=dict)
    errors: int = 0

    def observe(self, live_opens: bool, decision: ShadowDecision) -> None:
        key = ("open" if live_opens else "none", "open" if decision.opens else "none")
        self.components[key] = self.components.get(key, 0) + 1
        if decision.opens:
            self.outcomes[decision.outcome] = self.outcomes.get(decision.outcome, 0) + 1

    def note_error(self) -> None:
        self.errors += 1

    def reset(self) -> None:
        self.components.clear()
        self.outcomes.clear()
        self.errors = 0

    def health(self) -> dict:
        return {
            "registry_digest": REGISTRY_DIGEST,
            "registry_rows": len(REGISTRY),
            "in_engine_hash": significance_enabled(),
            "shadow_components": {f"live_{a}_shadow_{b}": self.components.get((a, b), 0)
                                  for a in ("open", "none") for b in ("open", "none")},
            "shadow_outcomes": {o: self.outcomes.get(o, 0) for o in SHADOW_OUTCOMES},
            "shadow_errors": self.errors,
        }

    def metric_lines(self) -> tuple[str, ...]:
        lines = [
            ("# HELP corr_significance_registry_info The significance registry in force. Part of "
             "the engine version. Value 1; the digest is the label."),
            "# TYPE corr_significance_registry_info gauge",
            f'corr_significance_registry_info{{digest="{REGISTRY_DIGEST}"}} 1',
            "# HELP corr_significance_registry_rows Kinds with a significance registry row.",
            "# TYPE corr_significance_registry_rows gauge",
            f"corr_significance_registry_rows {len(REGISTRY)}",
            ("# HELP corr_significance_shadow_components_total Cohort touches of a stage [5] "
             "component: whether the live engine opened an object, and whether the significance "
             "opening rule would (shadow, decides nothing)."),
            "# TYPE corr_significance_shadow_components_total counter",
        ]
        for a in ("open", "none"):
            for b in ("open", "none"):
                lines.append(f'corr_significance_shadow_components_total{{live="{a}",shadow="{b}"}} '
                             f"{self.components.get((a, b), 0)}")
        lines += [
            ("# HELP corr_significance_shadow_outcomes_total Components the significance opening "
             "rule would open, by the Problem basis that would hold (shadow, decides nothing)."),
            "# TYPE corr_significance_shadow_outcomes_total counter",
            *(f'corr_significance_shadow_outcomes_total{{outcome="{o}"}} {self.outcomes.get(o, 0)}'
              for o in SHADOW_OUTCOMES),
            ("# HELP corr_significance_shadow_errors_total Shadow evaluations that raised (never "
             "reaches the engine; a non-zero value is a registry bug)."),
            "# TYPE corr_significance_shadow_errors_total counter",
            f"corr_significance_shadow_errors_total {self.errors}",
        ]
        return tuple(lines)


SHADOW = ShadowCounters()
