# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Evidence independence + modality coverage → verdict tier.

Pipeline stage [7] machinery of Correlation Engine v2 (#67 §4.5, owner
pre-freeze amendments + research C4). Pure functions over canonical Signals:
no IO, no wall-clock, no randomness — the same evidence set always yields the
same verdict (replay contract).

The rule being enforced
-----------------------
Every modality class has a documented blind spot, so **no single modality
confirms a data-plane verdict**; and modality diversity alone is not
corroboration — two measurements that operationally depend on the same failed
observer must never confirm each other. `confirmed` therefore requires a pair
of signals that are simultaneously:

  (a) of different modality classes (active_probe / passive_flow /
      control_plane / device_telemetry), AND
  (b) mutually independent observations (different observer, no shared
      measurement authority), AND
  (c) both on a MEASUREMENT plane (owner D1, 2026-11-11): a controller relay
      supports a verdict but never anchors the pair (`plane_may_anchor`). The
      security plane is listed too, fail-closed: since 3.12.0 no security
      verdict reaches the engine at all.

Independence model: transport vs measurement authority
-------------------------------------------------------
`collection_path` distinguishes WHO vouches for a measurement:

  * ``direct`` / ``via_aggregator`` — TRANSPORT. Telegraf/Vector relay what the
    device itself measured; the device remains the observer. Transport does not
    break independence (a dead transport loses signals, it does not forge
    agreeing ones).
  * ``via_controller[:instance]`` / ``via_cloud_api[:instance]`` — MEASUREMENT
    AUTHORITY. An SD-WAN controller reporting tunnel state, a cloud API
    reporting gateway health: the intermediary *is* the effective witness. Two
    signals sharing the same authority instance share its failure modes and
    are NOT mutually independent, whatever their nominal observers.

Instances are carried as a suffix (``via_controller:vmanage-1``). When the
instance is unknown, all signals of that authority KIND are conservatively
assumed to share one instance (fail-closed: we under-claim independence,
never over-claim it). Unrecognized collection paths are likewise treated as a
shared unknown authority — a malformed producer can weaken evidence to
`suspected`, but can never manufacture a `confirmed`.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from signals import (
    CONFIRM_AUTHORITIES,
    SERIES_SOURCES_ATTR,
    ModalityClass,
    ProbeAuthority,
    ProbeFate,
    ProbeScope,
    Signal,
    origin_device_of,
    origin_observer_enabled,
    series_admission_enabled,
)


# Verdict tiers — string values match the frozen corr_objects.verdict_tier Enum8.
class VerdictTier(str, Enum):
    UNDETERMINED = "undetermined"
    SUSPECTED = "suspected"
    CONFIRMED = "confirmed"


# Collection-path kinds that make the intermediary the effective witness.
# A kind not in either set is treated as an authority (fail-closed).
TRANSPORT_PATHS = frozenset({"direct", "via_aggregator"})
AUTHORITY_PATHS = frozenset({"via_controller", "via_cloud_api"})


def authority_of_path(path: str) -> str | None:
    """The measurement-authority fate bucket of one collection path, or None
    for a transport path. Total: an unrecognised path fails closed into one
    shared `unknown:<kind>` bucket per kind."""
    kind, _, instance = (path or "direct").partition(":")
    kind = kind.strip().lower()
    if kind in TRANSPORT_PATHS:
        return None
    if kind in AUTHORITY_PATHS:
        # Unknown instance ⇒ one shared instance per kind (conservative).
        return f"{kind}:{instance.strip().lower()}" if instance.strip() else kind
    return f"unknown:{kind}"


def conservative_collection_path(paths: frozenset[str] | set[str] | tuple[str, ...] | list[str]) -> str:
    """P6 PR-C2 honest observer: of the collection paths that fed ONE series,
    the most conservative to name as its observer path — an authority path
    (via_controller / via_cloud_api) first, then an unrecognised path (its own
    fail-closed bucket), a transport path last; ties break by name so the
    answer never depends on which sample happened to trip the episode. The
    gate does not rely on this choice alone: `witness_of` additionally places
    a multi-source episode in EVERY source's bucket (downgrade-only)."""
    def rank(p: str) -> tuple[int, str]:
        kind = p.partition(":")[0].strip().lower()
        cls = 0 if kind in AUTHORITY_PATHS else (2 if kind in TRANSPORT_PATHS else 1)
        return (cls, p)
    if not paths:
        return "direct"
    return min(paths, key=rank)

# Gate thresholds (config-hash members; P4 replay-driven calibration re-fits).
MIN_MODALITIES = 2
MIN_OBSERVERS = 2

# ── Owner D1 (2026-11-11): support planes ────────────────────────────────────
# Two planes report ABOUT the network rather than measuring it: the SECURITY
# lane (a rule or feed's opinion of a device) and the MANAGEMENT_PLANE (a
# controller relaying what a device told it). Their witnesses still count toward
# modality and observer coverage, and still satisfy a template's
# required_modalities, but they never ANCHOR the confirming pair: confirmation
# needs two MEASUREMENT-plane witnesses (device_telemetry, control_plane,
# passive_flow, active_probe at trusted authority, active_verification via
# ssh/snmp). On the lab, all 193 confirmed objects in a week were
# `security:correlix-netrule ⟂ <device/controller>` pairs.
#
# NMS-first T2 (many edges' own observations relayed by one controller) is the
# designed path for controller evidence to confirm; it is not built here.
#
# NO EXCEPTION (2026-12-02). D1 let a DATED security detection
# (`security_signal`, subclass `signal`) anchor. That kind's only producer, the
# threat-detection lane, was removed (owner decision, INVARIANTS §42): 494 of
# the lab's 496 confirmed objects were `threat-signal-story`, mostly on
# Correlix's own polling traffic. The security plane now never anchors, whatever
# the kind or subclass; a dated device configuration act reaches the engine as
# change evidence (`device_config_change`, control_plane) instead.
#
# 3.12.0 (2026-12-03): no security verdict reaches the engine at all (the
# `security` evidence class is gone). SECURITY stays in this set FAIL-CLOSED: a
# future lane that minted the modality again could still never anchor.
SUPPORT_PLANE_MODALITIES: frozenset[ModalityClass] = frozenset({
    ModalityClass.SECURITY, ModalityClass.MANAGEMENT_PLANE,
})
def plane_may_anchor(sig: Signal) -> bool:
    """D1: may this signal's PLANE anchor a confirming pair? True for every
    measurement plane, never for a support plane (no exception since
    2026-12-02)."""
    return sig.modality_class not in SUPPORT_PLANE_MODALITIES


@dataclass(frozen=True)
class Witness:
    """The effective observation identity of one signal, after collapsing
    measurement authorities. Hashable + comparable: the independence relation
    is computed on Witnesses, never on raw strings."""

    observer_id: str
    modality: ModalityClass
    authority: str | None  # measurement-authority fate group (controller/cloud-api)
    probe_authority: ProbeAuthority | None = None  # set for active_probe witnesses
    fate: ProbeFate | None = None                  # measurement fate fingerprint (any modality)
    probe_scope: ProbeScope | None = None          # UI projection
    support_only: bool = False                     # may support, never anchor confirm
    # E1 origin observer: the canonical device whose own state this witness
    # reports. "" unless CORR_ORIGIN_OBSERVER is on and the lane stamped one —
    # so with the flag off every Witness compares and hashes exactly as before.
    origin: str = ""
    # P6 PR-C2 honest observer: a series fed by SEVERAL collection paths is one
    # witness that sits in EVERY source's authority bucket (its own `authority`
    # included). Empty unless CORR_SERIES_ADMISSION is on and more than one
    # source fed the episode — so with the flag off every Witness compares and
    # hashes exactly as before.
    series_authorities: frozenset[str] = frozenset()
    # Owner D1: a support-plane witness (SECURITY other than a dated detection,
    # MANAGEMENT_PLANE). Unlike `support_only` it is still TRUSTED — it satisfies
    # required_modalities and counts toward coverage — it only cannot anchor.
    support_plane: bool = False

    @property
    def may_anchor(self) -> bool:
        """May this witness be one end of the confirming pair? Trusted AND on a
        measurement plane (owner D1)."""
        return self.trusted and not self.support_plane

    def authority_buckets(self) -> frozenset[str]:
        """Every measurement-authority bucket this witness belongs to."""
        if self.series_authorities:
            return self.series_authorities
        return frozenset((self.authority,)) if self.authority is not None else frozenset()

    @property
    def trusted(self) -> bool:
        """May this witness anchor a confirmed verdict? Non-probe evidence is
        trusted; a probe is trusted only at HIGH/MEDIUM authority. LOW/DEBUG
        probes SUPPORT (→ suspected) but never CONFIRM. A support-only witness
        (e.g. a platform-executed verification reach probe) likewise never
        confirms."""
        if self.support_only:
            return False
        if self.probe_authority is None:
            return True
        return self.probe_authority in CONFIRM_AUTHORITIES

    def independent_of(self, other: Witness) -> bool:
        """Mutual independence: different observer, different origin device (E1,
        when on), no shared measurement authority, and no shared FATE — same agent host, NAT/public egress, or
        (seam+target+schedule). Fate is checked ACROSS modalities, so a probe and
        a device-telemetry collector on the same host are NOT independent; one
        host failure would correlate both, so they cannot co-confirm."""
        if self.observer_id == other.observer_id:
            return False
        # E1: one device's own state, seen through two lanes (its trap and the
        # controller relaying it; its syslog and its SNMP episode), is one
        # observation. Downgrade-only — it can only remove an independent pair.
        if self.origin and self.origin == other.origin:
            return False
        if self.authority is not None and self.authority == other.authority:
            return False
        # P6 PR-C2: a multi-source series shares fate with every authority that
        # fed it. Downgrade-only — it can only remove an independent pair.
        if (self.series_authorities or other.series_authorities) \
                and self.authority_buckets() & other.authority_buckets():
            return False
        return not (self.fate is not None and other.fate is not None and self.fate.shares_fate_with(other.fate))


def _enum_attr(attrs: dict, key: str, enum_cls, default):  # type: ignore[no-untyped-def]
    raw = str(attrs.get(key, "")) if isinstance(attrs, dict) else ""
    try:
        return enum_cls(raw) if raw else default
    except ValueError:
        return default


def _fate_of(sig: Signal) -> ProbeFate | None:
    """Fate fingerprint from co-location metadata (any modality). None when the
    signal carries no co-location info — absence never fabricates independence
    OR dependence (two None-fate witnesses are treated as independent)."""
    a = sig.attrs if isinstance(sig.attrs, dict) else {}
    agent_host = str(a.get("agent_host", "") or a.get("agent_id", "") or a.get("host_id", ""))
    source_egress = str(a.get("source_egress", "") or a.get("egress_ip", ""))
    seam_id = str(a.get("seam_id", ""))
    schedule_id = str(a.get("schedule_id", ""))
    target = str(a.get("target", ""))
    if sig.modality_class is ModalityClass.ACTIVE_PROBE and not target:
        target = _probe_target(sig.entity_id)
    if not (agent_host or source_egress or seam_id):
        return None
    return ProbeFate(
        agent_host=agent_host, source_egress=source_egress,
        seam_id=seam_id, target=target, schedule_id=schedule_id,
    )


def _probe_target(entity_id: str) -> str:
    return entity_id.split("->", 1)[1].strip().lower() if "->" in entity_id else entity_id.strip().lower()


def witness_of(sig: Signal) -> Witness:
    """Derive the effective witness of a signal. Total function: any
    collection_path string yields a Witness; unknown forms degrade safely.

    Probe authority/independence (Step 3): an active_probe witness carries its
    DERIVED authority (high/medium/low/debug_only) and its fate fingerprint, both
    enriched at ingestion (fail-closed to LOW when unclassified). Authority gates
    confirmation; fate gates independence."""
    probe_authority: ProbeAuthority | None = None
    probe_scope: ProbeScope | None = None
    if sig.modality_class is ModalityClass.ACTIVE_PROBE:
        probe_authority = _enum_attr(sig.attrs, "probe_authority", ProbeAuthority, ProbeAuthority.LOW)
        probe_scope = _enum_attr(sig.attrs, "probe_scope", ProbeScope, ProbeScope.UNKNOWN)
    support_only = False
    if sig.modality_class is ModalityClass.ACTIVE_VERIFICATION:
        # Trust marking (RCA spec item 8): a device's own answer over its
        # management channel (verify_method ssh/snmp) is authoritative-leaning
        # for its OWN state and may anchor a confirming pair — the observer_id
        # (the device) still blocks pairing with the device's other telemetry.
        # A platform-executed reachability probe (tcp) is a weak platform
        # vantage: support-only, mirroring the low-authority probe rule.
        # Fail-closed: an unknown/missing method never confirms.
        method = str(sig.attrs.get("verify_method", "")) if isinstance(sig.attrs, dict) else ""
        support_only = method not in ("ssh", "snmp")
    fate = _fate_of(sig)

    authority = authority_of_path(sig.observer.collection_path or "direct")
    return Witness(
        observer_id=sig.observer.observer_id,
        modality=sig.modality_class,
        authority=authority,
        probe_authority=probe_authority,
        fate=fate,
        probe_scope=probe_scope,
        support_only=support_only,
        origin=origin_device_of(sig) if origin_observer_enabled() else "",
        series_authorities=_series_authorities(sig, authority) if series_admission_enabled() else frozenset(),
        support_plane=not plane_may_anchor(sig),
    )


def _series_authorities(sig: Signal, authority: str | None) -> frozenset[str]:
    """P6 PR-C2: the authority buckets of every source that fed a multi-source
    series episode (`attrs["series_sources"]`), plus the observer's own. Empty
    for a single-source or non-episode signal (the plain `authority` rules)."""
    attrs = sig.attrs if isinstance(sig.attrs, dict) else {}
    raw = attrs.get(SERIES_SOURCES_ATTR)
    if not isinstance(raw, (list, tuple)):
        return frozenset()
    paths = {str(p) for p in raw if isinstance(p, str) and p.strip()}
    if len(paths) < 2:
        return frozenset()
    buckets = {a for a in (authority_of_path(p) for p in paths) if a is not None}
    if authority is not None:
        buckets.add(authority)
    return frozenset(buckets)


@dataclass(frozen=True)
class EvidenceCoverage:
    """Explainable coverage summary for one evidence set. Every field renders
    directly into the evidence log / hypothesis JSON — explainability is the
    contract, not an afterthought."""

    modality_classes: frozenset[ModalityClass]
    observer_ids: frozenset[str]
    independent_pair: tuple[str, str] | None  # observer ids of one qualifying pair
    fate_groups: tuple[tuple[str, ...], ...]  # observers grouped by shared fate
    trusted_modalities: frozenset[ModalityClass] = frozenset()  # modalities w/ a trusted (confirm-eligible) witness
    low_authority_probe_scopes: frozenset[ProbeScope] = frozenset()  # low-authority probe scopes seen (support-only)
    excluded_debug: tuple[str, ...] = ()  # debug_only/lab probe observers EXCLUDED from the verdict

    @property
    def modality_count(self) -> int:
        return len(self.modality_classes)

    @property
    def observer_count(self) -> int:
        return len(self.observer_ids)

    def to_dict(self) -> dict:
        """JSON shape embedded in corr_objects.hypotheses (frozen contract)."""
        return {
            "modality_coverage": sorted(m.value for m in self.modality_classes),
            "observer_coverage": sorted(self.observer_ids),
            "independent_pair": list(self.independent_pair) if self.independent_pair else None,
            "fate_shared_groups": [list(g) for g in self.fate_groups],
            "trusted_modalities": sorted(m.value for m in self.trusted_modalities),
            "low_authority_probe_scopes": sorted(s.value for s in self.low_authority_probe_scopes),
            "excluded_debug_probes": list(self.excluded_debug),
        }


def coverage(signals: list[Signal] | tuple[Signal, ...]) -> EvidenceCoverage:
    """Compute modality/observer coverage and find one independent confirming
    pair (different modality AND mutually independent witnesses).

    Deterministic: results depend only on the signal set, not its order.
    Duplicate signal_ids are deduplicated first — replay reads archive ∪ hot,
    and double-counting a signal must never strengthen evidence.
    O(n²) pairwise scan with n = distinct witnesses, bounded in practice by the
    per-object node cap (200); witnesses dedup far below that.
    """
    seen: dict[str, Witness] = {}
    for sig in signals:
        seen.setdefault(str(sig.signal_id), witness_of(sig))
    all_witnesses = sorted(
        set(seen.values()),
        key=lambda w: (w.observer_id, w.modality.value, w.authority or "",
                       tuple(sorted(w.series_authorities))),
    )

    # Decision #1: debug_only / lab probes are EXCLUDED from customer-facing
    # verdicts entirely — they never open, attach, or contribute to any tier.
    # (They still appear in the timeline/Debug view; just not here.)
    excluded_debug = tuple(sorted({
        w.observer_id for w in all_witnesses if w.probe_authority is ProbeAuthority.DEBUG_ONLY
    }))
    witnesses = [w for w in all_witnesses if w.probe_authority is not ProbeAuthority.DEBUG_ONLY]

    modalities = frozenset(w.modality for w in witnesses)
    observers = frozenset(w.observer_id for w in witnesses)
    trusted_modalities = frozenset(w.modality for w in witnesses if w.trusted)
    low_auth_scopes = frozenset(
        w.probe_scope for w in witnesses
        if w.probe_scope is not None and not w.trusted
    )

    # A confirming pair must be cross-modality, mutually independent (incl.
    # non-fate-shared), AND BOTH may anchor — trusted (a low-authority or
    # fate-shared probe never anchors) and on a measurement plane (owner D1: a
    # security finding or a controller relay supports, never anchors).
    pair: tuple[str, str] | None = None
    for i, a in enumerate(witnesses):
        for b in witnesses[i + 1:]:
            if a.may_anchor and b.may_anchor and a.modality != b.modality and a.independent_of(b):
                lo, hi = sorted((a.observer_id, b.observer_id))
                pair = (lo, hi)
                break
        if pair:
            break

    # Fate groups for explainability: measurement-authority sharing PLUS probe
    # fate-sharing (agent host / NAT egress / seam+target+schedule), union-found.
    parent: dict[str, str] = {w.observer_id: w.observer_id for w in witnesses}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(x: str, y: str) -> None:
        parent[find(x)] = find(y)

    auth_groups: dict[str, str] = {}
    for w in witnesses:
        # authority_buckets() is {authority} (or empty) unless a multi-source
        # series sits in several buckets (P6 PR-C2, flag-gated).
        for bucket in sorted(w.authority_buckets()):
            if bucket in auth_groups:
                union(w.observer_id, auth_groups[bucket])
            else:
                auth_groups[bucket] = w.observer_id
    fated = [w for w in witnesses if w.fate is not None]
    for i, a in enumerate(fated):
        for b in fated[i + 1:]:
            if a.observer_id != b.observer_id and a.fate is not None \
                    and b.fate is not None and a.fate.shares_fate_with(b.fate):
                union(a.observer_id, b.observer_id)
    grouped: dict[str, set[str]] = {}
    for oid in parent:
        grouped.setdefault(find(oid), set()).add(oid)
    fate_groups = tuple(
        tuple(sorted(members)) for _, members in sorted(grouped.items()) if len(members) > 1
    )

    return EvidenceCoverage(
        modality_classes=modalities,
        observer_ids=observers,
        independent_pair=pair,
        fate_groups=fate_groups,
        trusted_modalities=trusted_modalities,
        low_authority_probe_scopes=low_auth_scopes,
        excluded_debug=excluded_debug,
    )


@dataclass(frozen=True)
class Verdict:
    """Tier + machine-readable reasons. Reasons feed corr_evidence notes and
    the `evidence_missing` list — "confirmed because…" / "suspected because…"
    is always derivable, never reconstructed after the fact."""

    tier: VerdictTier
    coverage: EvidenceCoverage
    reasons: tuple[str, ...]

    def to_dict(self) -> dict:
        return {
            "verdict_tier": self.tier.value,
            "reasons": list(self.reasons),
            **self.coverage.to_dict(),
        }


#: E1: a log, a trap and a poll of one device are the device speaking about itself.
ONE_ORIGIN = "every measurement comes from one device, whichever way it was collected"


def assess(
    signals: list[Signal] | tuple[Signal, ...],
    required_modalities: frozenset[ModalityClass] | None = None,
) -> Verdict:
    """The verdict gate. Pure; total; monotone (adding evidence never
    downgrades a tier — guarded by test).

    required_modalities: a signature template's per-fault-class demand (e.g.
    tunnel verdicts need control_plane + active_probe). When unmet, the gate
    caps at SUSPECTED and says exactly what's missing — the `evidence_missing`
    honesty mechanism.
    """
    cov = coverage(signals)
    reasons: list[str] = []

    if not cov.observer_ids:
        # Nothing admissible. Distinguish "no evidence" from "only debug/lab
        # probes" (excluded by Decision #1) so the Inspector can say why.
        if cov.excluded_debug:
            return Verdict(VerdictTier.UNDETERMINED, cov, (
                ("only debug/lab probe evidence — excluded from customer-facing "
                "verdicts; no admissible signal to assess"),
            ))
        return Verdict(VerdictTier.UNDETERMINED, cov, ("no evidence signals",))

    # Required modalities must be met by a TRUSTED witness (Decision #2 + probe
    # authority): a low-authority probe does NOT satisfy an active_probe
    # requirement, so DIA cannot confirm on a self/low probe + one other modality.
    missing_required = (
        frozenset(required_modalities - cov.trusted_modalities)
        if required_modalities else frozenset()
    )
    gate_ok = (
        cov.modality_count >= MIN_MODALITIES
        and cov.observer_count >= MIN_OBSERVERS
        and cov.independent_pair is not None
        and not missing_required
    )

    if gate_ok:
        assert cov.independent_pair is not None
        reasons.append(
            f"independent confirming pair: {cov.independent_pair[0]} ⟂ {cov.independent_pair[1]} "
            f"across {cov.modality_count} modality classes (both trusted, non-fate-shared)"
        )
        return Verdict(VerdictTier.CONFIRMED, cov, tuple(reasons))

    # SUSPECTED — low-authority probes may support a suspicion but never confirm.
    if cov.low_authority_probe_scopes and not cov.trusted_modalities:
        scopes = ", ".join(sorted(s.value for s in cov.low_authority_probe_scopes))
        reasons.append(
            f"only low-authority probe evidence ({scopes}) — weak support; "
            "cannot confirm without an independent trusted modality"
        )
    if cov.modality_count < MIN_MODALITIES:
        reasons.append(
            f"single modality class ({next(iter(cov.modality_classes)).value}); "
            f"need ≥{MIN_MODALITIES} — every modality has a blind spot"
        )
    if cov.observer_count < MIN_OBSERVERS:
        reasons.append(f"single observer ({next(iter(cov.observer_ids))}); need ≥{MIN_OBSERVERS}")
    if cov.observer_count >= MIN_OBSERVERS and cov.modality_count >= MIN_MODALITIES \
            and cov.independent_pair is None:
        able = [w for w in (witness_of(s) for s in signals)
                if w.may_anchor and w.probe_authority is not ProbeAuthority.DEBUG_ONLY]
        measured = frozenset(w.modality for w in able)
        origins = {w.origin for w in able}
        support = sorted(m.value for m in cov.modality_classes & SUPPORT_PLANE_MODALITIES)
        if support and len(measured) < MIN_MODALITIES:
            # Owner D1: the cross-plane agreement rests on a support plane.
            reasons.append(
                f"support plane ({', '.join(support)}) supports but never anchors — "
                f"confirmation needs two independent measurement-plane witnesses "
                f"(have {len(measured)}: {', '.join(sorted(m.value for m in measured)) or 'none'})")
        elif len(origins) == 1 and "" not in origins:
            reasons.append(f"{ONE_ORIGIN}: {origins.pop()}")
        else:
            shared = "; ".join(",".join(g) for g in cov.fate_groups) or "shared observers"
            reasons.append(f"no independent cross-modality pair (fate-shared: {shared})")
    for m in sorted(missing_required, key=lambda x: x.value):
        present_low = m is ModalityClass.ACTIVE_PROBE and m in cov.modality_classes
        if present_low:
            reasons.append(
                "required modality active_probe present but only LOW-authority "
                "(self/internal) — needs a trusted (customer/service) probe to confirm"
            )
        else:
            reasons.append(f"required modality missing (no trusted witness): {m.value}")

    return Verdict(VerdictTier.SUSPECTED, cov, tuple(reasons))
