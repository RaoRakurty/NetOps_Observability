# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Failure-signature catalog — hypothesis templates as DATA (#67 §4.5).

The catalog is the engine's rule base: declarative predicates authored by
practitioners, validated on load, versioned as a content hash, and CI-gated by
per-signature replay fixtures (research C7: the catalog is a CI-tested
versioned artifact, never loose JSON).

Storage of record is Postgres ``corr_hypothesis_templates`` (tenant '' = the
built-in set below; tenants may shadow ids). This module owns the SPEC: schema
validation (a malformed template is rejected at load, never half-evaluated),
the canonical content hash that snapshots pin as ``catalog_version`` (replay
contract, research C6), and the built-in starter set.

Template anatomy (mirrors the owner's plain-English authoring format):
  requires        → the evidence chain (coverage = satisfied/total)
  discriminators  → the look-alike killers; violation tanks the score AND
                    force-evaluates the named competitor
  required_modalities → per-fault-class demand fed to the verdict gate (③)
  applies_when    → optional topology guard (seam redundancy model — groups,
                    cloud-ingestion.md §4)
  verdict         → layer + OWNER + first steps (Recommended Actions panel)
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from signals import (
    CLAUSE_ATTR_KEYS,
    CLAUSE_ATTR_MAX_LEN,
    CONFIG_CHANGE_KINDS,
    EntityType,
    ModalityClass,
    config_change_family_enabled,
    significance_enabled,
)

CATALOG_SCHEMA_VERSION = 1

# tracker 385: bound on one clause's attrs / attrs_not predicate.
CLAUSE_ATTR_MAX_PAIRS = 4


class Clause(BaseModel):
    """One evidence predicate. ``kind`` accepts alternation ('qos_drops|if_discards');
    a signal satisfies the clause if its kind is one of the tokens and every
    present constraint holds."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: str = Field(min_length=1)
    entity_type: EntityType | None = None
    min_deviation: float | None = Field(default=None, ge=0)
    role: str | None = None          # topology role (primary/fallback/wan_edge) — scored when ctx known
    optional: bool = False
    # tracker 385: attrs predicates over signals.CLAUSE_ATTR_KEYS. `attrs`: every
    # pair must EQUAL (an absent key does not match). `attrs_not`: no pair may
    # equal (an absent key passes). They only ever make a clause STRICTER, so the
    # kind index, the structure gate and confirmability stay kind-only supersets.
    # A dict makes this one clause unhashable through pydantic's frozen __hash__;
    # nothing hashes a Clause (the caches below are identity-keyed, on purpose).
    attrs: dict[str, str] | None = None
    attrs_not: dict[str, str] | None = None
    # tracker 385: an ANCHOR is the clause that names what the template is ABOUT.
    # While no signal satisfies it, `scoring.rank` leaves the template out of the
    # competition altogether: its other clauses are generic evidence and must not
    # earn it partial coverage, nor may its id occupy a rank tie. Required clauses
    # only.
    anchor: bool = False
    # ENGINE_SEMVER 3.7.0 (owner 2026-11-24, "volume = context"): a CONTEXT clause
    # supports the rank (its optional bonus) but its hits are never a witness at
    # the verdict gate — it can remove a confirming plane, never add one (the E5c
    # rule, declared per clause). Optional clauses only.
    context: bool = False
    # 3.15.0: kinds of this clause that state a measurement and carry no baseline (lost
    # packets are lost packets), so `min_deviation` does not apply to them.
    stated_kinds: tuple[str, ...] = ()

    @field_validator("kind")
    @classmethod
    def _kind_tokens_nonempty(cls, v: str) -> str:
        if any(not t.strip() for t in v.split("|")):
            raise ValueError(f"empty alternation token in kind {v!r}")
        return v

    @field_validator("attrs", "attrs_not")
    @classmethod
    def _attr_predicate_is_closed(cls, v: dict[str, str] | None) -> dict[str, str] | None:
        if v is None:
            return v
        if not 1 <= len(v) <= CLAUSE_ATTR_MAX_PAIRS:
            raise ValueError(f"attrs predicate needs 1..{CLAUSE_ATTR_MAX_PAIRS} pairs, got {len(v)}")
        unknown = sorted(set(v) - CLAUSE_ATTR_KEYS)
        if unknown:
            raise ValueError(f"attrs keys {unknown} are not in CLAUSE_ATTR_KEYS "
                             f"(a new key must also reach the rank_memo projection)")
        for key, value in v.items():
            if not value or value != value.strip() or len(value) > CLAUSE_ATTR_MAX_LEN:
                raise ValueError(f"attrs value for {key!r} must be non-empty, stripped "
                                 f"and at most {CLAUSE_ATTR_MAX_LEN} characters")
        return v

    @model_validator(mode="after")
    def _anchor_is_required(self) -> Clause:
        if self.anchor and self.optional:
            raise ValueError("an anchor clause cannot be optional")
        if set(self.stated_kinds) - set(self.kind.split("|")):
            raise ValueError(f"stated_kinds {self.stated_kinds} are not all in kind {self.kind!r}")
        if self.context and not self.optional:
            raise ValueError("a context clause must be optional (a required clause is a witness)")
        return self

    def kinds(self) -> frozenset[str]:
        """The alternation tokens of ``kind``, as a set.

        MEMOISED per Clause INSTANCE (P2 step 0b, 2026-08-28). The value is a
        pure function of one immutable string on a frozen model, but it was
        recomputed on every call: the cProfile of one first-sight `run_window`
        at 2.5K shape (docs/scale/P2_COHORT_PROFILE_2026-08-28.md §8) shows
        **248,508 calls, 1.415 s cumulative of a 9.36 s run_window (~15 %)** —
        the same split+frozenset over the same ~400 clause objects, once per
        (template x object) pair. The value is unchanged; only how often it is
        built is."""
        return _clause_kinds(self)


# Keyed by IDENTITY, not by value — the same pattern (and for the same measured
# reason) as _VERSION_HASH_CACHE below and scoring._CATALOG_PLAN_CACHE: hashing a
# frozen pydantic model walks every field, so a value-keyed lru_cache would spend
# more building cache KEYS than the split it avoids. The dict holds a strong
# reference to each cached Clause, so its id() cannot be recycled onto a
# different object while the entry lives.
#
# Bounded (§9): a catalog is ~100 templates x ~4 clauses, and clauses are
# immutable for the life of the catalog that owns them, so the working set is a
# few hundred entries; a reloaded catalog is simply new entries. On overflow the
# whole map is cleared and refills — an allocation optimisation, never a
# correctness input, and the returned SET is identical either way.
CORR_CLAUSE_KINDS_CACHE = os.environ.get(
    "CORR_CLAUSE_KINDS_CACHE", "1").lower() in ("1", "true", "yes")
_CLAUSE_KINDS_CACHE: dict[int, tuple[Clause, frozenset[str]]] = {}
_CLAUSE_KINDS_CACHE_MAX = max(1, int(os.environ.get("CORR_CLAUSE_KINDS_CACHE_MAX", "4096")))
_CLAUSE_KINDS_STATS: dict[str, int] = {"computed": 0, "cached": 0}


def clause_kinds_cache_stats() -> dict[str, int]:
    """Clause.kinds computed vs served from the identity cache (§10)."""
    return dict(_CLAUSE_KINDS_STATS)


def _compute_clause_kinds(clause: Clause) -> frozenset[str]:
    """The real computation, byte-for-byte the pre-P2 body of Clause.kinds."""
    return frozenset(t.strip() for t in clause.kind.split("|"))


def _clause_kinds(clause: Clause) -> frozenset[str]:
    if not CORR_CLAUSE_KINDS_CACHE:
        _CLAUSE_KINDS_STATS["computed"] += 1
        return _compute_clause_kinds(clause)
    hit = _CLAUSE_KINDS_CACHE.get(id(clause))
    if hit is not None and hit[0] is clause:
        _CLAUSE_KINDS_STATS["cached"] += 1
        return hit[1]
    _CLAUSE_KINDS_STATS["computed"] += 1
    value = _compute_clause_kinds(clause)
    if len(_CLAUSE_KINDS_CACHE) >= _CLAUSE_KINDS_CACHE_MAX:
        _CLAUSE_KINDS_CACHE.clear()
    _CLAUSE_KINDS_CACHE[id(clause)] = (clause, value)
    return value


# The structural classes a template may require (`Template.requires_structure`)
# or a discriminator may condition on (`Discriminator.attested`). Documented in
# full at the "structural grounding vocabulary" block below; declared here
# because Discriminator, which precedes that block, names it too.
StructureClass = Literal["device_tier", "redundancy_group", "overlay_encap",
                         "transit_path", "controller_fan_in"]


class Discriminator(BaseModel):
    """Look-alike killer: if the 'absent' clause IS present in evidence, this
    template is contradicted (score ×0.2) and ``else_prefer`` must be scored
    as a competitor — competing hypotheses by construction, never collapsed.

    ``attested`` (optional) narrows it: the contradiction fires only when the
    evidence ALSO attests that structure class (scoring.evidence_structure).
    Used where the look-alike is told apart by structure rather than by a kind —
    one edge losing its controllers vs many edges losing the same one."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    absent: Clause                   # the thing that must NOT be in evidence
    # Not read: the whole case is searched. Kept, because the catalogue version covers it.
    within_s: float = Field(default=600.0, gt=0)
    else_prefer: str = Field(min_length=1)
    attested: StructureClass | None = None


class StepNeed(BaseModel):
    """Significance PR 4d (stage [6]): a CONDITIONAL first step. The step at `index`
    of `Verdict.first_steps` is emitted only when some signal in the evidence
    satisfies `needs` — an EXSTART/MTU step is advice for an adjacency stuck short
    of FULL, not for every flap. Kind-level in PR 4 (plan decision 0.5): the clause
    may narrow by the closed `attrs` predicates like any clause, but it is never an
    anchor, never optional and never context (it gates a step, not a score)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    index: int = Field(ge=0)
    needs: Clause

    @model_validator(mode="after")
    def _needs_is_a_plain_clause(self) -> StepNeed:
        if self.needs.anchor or self.needs.optional or self.needs.context:
            raise ValueError("a step need is a plain clause: not anchor, optional or context")
        return self


class Verdict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    owner: Literal["netops", "carrier", "cloud_provider", "app_team",
                   "colo_provider", "isp", "sdwan_vendor"]
    layer: str = Field(min_length=1)            # "L1/L2", "L3/L4", ...
    first_steps: tuple[str, ...] = Field(min_length=1, max_length=5)
    # Significance PR 4d: conditional first steps (see StepNeed). Empty for every
    # template of the flag-off catalog, and the catalog version hash drops the key
    # when it is empty, so the flag-off catalog_version is the one it always was.
    step_needs: tuple[StepNeed, ...] = ()

    @model_validator(mode="after")
    def _step_needs_resolve(self) -> Verdict:
        indices = [n.index for n in self.step_needs]
        if len(set(indices)) != len(indices):
            raise ValueError(f"step_needs repeats a step index: {sorted(indices)}")
        out_of_range = sorted(i for i in indices if i >= len(self.first_steps))
        if out_of_range:
            raise ValueError(f"step_needs index {out_of_range} is outside first_steps "
                             f"(0..{len(self.first_steps) - 1})")
        if indices and len(set(indices)) == len(self.first_steps):
            raise ValueError("step_needs gates every first step: at least one must be "
                             "unconditional, or a hypothesis could carry no step at all")
        return self


class CausalStage(BaseModel):
    """One rung of a fault family's propagation ladder (owner directive
    2026-07-13: the RCA must LIST how one failure causes the next — e.g.
    link flap → underlay down → routing protocol down → IKE/IPsec down →
    apps dark — not just name the root). The ladder is the family's KNOWN
    propagation model, declared root→impact; at score time each stage is
    marked witnessed (with the matching evidence kinds) or not. An
    unwitnessed stage stays on the ladder with ``unobserved_note`` — the
    chain never claims a stage happened without evidence.

    ``stage`` is Operator-View copy: plain operator language, no product
    branding, no schema/token jargon."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    stage: str = Field(min_length=1)             # operator label, e.g. "IKE/IPsec tunnel"
    witness: str = Field(min_length=1)           # kind alternation, Clause syntax
    unobserved_note: str = ""                    # operator copy when no witness matched
    root: bool = False                           # this rung is the template's root cause

    @field_validator("witness")
    @classmethod
    def _witness_tokens_nonempty(cls, v: str) -> str:
        if any(not t.strip() for t in v.split("|")):
            raise ValueError(f"empty alternation token in witness {v!r}")
        return v

    def kinds(self) -> frozenset[str]:
        return frozenset(t.strip() for t in self.witness.split("|"))


class AppliesWhen(BaseModel):
    """Topology guard. Unknown topology context ⇒ the template still applies
    but is marked topology_unverified — skipping hypotheses because we lack a
    seam inventory would hide real explanations (fail-open on applicability,
    fail-closed stays where it belongs: edges and verdicts)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    redundancy_model: tuple[str, ...] | None = None  # e.g. ("active_standby", "active_active")


# External seam-facing taxonomy for the v1 NOC catalog (owner spec 2026-07-02,
# docs/design/research/midnight-noc-questions.md): which of the five operational
# seams a fault family lives on, and where it can occur at all. These are
# METADATA for attribution/UX/AI narration — grounding and verdict gating stay
# with the engine's seam inventory and the independence rules (unchanged).
Seam = Literal["LAN", "WAN_SDWAN", "DC_FABRIC", "CARRIER_INTERCONNECT", "CLOUD_APP"]
DeploymentScope = Literal["onprem_only", "cloud_only", "hybrid"]


# ── structural grounding vocabulary (tracker 157) ────────────────────────────
#
# THE DEFECT. A `requires` clause is (kind, entity_type, min_deviation) shaped.
# Nothing in it can assert that the TOPOLOGY hosting the evidence has the
# structure the signature NAMES, so a role/tier-scoped family ranks in a
# topology that structurally cannot host it. Measured: with 130 leaf switches
# suffering purely LOCAL port faults and no spine device anywhere in the
# scenario, `sig.ent.fabric.spine-leaf-path-degradation` ranks TOP — satisfied
# by token co-occurrence (interface + path signals), never by any evidence a
# spine tier exists. `seams` does not help: it is a tie-break AFFINITY
# (engine.py `_break_ties_by_seam_affinity`), not a matching gate.
#
# THE FIX IS A GATE, NOT A WEIGHT. A template that names a structure declares
# it here, EXPLICITLY, in the template body — never inferred at runtime from the
# template's name. `scoring.rank` admits such a template only when the evidence
# ATTESTS that structure; otherwise it is excluded from ranking with the reason
# recorded (`corr_template_ungrounded_total`). A discount would be wrong: a
# strong symptom match would simply out-score it again.
#
# DEFAULT-CLOSED. `Catalog._checks` refuses to load a template that carries a
# clause-level `role` predicate without declaring a structural requirement, so
# "names a role but asserts no structure" is unwritable from here on.
#
# THE CLASSES. Each names a structure the EVIDENCE can attest (or provably
# cannot). What attests each one is scoring's business — `scoring
# .STRUCTURE_ATTESTING_KINDS` — because attestation is a statement about
# evidence, not about the catalog; this module owns only the declaration.
#
#   device_tier       a device attributable to a named topology TIER
#                     (spine / leaf / core). **NOTHING IN THE EVIDENCE PLANE
#                     ATTESTS A TIER TODAY** — `Signal` has no role field, and a
#                     survey of every `attrs` key across 5,345,497 archived
#                     signals (2026-08-30) found none either. The class
#                     therefore FAILS CLOSED: a template that needs a tier is
#                     suppressed until a role source exists. That is the honest
#                     behaviour — a tier the platform cannot see is a tier it
#                     must not claim.
#   redundancy_group  a device attested as a MEMBER of a redundancy or
#                     aggregation group (FHRP/HSRP/VRRP, firewall HA pair,
#                     MLAG/vPC, LACP/LAG bundle, ECMP member set, WLC cluster).
#                     Attested by the group-scoped signal kinds themselves — a
#                     device only reports FHRP state or MLAG keepalives if it is
#                     in one.
#   overlay_encap     an overlay/encapsulation structure (VXLAN/EVPN VNI, VTEP,
#                     IPsec/GRE tunnel). Attested by the overlay-scoped kinds.
#   transit_path      a MEASURED leg between two distinct endpoints — a path or
#                     segment entity the platform actually probed, not a
#                     device-local counter. Attested by the entity's own shape
#                     (`a->b`). This is the structural floor under any family
#                     that claims a fault at a hand-off or on a transit leg: no
#                     measured leg, no leg-shaped verdict.
#
# SCOPE, AND WHAT IS DELIBERATELY NOT SOLVED HERE. This is the ROLE / TIER /
# GROUP / LEG axis, all of it decided from the EVIDENCE. Ownership-SEAM scoping
# — is this specific interface really the carrier handoff? — is a different
# axis with a different source: the engine's seam inventory, which `rank` is
# deliberately pure of. So `transit_path` is the strongest honest precondition
# available for a WAN-edge claim (a measured leg exists), NOT proof that the
# congested interface faces a provider. That residual is named, not papered
# over; closing it means giving the scorer a seam/role context and re-keying
# the rank memo, which is its own piece of work.
#
#   controller_fan_in two or more DISTINCT SD-WAN edges (as one lane spells them)
#                     report losing their control connection to the SAME
#                     controller. Structural fan-in: the shared element is the
#                     candidate common cause (owner D1, NMS_FIRST_PLAN). Attested
#                     from the controller each edge names
#                     (`signals.controller_peer`), counted by
#                     `scoring.controller_fan_in`.
#
# `StructureClass` itself is declared above `Discriminator`.


class Template(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(pattern=r"^sig\.[a-z0-9_.-]+$")  # namespaced: sig.<persona>.<domain>.<name>
    title: str = Field(min_length=1)
    domain: str = Field(pattern=r"^(ent|sp)\.[a-z-]+$")
    version: int = Field(default=1, ge=1)
    enabled: bool = True
    requires: tuple[Clause, ...] = Field(min_length=1)
    discriminators: tuple[Discriminator, ...] = ()
    required_modalities: tuple[ModalityClass, ...] = ()
    # Neither is read. The structure a signature needs is `requires_structure`.
    applies_when: AppliesWhen | None = None
    direction_expect: str = ""
    verdict: Verdict
    # ---- v1 NOC-catalog fields (all optional — the pre-v1 templates omit them).
    seams: tuple[Seam, ...] = ()
    deployment_scope: DeploymentScope = "hybrid"
    # The voice contract (owner wording rules): a precise evidence-based line
    # for the NOC operator, and a plain-English impact line for a manager.
    # Neither may overclaim — they describe the fault FAMILY, the tier label is
    # supplied by the verdict gate at match time.
    operator_phrase: str = ""
    manager_phrase: str = ""
    blast_radius: str = ""                     # likely scope in operational terms
    false_positives: tuple[str, ...] = ()      # common look-alikes to disclose
    composition_hints: tuple[str, ...] = ()    # higher-level incidents this rolls into
    demo_priority: Literal["p0", "p1", "p2"] = "p0"
    # ---- Port-Intelligence (#94) fields.
    # score_impact: which port-health scoring dimension this family debits
    # (docs/design/port-intelligence.md weights); metadata for the P4 scorer.
    score_impact: str = ""
    next_checks: tuple[str, ...] = ()          # ordered NOC verification steps
    # Physical-layer look-alikes are rampant (dirty fiber vs bad optic vs
    # polarity…): entries with allow_root_cause_confirmed=False are CAPPED at
    # suspected even when the independence gate passes — confirmation needs
    # fiber-path validation or a human. Non-port templates keep True.
    allow_root_cause_confirmed: bool = True
    # Why the cap applies, shown to the operator. Empty keeps the physical-family wording.
    confirm_cap_reason: str = ""
    # Owner D2 (2026-11-11): a CONTEXT story — co-occurrence on one node (a
    # standing security property beside a fault), not a cause. `rank` puts it
    # below every viable causal template, the gate caps it at suspected, and the
    # hypotheses blob carries "context_story": true for the "Background on this
    # device (not a cause)" band. Part of the catalog version (replay).
    context_story: bool = False
    # Propagation ladder (root→impact), owner directive 2026-07-13: templates
    # whose fault family cascades across layers declare the ladder so the RCA
    # can show HOW one failure causes the next. Optional — most templates omit.
    causal_chain: tuple[CausalStage, ...] = ()
    # Structural precondition (tracker 157). The topology structures this
    # signature's CLAIM depends on and its clauses cannot assert. A GATE, not a
    # weight: `scoring.rank` refuses to rank the template unless the evidence
    # attests every class listed. Empty = the family names no structure beyond
    # what its clauses already assert, and it is untouched by the gate.
    requires_structure: tuple[StructureClass, ...] = ()
    # 3.15.0 (owner 2026-12-24). The required clauses describe ONE fault: they count
    # together only when observed relationships (grounding ranks 1 to 5) join the
    # events that satisfy them. Otherwise the clauses outside the best-related group
    # are read as missing (`engine._related_requirements`).
    requires_related: bool = False
    # 3.15.0. Kinds that show the symptom but not the instance the signature names (a
    # count of rejected flows, of blocked requests, of routes). They satisfy a clause;
    # they never confirm.
    indicative_kinds: tuple[str, ...] = ()
    # 3.15.0. The signature confirms only with one of these kinds on the SAME object as
    # its anchor event: a measured path names the routers it crosses, not the port.
    confirm_kinds: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _indicative_kinds_are_required(self) -> Template:
        extra = set(self.indicative_kinds) - {k for c in self.requires if not c.optional for k in c.kinds()}
        if extra:
            raise ValueError(f"indicative_kinds {sorted(extra)} are in no required clause")
        if self.confirm_kinds and not any(c.anchor for c in self.requires):
            raise ValueError("confirm_kinds needs an anchor clause: the object they must share")
        return self

    @field_validator("requires")
    @classmethod
    def _at_least_one_mandatory(cls, v: tuple[Clause, ...]) -> tuple[Clause, ...]:
        if all(c.optional for c in v):
            raise ValueError("template needs >=1 non-optional requires clause")
        return v

    @field_validator("requires_structure")
    @classmethod
    def _structure_declared_once(
        cls, v: tuple[StructureClass, ...],
    ) -> tuple[StructureClass, ...]:
        """A repeated class is an authoring slip, and the gate is a SET test —
        it would silently mean nothing. Reject it rather than absorb it."""
        if len(set(v)) != len(v):
            dupes = sorted({c for c in v if v.count(c) > 1})
            raise ValueError(f"requires_structure repeats {dupes}")
        return v


class Catalog(BaseModel):
    model_config = ConfigDict(frozen=True)

    templates: tuple[Template, ...]
    # Significance PR 4d (stage [6], flag CORR_SIGNIFICANCE): ON, `scoring.rank`
    # hides every hypothesis that satisfied no required clause (plan decision 0.4)
    # and the templates are the `apply_significance_catalog` rewrite. Part of the
    # version hash only when true, so the flag-off catalog_version is unchanged.
    significance: bool = False

    @field_validator("templates")
    @classmethod
    def _checks(cls, v: tuple[Template, ...]) -> tuple[Template, ...]:
        ids = [t.id for t in v]
        if len(ids) != len(set(ids)):
            dupes = sorted({i for i in ids if ids.count(i) > 1})
            raise ValueError(f"duplicate template ids: {dupes}")
        # discriminator targets must resolve inside the catalog AND must not
        # form a contradiction cycle that flip-flops scoring (lint, C7).
        known = set(ids)
        for t in v:
            for d in t.discriminators:
                if d.else_prefer not in known:
                    raise ValueError(f"{t.id}: else_prefer {d.else_prefer!r} not in catalog")
                if d.else_prefer == t.id:
                    raise ValueError(f"{t.id}: discriminator prefers itself")
                # A discriminator whose `absent` clause can be satisfied by the
                # very evidence the template's mandatory clause needs would
                # contradict the template every time it matched — unless it is
                # narrowed: by a clause predicate (attrs / attrs_not /
                # min_deviation, tracker 385) or by a structure (`attested`,
                # the SD-WAN controller fan-in). Unnarrowed, it is an authoring
                # slip that silently caps the template at x0.2: refuse it.
                mandatory = {k for c in t.requires if not c.optional for k in c.kinds()}
                overlap = d.absent.kinds() & mandatory
                narrowed = (d.attested is not None or d.absent.attrs is not None
                            or d.absent.attrs_not is not None
                            or d.absent.min_deviation is not None)
                if overlap and not narrowed:
                    raise ValueError(
                        f"{t.id}: discriminator absent clause {sorted(overlap)} overlaps "
                        f"the template's mandatory clause and is not narrowed — set "
                        f"`attested` (or a clause predicate) or it contradicts every match")
            # v1 NOC-catalog lint: a template that declares seams opted into the
            # voice contract — both phrasings are mandatory, and a confirmable
            # template must not be confirmable from a single evidence plane
            # (the verdict gate enforces ≥2 modalities at runtime regardless;
            # this catches an author FORGETTING to declare the second one).
            if t.seams:
                if not t.operator_phrase.strip() or not t.manager_phrase.strip():
                    raise ValueError(f"{t.id}: seam-tagged template needs operator_phrase and manager_phrase")
                if len(t.required_modalities) == 1 and len({k for c in t.requires for k in c.kinds()}) < 2:
                    raise ValueError(f"{t.id}: confirmable template needs evidence beyond a single kind/plane")
            # tracker 157, DEFAULT-CLOSED: a clause-level `role` predicate NAMES a
            # topology role, and `clause_matches` cannot enforce it (the scorer has
            # no per-signal role to test against — see its docstring). Before this
            # rule the role was decorative: two templates carried one, and both
            # ranked in topologies that had no such role. A template may still
            # declare a role, but it must now also declare the structure that role
            # belongs to, so the gate can refuse it when the evidence cannot
            # support it. An author who adds a role and forgets the structure gets
            # a load failure, not a silent overclaim.
            if any(c.role for c in t.requires) and not t.requires_structure:
                roles = sorted({c.role for c in t.requires if c.role})
                raise ValueError(
                    f"{t.id}: clause role(s) {roles} declared with no "
                    f"requires_structure — a named role needs a structural "
                    f"precondition the evidence can be tested against (tracker 157)")
        return v

    def enabled_templates(self) -> tuple[Template, ...]:
        return tuple(t for t in self.templates if t.enabled)

    def get(self, template_id: str) -> Template | None:
        for t in self.templates:
            if t.id == template_id:
                return t
        return None

    def version_hash(self) -> str:
        """Canonical content hash → ``corr_objects.catalog_version``. Stable
        across process restarts and dict ordering; changes iff an enabled
        template's content changes (replay contract).

        MEMOISED (tracker 167, 2026-08-22). This is a CONSTANT for a given
        catalog — the docstring above says so — but it was recomputed on every
        call, and `rank()` calls it once per RCA object. Profiled on the live 1K
        shape (48,000 nodes, 43,065 objects): **241.09 s of a 495.86 s
        `run_window`, 48.6 % of the whole cycle**, spent re-serialising 100
        templates through pydantic (4.3 M `to_python` calls), re-encoding them to
        JSON (100 s in `iterencode`) and re-hashing (43,067 SHA-256s) to return
        the same twelve characters every time.

        The value is unchanged; only the number of times it is computed is."""
        return _catalog_version_hash(self)


# Keyed by IDENTITY, not by value. `lru_cache` on the Catalog itself looked
# right and was measurably wrong: hashing a frozen pydantic model walks every
# field of every template, so a 43,065-object cycle spent 88 M `hash_func` calls
# (58.75 s) computing cache KEYS for a value it already had. The dict below
# holds a strong reference to each cached Catalog, so its id() cannot be
# recycled onto a different object while the entry lives; it is bounded, and a
# reloaded catalog is simply a new entry. A changed catalog therefore still
# produces a changed hash — the replay contract is untouched.
_VERSION_HASH_CACHE: dict[int, tuple[Catalog, str]] = {}
_VERSION_HASH_CACHE_MAX = 4


def _catalog_version_hash(catalog: Catalog) -> str:
    hit = _VERSION_HASH_CACHE.get(id(catalog))
    if hit is not None and hit[0] is catalog:
        return hit[1]
    value = _compute_version_hash(catalog)
    if len(_VERSION_HASH_CACHE) >= _VERSION_HASH_CACHE_MAX:
        _VERSION_HASH_CACHE.clear()
    _VERSION_HASH_CACHE[id(catalog)] = (catalog, value)
    return value


def _compute_version_hash(catalog: Catalog) -> str:
    """The real computation, once per distinct catalog.

    Significance PR 4d: an empty `verdict.step_needs` and a false `significance` are
    left out of the canonical form (as are the 3.15.0 fields at their defaults), so a catalog that uses neither hashes exactly as
    it did before either existed (the flag-off pin cat-054cedbf9397)."""
    canon = json.dumps(
        [_template_canon(t) for t in sorted(catalog.enabled_templates(), key=lambda t: t.id)],
        sort_keys=True, separators=(",", ":"),
    )
    marker = "|significance" if catalog.significance else ""
    digest = hashlib.sha256(f"v{CATALOG_SCHEMA_VERSION}|{canon}{marker}".encode()).hexdigest()
    return f"cat-{digest[:12]}"


def _template_canon(template: Template) -> dict:
    out = template.model_dump(mode="json")
    needs = [n["needs"] for n in out["verdict"].get("step_needs") or ()]
    if not needs:
        out["verdict"].pop("step_needs", None)
    for clause in (*out["requires"], *(d["absent"] for d in out["discriminators"]), *needs):
        if not clause["stated_kinds"]:
            clause.pop("stated_kinds")
    for key in ("requires_related", "indicative_kinds", "confirm_kinds"):
        if not out[key]:
            out.pop(key)
    return out


def load_catalog(raw: list[dict]) -> Catalog:
    """Validate raw template dicts (from PG rows or the built-in set) into a
    Catalog. Raises pydantic.ValidationError with the offending template —
    a bad catalog never half-loads."""
    return Catalog(templates=tuple(Template(**t) for t in raw))


# ---------------------------------------------------------------------------
# Built-in starter set (tenant_id = ''). Six signatures from the design §4.5,
# namespaced per the persona/domain segmentation (owner, 2026-06-11). These
# exercise the full machinery and SHOW the authoring shape; the practitioner
# catalog replaces/extends them at P3 — same schema, hot-reloaded from PG.
# ---------------------------------------------------------------------------

# The IPsec fault family's propagation ladder (owner directive 2026-07-13):
# a VPN outage cascades link → underlay → routing → tunnel → apps, and the RCA
# must show that interconnection, marking each rung witnessed or not. Shared by
# the tunnel-down and underlay-down templates — the ROOT rung differs, the
# ladder does not. Stage labels + notes are Operator-View copy (plain language,
# no product branding, no internals).
_IPSEC_CASCADE: list[dict] = [
    {"stage": "Gateway egress link",
     "witness": "link_state_change|if_errors|if_discards|if_crc|if_state_anomaly|if_metric_anomaly",
     "unobserved_note": "No link signals seen on the gateway egress"},
    {"stage": "Underlay path to the tunnel peer",
     "witness": "ipsec_underlay_status",
     "unobserved_note": "No underlay-path signals seen — the outer path is not implicated by any witness"},
    {"stage": "Routing over the underlay (BGP)",
     "witness": "bgp_peer_flap|bgp_state_anomaly|bgp_adjacency_change|route_count_drop",
     "unobserved_note": "No routing-protocol signals seen on this path"},
    {"stage": "IKE/IPsec tunnel",
     "witness": "ipsec_tunnel_status|ipsec_negotiation_fail|ipsec_sa_rekey_fail",
     "unobserved_note": "No tunnel-state signals seen"},
    {"stage": "Applications behind the tunnel",
     "witness": "probe_loss|probe_rtt_anomaly|synthetic_icmp_loss|cloud_health|cloud_flow_log",
     "unobserved_note": "No application-impact signals seen"},
]


def _cascade(root_stage: str) -> list[dict]:
    """The family ladder with one rung marked as this template's root."""
    return [{**s, "root": s["stage"] == root_stage} for s in _IPSEC_CASCADE]


#: The fault a change-induced incident needs, from ANY source: the template's
#: original optional list plus the controller and SNMP-episode equivalents.
#: (routing_adjacency_change is deliberately absent: coverage.INTENTIONAL_BLIND
#: declares it consumed by no signature.)
CHANGE_INDUCED_FAULT_KINDS = (
    "tunnel_degraded|tunnel_flap|link_state_change|bgp_adjacency_change|probe_loss|"
    "if_util_high|device_resource_anomaly|controller_bfd_down|controller_tunnel_state|"
    "controller_control_connection_loss|ospf_adjacency_change|isis_adjacency_change|"
    "if_errors|if_discards|if_crc|if_state_anomaly|bgp_state_anomaly|igp_state_anomaly"
)

# 2026-11-10 outage: many edges losing the same SD-WAN controller (stage [6]
# structure `controller_fan_in`). Named once: the edge-local template's
# discriminator prefers it.
SDWAN_CONTROLLER_UNREACHABLE_TEMPLATE_ID = "sig.ent.wan-edge.sdwan-controller-unreachable"
# Owner 2026-11-25 (ENGINE_SEMVER 3.9.0): a controller node's own sustained CPU /
# memory (NMS_TEMPLATES).
SDWAN_CONTROLLER_RESOURCE_TEMPLATE_ID = "sig.ent.wan-edge.sdwan-controller-resource-sustained"

# tracker 385: the change-induced sibling for an operator's interface shutdown.
ADMIN_LINK_CHANGE_TEMPLATE_ID = "sig.ent.access.admin-link-change-induced"

# Platforms whose data plane busy-polls by design, so their CPU reads ~100 % while
# healthy (owner 2026-11-24, tracker 489, ENGINE_SEMVER 3.8.0). Matched,
# case-insensitively, against the REGISTRY model the api exports in
# entity_resolver.json (`devices[].model`), never a vendor name, so any vendor's
# poll-mode platform joins by adding its model string here. Their CPU signals are
# recast to `device_cpu_context` (resource_dwell.recast_busy_poll): visible, never a
# cause on their own. Add a model only with evidence that its CPU is pinned by design
# (vendor documentation or a lab capture), never to quiet a noisy box.
#   vedge-cloud — Cisco (Viptela) vEdge Cloud, a DPDK poll-mode data plane: the lab's
#   four report cpu_idle 0 % with system 74–96 % continuously (2026-11-24).
BUSY_POLL_PLATFORMS: frozenset[str] = frozenset({"vedge-cloud"})
# The same faults, less igp_state_anomaly: coverage.INTENTIONAL_BLIND declares that
# kind consumed by no signature, and authoring its consumer is its own change. E5c
# only escapes this because the static gate reads the flag-off catalog.
ADMIN_LINK_CHANGE_FAULT_KINDS = "|".join(
    k for k in CHANGE_INDUCED_FAULT_KINDS.split("|") if k != "igp_state_anomaly")

BUILTIN_TEMPLATES: list[dict] = [
    {
        "id": "sig.ent.wan-edge.congestion",
        # tracker 157 — the `role: wan_edge` clause below names a role, and before
        # the gate it was decorative: `clause_matches` cannot test it, so
        # if_util_high on any busy link plus any loss signal satisfied this
        # signature. The role itself is NOT attestable (no evidence carries a
        # device role — see catalog.StructureClass), so the honest precondition
        # is the structural floor beneath it: a MEASURED leg must exist. No
        # probed path/segment ⇒ no edge-congestion verdict. It does not prove the
        # interface faces a provider — that needs the seam inventory, which the
        # scorer cannot see, and the gap is declared rather than pretended away.
        "requires_structure": ["transit_path"],
        "title": "WAN edge congestion",
        "domain": "ent.wan-edge",
        # 3.15.0: a full queue delays or drops SOME packets. No answer at all, or a
        # service that answered with an error, is another fault. The router with
        # the busy interface must be on the measured path: loss somewhere else does not
        # make this link the cause. A path does not show which port the traffic used, so
        # the case confirms only when that same port also drops packets.
        "requires_related": True,
        "confirm_kinds": ["qos_drops", "if_discards"],
        "requires": [
            {"kind": "if_util_high", "entity_type": "interface", "role": "wan_edge", "anchor": True},
            {"kind": "probe_loss|probe_rtt_anomaly|probe_latency_departure",
             "min_deviation": 3.0, "stated_kinds": ["probe_loss"],
             "attrs_not": {"loss_extent": "total", "loss_basis": "service"}},
            {"kind": "qos_drops|if_discards", "entity_type": "interface", "optional": True},
        ],
        "required_modalities": ["device_telemetry", "active_probe"],
        "discriminators": [
            {"absent": {"kind": "bgp_path_change"}, "within_s": 600,
             "else_prefer": "sig.ent.wan-edge.routing-instability"},
            {"absent": {"kind": "if_errors", "min_deviation": 3.0},
             "else_prefer": "sig.ent.middle-mile.physical-degradation"},
        ],
        "direction_expect": "interface -> path -> service",
        "operator_phrase": "Possible WAN link congestion: the link is close to full and packets wait or drop in its queue. Queue drops in the same minutes support this; receive errors on the port point to a physical fault instead.",
        "manager_phrase": "The site's WAN link may be full, which can slow applications that use it.",
        "verdict": {
            "owner": "netops", "layer": "L3/L4",
            "first_steps": [
                "On the WAN edge, read the output queue drops per class for the affected link. Drops in one class point to its queue or policer; drops in every class mean the link is full; no drops rule out this link.",
                "Compare the link's measured rate with the rate bought from the provider. If the link reaches the contracted rate, the provider is shaping it; if it stays below, look for a policer on the edge.",
                "List the largest senders in the same minutes. One new sender means move or limit it; many ordinary senders mean the link is too small.",
            ],
        },
    },
    {
        "id": "sig.ent.wan-edge.routing-instability",
        "title": "Routing instability / path churn",
        "domain": "ent.wan-edge",
        "requires": [
            {"kind": "bgp_path_change|bgp_peer_flap"},
            {"kind": "probe_latency_departure|path_change", "entity_type": "segment", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            {"absent": {"kind": "if_errors", "min_deviation": 3.0},
             "else_prefer": "sig.ent.middle-mile.physical-degradation"},
        ],
        "direction_expect": "control-plane -> path -> service",
        "operator_phrase": "Possible routing instability: the route to a destination keeps changing, so packets change path or are lost while routers converge. What started the change has not been established.",
        "manager_phrase": "Routes on the WAN are changing repeatedly, which may cause short interruptions.",
        "verdict": {
            "owner": "netops", "layer": "L3",
            "first_steps": [
                "On the router that reported the change, read the reason for the last BGP reset. Hold time expired points to packet loss or a busy router; a notification points to the peer or its configuration; an interface reset points to the port below it.",
                "Compare the current best path with the path before the first change. If it differs, check whether the old path was withdrawn or only lost on preference.",
                "If the changes continue, agree with the peer's owner to hold the session down or prefer the stable path until the reason is fixed.",
            ],
        },
    },
    {
        "id": "sig.ent.middle-mile.physical-degradation",
        "title": "Physical-layer errors on a circuit port",
        "domain": "ent.middle-mile",
        "requires": [
            {"kind": "if_errors|if_crc|optical_power_low", "entity_type": "interface", "min_deviation": 3.0},
            {"kind": "probe_loss", "entity_type": "segment", "optional": True},
        ],
        "required_modalities": ["device_telemetry"],
        "discriminators": [
            {"absent": {"kind": "if_util_high", "min_deviation": 3.0},
             "else_prefer": "sig.ent.wan-edge.congestion"},
        ],
        "direction_expect": "physical -> path -> service",
        "operator_phrase": "Possible physical fault on the circuit: the port receives corrupted frames or too little light. These readings do not show which part is at fault; the readings of both ends narrow it down.",
        "manager_phrase": "The circuit may have a physical fault. Which part is affected is not yet known.",
        "verdict": {
            "owner": "carrier", "layer": "L1/L2",
            "first_steps": [
                "On both ends of the circuit, read receive light level and CRC counts, then read them again after five minutes. Low light at one end means test that direction; normal light at both ends means compare speed, duplex and error-correction settings first.",
                "If errors are still rising and a second circuit exists, confirm that circuit has spare capacity, then move the load to it.",
                "If your own port, optic and patch lead test good, open a carrier ticket with the circuit ID, the light levels and the error counts with their times.",
            ],
        },
    },
    {
        "id": "sig.ent.internet.dns-impairment",
        "title": "DNS resolution impairment",
        "domain": "ent.internet",
        "requires": [
            {"kind": "dns_latency_high|dns_failure_rate"},
            {"kind": "synthetic_http_fail", "optional": True},
        ],
        "required_modalities": ["active_probe"],
        "discriminators": [
            {"absent": {"kind": "probe_loss", "min_deviation": 3.0},
             "else_prefer": "sig.ent.wan-edge.congestion"},
        ],
        "direction_expect": "dns -> service",
        "operator_phrase": "Possible DNS fault: name lookups are slow or fail, so applications wait or cannot start a connection. Whether the fault is in the local resolver, the upstream resolver or one domain has not been established.",
        "manager_phrase": "Name lookups may be slow or failing, which can delay or block access to applications.",
        "verdict": {
            "owner": "isp", "layer": "DNS/L7",
            "first_steps": [
                "Send the same DNS query to the local resolver, to its upstream and to a public resolver. Only the local one slow or failing means fix the local resolver; the upstream slow as well means contact the provider; all three failing for one name means that domain's own servers.",
                "Repeat the query for three unrelated domains. One domain failing points to its owner; all failing points to the resolver.",
                "If one resolver is at fault and the second answers correctly, point clients at the second resolver.",
            ],
        },
    },
    {
        "id": "sig.ent.cloud.region-degradation",
        "title": "Cloud region / backbone degradation",
        "domain": "ent.cloud",
        # 3.15.0: the region is named by the provider or its gateway. Errors from one load
        # balancer (`lb_5xx`) are that application's, and no longer stand for a region. A
        # provider notice is a management-plane witness, so the plane is not prescribed.
        "requires": [
            {"kind": "probe_latency_departure|probe_rtt_anomaly|probe_loss",
             "min_deviation": 3.0, "stated_kinds": ["probe_loss"], "attrs_not": {"loss_basis": "service"}},
            # NOT optional: assigning cloud-provider blame without any cloud-side
            # witness is exactly the over-claim this engine refuses — probe loss
            # alone matches too many failure modes (caught by fixture battle:
            # the MTU scenario's probe_loss gave this template full coverage).
            {"kind": "cloud_gw_anomaly|cloud_health_event|provider_event", "attrs_not": {"provider_incident": "no"}, "anchor": True},
        ],
        "required_modalities": ["active_probe"],
        "discriminators": [
            {"absent": {"kind": "if_util_high"},
             "else_prefer": "sig.ent.wan-edge.congestion"},
            {"absent": {"kind": "if_errors", "min_deviation": 3.0},
             "else_prefer": "sig.ent.middle-mile.physical-degradation"},
        ],
        "direction_expect": "cloud-seam -> service",
        "operator_phrase": "Possible fault in the cloud region or on the provider's path to it. If a second site reaches the region normally, the fault is on this site's own path, not in the region.",
        "manager_phrase": "Services in one cloud region may be slow or unavailable from some locations.",
        "verdict": {
            "owner": "cloud_provider", "layer": "L3 (provider)",
            "first_steps": [
                "Test the same region from a second site. Both sites failing points to the region; one site failing points to that site's own path.",
                "Read the cloud provider's health notices for this region and account. A matching notice confirms a provider fault; no notice means keep checking your own path and service.",
                "If the region is at fault and the application can run elsewhere, confirm the second region is healthy before moving users.",
            ],
        },
    },
    {
        # Cloud-hosted app whose own dependency broke (DB/cache/queue down, config
        # denies the dependency port). The failure is INSIDE the cloud: the tunnel
        # and the boundary are fine, the app itself cannot serve. Without this,
        # such faults grounded onto 'private-connectivity-down' (the only cloud
        # signature the lane satisfied) — correct objects, misleading label; a NOC
        # would go chase the tunnel. Discriminator: no tunnel/route change in the
        # window, and the boundary is NOT rejecting (or rejects only the app's
        # own dependency port, not the app's ingress).
        "id": "sig.ent.cloud.app-dependency-down",
        "title": "Cloud application dependency down (database / cache / queue / policy)",
        "domain": "ent.cloud",
        "requires": [
            # the impact: the app is unhealthy / its journey fails.
            {"kind": "cloud_health"},
            # optional corroboration: a boundary REJECT on the dependency port
            # (an SG/NSG denial shows up here as a rejected flow).
            {"kind": "cloud_flow_log", "optional": True},
            {"kind": "probe_loss|probe_rtt_anomaly", "optional": True},
            # the PROVIDER's own view of the resource (CloudWatch / Azure Monitor
            # status checks, CPU/network anomalies) — an observer independent of
            # our probes and of the app's own logs.
            {"kind": "cloud_resource_anomaly", "optional": True},
        ],
        # a cloud-only picture is one vantage → stays suspected until an
        # independent observer (probe inside the VPC/VNet, the underlay, or the
        # provider's resource telemetry) agrees.
        "required_modalities": ["device_telemetry"],
        # Look-alike killer: if the private link itself changed state (DX/VPN) in
        # the window, this is a CONNECTIVITY fault, not an app-dependency fault.
        "discriminators": [
            {"absent": {"kind": "cloud_change", "entity_type": "cloud_resource"}, "within_s": 600,
             "else_prefer": "sig.ent.cloud.private-connectivity-down"},
        ],
        "direction_expect": "dependency -> service",
        "operator_phrase": "Possible failure of something the application depends on, such as a database, cache or queue. If the private connection to the cloud is up, the network path is not the cause.",
        "manager_phrase": "The application may be failing because a system it relies on is unavailable.",
        "verdict": {
            "owner": "app_team", "layer": "L7 (application dependency)",
            "first_steps": [
                "Check that the application's database, cache and queue are running and accept a connection on their service port. A refused connection means the service is stopped; no answer at all points to a filter or a routing fault.",
                "If there is no answer, compare the security rules on that service port with the rules before the incident. A changed rule means validate the intended access with its owner before restoring it.",
                "Read the application's readiness check. The dependency it names as failing is the next system to investigate; hand it to that system's owner.",
            ],
        },
    },
    {
        # #81 — hybrid private-connectivity outage: Direct Connect / IPSec tunnel
        # between on-prem and the cloud goes down → BGP drops, routes withdraw,
        # the cloud app is unreachable FROM corporate (often still fine from the
        # internet). Matches the real cloud signal kinds (cloud_change = DX/VPN
        # state, cloud_flow_log = boundary REJECT, cloud_health = unreachable),
        # corroborated by a customer-path probe. Without this, the bare probe_loss
        # mis-matched 'dia-egress-latency' (a latency signature) — see the
        # discriminator added there.
        "id": "sig.ent.cloud.private-connectivity-down",
        "title": "Private connectivity to cloud down (Direct Connect / IPSec)",
        "domain": "ent.cloud",
        "requires": [
            # the root: a DX virtual-interface / VPN tunnel state change.
            {"kind": "cloud_change|cloud_audit"},
            # the impact: traffic rejected at the boundary, or the app unreachable.
            {"kind": "cloud_flow_log|cloud_health"},
            # independent customer-path witness (lifts to a confirmable verdict).
            {"kind": "probe_loss|probe_rtt_anomaly", "optional": True},
        ],
        # confirmation needs the control-plane change AND an independent probe —
        # a cloud-only picture (one vantage) stays suspected (verdict gate).
        "required_modalities": ["control_plane", "active_probe"],
        "direction_expect": "cloud-seam -> service",
        "operator_phrase": "Possible loss of the private connection between the data centre and the cloud (dedicated circuit or VPN). If the application still answers from the internet, the application is running and the private connection is the place to look.",
        "manager_phrase": "The private connection to the cloud may be down, which can cut off services that use it.",
        "verdict": {
            "owner": "carrier", "layer": "L3 (private connectivity — DX / IPSec)",
            "first_steps": [
                "In the cloud console, read the state of the private circuit's virtual interface and its routing session. Down means contact the circuit provider; up means the routes or a filter are next.",
                "Test the application from the internet. If it answers, the application is running and the private connection has failed; if it does not, investigate the application first.",
                "Check whether the backup VPN is up and carries the routes. If it is up but idle, the failover did not happen: check route preference on both ends.",
            ],
        },
    },
    {
        # A site-to-site IPsec tunnel DIED at the IKE/ESP layer — phase-1/2 failure,
        # DPD teardown, rekey/lifetime mismatch, SA drop, or the charon/gateway
        # process crashing — with NO cloud control-plane change to explain it. The
        # apps behind that tunnel go unreachable. This is DISTINCT from
        # private-connectivity-down (which is a DX/route CONFIG change, and requires
        # a cloud_change): here the root is the tunnel's own control plane, reported
        # by the enterprise VPN gateway itself. Because that gateway observer is
        # INDEPENDENT of the cloud API (ipsec:<gw> vs cloud:<acct>:<region>), the
        # tunnel-down control-plane evidence + an independent active probe are TWO
        # observers, so this can reach a CONFIRMED verdict — the whole reason the
        # owner asked for an IPsec↔app signature.
        "id": "sig.ent.cloud.ipsec-tunnel-down",
        "title": "IPsec tunnel down (IKE / DPD / SA) — apps behind the tunnel unreachable",
        "domain": "ent.cloud",
        "requires": [
            # the root: the VPN gateway reports the tunnel/IKE_SA down (state=down|
            # dpd_timeout|ike_failed|rekey_failed). Entity is the seam (the tunnel).
            {"kind": "ipsec_tunnel_status", "entity_type": "cloud_resource"},
            # the impact: an independent customer-path probe can't reach the apps,
            # or the apps' own health went dark behind the tunnel.
            {"kind": "probe_loss|probe_rtt_anomaly|synthetic_icmp_loss|cloud_health"},
            # optional corroboration: the flow lane sees the app's traffic vanish.
            {"kind": "cloud_flow_log", "optional": True},
        ],
        # control_plane = the IPsec-gateway tunnel state; active_probe = the
        # independent customer-path witness. Two observers → confirmable (vs the
        # cloud-only 'suspected' ceiling).
        "required_modalities": ["control_plane", "active_probe"],
        "discriminators": [
            # A cloud config CHANGE (route/DX/VPN-attribute edit) must NOT be in the
            # window: if one IS, the outage is a deliberate change, not an infra
            # tunnel death → this template is contradicted and private-connectivity-
            # down is scored as the competitor instead.
            {"absent": {"kind": "cloud_change|cloud_audit"},
             "else_prefer": "sig.ent.cloud.private-connectivity-down"},
            # The gateway's own off-tunnel check to the peer's public address must
            # NOT be reporting the outer path dead: if it IS, the root is the
            # UNDERLAY (owner directive 2026-07-13) — the tunnel/IKE death is a
            # downstream symptom and the middle-mile template wins ownership.
            {"absent": {"kind": "ipsec_underlay_status"},
             "else_prefer": "sig.ent.middle-mile.ipsec-underlay-down"},
        ],
        "direction_expect": "cloud-seam -> service",
        "causal_chain": _cascade("IKE/IPsec tunnel"),
        "operator_phrase": "Possible IPsec tunnel failure: the two gateways no longer share a working security association, so everything behind the tunnel is unreachable. Whether the peer stopped answering or refused the negotiation has not been established.",
        "manager_phrase": "A secure tunnel may be down, which can cut off the services behind it.",
        "verdict": {
            "owner": "netops", "layer": "L3 (IPsec tunnel — IKE/ESP)",
            "first_steps": [
                "On the VPN gateway, read the IKE state and the last failure reason. No response from the peer means test the path to its public address; authentication failed or no proposal chosen means compare both configurations.",
                "If the tunnel fails at regular intervals, compare rekey lifetime and PFS group on both gateways. A difference explains the timing.",
                "If IKE is up, compare the ESP packet counters on both ends. Packets sent but none received mean one-way loss between the gateways.",
                "If a second tunnel exists, confirm the routes moved to it. If they did not, check the route preference before anything else.",
            ],
        },
    },
    {
        # Owner directive 2026-07-13: when the OUTER path to the VPN peer is dead,
        # the underlay is the root — the IPsec tunnel (and everything above it) is
        # a downstream symptom, and a NOC chasing IKE config would be chasing the
        # wrong layer. The root witness is the gateway's own off-tunnel
        # reachability check to the peer's public address (kind=
        # ipsec_underlay_status, rides the default route, not the tunnel).
        "id": "sig.ent.middle-mile.ipsec-underlay-down",
        "title": "Underlay path to the VPN peer down — tunnel and apps behind it are downstream symptoms",
        "domain": "ent.middle-mile",
        "requires": [
            # the root: the gateway's off-tunnel check to the peer's public
            # address fails — the transport UNDER the tunnel is dead.
            {"kind": "ipsec_underlay_status", "entity_type": "cloud_resource"},
            # the downstream symptom: the gateway reports the tunnel/IKE down.
            {"kind": "ipsec_tunnel_status", "entity_type": "cloud_resource"},
            # the impact: independent customer-path probes / app health dark.
            {"kind": "probe_loss|probe_rtt_anomaly|synthetic_icmp_loss|cloud_health"},
            # optional corroboration: the flow lane sees the traffic vanish.
            {"kind": "cloud_flow_log", "optional": True},
        ],
        # control_plane = the gateway's tunnel state; active_probe = the underlay
        # check + the independent customer-path witness (different observers →
        # the independence gate can confirm).
        "required_modalities": ["control_plane", "active_probe"],
        "discriminators": [
            # A cloud config change in-window means a deliberate change, not an
            # underlay death — same guard as the tunnel-down template.
            {"absent": {"kind": "cloud_change|cloud_audit"},
             "else_prefer": "sig.ent.cloud.private-connectivity-down"},
        ],
        "direction_expect": "underlay -> cloud-seam -> service",
        "causal_chain": _cascade("Underlay path to the tunnel peer"),
        "operator_phrase": "Possible loss of the outer path to the VPN peer: the gateway cannot reach the peer's public address, so the tunnel and the services behind it fail with it. If the peer still answers from elsewhere, the fault is on this side.",
        "manager_phrase": "The internet path that carries a secure tunnel may be down, which can cut off the services behind it.",
        "verdict": {
            "owner": "isp", "layer": "L1-L3 (underlay / DIA path)",
            "first_steps": [
                "On the gateway, check the internet-facing interface and whether the next hop answers ARP. If either fails, the fault is local: fix the port or the default route first.",
                "If the next hop answers, trace to the peer's public address. The last hop that replies shows where to start; it does not prove that hop is faulty.",
                "Test the peer's public address from another site. Reachable there means this side's provider is at fault; unreachable everywhere means contact the peer's owner.",
                "If the fault is beyond the gateway, open a provider ticket with the peer address, the trace and the time the check first failed.",
            ],
        },
    },
    {
        "id": "sig.ent.wan-edge.tunnel-mtu-blackhole",
        "title": "Tunnel MTU blackhole",
        "domain": "ent.wan-edge",
        "requires": [
            {"kind": "tunnel_degraded|tunnel_flap", "entity_type": "path"},
            # 3.18.0: only a result that depends on the packet SIZE shows an MTU fault. A
            # failed web check beside a flapping tunnel is what any tunnel fault looks like.
            {"kind": "app_large_transfer_fail|size_dependent_loss", "anchor": True},
            {"kind": "probe_loss", "entity_type": "segment", "optional": True},
        ],
        "required_modalities": ["active_probe"],
        "discriminators": [
            {"absent": {"kind": "tunnel_down"},
             "else_prefer": "sig.ent.wan-edge.routing-instability"},
        ],
        "direction_expect": "tunnel -> session -> service",
        "operator_phrase": "Possible MTU problem on the tunnel: small packets pass, but full-size packets are dropped and the sender is never told. Loss of small packets as well points to a different fault.",
        "manager_phrase": "Large transfers through a tunnel may stall while small requests still work.",
        "verdict": {
            "owner": "netops", "layer": "Tunnel/L4",
            "first_steps": [
                "Across the tunnel, send pings with fragmentation disabled, from 1500 bytes downwards. The largest size that passes is the real path MTU; if every size fails, this is not an MTU fault.",
                "If large packets fail, check whether a filter on the path drops ICMP \"fragmentation needed\". If it does, ask its owner to permit it.",
                "If the path MTU is lower than the tunnel's setting, set the tunnel MTU and TCP MSS to fit it, then repeat the large transfer.",
            ],
        },
    },
    # -----------------------------------------------------------------------
    # P3 signatures (2026-06-14) — authored from REAL observed lab objects, not
    # theory. These use the engine's actual emitted vocabulary (probe_rtt_anomaly
    # / probe_loss on path, bgp_adjacency_change / bgp_state_anomaly on device,
    # link_state_change + if_metric_anomaly on interface), so live correlation
    # objects finally match a signature instead of falling to the alphabetical
    # evidence_missing tie-break. Seeds: object 60e00be9 (DIA seam), the orphaned
    # wan-r2 BGP anomaly, and link+interface co-faults.
    # -----------------------------------------------------------------------
    {
        # 3.20.0 (owner review 2026-12-27). One checking point tests many places. When all of
        # them fail at once, the part they share is on the checking side, and nothing yet says
        # which part. It names a side to look at, never a cause: no confirmation from here.
        "id": "sig.ent.access.checking-side",
        "title": "Shared failure on the checking side",
        "domain": "ent.access",
        "allow_root_cause_confirmed": False,
        "confirm_cap_reason": (
            "confirmed capped to suspected: all checks of one place failed together, which shows "
            "that they share something that failed, not what it is or where"),
        "requires": [
            {"kind": "probe_loss", "entity_type": "path", "attrs": {"all_checks_failed": "yes"}, "anchor": True},
        ],
        "required_modalities": ["active_probe"],
        "discriminators": [],
        "operator_phrase": "Possible shared failure on the checking side: every check from this place failed at about the same time. The exact place and the cause are not known.",
        "manager_phrase": "One test location may have lost contact with everything it tests. Whether users are affected is not known.",
        "verdict": {
            "owner": "netops", "layer": "L1-L3 (checking point and its first hops)",
            "first_steps": [
                "From the checking point, test its own gateway and one address on the same network. If these fail too, the fault is at or next to the checking point.",
                "Look at the first hops that all these checks share, up to and including the edge of the site, in the same minutes. A fault there explains every failed check; none means look further along the part they share.",
                "Check the same destinations from another place. If they answer there, the destinations and their networks are not the cause.",
            ],
        },
        "blast_radius": "Not known. The checks say nothing about users at the places they test",
        "false_positives": ("checking point restarted or was moved", "a local filter that blocks the tests"),
    },
    {
        "id": "sig.ent.middle-mile.dia-egress-latency",
        "title": "ISP / DIA egress latency",
        "domain": "ent.middle-mile",
        "requires": [
            # Multi-vantage RTT/loss to a shared target across the DIA seam. The
            # ≥2-observer demand is enforced by the verdict gate, not the clause.
            # 3.20.0: a check of a private address does not cross the internet by itself, so
            # it says nothing about the internet provider.
            {"kind": "probe_rtt_anomaly|probe_loss", "entity_type": "path",
             "attrs_not": {"dst_scope": "private"}},
            # The corroborating WAN egress interface witness that lifts a probe-
            # only suspicion to a confirmable, second-modality verdict.
            {"kind": "if_metric_anomaly", "entity_type": "interface", "optional": True},
        ],
        "required_modalities": ["active_probe"],
        "discriminators": [
            # 3.15.0: packets dropped by the site's own port place the fault before the
            # provider. They used to CONFIRM the provider (see operator_phrase).
            {"absent": {"kind": "if_discards|qos_drops", "entity_type": "interface"}, "within_s": 600,
             "else_prefer": "sig.ent.wan-edge.congestion"},
            # 3.20.0: every check of one place failed together. Look there first.
            {"absent": {"kind": "probe_loss", "attrs": {"all_checks_failed": "yes"}}, "within_s": 600,
             "else_prefer": "sig.ent.access.checking-side"},
            # 3.15.0: a private circuit that lost its layer 2 neighbour is not the internet.
            {"absent": {"kind": "cloud_arp_unresolved"}, "within_s": 600,
             "else_prefer": "sig.ent.middle-mile.expressroute-arp-unresolved"},
            # Routing churn at the edge is a different fault — if BGP is moving,
            # this isn't pure egress latency.
            {"absent": {"kind": "bgp_adjacency_change|bgp_state_anomaly"}, "within_s": 600,
             "else_prefer": "sig.ent.wan-edge.bgp-peer-flap"},
            # #81 — a cloud DX/VPN state change present means this isn't ISP egress
            # latency at all; it's a private-connectivity outage. Yield to it so a
            # tunnel-down (probe_loss only, no real latency) stops reading as latency.
            {"absent": {"kind": "cloud_change|cloud_audit"}, "within_s": 600,
             "else_prefer": "sig.ent.cloud.private-connectivity-down"},
        ],
        "direction_expect": "path-egress -> service",
        "operator_phrase": "Possible fault on the internet provider's side: delay or loss begins after traffic leaves the site. Errors or a full link on the site's own WAN port would place the fault before the provider.",
        "manager_phrase": "The internet provider's path may be slow or losing packets.",
        "verdict": {
            "owner": "isp", "layer": "L3 (DIA / provider egress)",
            "first_steps": [
                "On the WAN edge, check the provider-facing interface for errors, discards and load in the same minutes. Clean counters point to the provider; errors or a full link mean the fault is on this site.",
                "From two sites, trace to the same destination. Delay that starts at one provider hop and stays on every later hop points to that provider; delay on one hop only is not a fault.",
                "If the site's own port is clean, open a provider ticket with the circuit ID, the traces, and the loss and delay with their times.",
            ],
        },
    },
    {
        # Multi-plane DIA egress fault: the customer-path probe AND an independent
        # control-plane witness (BGP flap) BOTH degrade on the same seam. This is a
        # MORE-confirmed, more-specific hypothesis than either single-plane sibling
        # (dia-egress-latency = probe only; bgp-peer-flap = control-plane only), so
        # when both planes corroborate it wins on coverage (2/2 required, no
        # contradiction) and confirms via the cross-modality pair — the trusted
        # customer-path probe corroborating the control-plane fault (decision: a
        # probe alone never confirms; here it confirms ONLY alongside the independent
        # BGP witness, which verdicts.assess enforces). When only ONE plane is
        # present this signature is half-covered and loses to its single-plane
        # siblings, so it never disturbs their behavior.
        "id": "sig.ent.middle-mile.dia-egress-corroborated",
        "title": "DIA egress fault — probe + control-plane corroborated",
        "domain": "ent.middle-mile",
        "requires": [
            # Owner 2026-11-24: BOTH halves are the template — the probe symptom
            # AND the BGP cause. Each is an anchor, so either alone leaves the
            # template out of the ranking (no half-coverage "suspected").
            {"kind": "probe_rtt_anomaly|probe_loss", "entity_type": "path", "anchor": True},
            {"kind": "bgp_adjacency_change|bgp_state_anomaly", "entity_type": "device", "anchor": True},
        ],
        "required_modalities": ["active_probe", "control_plane"],
        "direction_expect": "path-egress -> control-plane -> service",
        "operator_phrase": "Possible fault on the internet connection: the checks beyond the provider failed and the BGP session to the provider changed. They are one fault only if that session carries the route to the failing destination.",
        "manager_phrase": "The site's internet connection may have failed or become unstable.",
        "verdict": {
            "owner": "isp", "layer": "L3 (DIA / provider egress)",
            "first_steps": [
                "On the WAN edge, confirm the route to the failing destination was learned from the BGP session that changed. If it was not, treat them as two separate faults.",
                "Read the reason for the last BGP reset. Interface down points to the port or circuit; hold time expired points to loss on the circuit; a notification points to the provider's router.",
                "If the port is up and clean, open a provider ticket with the circuit ID, the BGP reset time and reason, and the loss with its times.",
            ],
        },
    },
    {
        "id": "sig.ent.wan-edge.bgp-peer-flap",
        "title": "BGP peer flap",
        "domain": "ent.wan-edge",
        "requires": [
            # Adjacency-change (syslog, control_plane) or BGP-MIB state anomaly
            # (device_telemetry) — either witnesses the flap.
            {"kind": "bgp_adjacency_change|bgp_state_anomaly", "entity_type": "device"},
            # Optional downstream impact: host pressure, route-driven loss, or a
            # co-incident link event.
            {"kind": "device_resource_anomaly|probe_loss|link_state_change", "optional": True},
            # "What changed?" — a config change on the SAME device inside the window.
            # Optional and single-plane by construction (it is the box talking about
            # itself, like the transition it corroborates), so it can raise coverage
            # but never supply the second modality a confirmation needs.
            # Today it arrives on the TRAP observer only: `syslog.config.change`
            # ships `shadow: true` until the V1 workload profile is versioned
            # (events.yaml), so on a syslog-only estate this clause is inert.
            {"kind": "device_config_change", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # A flap with a concurrent link-down is really a link fault dragging
            # the session — prefer the L1/L2 explanation.
            {"absent": {"kind": "link_state_change"}, "within_s": 300,
             "else_prefer": "sig.ent.access.local-link-fault"},
        ],
        "direction_expect": "control-plane -> route -> service",
        "operator_phrase": "Possible BGP session fault: the session to a peer went down or keeps resetting, so routes learned from that peer are withdrawn. The reset reason tells a link fault, a busy router and a peer action apart.",
        "manager_phrase": "A routing session was interrupted, which may affect destinations reached through it.",
        "verdict": {
            "owner": "netops", "layer": "L3 (routing)",
            "first_steps": [
                "On the reporting router, read the BGP state, the last reset time and the last reset reason. Established means it recovered; hold time expired points to loss or a busy router; a notification points to the peer or its configuration.",
                "Check the interface that carries the session for a state change or errors just before the reset. If present, fix the port first; if absent, check the peer.",
                "If the session is still down and the port is clean, test the peer address. No answer means the path or the peer is down; an answer means compare the BGP configuration on both ends. Contact the peer's owner if it is external.",
            ],
        },
    },
    {
        "id": "sig.ent.access.local-link-fault",
        "title": "Local link fault",
        "domain": "ent.access",
        "confirm_kinds": ["if_errors", "if_discards", "if_crc", "if_state_anomaly"],
        "requires": [
            # The L1/L2 state transition AND a same-interface counter anomaly —
            # two planes on one port (`confirm_kinds`: errors on another port of the
            # router are no second measurement of this link).
            # Owner 2026-11-24 (option B): the link-state change is the ANCHOR —
            # a counter anomaly alone is generic evidence and must not earn this
            # template partial coverage (1,184 of 1,186 lab objects in 7 days
            # headlined "local link fault — suspected 0.5" with no link change).
            {"kind": "link_state_change", "entity_type": "interface", "anchor": True},
            # 3.7.0 (owner 2026-11-24, volume = context): the second plane is an
            # error / discard / CRC / state anomaly on the port. A traffic-volume
            # swing is load, not a fault: optional supporting context only.
            {"kind": "if_errors|if_discards|if_crc|if_state_anomaly", "entity_type": "interface"},
            {"kind": "if_metric_anomaly", "entity_type": "interface", "optional": True, "context": True},
        ],
        "required_modalities": ["control_plane", "device_telemetry"],
        "discriminators": [
            # tracker 385: an operator's shutdown is a change, not a link fault.
            # x0.2, not exclude: the look-alike stays visible as ruled out, with
            # the change-induced sibling forced beside it.
            {"absent": {"kind": "link_state_change", "entity_type": "interface",
                        "attrs": {"link_cause": "admin"}},
             "within_s": 300,
             "else_prefer": ADMIN_LINK_CHANGE_TEMPLATE_ID},
        ],
        "direction_expect": "interface(L1/L2) -> device -> service",
        "operator_phrase": "Possible fault on a local link: the port changed state and its counters show corrupted or discarded frames. The counters do not show whether the cable, an optic, a port or a setting is at fault.",
        "manager_phrase": "A network link may have a physical fault that affects devices connected through it.",
        "verdict": {
            "owner": "netops", "layer": "L1/L2",
            "first_steps": [
                "On the affected port, read its state, error counters and optic light level, then read them again after five minutes. Rising errors mean the fault is still present; steady counters mean it has passed.",
                "Compare the time of the state change with the first rise in errors. Errors first make the cable or an optic more likely; the state change first makes the far end or a restart more likely.",
                "Check the port on the far end. If only one end shows errors, test the cable and optic of that receive path; if both do, compare speed and duplex, then test the cable.",
            ],
        },
    },
    # -----------------------------------------------------------------------
    # C5 signatures (2026-06-23) — the classic L2/L3 enterprise/DC fault families
    # the design enumerates (dedicated IGP, STP/loop, FHRP failover, MAC-flap). Each
    # is a Layer-3 DROP-IN: grounding (Layer 1) and the verdict gate are unchanged;
    # the Layer-2 signal `kind`s already arrive from the syslog/trap producers
    # (ospf/isis/stp via syslog_control_signal; fhrp_state_change + mac_flap added in
    # the same change). Single-modality control-plane evidence reaches `suspected`;
    # an independent off-box/SNMP witness lifts each to `confirmed` (verdicts.assess).
    # A coincident link-down deliberately defers the IGP/FHRP cause to local-link-fault
    # (the link drags the session); MAC-flap defers to STP when topology is also churning.
    # -----------------------------------------------------------------------
    {
        "id": "sig.ent.access.ospf-adjacency-flap",
        "title": "OSPF adjacency flap",
        "domain": "ent.access",
        "requires": [
            {"kind": "ospf_adjacency_change", "entity_type": "device"},
            # Independent corroboration: host pressure, route-driven loss, an interface
            # counter anomaly, or a co-incident link event on the adjacency.
            {"kind": "if_errors|if_discards|if_crc|if_state_anomaly|device_resource_anomaly|probe_loss|link_state_change",
             "optional": True},
            # "What changed?" — a config change on the SAME device inside the window.
            # Optional and single-plane by construction (it is the box talking about
            # itself, like the transition it corroborates), so it can raise coverage
            # but never supply the second modality a confirmation needs.
            # Today it arrives on the TRAP observer only: `syslog.config.change`
            # ships `shadow: true` until the V1 workload profile is versioned
            # (events.yaml), so on a syslog-only estate this clause is inert.
            {"kind": "device_config_change", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # A flap with a concurrent link-down is a link fault dragging the IGP —
            # prefer the L1/L2 explanation.
            {"absent": {"kind": "link_state_change"}, "within_s": 300,
             "else_prefer": "sig.ent.access.local-link-fault"},
        ],
        "direction_expect": "control-plane -> route -> service",
        "operator_phrase": "Possible OSPF adjacency fault: the router lost or keeps losing an OSPF neighbor, so routes through it are recalculated. A link fault, an MTU difference or a configuration change would cause this.",
        "manager_phrase": "A routing relationship inside the network was interrupted, which may affect traffic through it.",
        "verdict": {
            "owner": "netops", "layer": "L3 (IGP)",
            "first_steps": [
                "On the reporting router, read the OSPF peer's state and the reason for the last loss. Dead timer expired points to loss on the link or a busy router; interface down points to the port.",
                "Check the interface to that peer for errors or a state change in the same minute. If present, fix the port first; if absent, compare area, timers and authentication on both ends.",
                "If the peer stays in EXSTART or EXCHANGE, compare the IP MTU on both ends. A difference stops OSPF from completing; if they match, look for loss of large packets.",
            ],
        },
    },
    {
        "id": "sig.ent.fabric.isis-adjacency-flap",
        "title": "IS-IS adjacency flap (fabric IGP)",
        "domain": "ent.fabric",
        "requires": [
            {"kind": "isis_adjacency_change", "entity_type": "device"},
            # A vanished LLDP peer / interface counter anomaly / host pressure / link
            # event corroborates a real adjacency loss (LLDP is same-plane, so it
            # supports but does not by itself confirm — that needs a 2nd modality).
            {"kind": "if_errors|if_discards|if_crc|if_state_anomaly|device_resource_anomaly|lldp_neighbor_change|link_state_change",
             "optional": True},
            # "What changed?" — a config change on the SAME device inside the window.
            # Optional and single-plane by construction (it is the box talking about
            # itself, like the transition it corroborates), so it can raise coverage
            # but never supply the second modality a confirmation needs.
            # Today it arrives on the TRAP observer only: `syslog.config.change`
            # ships `shadow: true` until the V1 workload profile is versioned
            # (events.yaml), so on a syslog-only estate this clause is inert.
            {"kind": "device_config_change", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            {"absent": {"kind": "link_state_change"}, "within_s": 300,
             "else_prefer": "sig.ent.access.local-link-fault"},
        ],
        "direction_expect": "control-plane -> route -> service",
        "operator_phrase": "Possible IS-IS adjacency fault: a switch or router lost an IS-IS neighbor, so the fabric recalculates its paths. A link fault, an MTU difference or a level mismatch would cause this.",
        "manager_phrase": "A routing relationship inside the data centre was interrupted, which may affect traffic through it.",
        "verdict": {
            "owner": "netops", "layer": "L2/L3 (IS-IS fabric IGP)",
            "first_steps": [
                "On the reporting switch, read the IS-IS peer, its level and the reason for the loss. Hold time expired points to loss or a busy switch; interface down points to the port.",
                "Check whether the same port still sees its LLDP peer. If LLDP is also gone, the link is down; if LLDP is present, the fault is in IS-IS itself.",
                "If LLDP is present, compare level, area and MTU on both ends. Correct the end that differs from the design; if they match, look for errors on the port.",
            ],
        },
    },
    {
        "id": "sig.ent.access.stp-topology-change",
        "title": "STP topology change / L2 loop",
        "domain": "ent.access",
        "requires": [
            {"kind": "stp_topology_change", "entity_type": "interface"},
            # The loop's fingerprint — a broadcast/unknown-unicast storm (interface
            # util/discards) or a co-incident MAC flap — and the independent 2nd
            # modality that lifts a lone topology change to a confirmable loop.
            {"kind": "if_metric_anomaly|if_discards|if_util_high|mac_flap", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # A topology change WITH a coincident link transition is normal STP
            # reconvergence after a real link event — prefer the link fault.
            {"absent": {"kind": "link_state_change"}, "within_s": 120,
             "else_prefer": "sig.ent.access.local-link-fault"},
        ],
        "direction_expect": "interface(L2) -> bridge-domain -> service",
        "operator_phrase": "Possible layer 2 loop or unstable switch port: spanning tree keeps recalculating, which clears learned addresses and floods the VLAN. A single change is normal after a port comes up; repeated changes are not.",
        "manager_phrase": "A local network segment may be unstable, which can slow or interrupt devices on it.",
        "verdict": {
            "owner": "netops", "layer": "L2 (STP)",
            "first_steps": [
                "On the root bridge, read the topology-change count and the port the last change came from. A rising count means follow that port to the next switch; a steady count means it has settled.",
                "On that port, check broadcast rate and MAC moves in the same VLAN. Both high means a loop; both normal means a port that keeps going up and down.",
                "If it is a loop, confirm what is connected to the port, then disable that port and check that the broadcast rate falls.",
            ],
        },
    },
    {
        "id": "sig.ent.access.fhrp-failover",
        # tracker 157 — the `role: fhrp_group` clause names a redundancy group, and
        # here the evidence CAN attest it: a device only emits fhrp_state_change if
        # it is a group member. Grounded ⇒ ranks exactly as before.
        "requires_structure": ["redundancy_group"],
        "title": "First-hop redundancy failover (HSRP/VRRP)",
        "domain": "ent.access",
        "requires": [
            {"kind": "fhrp_state_change", "entity_type": "device", "role": "fhrp_group"},
            # The gateway-reachability blip during the election (off-box probe), or the
            # tracked uplink's counter anomaly — the independent witness that confirms
            # real impact and distinguishes an election from a benign config event.
            {"kind": "probe_loss|probe_rtt_anomaly|if_metric_anomaly|if_discards|if_state_anomaly", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # A real uplink/cable pull (link down) is a link fault, not an FHRP
            # election — prefer the L1/L2 explanation.
            {"absent": {"kind": "link_state_change"}, "within_s": 120,
             "else_prefer": "sig.ent.access.local-link-fault"},
        ],
        "direction_expect": "device -> gateway -> service",
        "operator_phrase": "Possible gateway failover: the standby router took over the segment's default gateway. This is normal if the other router failed or was in maintenance; repeated changes are a fault.",
        "manager_phrase": "The backup gateway for a network segment took over; service may continue without interruption.",
        "verdict": {
            "owner": "netops", "layer": "L2/L3 (FHRP)",
            "first_steps": [
                "On both gateways, read which one is active and why the last change happened. One active is healthy; two active means they cannot see each other.",
                "On the gateway that gave up the role, check the tracked interface and its uplink at the time of the change. Down means repair that uplink; up means check priority and timers.",
                "If the role keeps moving, compare priority, preempt delay and tracked objects on both gateways, and correct the one that differs from the design.",
            ],
        },
    },
    {
        "id": "sig.ent.access.mac-flap",
        "title": "MAC flapping / move storm",
        "domain": "ent.access",
        "requires": [
            {"kind": "mac_flap", "entity_type": "device"},
            # The L2 instability shows up as an interface counter/util anomaly on the
            # oscillating ports — the independent second modality.
            {"kind": "if_metric_anomaly|if_discards|if_util_high", "entity_type": "interface", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # If STP is also churning, the MAC moves are a SYMPTOM of the topology
            # change — prefer the STP signature as the root.
            {"absent": {"kind": "stp_topology_change"}, "within_s": 120,
             "else_prefer": "sig.ent.access.stp-topology-change"},
        ],
        "direction_expect": "interface(L2) -> bridge-domain -> service",
        "operator_phrase": "Possible layer 2 loop or duplicated address: a switch learns the same MAC address on two ports in turn. A server using two ports without a bundle looks the same.",
        "manager_phrase": "A local network segment may be unstable because one device appears in two places.",
        "verdict": {
            "owner": "netops", "layer": "L2 (MAC)",
            "first_steps": [
                "On the switch, find the MAC address, its VLAN and the two ports it moves between, then identify what is connected to each. The same server on both points to its network teaming; two different switches point to a loop.",
                "If it is a server, compare its teaming mode with the switch configuration. A mismatch explains the moves.",
                "If it is a loop, disable one of the two ports and check that the moves stop. If they continue, look for a duplicated MAC address.",
            ],
        },
    },
    # -----------------------------------------------------------------------
    # P3 overlay signatures (2026-06-24, #80) — the TWO emergent DC-overlay causes
    # the fault matrix marks SIG (everything else self-describing rides generic
    # ingestion). Layer-2 kinds emitted by the P2 producer branches: vtep_state_change
    # (NX-OS %NVE BFD), evpn_mac_move (Arista dup-MAC / NX-OS HMM / L2FM VXLAN loop).
    # -----------------------------------------------------------------------
    {
        "id": "sig.ent.fabric.vtep-unreachable",
        "title": "VTEP unreachable (VXLAN underlay → overlay)",
        "domain": "ent.fabric",
        "requires": [
            {"kind": "vtep_state_change", "entity_type": "device"},
            # The emergent angle: an underlay reachability/routing loss to the remote
            # VTEP loopback, or the overlay traffic impact — an independent witness
            # (probe = active_probe, if_metric = device_telemetry) confirms real blackhole.
            {"kind": "bgp_adjacency_change|ospf_adjacency_change|isis_adjacency_change|probe_loss|if_metric_anomaly|if_discards",
             "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # A local link-down dragging the VTEP is a link fault, not an overlay-
            # reachability fault — prefer the L1/L2 explanation.
            {"absent": {"kind": "link_state_change"}, "within_s": 300,
             "else_prefer": "sig.ent.access.local-link-fault"},
        ],
        "direction_expect": "underlay -> vtep -> overlay-service",
        "operator_phrase": "Possible loss of a VXLAN tunnel endpoint (VTEP): a leaf switch cannot reach another leaf's tunnel address, so segments stretched between them are cut. If the address still answers, the fault is in the tunnel configuration, not the path below it.",
        "manager_phrase": "Two parts of the data centre may have lost contact for some network segments.",
        "verdict": {
            "owner": "netops", "layer": "L3 (VXLAN underlay / VTEP)",
            "first_steps": [
                "From the reporting leaf, test the remote VTEP address. No answer means check the route to it; an answer means check the tunnel configuration.",
                "If there is no answer, check the route to that address and the uplinks that carry it. A missing route points to routing on the spine or the remote leaf.",
                "If it answers, compare the tunnel source interface and the VNI list on both leaves. Correct the leaf that differs from the design.",
            ],
        },
    },
    {
        "id": "sig.ent.fabric.evpn-l2-loop",
        "title": "EVPN L2 loop / MAC-mobility storm across VTEPs",
        "domain": "ent.fabric",
        "requires": [
            {"kind": "evpn_mac_move", "entity_type": "device"},
            # The loop's fingerprint — a broadcast/util storm or tenant-path loss —
            # and the independent 2nd modality that confirms real overlay impact.
            {"kind": "if_metric_anomaly|if_discards|if_util_high|probe_loss", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "direction_expect": "mac-mobility(overlay) -> bridge-domain(VNI) -> tenant-service",
        "operator_phrase": "Possible layer 2 loop across the fabric: one MAC address keeps moving between two leaf switches. A server connected to both leaves without multihoming, or a duplicated address, looks the same.",
        "manager_phrase": "A data centre network segment may be unstable because one device appears in two places.",
        "verdict": {
            "owner": "netops", "layer": "L2 (EVPN overlay)",
            "first_steps": [
                "On a leaf switch, find the MAC address flagged as duplicate, its VNI and the two leaves it moves between. One server on both points to multihoming; two different switches point to a loop.",
                "If the same server is on both leaves, compare the Ethernet segment ID on both ports. A missing or different ID explains the moves.",
                "If two switches are connected behind the leaves, look for a direct cable between them. Disable that port after confirming it is not the only path, then check that the moves stop.",
            ],
        },
    },
    # ------------------------------------------------------------------
    # v1 NOC catalog (owner failure-signature spec, 2026-07-02 — see
    # docs/design/research/midnight-noc-questions.md). P0 additions first;
    # entries reuse existing signal kinds wherever an equivalent exists and
    # introduce new kinds only where Layer 2 has no vocabulary yet (those
    # signatures attach as soon as the collectors emit the kind — the catalog
    # deliberately leads ingestion). Every entry carries the voice contract
    # (operator_phrase / manager_phrase) and its seam/deployment taxonomy.
    # De-duplicated against the pre-v1 set: local-link-fault, bgp-peer-flap
    # and dia-egress-latency(+corroborated) already existed and are NOT
    # re-implemented here.
    {
        "id": "sig.ent.access.vlan-trunk-mismatch",
        "title": "VLAN missing/pruned on trunk",
        "domain": "ent.access",
        "seams": ["LAN", "DC_FABRIC"],
        "deployment_scope": "onprem_only",
        "requires": [
            {"kind": "vlan_reachability_fail|arp_fail", "entity_type": "device"},
            {"kind": "mac_table_missing|config_change", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # A full physical link down explains every VLAN — prefer the link fault.
            {"absent": {"kind": "link_state_change"}, "within_s": 300,
             "else_prefer": "sig.ent.access.local-link-fault"},
        ],
        "direction_expect": "trunk(VLAN) -> bridge-domain -> segment-service",
        "verdict": {
            "owner": "netops", "layer": "L2 (VLAN/trunk)",
            "first_steps": [
                "On both ends of the trunk, compare the allowed and active VLAN lists with the design. The VLAN missing on one end is the fault; present on both means check the next switch.",
                "On each switch along the trunk, look for MAC addresses in the affected VLAN. The first switch without them points to the trunk just before it.",
                "Compare the trunk configuration with the last saved version. If the VLAN was removed, confirm the change was not intended before adding it back.",
            ],
        },
        "operator_phrase": "Possible VLAN missing from a trunk: hosts in one VLAN lose contact while others on the same trunk work. If every VLAN on the trunk is affected, look at the trunk itself instead.",
        "manager_phrase": "One network segment may be cut off while the rest of the site works.",
        "blast_radius": "one VLAN / segment on the shared trunk path",
        "false_positives": ["unused VLAN", "stale inventory", "endpoints moved", "STP blocking intentionally"],
        "composition_hints": ["access-segment incident when combined with STP churn on the same path"],
    },
    {
        "id": "sig.ent.access.dhcp-scope-exhaustion",
        "title": "DHCP pool exhausted or DHCP path failure",
        "domain": "ent.access",
        "seams": ["LAN"],
        "deployment_scope": "onprem_only",
        "requires": [
            {"kind": "dhcp_fail|dhcp_scope_util_high", "entity_type": "device"},
            {"kind": "client_onboarding_fail", "optional": True},
            {"kind": "dhcp_relay_fail", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # Broad L3 loss (static clients failing too) is a path fault, not DHCP.
            {"absent": {"kind": "probe_loss"}, "within_s": 300,
             "else_prefer": "sig.ent.access.local-link-fault"},
        ],
        "direction_expect": "dhcp-service -> new-clients -> segment",
        "verdict": {
            "owner": "netops", "layer": "L2/L3 (DHCP)",
            "first_steps": [
                "On the DHCP server, read free addresses in the affected scope and search its log for one failing client. None free means the pool is full. A request with no offer points to the server; no request points to the relay or the path.",
                "If the log shows no request, check the relay (IP helper) address on the gateway of that VLAN. A wrong or missing address explains it; a correct one means look for a filter between the gateway and the server.",
                "If the pool is full, look for many short-lived or unknown clients before enlarging it. Removing stale leases restores service first.",
            ],
        },
        "operator_phrase": "Possible DHCP fault: new clients get no address, because the pool is full, the server does not answer, or requests do not reach it. Clients that already have an address keep working until it expires.",
        "manager_phrase": "New devices may be unable to join the network; devices already connected may be unaffected.",
        "blast_radius": "new clients on the affected segment/site",
        "false_positives": ["client supplicant issues", "NAC denial", "wireless authentication failure"],
    },
    {
        "id": "sig.ent.access.dns-local-resolver-failure",
        "title": "Local DNS resolver failure",
        "domain": "ent.access",
        "seams": ["LAN", "CLOUD_APP"],
        "deployment_scope": "hybrid",
        # 3.15.0: the resolver is the device in the first clause, named only when several
        # unrelated names failed or were slow through it (derived_events.ResolverHealth).
        # A web check that fails on a name lookup is also reported as loss; that loss
        # never tested the path, so it does not rule this out. Lost packets still do.
        "requires": [
            {"kind": "dns_failure_rate|dns_latency_high", "entity_type": "device", "anchor": True},
            {"kind": "synthetic_http_fail|fqdn_probe_fail|synthetic_dns_fail|dns_latency_high"},
            {"kind": "device_resource_anomaly", "optional": True},
        ],
        "required_modalities": ["active_probe"],
        "discriminators": [
            # If raw IP paths are ALSO losing packets, this is a path fault, not DNS.
            {"absent": {"kind": "probe_loss", "attrs_not": {"loss_basis": "service"}}, "within_s": 300,
             "else_prefer": "sig.ent.internet.dns-impairment"},
        ],
        "direction_expect": "resolver -> name-resolution -> app-access",
        "verdict": {
            "owner": "netops", "layer": "L7 (DNS)",
            "first_steps": [
                "From an affected site, open the application by name and by IP address. If only the name fails, the resolver is at fault; if both fail, check the path instead.",
                "Send the same DNS query to the local resolver and to another resolver. Only the local one failing means check its service, memory and forwarders; both failing points to the domain.",
                "Compare the resolver's DNS configuration with the version before the incident. A difference names what to validate with its owner before reverting; none means check its load and its upstream.",
            ],
        },
        "operator_phrase": "Possible fault in the local DNS resolver: names fail to resolve or resolve slowly, although the servers behind those names may be reachable. Lost packets to the same servers would point to the network path instead.",
        "manager_phrase": "Users may be unable to reach applications because their names are not being resolved.",
        "blast_radius": "clients sharing the failing resolver",
        "false_positives": ["application endpoint removed", "CDN change", "split-horizon DNS expectation", "expired DNS record"],
        "composition_hints": ["DNS incident when FQDN probes fail and IP probes pass across sites"],
    },
    {
        "id": "sig.ent.wan-edge.sdwan-tunnel-degraded",
        "title": "SD-WAN tunnel loss/jitter/latency",
        "domain": "ent.wan-edge",
        "seams": ["WAN_SDWAN"],
        "deployment_scope": "hybrid",
        "requires": [
            {"kind": "tunnel_degraded|tunnel_flap", "entity_type": "path"},
            {"kind": "probe_loss|probe_rtt_anomaly"},
            {"kind": "path_change|if_errors|if_util_high", "optional": True},
            # NMS corroboration: the SD-WAN controller's own tunnel/BFD state, when
            # present, adds a management-plane witness (via_controller authority) —
            # optional so telemetry-only detection is unchanged.
            {"kind": "controller_tunnel_state|controller_bfd_down", "entity_type": "path", "optional": True},
        ],
        "required_modalities": ["active_probe", "control_plane"],
        "discriminators": [
            # Tunnel fully down is the MTU-blackhole / hard-down family.
            {"absent": {"kind": "tunnel_down"}, "within_s": 300,
             "else_prefer": "sig.ent.wan-edge.tunnel-mtu-blackhole"},
            # Failures that depend on size with a degraded tunnel are the MTU
            # signature's fingerprint (small probes pass, big frames die).
            {"absent": {"kind": "app_large_transfer_fail|size_dependent_loss"}, "within_s": 300,
             "else_prefer": "sig.ent.wan-edge.tunnel-mtu-blackhole"},
        ],
        "direction_expect": "underlay -> overlay-tunnel -> branch-service",
        "verdict": {
            "owner": "sdwan_vendor", "layer": "L3/L4 (SD-WAN overlay)",
            "first_steps": [
                "On the SD-WAN edge, read loss, delay and jitter per tunnel. Every tunnel on one circuit affected points to that circuit; one tunnel affected points to the far site.",
                "Test the circuit's provider gateway from the edge. Loss there means open a provider ticket with the circuit ID and times; no loss means the fault is farther away or in the tunnel.",
                "Check whether the site's applications moved to a healthy tunnel. If they did not, compare the policy's loss limit with the measured loss.",
            ],
        },
        "operator_phrase": "Possible fault on the circuit under an SD-WAN tunnel: the tunnel loses packets or keeps dropping. If the circuit itself is clean, the tunnel or its policy is the place to look.",
        "manager_phrase": "A site's WAN connection may be unstable, which can slow or interrupt applications.",
        "blast_radius": "branches riding the degraded tunnel/path",
        "false_positives": ["application-side slowness", "backup circuit intentionally preferred", "scheduled carrier maintenance"],
        "composition_hints": ["WAN/ISP egress incident with DIA latency + SaaS slowness on the same egress"],
    },
    {
        "id": "sig.ent.middle-mile.private-interconnect-bgp-down",
        "title": "Private cloud interconnect BGP down",
        "domain": "ent.middle-mile",
        "seams": ["CARRIER_INTERCONNECT", "CLOUD_APP"],
        "deployment_scope": "hybrid",
        "requires": [
            # Anchor (owner 2026-11-24 audit): the template is about the BGP
            # session going down; probe loss / a route-count drop alone is generic.
            {"kind": "bgp_adjacency_change|bgp_state_anomaly", "entity_type": "device", "anchor": True},
            {"kind": "probe_loss|route_count_drop"},
            {"kind": "cloud_health|cloud_change", "optional": True},
            {"kind": "tunnel_flap", "optional": True},
        ],
        "required_modalities": ["control_plane", "active_probe"],
        "discriminators": [
            # If the session is fine and only prefixes are missing, prefer the
            # missing-prefix family (BGP up, partial reachability).
            {"absent": {"kind": "route_prefix_missing"}, "within_s": 300,
             "else_prefer": "sig.ent.middle-mile.private-interconnect-missing-prefix"},
        ],
        "direction_expect": "interconnect(control-plane) -> cloud-private-prefixes -> hybrid-service",
        "verdict": {
            "owner": "carrier", "layer": "L3 (private interconnect)",
            "first_steps": [
                "Read the BGP state on the data centre edge and in the cloud console. Down on both means check the circuit; up on one side only means the other side's view is old or its configuration differs.",
                "Check the interface and VLAN attachment that carry the session. Down means contact the circuit provider; up means compare AS number, peer address and key on both ends.",
                "Check whether the backup VPN took over the routes. If it did, service may continue at lower capacity; if it did not, check route preference.",
            ],
        },
        "operator_phrase": "Possible loss of the private cloud connection's BGP session: without it neither side learns the other's routes. Whether the circuit, the VLAN attachment or the BGP configuration failed has not been established.",
        "manager_phrase": "The private circuit to the cloud may have lost its routing, which can cut off services that use it.",
        "blast_radius": "services on cloud private prefixes behind the interconnect",
        "false_positives": ["cloud route table issue while BGP is up", "planned maintenance", "monitoring peer mismatch"],
        "composition_hints": ["private interconnect incident with BGP flap + missing prefixes + private-probe failures"],
    },
    {
        "id": "sig.ent.middle-mile.private-interconnect-missing-prefix",
        "title": "Private interconnect missing cloud prefix",
        "domain": "ent.middle-mile",
        "seams": ["CARRIER_INTERCONNECT", "CLOUD_APP"],
        "deployment_scope": "hybrid",
        # W1: fewer routes does not say WHICH prefix is gone.
        "requires_related": True,
        "indicative_kinds": ["route_count_drop", "cloud_route_count_drop"],
        "requires": [
            {"kind": "route_prefix_missing|route_count_drop|cloud_route_count_drop"},
            {"kind": "probe_loss", "entity_type": "path", "attrs_not": {"loss_basis": "service"}},
            {"kind": "cloud_change|cloud_audit", "optional": True},
            {"kind": "route_advertisement_change", "optional": True},
        ],
        "required_modalities": ["control_plane", "active_probe"],
        "discriminators": [
            # Session actually down → the bgp-down family owns it.
            {"absent": {"kind": "bgp_adjacency_change|bgp_state_anomaly"}, "within_s": 300,
             "else_prefer": "sig.ent.middle-mile.private-interconnect-bgp-down"},
        ],
        "direction_expect": "route-exchange -> affected-prefix -> cloud-subnet-service",
        "verdict": {
            "owner": "netops", "layer": "L3 (route exchange)",
            "first_steps": [
                "On the data centre edge, look for the affected prefix among the routes received from the cloud. Missing means the cloud side does not advertise it; present means check why it is not used.",
                "If it is missing, compare the cloud route table and the advertised-prefix list with the design. Add the prefix only after confirming it was not removed on purpose.",
                "Test another cloud network over the same connection. If that one also fails, this is not a single missing route: check the connection itself.",
            ],
        },
        "operator_phrase": "Possible missing route on the private cloud connection: one cloud network is unreachable because its route is not advertised or not accepted. Other networks still reachable over the same connection support this.",
        "manager_phrase": "One cloud network may be unreachable while the private connection itself still works.",
        "blast_radius": "specific cloud subnets/VPCs behind the missing prefix",
        "false_positives": ["security group/NACL block", "subnet decommissioned", "overlapping route preference", "stale inventory"],
    },
    {
        "id": "sig.ent.fabric.evpn-route-missing",
        "title": "EVPN/VXLAN route missing (control-plane gap)",
        "domain": "ent.fabric",
        "seams": ["DC_FABRIC"],
        "deployment_scope": "onprem_only",
        "requires": [
            {"kind": "evpn_route_missing|vni_reachability_fail", "entity_type": "device"},
            {"kind": "bgp_adjacency_change|evpn_mac_move", "optional": True},
            {"kind": "arp_fail", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # VTEP itself unreachable is the underlay family.
            {"absent": {"kind": "vtep_state_change"}, "within_s": 300,
             "else_prefer": "sig.ent.fabric.vtep-unreachable"},
        ],
        "direction_expect": "evpn-control-plane -> VNI/VRF -> tenant-east-west",
        "verdict": {
            "owner": "netops", "layer": "L2/L3 (EVPN overlay)",
            "first_steps": [
                "On the leaf nearest the affected host, look for its MAC/IP route (type 2) or prefix route (type 5). Missing there means the leaf did not learn the host; present means look on the remote leaf.",
                "On the remote leaf, look for the same route. Received but not installed points to a VNI or import-policy difference; not received points to the EVPN session.",
                "Compare the VNI, VRF and import and export policy on both leaves with the design. The one that differs is the fault; both correct means check the EVPN session.",
            ],
        },
        "operator_phrase": "Possible missing EVPN route: one data centre segment is cut because a leaf switch did not advertise or did not install the route to it. A leaf that cannot reach the others at all is a different fault.",
        "manager_phrase": "One data centre network segment may be unreachable while others work.",
        "blast_radius": "one tenant/VRF/VNI's east-west traffic",
        "false_positives": ["tenant decommission", "stale VNI", "intended route filtering", "endpoint mobility"],
    },
    {
        "id": "sig.ent.fabric.spine-leaf-path-degradation",
        # tracker 157 — THE measured defect. Both required clauses are generic
        # (interface errors + a path probe), so ANY topology emitting them
        # satisfies this signature: with 130 leaves taking purely local port
        # faults and NO spine device in the scenario it still ranked top, and on
        # the live corpus (30 h to 2026-08-30) it was top hypothesis on 9,890
        # objects of which 6,338 implicate exactly ONE device.
        #
        # A fabric path is not a local port. It is a MULTI-PATH bundle (the
        # leaf's uplink member set toward the spines) carrying a leg BETWEEN
        # racks, and the evidence can attest both: ecmp_member_loss /
        # lacp_* / lag_* for the member set, an `a->b` path entity for the leg.
        # A device-local port fault attests neither, which is exactly the
        # difference the old clauses could not see.
        #
        # This is NOT proof that a spine TIER exists — no evidence attests a
        # tier (catalog.StructureClass) — and the residue is declared, not
        # pretended away. It IS the structure the claim rests on, and it is
        # satisfied by the family's own authored fixture
        # (fixtures/spine-leaf-path-degradation-confirmed.json: ecmp_member_loss
        # on leaf1 + the rack1->rack4 path) while the measured defect fails it.
        "requires_structure": ["redundancy_group", "transit_path"],
        "title": "Leaf/spine fabric path degradation",
        "domain": "ent.fabric",
        "seams": ["DC_FABRIC"],
        "deployment_scope": "onprem_only",
        "requires": [
            {"kind": "if_errors|if_crc|link_state_change", "entity_type": "interface"},
            # Rack-to-rack PATH probes — segment/WAN probes belong to the
            # middle-mile physical-degradation family, not the fabric.
            {"kind": "probe_loss|probe_rtt_anomaly", "entity_type": "path"},
            {"kind": "ecmp_member_loss|lldp_neighbor_change", "optional": True},
            {"kind": "bgp_adjacency_change|ospf_adjacency_change|isis_adjacency_change", "optional": True},
        ],
        "required_modalities": ["device_telemetry", "active_probe"],
        "direction_expect": "fabric-link -> leaf/spine-path -> multi-rack-services",
        "verdict": {
            "owner": "netops", "layer": "L1-L3 (fabric path)",
            "first_steps": [
                "Read errors and light level on every leaf-to-spine port, then read them again after five minutes. The port whose errors rise is the one to investigate; none rising moves the search to the hosts.",
                "Compare which racks see loss with the links they use. Loss that follows one link confirms it; loss everywhere points to a spine switch.",
                "Before taking the link out of service, confirm the remaining links have capacity. Then drain it and check that the loss stops.",
            ],
        },
        "operator_phrase": "Possible fault on one leaf-to-spine link: only connections that use that link are affected, so failures look random. If every leaf is affected, look at the spine instead.",
        "manager_phrase": "One path inside the data centre may be faulty, which can affect some connections and not others.",
        "blast_radius": "multiple racks/services sharing the degraded fabric path",
        "false_positives": ["single server NIC issue", "app cluster imbalance", "storage latency"],
    },
    {
        "id": "sig.ent.security.fw-ha-failover-drift",
        # tracker 157 — a firewall HA PAIR. Attested by the fw_ha_* / fw_sync_fail
        # kinds the required clause already names.
        "requires_structure": ["redundancy_group"],
        "title": "Firewall HA failover or policy/session drift",
        "domain": "ent.security",
        "seams": ["LAN", "DC_FABRIC", "WAN_SDWAN", "CLOUD_APP"],
        "deployment_scope": "hybrid",
        "requires": [
            {"kind": "fw_ha_state_change|fw_sync_fail", "entity_type": "device"},
            {"kind": "fw_session_drop|probe_loss|synthetic_http_fail"},
            {"kind": "fw_policy_mismatch|nat_translation_change", "optional": True},
            {"kind": "flow_asymmetry", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # Pure routing failure explains impact without the firewall.
            {"absent": {"kind": "bgp_adjacency_change"}, "within_s": 300,
             "else_prefer": "sig.ent.wan-edge.routing-instability"},
        ],
        "direction_expect": "fw-ha-pair -> stateful-sessions -> transiting-services",
        "verdict": {
            "owner": "netops", "layer": "L4 (firewall state)",
            "first_steps": [
                "On both firewalls, read the role and the configuration and session sync state. One active and in sync is healthy; out of sync explains lost sessions; two active is urgent.",
                "Compare the address translation and policy on the active unit with the standby. A difference means one unit missed a change; confirm which one is correct before synchronising.",
                "Check whether requests and replies pass through the same firewall. If they do not, correct the routing around the pair.",
            ],
        },
        "operator_phrase": "Possible firewall failover problem: the pair changed roles or lost synchronisation, so the new active firewall may drop sessions it does not know. A clean failover interrupts sessions only briefly.",
        "manager_phrase": "A firewall pair may have switched over without keeping existing connections.",
        "blast_radius": "sessions transiting the firewall pair",
        "false_positives": ["expected failover during maintenance", "app deploy", "route reconvergence", "stale firewall logs"],
        "composition_hints": ["firewall state/NAT incident with asymmetric flows + NAT change"],
    },
    {
        "id": "sig.ent.security.nat-snat-exhaustion",
        "title": "NAT/SNAT exhaustion",
        "domain": "ent.security",
        "seams": ["WAN_SDWAN", "CLOUD_APP", "DC_FABRIC"],
        "deployment_scope": "hybrid",
        # W1: the failing connection must be one that uses this NAT.
        "requires_related": True,
        "requires": [
            {"kind": "nat_alloc_fail|nat_table_high|cloud_nat_port_exhaustion", "anchor": True},
            {"kind": "synthetic_http_fail|app_conn_fail|synthetic_timeout"},
            {"kind": "if_util_high|flow_drop_at_nat", "optional": True},
        ],
        "required_modalities": ["device_telemetry"],
        "discriminators": [
            # A full interface/path outage is not an exhaustion pattern.
            {"absent": {"kind": "link_state_change|tunnel_down"}, "within_s": 300,
             "else_prefer": "sig.ent.access.local-link-fault"},
        ],
        "direction_expect": "nat-boundary -> outbound-connections -> external-dependencies",
        "verdict": {
            "owner": "netops", "layer": "L4 (NAT/translation)",
            "first_steps": [
                "On the NAT device, read ports in use and allocation failures. Failures rising with the pool near its limit confirm it; no failures rule it out.",
                "List which internal hosts hold the most translations. One host with thousands points to a fault or misuse on it; an even spread means the pool is too small.",
                "If the pool is too small, add a public address or shorten idle timeouts under change control, then check that the failures stop.",
            ],
        },
        "operator_phrase": "Possible shortage of NAT ports: the device cannot give new outgoing connections a public port, so some connections fail and a retry may work. Existing connections continue.",
        "manager_phrase": "Some new outgoing connections may fail because the shared address pool is full.",
        "blast_radius": "outbound connections through the exhausted NAT boundary",
        "false_positives": ["destination-side rate limiting", "proxy issue", "DNS failure", "firewall deny policy"],
    },
    {
        "id": "sig.ent.app.lb-target-health-failure",
        "title": "Load balancer targets unhealthy",
        "domain": "ent.app",
        "seams": ["CLOUD_APP", "DC_FABRIC"],
        "deployment_scope": "hybrid",
        "requires": [
            {"kind": "lb_target_unhealthy|lb_5xx", "entity_type": "service"},
            {"kind": "synthetic_http_fail|app_error_rate_high"},
            {"kind": "config_change|deploy_event", "optional": True},
            {"kind": "app_latency_high", "optional": True},
        ],
        "required_modalities": ["device_telemetry", "active_probe"],
        "discriminators": [
            # If the VIP itself is unreachable at L3, it is a path problem.
            {"absent": {"kind": "probe_loss"}, "within_s": 300,
             "else_prefer": "sig.ent.wan-edge.congestion"},
        ],
        "direction_expect": "lb-front-door -> target-pool -> application",
        "verdict": {
            "owner": "app_team", "layer": "L7 (LB/backend health)",
            "first_steps": [
                "On the load balancer, read each backend's health and the reason it failed. All failing with one reason points to the check, a filter or a release; one failing points to that server.",
                "Send the health-check request directly to a failed backend. A good answer means the check is blocked or misconfigured; a bad one means the application on that server is at fault.",
                "If a release or scaling change came just before the first failure, treat it as a lead. If the health check also fails on a server with the change and passes on one without it, the change explains it.",
            ],
        },
        "operator_phrase": "Possible failure of the servers behind a load balancer: the load balancer answers but has too few healthy servers to send requests to. A failed health check can also mean the check itself is blocked or wrong.",
        "manager_phrase": "The application may be unavailable because the servers behind its front end are not healthy.",
        "blast_radius": "the service behind the affected VIP/target pool",
        "false_positives": ["health-check path misconfigured", "intentional scale-in", "maintenance", "WAF blocking before target"],
        "composition_hints": ["app/backend readiness incident with empty Kubernetes endpoints"],
    },
    {
        "id": "sig.ent.app.dns-failover-wrong-target",
        "title": "DNS failover wrong target or stale record",
        "domain": "ent.app",
        "seams": ["CLOUD_APP"],
        "deployment_scope": "hybrid",
        "requires": [
            {"kind": "dns_answer_mismatch|dns_failover_event", "entity_type": "service"},
            {"kind": "synthetic_http_fail|app_error_rate_high"},
            {"kind": "config_change", "optional": True},
        ],
        "required_modalities": ["active_probe"],
        "discriminators": [
            # Resolver itself failing is the resolver family, not a wrong answer.
            {"absent": {"kind": "dns_failure_rate|dns_latency_high"}, "within_s": 300,
             "else_prefer": "sig.ent.access.dns-local-resolver-failure"},
        ],
        "direction_expect": "dns-answer -> endpoint-selection -> user-population",
        "verdict": {
            "owner": "app_team", "layer": "L7 (DNS steering)",
            "first_steps": [
                "Ask several DNS resolvers for the application's name and compare the answers with the healthy address. Different answers show which users are affected; the same wrong answer means the record itself is wrong.",
                "Check the record's last change and its DNS health check. A health check that wrongly failed explains the failover; no failover points to a manual change.",
                "If only some resolvers are wrong, compare the record's TTL with the time since the change. Within the TTL the old answer expires by itself; beyond it, clear that resolver's cache.",
            ],
        },
        "operator_phrase": "Possible wrong DNS answer: some users are sent to an address that is not the healthy service, through a failover that did not complete or an old record. Users of other resolvers may be unaffected.",
        "manager_phrase": "Some users may be sent to the wrong server.",
        "blast_radius": "users behind the resolvers/regions receiving the wrong answer",
        "false_positives": ["client DNS cache", "ISP resolver cache", "expected geo-routing", "CDN steering"],
    },
    # ---- v1 P1 additions in the recommended initial ENABLED set ----------
    {
        "id": "sig.ent.cloud.sg-nacl-block",
        "title": "Security group/NACL blocks traffic",
        "domain": "ent.cloud",
        "seams": ["CLOUD_APP"],
        "deployment_scope": "hybrid",
        "demo_priority": "p1",
        # W1: `cloud_flow_log` is a count of rejected flows on one interface. It does not
        # show that the failing connection was one of them.
        "requires_related": True,
        "indicative_kinds": ["cloud_flow_log"],
        "requires": [
            {"kind": "cloud_flow_reject|policy_diff_block|cloud_flow_log"},
            {"kind": "synthetic_http_fail|probe_loss", "attrs_not": {"loss_basis": "service"}},
            {"kind": "cloud_change|cloud_audit|config_change", "optional": True},
        ],
        "required_modalities": ["passive_flow", "active_probe"],
        "discriminators": [
            {"absent": {"kind": "lb_target_unhealthy"}, "within_s": 300,
             "else_prefer": "sig.ent.app.lb-target-health-failure"},
        ],
        "direction_expect": "security-policy -> denied-flow -> app-path",
        "verdict": {
            "owner": "netops", "layer": "L3/L4 (cloud security policy)",
            "first_steps": [
                "Find the rejected record for the failing source, destination and port. A record confirms the rule layer that refused it; none means the packets were lost elsewhere.",
                "Compare the security group and network ACL with their version before the incident. A change names the rule and who made it; no change means check whether the application's port or source moved.",
                "Validate the intended access and the rule's change history with its owner. If the access was intended, restore the rule; if not, the application must change.",
            ],
        },
        "operator_phrase": "Possible block by a cloud security rule: the cloud network refuses packets before they reach the service. A rejected record for an unrelated port does not explain the failure.",
        "manager_phrase": "A cloud security rule may be blocking access to an application.",
        "blast_radius": "the specific source/destination/port paths the rule denies",
        "false_positives": ["host firewall", "app not listening", "route table issue"],
    },
    {
        "id": "sig.ent.cloud.route-table-blackhole",
        "title": "Cloud route table blackhole",
        "domain": "ent.cloud",
        "seams": ["CLOUD_APP", "CARRIER_INTERCONNECT"],
        "deployment_scope": "hybrid",
        "demo_priority": "p1",
        # W1: a gateway's drop counters cover every destination behind it, so they show
        # that some route is dead, not which. A rejected flow record (`cloud_flow_log`) is
        # a security rule's work and no longer stands for a missing route.
        "requires_related": True,
        "indicative_kinds": ["cloud_gateway_blackhole_drop", "cloud_gateway_no_route_drop"],
        "requires": [
            {"kind": "route_table_blackhole|route_missing_nexthop|cloud_gateway_blackhole_drop|cloud_gateway_no_route_drop"},
            {"kind": "probe_loss", "attrs_not": {"loss_basis": "service"}},
            {"kind": "cloud_change|route_advertisement_change", "optional": True},
        ],
        "required_modalities": ["active_probe"],
        "discriminators": [
            {"absent": {"kind": "cloud_flow_reject"}, "within_s": 300,
             "else_prefer": "sig.ent.cloud.sg-nacl-block"},
        ],
        "direction_expect": "route-domain -> affected-subnet -> workloads",
        "verdict": {
            "owner": "netops", "layer": "L3 (cloud routing)",
            "first_steps": [
                "In the affected subnet's route table, find the route for the failing destination. Missing, or marked blackhole, confirms the fault; active means check the route back.",
                "Check that the gateway, attachment or appliance it names exists and is available. A deleted one explains a blackhole route.",
                "Compare the route table with a working subnet and with the change log. A logged change means confirm it was not intended before restoring the route; none means the gateway itself failed or was removed.",
            ],
        },
        "operator_phrase": "Possible missing or dead route in the cloud: one subnet's route table has no working next hop, so its packets are dropped. Other subnets still working support this.",
        "manager_phrase": "Part of the cloud environment may be cut off by a routing problem.",
        "blast_radius": "one subnet/AZ/VPC route domain",
        "false_positives": ["security group block", "service endpoint policy", "private DNS issue"],
    },
    {
        "id": "sig.ent.cloud.k8s-service-endpoint-empty",
        "title": "Kubernetes Service has no healthy endpoints",
        "domain": "ent.cloud",
        "seams": ["CLOUD_APP", "DC_FABRIC"],
        "deployment_scope": "hybrid",
        "demo_priority": "p1",
        "requires": [
            {"kind": "k8s_endpoints_empty|k8s_pod_not_ready", "entity_type": "service"},
            {"kind": "synthetic_http_fail|lb_5xx"},
            {"kind": "deploy_event|k8s_event", "optional": True},
        ],
        "required_modalities": ["control_plane", "active_probe"],
        "discriminators": [
            {"absent": {"kind": "dns_failure_rate"}, "within_s": 300,
             "else_prefer": "sig.ent.access.dns-local-resolver-failure"},
        ],
        "direction_expect": "k8s-service -> pod-readiness -> app-path",
        "verdict": {
            "owner": "app_team", "layer": "L7 (Kubernetes readiness)",
            "first_steps": [
                "List the service's endpoints and the pods its labels match. No matching pods means the labels or the scale are wrong; matching pods that are not ready means read why.",
                "For a pod that is not ready, read its events. An image pull error, a crash loop or a failed readiness check each names the next step for the application team.",
                "If a rollout came just before the first failure, compare a failing pod with one of the earlier version. If only the new version fails, the release explains it and its owner decides on a rollback.",
            ],
        },
        "operator_phrase": "Possible Kubernetes service with nothing behind it: no pod is ready, so requests have nowhere to go. A release that failed to start, or a selector that matches no pod, would cause this.",
        "manager_phrase": "The application may be unavailable because none of its running copies is ready.",
        "blast_radius": "the workloads behind the affected Service/ingress",
        "false_positives": ["intentional scale-down", "wrong namespace", "stale service selector"],
        "composition_hints": ["app/backend readiness incident with LB target health failure"],
    },
    {
        "id": "sig.ent.security.waf-rule-false-positive",
        "title": "WAF blocks legitimate app traffic",
        "domain": "ent.security",
        "seams": ["CLOUD_APP"],
        "deployment_scope": "hybrid",
        "demo_priority": "p1",
        # W1: a WAF that blocks is doing its work. Only our own check, known to be
        # legitimate and answered 403, points to a false positive.
        "requires_related": True,
        "indicative_kinds": ["cloud_waf_log"],
        "requires": [
            {"kind": "waf_block_spike|waf_rule_match|cloud_waf_log", "anchor": True},
            {"kind": "app_error_rate_high|synthetic_http_fail|synthetic_http_4xx", "attrs_not": {"http_denied": "no"}},
            {"kind": "config_change", "optional": True},
        ],
        "required_modalities": ["active_probe"],
        "discriminators": [
            {"absent": {"kind": "lb_target_unhealthy"}, "within_s": 300,
             "else_prefer": "sig.ent.app.lb-target-health-failure"},
        ],
        "direction_expect": "waf-rule -> blocked-requests -> user-population",
        "verdict": {
            "owner": "app_team", "layer": "L7 (WAF)",
            "first_steps": [
                "List the blocked requests by rule, URL and source. One rule blocking normal users' requests points to a false positive; many sources sending attack strings means the rule is working.",
                "Read what last changed in that rule. If the change matches the requests now blocked, it explains them; a change at the same time that does not touch them is not the reason. No such change means look for a new request format.",
                "Ask the rule's owner to set that one rule to count only. If the errors stop and the requests are valid, tune the rule; do not disable the whole policy.",
            ],
        },
        "operator_phrase": "Possible valid requests blocked by the web application firewall (WAF). Blocks alone do not prove this: the blocked requests must be shown to be legitimate.",
        "manager_phrase": "Some valid users may be blocked by a web security rule.",
        "blast_radius": "requests matching the offending rule (URI/source/user-agent subset)",
        "false_positives": ["real attack traffic", "expired auth token", "backend authorization failure"],
    },
    {
        "id": "sig.ent.app.tls-cert-expired",
        "title": "TLS certificate expired, mismatch, or SNI issue",
        "domain": "ent.app",
        "seams": ["CLOUD_APP"],
        "deployment_scope": "hybrid",
        "demo_priority": "p1",
        # 3.15.0: the check that read the certificate states what is wrong with it, and the
        # same check is the failed request. A handshake that failed without a certificate
        # reason, and a failed HTTP check, are not certificate faults.
        "requires": [
            {"kind": "tls_handshake_fail|cert_expired|synthetic_cert_expired|synthetic_tls_fail",
             "attrs_not": {"tls_error": "handshake"}, "anchor": True},
            {"kind": "synthetic_http_fail|synthetic_cert_expired|synthetic_tls_fail"},
            {"kind": "config_change|cert_expiry_warning|synthetic_cert_expiring", "optional": True},
        ],
        "required_modalities": ["active_probe"],
        "discriminators": [
            # If plain reachability is also failing, it is a path fault, not TLS.
            {"absent": {"kind": "probe_loss", "attrs_not": {"loss_basis": "service"}}, "within_s": 300,
             "else_prefer": "sig.ent.wan-edge.congestion"},
        ],
        "direction_expect": "tls-handshake -> secure-session -> users",
        "verdict": {
            "owner": "app_team", "layer": "L6 (TLS)",
            "first_steps": [
                "On the failing address, read the certificate's expiry date, names and chain. Expired means renew it; a missing name means the wrong certificate is installed; a missing issuer means the chain is incomplete.",
                "Request the same name with and without SNI. A different certificate means the listener selects the wrong one for this name.",
                "If the certificate was replaced recently, check every server that uses it. One still serving the old certificate explains failures for only some users.",
            ],
        },
        "operator_phrase": "Possible certificate fault: the secure connection fails because the certificate has expired, does not match the name or has a broken chain. The network path itself may be working.",
        "manager_phrase": "Users may be unable to connect securely because a certificate is not valid.",
        "blast_radius": "HTTPS clients of the affected endpoint",
        "false_positives": ["client trust store issue", "middlebox TLS inspection", "DNS wrong target"],
    },
    # ------------------------------------------------------------------
    # Wave 2 v0 (owner spec batch 2 — failure-signature-catalog-wave2.md).
    # Every entry passes the non-overlap contract: distinct fault domain,
    # first discriminator, blast radius, contradiction set and operator
    # action vs its nearest reserved neighbor (discriminators encode the
    # owner's disambiguation table). stp.tcn-storm deduped → the existing
    # sig.ent.access.stp-topology-change already owns that family.
    {
        "id": "sig.ent.access.dupip-arp-flux",
        "title": "Duplicate IP / ARP ownership flip",
        "domain": "ent.access",
        "seams": ["LAN"],
        "deployment_scope": "onprem_only",
        "requires": [
            {"kind": "arp_ownership_flip|duplicate_ip_detected", "entity_type": "device"},
            {"kind": "mac_flap|arp_fail", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # Link stays UP for this family — a down link is the link fault.
            {"absent": {"kind": "link_state_change"}, "within_s": 300,
             "else_prefer": "sig.ent.access.local-link-fault"},
        ],
        "direction_expect": "arp-ownership -> subnet-hosts -> gateway",
        "verdict": {
            "owner": "netops", "layer": "L2/L3 (ARP)",
            "first_steps": [
                "On the gateway, read the ARP entry for the address several times and note each MAC address. Two alternating MAC addresses confirm a duplicate; one stable MAC address means it has stopped.",
                "Find the switch port for each MAC address and identify both devices. The one not in the address plan is the one to correct.",
                "Disconnect or readdress the wrong one, then watch the ARP entry for ten minutes. If it stays the same, the duplicate is gone; if it changes, a third owner exists.",
            ],
        },
        "operator_phrase": "Possible duplicate IP address: two devices answer for the same address, so packets reach one or the other in turn. A planned gateway failover also moves an address, but only once.",
        "manager_phrase": "Two devices may be using the same address, which can interrupt either of them.",
        "blast_radius": "one subnet's hosts/gateway",
        "false_positives": ["VRRP/HSRP virtual MAC behavior", "load balancer shared IP", "recent host re-addressing"],
    },
    {
        "id": "sig.ent.access.portsecurity-errdisable",
        "title": "Port-security / BPDU-guard / UDLD shutdown",
        "domain": "ent.access",
        "seams": ["LAN"],
        "deployment_scope": "onprem_only",
        "requires": [
            {"kind": "errdisable_event", "entity_type": "interface"},
            {"kind": "lldp_neighbor_change|link_state_change", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "direction_expect": "protection-feature -> disabled-port -> attached-endpoints",
        "verdict": {
            "owner": "netops", "layer": "L2 (port protection)",
            "first_steps": [
                "On the switch, read the recorded reason for the disabled port. BPDU guard means a switch was connected; port security means an unknown MAC address; UDLD means a one-way fibre; storm control means a flood.",
                "Identify what is connected there. If it is not approved, remove it; if it is, correct the rule or its configuration.",
                "Re-enable the port only after that, and watch it for five minutes. If it closes again, the reason is still present.",
            ],
        },
        "operator_phrase": "Possible protective shutdown: the switch disabled the port itself because a protection rule was triggered. The cable is not the cause unless the recorded reason is UDLD.",
        "manager_phrase": "A switch closed one of its ports to protect the network; the device on it may be offline.",
        "blast_radius": "the single port and its attached device/users",
        "false_positives": ["maintenance", "intentional shutdown", "duplicate monitoring alarms"],
    },
    {
        "id": "sig.ent.access.fhrp-split-brain",
        # tracker 157 — an FHRP group by definition. Attested by fhrp_dual_active /
        # fhrp_state_change, so grounded evidence ranks unchanged.
        "requires_structure": ["redundancy_group"],
        "title": "HSRP/VRRP active-active split-brain",
        "domain": "ent.access",
        "seams": ["LAN", "DC_FABRIC"],
        "deployment_scope": "onprem_only",
        "requires": [
            {"kind": "fhrp_dual_active", "entity_type": "device"},
            {"kind": "fhrp_state_change|arp_fail", "optional": True},
            {"kind": "probe_loss", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # A clean single failover is the (existing) fhrp-failover family.
            {"absent": {"kind": "link_state_change"}, "within_s": 300,
             "else_prefer": "sig.ent.access.fhrp-failover"},
        ],
        "direction_expect": "gateway-pair -> partitioned-subnet -> hosts",
        "verdict": {
            "owner": "netops", "layer": "L2/L3 (FHRP)",
            "first_steps": [
                "On both gateways, read the role for the affected group. Active on both confirms the split; one active means it has healed.",
                "Test between the two gateways inside that VLAN. No answer means the VLAN is cut between them; an answer means their hello packets are filtered or their authentication differs.",
                "Follow the VLAN across the trunks between the two gateways and restore it where it is missing. Then confirm that only one gateway is active.",
            ],
        },
        "operator_phrase": "Possible split gateway pair: both routers act as the segment's default gateway because they cannot hear each other. Hosts may reach one or the other, so failures look random.",
        "manager_phrase": "Two gateways may both be active for one network segment, which can interrupt some devices.",
        "blast_radius": "the subnet behind the split gateway pair (partitioned, not down)",
        "false_positives": ["expected dual-active designs", "monitoring seeing both contexts", "maintenance failback"],
    },
    {
        # The EDGE-LOCAL reading: this edge lost its control connections. Until
        # 2026-11-11 its one mandatory kind was `sdwan_control_down`, which no
        # producer emits (coverage.py ledger), so the template could never rank:
        # the kind every producer DOES emit — the edge's own syslog/trap and the
        # controller's relay — was only an optional clause. Both now satisfy the
        # mandatory clause (the optional duplicate is gone: it would only have
        # padded coverage and the satisfied count).
        "id": "sig.ent.wan-edge.sdwan-control-connection-loss",
        "title": "An SD-WAN edge lost its control connections",
        "domain": "ent.wan-edge",
        "seams": ["WAN_SDWAN"],
        "deployment_scope": "hybrid",
        "requires": [
            {"kind": "sdwan_control_down|controller_control_connection_loss", "entity_type": "device"},
            {"kind": "tunnel_flap|path_change", "optional": True},
            {"kind": "cert_expiry_warning", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # Data-path SLA breach without control loss is the tunnel family.
            {"absent": {"kind": "tunnel_degraded"}, "within_s": 300,
             "else_prefer": "sig.ent.wan-edge.sdwan-tunnel-degraded"},
            # Many edges losing the SAME controller is not an edge-local fault:
            # the shared controller is the candidate cause.
            {"absent": {"kind": "sdwan_control_down|controller_control_connection_loss"},
             "attested": "controller_fan_in", "within_s": 300,
             "else_prefer": SDWAN_CONTROLLER_UNREACHABLE_TEMPLATE_ID},
        ],
        "direction_expect": "controller -> control-connections -> edge-policy/steering",
        "verdict": {
            "owner": "sdwan_vendor", "layer": "control-plane (SD-WAN)",
            # Wording tuned 2026-11-25 (owner: "good opportunity to tune the
            # wordings"), after the tracker-399 drill on cEDGE-80. Text only:
            # requires, discriminators, owner and layer are unchanged.
            "first_steps": [
                "On the edge, list its control connections and their history: which controllers dropped, when, and the reason given. Connected to all means it has recovered; an authentication or certificate reason points to the edge's identity.",
                "If it lost every controller at once, check the edge's own WAN connection first: the provider circuit, and the NAT or firewall in front of it. If all are clean, open a provider ticket.",
                "If it lost only one controller, check that controller's reachability, certificate and clock. Other edges losing the same one confirm the controller is at fault.",
            ],
        },
        "operator_phrase": "Possibly a problem at this edge or on its WAN link: it lost its control connections to the SD-WAN controllers. Traffic on existing tunnels can keep flowing, but the edge gets no new routes or policy until the connections return.",
        "manager_phrase": "One site lost contact with the SD-WAN control system; its traffic can continue on existing paths, but changes and failover may be delayed until contact returns.",
        "blast_radius": "this edge: its overlay routes, centralized policy and traffic steering; other sites only if they report the same loss",
        "false_positives": [
            "an operator resetting the edge's control connections on purpose",
            "planned controller maintenance or upgrade",
            "a certificate rotation window",
        ],
    },
    {
        # 2026-11-10 lab outage: the vSmart was shut down; every edge lost its
        # control connection to it, so OMP, centralized policy (and the cflowd
        # flow-export config it carries) and BFD went with it. Stage [6]: the
        # `controller_fan_in` structure gate admits this template only when >=2
        # distinct edges name the SAME controller as the session they lost
        # (scoring.controller_fan_in); the hypothesis note names it. The edges
        # meet each other only on the shared controller address (a rank-7
        # token). Capped at suspected — "possibly because of this controller":
        # the edges agreeing they lost it says the sessions died, not that the
        # controller itself failed rather than a shared path to it; that needs
        # contrast (the edges keeping their other controller sessions) or the
        # controller's own state from an independent observer, which no
        # producer supplies yet (NMS-first D1/T2). Vendor-neutral by kind: Cisco
        # Catalyst SD-WAN (vSmart, vManage, vBond) is the producer today; Versa
        # (Controller/Director), VMware VeloCloud (Gateway/Orchestrator) and
        # Fortinet SD-WAN (FortiManager) would feed the same kinds through their
        # connectors.
        "id": SDWAN_CONTROLLER_UNREACHABLE_TEMPLATE_ID,
        "title": "SD-WAN controller unreachable (many edges lost the same controller)",
        "domain": "ent.wan-edge",
        "seams": ["WAN_SDWAN"],
        "deployment_scope": "hybrid",
        "requires_structure": ["controller_fan_in"],
        "allow_root_cause_confirmed": False,
        "confirm_cap_reason": (
            "confirmed capped to suspected: several edges agree they lost this controller, "
            "but that the controller itself failed (not a shared path to it) needs the "
            "controller's own state or contrast from the edges' other controller sessions "
            "(allow_root_cause_confirmed=false)"),
        "requires": [
            # The anchor: without a control-connection loss the template has
            # nothing to say, and a zero row would displace visible competitors.
            {"kind": "sdwan_control_down|controller_control_connection_loss", "entity_type": "device",
             "anchor": True},
            # What follows from losing the controller: the overlay's tunnels.
            {"kind": "controller_bfd_down|controller_tunnel_state|tunnel_down|tunnel_flap",
             "optional": True},
            # The controller's own state, as its manager reports it.
            {"kind": "controller_device_unreachable", "optional": True},
        ],
        # Empty on purpose (NMS-first D1): the edges' own reports are
        # control_plane, a controller's relay is management_plane, and the
        # general independence gate decides which pair may confirm.
        "required_modalities": [],
        "direction_expect": "controller -> edge control connections -> OMP/policy -> BFD tunnels + flow export",
        "causal_chain": [
            {"stage": "SD-WAN controller", "root": True,
             "witness": "controller_device_unreachable",
             "unobserved_note": "The controller's own state was not seen; the conclusion rests on several edges losing it at once"},
            {"stage": "Edge control connections to the controller",
             "witness": "sdwan_control_down|controller_control_connection_loss",
             "unobserved_note": "No control-connection loss seen"},
            {"stage": "Overlay tunnels (BFD)",
             "witness": "controller_bfd_down|controller_tunnel_state|tunnel_down|tunnel_flap",
             "unobserved_note": "No tunnel or BFD loss seen on these edges"},
        ],
        "verdict": {
            "owner": "sdwan_vendor", "layer": "control-plane (SD-WAN controller)",
            "first_steps": [
                "Check that the controller named in this case is running and that the SD-WAN manager still reaches it. Unreachable from both means restore the controller; reachable from the manager means check the path from the edges.",
                "On one affected edge, list its control connections. One controller gone while the others stay up confirms that controller; all gone points to the edge's own WAN connection.",
                "When the controller is back, confirm that overlay routes and tunnels return on the edges, and that they report again. Any that do not return need their own investigation.",
            ],
        },
        # Conditional on purpose: an edge that still holds a session to a second
        # controller keeps its overlay routes and policy, and no producer tells
        # the engine whether one survived.
        "operator_phrase": "Possibly an SD-WAN controller outage: several edges lost their control connection to the same controller at once. If it was their only controller of that kind, the edges may lose overlay routing and centralized policy, and with them tunnels and policy-driven features such as flow export.",
        "manager_phrase": "The SD-WAN control system may have lost contact with several sites at once; tunnels, traffic steering and traffic reporting can stop until it is back.",
        "blast_radius": "the edges that lost that controller; where it was their only one, their overlay routes, centralized policy (including flow export) and BFD tunnels",
        "false_positives": [
            "planned controller maintenance or upgrade",
            "a shared transport outage at the affected edges' sites (those edges lose every controller, not just this one)",
            "a controller that is up but refusing connections (certificate, clock or allow-list)",
        ],
    },
    {
        "id": "sig.ent.wan-edge.ipsec-rekey-mismatch",
        "title": "IPsec/IKE rekey or crypto proposal mismatch",
        "domain": "ent.wan-edge",
        "seams": ["WAN_SDWAN", "CARRIER_INTERCONNECT"],
        "deployment_scope": "hybrid",
        "requires": [
            {"kind": "ipsec_negotiation_fail|ipsec_sa_rekey_fail", "entity_type": "device"},
            {"kind": "tunnel_flap|tunnel_down", "optional": True},
            {"kind": "probe_loss", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # Routing adjacency churn (not IKE) is the BGP family.
            {"absent": {"kind": "bgp_adjacency_change|bgp_state_anomaly"}, "within_s": 300,
             "else_prefer": "sig.ent.wan-edge.bgp-peer-flap"},
        ],
        "direction_expect": "ike-negotiation -> encrypted-overlay -> site-traffic",
        "verdict": {
            "owner": "netops", "layer": "L3 (IPsec/IKE)",
            "first_steps": [
                "On both gateways, compare IKE and IPsec proposals, lifetimes, PFS group and identities. If one differs from the agreed settings, correct it; if they match, read the negotiation log.",
                "Compare the failure times with the rekey timer. A match points to the renewal; no match points to the peer or the path.",
                "If NAT sits between the gateways, check that UDP 4500 passes in both directions. If only UDP 500 passes, IKE starts but no data follows.",
            ],
        },
        "operator_phrase": "Possible IPsec negotiation fault: the two gateways cannot agree when they build or renew the tunnel. Failures at a fixed interval point to different lifetimes; failure from the start points to different proposals or keys.",
        "manager_phrase": "A secure tunnel may keep failing because its two ends do not agree on settings.",
        "blast_radius": "traffic on the affected encrypted tunnels",
        "false_positives": ["planned crypto policy rollout", "peer maintenance", "one-off packet loss during rekey"],
    },
    {
        "id": "sig.ent.middle-mile.lastmile-circuit-flap",
        "title": "Access circuit link flap",
        "domain": "ent.middle-mile",
        "seams": ["WAN_SDWAN", "CARRIER_INTERCONNECT"],
        "deployment_scope": "hybrid",
        "requires": [
            # Anchor (owner 2026-11-24 audit): a circuit FLAP is the access link
            # changing state; probe loss or a BGP drop alone is generic evidence.
            {"kind": "link_state_change", "entity_type": "interface", "anchor": True},
            {"kind": "probe_loss|bgp_adjacency_change"},
            {"kind": "if_errors|optical_power_low", "optional": True},
        ],
        "required_modalities": ["control_plane", "active_probe"],
        "discriminators": [
            # Pure routing churn without the L1 oscillation is routing instability.
            {"absent": {"kind": "bgp_path_change"}, "within_s": 300,
             "else_prefer": "sig.ent.middle-mile.physical-degradation"},
            # tracker 385: an operator's shutdown is not a carrier's loop flap.
            # Without this the template ties the change-induced sibling at 1.0 and
            # takes the object (owner: carrier) on a grounded WAN seam.
            {"absent": {"kind": "link_state_change", "entity_type": "interface",
                        "attrs": {"link_cause": "admin"}},
             "within_s": 300,
             "else_prefer": ADMIN_LINK_CHANGE_TEMPLATE_ID},
        ],
        "direction_expect": "local-loop -> site-uplink -> whole-site",
        "verdict": {
            "owner": "carrier", "layer": "L1 (last mile)",
            "first_steps": [
                "List every up and down time of the carrier-facing port. Regular or repeated drops point to the circuit; a single drop may be planned carrier work.",
                "Check that the site's router and the carrier's box did not restart at those times. A restart points to power or hardware; without one, test the cable and then the circuit.",
                "If the site's equipment is ruled out, open a carrier ticket with the circuit ID, the list of drop times and the port's error counts.",
            ],
        },
        "operator_phrase": "Possible unstable access link: the port toward the carrier changed state, and checks or routing failed with it. Whether the circuit, the cable or the site's own equipment caused it has not been established.",
        "manager_phrase": "The site's carrier connection may be going up and down, which interrupts the site each time.",
        "blast_radius": "the whole site behind the flapping circuit",
        "false_positives": ["site power events", "planned carrier work", "CPE reboot"],
    },
    {
        "id": "sig.ent.middle-mile.dx-optics-degrade",
        "title": "Physical-layer errors on the cloud interconnect",
        "domain": "ent.middle-mile",
        "seams": ["CARRIER_INTERCONNECT"],
        "deployment_scope": "hybrid",
        "requires": [
            {"kind": "optical_power_low|if_crc", "entity_type": "interface"},
            {"kind": "probe_loss|probe_rtt_anomaly"},
            {"kind": "cloud_health", "optional": True},
        ],
        "required_modalities": ["device_telemetry", "active_probe"],
        "discriminators": [
            # A config/logical fault (VLAN mapping) is the tag-mismatch family.
            {"absent": {"kind": "config_change"}, "within_s": 600,
             "else_prefer": "sig.ent.middle-mile.interconnect-vlan-tag-mismatch"},
        ],
        "direction_expect": "cross-connect(L1) -> interconnect -> cloud-private-path",
        "verdict": {
            "owner": "colo_provider", "layer": "L1 (interconnect optics)",
            "first_steps": [
                "Read transmit and receive light and CRC errors on your port, and ask the provider for the same on theirs. Good transmit on one end and low receive on the other points to a loss between the two readings.",
                "If light is low, ask the colocation team to inspect the connectors and test the cable of that cross-connect. If light is normal at both ends, ask the provider to compare speed and error-correction settings.",
                "If the loss is on the cross-connect, open a colocation ticket with the cross-connect ID, the port and the light levels with their times.",
            ],
        },
        "operator_phrase": "Possible physical fault on the private cloud connection: the port receives corrupted frames or too little light, and checks over it lose packets. Which part is at fault is not established.",
        "manager_phrase": "The dedicated cloud connection may have a physical fault. Where it lies is not yet known.",
        "blast_radius": "all traffic on the degraded interconnect",
        "false_positives": ["one-side-only counter artifacts", "recent re-seating", "provider maintenance"],
    },
    {
        "id": "sig.ent.middle-mile.interconnect-vlan-tag-mismatch",
        "title": "VIF / subinterface VLAN tag mismatch",
        "domain": "ent.middle-mile",
        "seams": ["CARRIER_INTERCONNECT"],
        "deployment_scope": "hybrid",
        "requires": [
            {"kind": "interconnect_peer_unreachable|arp_fail", "entity_type": "device"},
            {"kind": "config_change|cloud_change"},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # Physical-layer evidence wins — optics first.
            {"absent": {"kind": "optical_power_low|if_crc"}, "within_s": 300,
             "else_prefer": "sig.ent.middle-mile.dx-optics-degrade"},
        ],
        "direction_expect": "vlan-mapping -> virtual-interface -> interconnect-peering",
        "verdict": {
            "owner": "netops", "layer": "L2 (interconnect logical circuit)",
            "first_steps": [
                "Compare the VLAN tag on your subinterface with the one on the cloud provider's attachment. A difference is the fault; the same tag means check the peer address.",
                "Check whether the peer address answers ARP on that VLAN. No answer with matching tags means ask the provider to check their side of the handoff.",
                "Compare the subinterface with its configuration before the change. If the tag changed by mistake, restore the agreed one; if it was intended, the provider must change theirs.",
            ],
        },
        "operator_phrase": "Possible VLAN mismatch on the private cloud connection: the port is up but the two ends use different VLAN tags, so the peer never answers. A circuit that is down is a different fault.",
        "manager_phrase": "The dedicated cloud connection may be set up incorrectly after a change.",
        "blast_radius": "the virtual circuit on the affected VLAN/VIF",
        "false_positives": ["provider-side pending provisioning", "intentional re-homing", "stale documentation"],
    },
    {
        "id": "sig.ent.cloud.lb-probe-source-blocked",
        "title": "Cloud LB health probes blocked by policy",
        "domain": "ent.cloud",
        "seams": ["CLOUD_APP"],
        "deployment_scope": "hybrid",
        "requires_related": True,
        "indicative_kinds": ["cloud_flow_log"],
        "requires": [
            {"kind": "lb_target_unhealthy"},
            {"kind": "cloud_flow_reject|fw_probe_denied|cloud_flow_log"},
            {"kind": "config_change|cloud_audit", "optional": True},
        ],
        "required_modalities": ["passive_flow"],
        "discriminators": [
            # Genuinely failing backends are the target-health family.
            {"absent": {"kind": "app_error_rate_high|synthetic_http_fail"}, "within_s": 300,
             "else_prefer": "sig.ent.app.lb-target-health-failure"},
        ],
        "direction_expect": "probe-source-ranges -> security-policy -> target-health",
        "verdict": {
            "owner": "netops", "layer": "L4 (probe path policy)",
            "first_steps": [
                "Send the health-check request directly to a backend marked unhealthy. A good answer means the check is blocked on the way; a bad one means the backend is at fault.",
                "Look for rejected records from the provider's health-check addresses. A record names the rule to review; none means check the health-check port and path.",
                "Compare the security rules with the provider's published health-check ranges. A missing range is the fault: ask the rule's owner to restore it.",
            ],
        },
        "operator_phrase": "Possible blocked health checks: a security rule stops the load balancer's checks, so it marks working servers as failed. If a server also fails when tested directly, the server is at fault instead.",
        "manager_phrase": "The service may be running, but the load balancer cannot confirm it and may stop sending users to it.",
        "blast_radius": "the VIP whose pool is marked down by blocked probes",
        "false_positives": ["backend genuinely down", "probe path/port misconfigured", "asymmetric return path"],
    },
    {
        "id": "sig.ent.cloud.private-endpoint-dns-mismatch",
        "title": "Private endpoint DNS not overriding public name",
        "domain": "ent.cloud",
        "seams": ["CLOUD_APP", "CARRIER_INTERCONNECT"],
        "deployment_scope": "hybrid",
        "requires": [
            {"kind": "dns_answer_mismatch|private_dns_missing", "entity_type": "service"},
            {"kind": "synthetic_http_fail|probe_loss"},
            {"kind": "cloud_change|config_change", "optional": True},
        ],
        "required_modalities": ["active_probe"],
        "discriminators": [
            # Failover steering to a WRONG-but-intended-shape target is the
            # dns-failover family; here the private override is absent entirely.
            {"absent": {"kind": "dns_failover_event"}, "within_s": 300,
             "else_prefer": "sig.ent.app.dns-failover-wrong-target"},
        ],
        "direction_expect": "private-dns-zone -> resolver-path -> private-endpoint",
        "verdict": {
            "owner": "netops", "layer": "L7 (hybrid DNS)",
            "first_steps": [
                "From an affected network, look up the service's DNS name. A public address confirms the fault; the private address means DNS is correct and the endpoint is next.",
                "Check that the private DNS zone is linked to that network. Not linked explains it; linked means look for a missing record.",
                "If the clients are on premises, check that their DNS server forwards this zone to the cloud resolver. If it does not, add the forwarder.",
            ],
        },
        "operator_phrase": "Possible wrong DNS answer for a private service: the name returns the public address, so clients leave the private connection. The private endpoint itself may be healthy.",
        "manager_phrase": "Some systems may be sent to a public address instead of the private connection.",
        "blast_radius": "clients that should use the private endpoint via the affected resolver path",
        "false_positives": ["intended public access", "split-horizon by design", "client cache"],
    },
    {
        "id": "sig.ent.cloud.k8s-pod-ip-exhaustion",
        "title": "Kubernetes pod/subnet IP exhaustion",
        "domain": "ent.cloud",
        "seams": ["CLOUD_APP"],
        "deployment_scope": "hybrid",
        "requires": [
            {"kind": "k8s_ip_alloc_fail|subnet_capacity_exhausted", "entity_type": "service"},
            {"kind": "k8s_pod_pending|k8s_event"},
            {"kind": "deploy_event", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # Ready-pods-zero from readiness/rollout is the endpoint-empty family.
            {"absent": {"kind": "k8s_endpoints_empty"}, "within_s": 300,
             "else_prefer": "sig.ent.cloud.k8s-service-endpoint-empty"},
        ],
        "direction_expect": "ipam-capacity -> pod-scheduling -> service-capacity",
        "verdict": {
            "owner": "app_team", "layer": "L3 (cluster IPAM)",
            "first_steps": [
                "Read the events of a pending pod. A failed address allocation confirms it; insufficient compute points to node capacity instead.",
                "Compare free addresses in the pod subnet with the number of pending pods. None free means the subnet is full; free addresses mean check the network plugin.",
                "If finished or unused pods hold addresses, remove them to restore service first. If none do, the cloud network team must enlarge the range.",
            ],
        },
        "operator_phrase": "Possible shortage of pod addresses: the cluster has no free IP address for new pods, so they stay pending while running pods continue. Pods pending for lack of CPU or memory are a different fault.",
        "manager_phrase": "The application may be unable to grow or restart because the cluster has run out of addresses.",
        "blast_radius": "new/rescheduled pods across the affected cluster/subnet",
        "false_positives": ["node resource pressure", "quota limits", "image pull failures"],
    },
    {
        "id": "sig.ent.cloud.mesh-mtls-cert-rotation-failure",
        "title": "Service-mesh mTLS certificate rotation failure",
        "domain": "ent.cloud",
        "seams": ["CLOUD_APP"],
        "deployment_scope": "hybrid",
        "requires": [
            {"kind": "mesh_cert_rotation_fail|mtls_handshake_fail", "entity_type": "service"},
            {"kind": "app_error_rate_high|k8s_event"},
            {"kind": "cert_expiry_warning", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # North-south edge certificate problems are the tls-cert family.
            {"absent": {"kind": "tls_handshake_fail"}, "within_s": 300,
             "else_prefer": "sig.ent.app.tls-cert-expired"},
        ],
        "direction_expect": "mesh-identity -> sidecar-mtls -> east-west-calls",
        "verdict": {
            "owner": "app_team", "layer": "L6 (mesh identity)",
            "first_steps": [
                "On a failing workload, read the sidecar certificate's expiry and issuer. Expired means the renewal failed; a different issuer means the trust bundle is out of date.",
                "Compare it with a workload that works. Only old pods failing points to missed renewal; every pod failing points to the mesh control plane.",
                "Read the mesh control plane's log for signing errors and check its clock. Restart one affected workload; if it recovers, the rest need the same.",
            ],
        },
        "operator_phrase": "Possible certificate fault inside the service mesh: services reject each other because a renewed certificate or its trust bundle did not reach every workload. The network between them may be working.",
        "manager_phrase": "Internal services may be refusing to talk to each other because their certificates are out of date.",
        "blast_radius": "workload-to-workload calls inside the mesh namespace(s)",
        "false_positives": ["network policy deny", "app auth failure", "control-plane upgrade window"],
    },
]

# v1 P1 backlog — valid, validated catalog entries shipped DISABLED (owner spec:
# "add as valid catalog entries, avoid destabilizing the engine"). Enable per
# family as Layer-2 signal kinds land for them. Kept in a separate list so the
# enabled-set version hash and the fixture-coverage test are unaffected.

# tracker 157 — structural preconditions for the COMPACT backlog lists.
#
# The lists below are comprehensions over positional tuples, so there is no
# per-entry dict to carry a `requires_structure` key; this table is that
# declaration, keyed by the same `sid` the comprehension builds the id from. It
# is the ONE place a disabled family declares its structure, and it is applied
# by every compact list, so enabling a family cannot enable it ungated.
#
# The backlog is NOT neutral with respect to the defect (tracker 157): all 46
# disabled templates declare `seams` and none carried a structural predicate, so
# every family enablement enlarged the exposed surface. The four families here
# are the ones whose CLAIM names a structure their clauses cannot assert.
_BACKLOG_STRUCTURE: dict[str, list[str]] = {
    # A LACP bundle — but the clause alternation admits a bare `if_errors`,
    # which says nothing about a bundle. The lacp_* / lag_* kinds attest it.
    "ent.fabric.lacp-member-blackhole": ["redundancy_group"],
    # An MLAG/vPC PAIR; attested by the mlag_* kinds the clause names.
    "ent.fabric.mlag-vpc-peerlink-issue": ["redundancy_group"],
    # A host bond / switch bundle pair; attested by host_bond_mismatch and
    # lacp_inconsistent.
    "ent.fabric.server-bonding-mode-mismatch": ["redundancy_group"],
    # An interconnect LAG; attested by lag_member_down / lacp_inconsistent.
    "ent.middle-mile.interconnect-lag-member-loss": ["redundancy_group"],
    # The claim is that an OVERLAY exceeds its underlay MTU, but both clauses
    # (size_dependent_loss, tcp_retransmit_high) are equally true of a plain
    # native-path MTU problem. The VXLAN/EVPN/tunnel kinds attest the overlay.
    "ent.fabric.overlay-underlay-mtu-mismatch": ["overlay_encap"],
}

P1_BACKLOG_TEMPLATES: list[dict] = [
    {
        "id": f"sig.{sid}", "title": title, "domain": domain, "enabled": False,
        "seams": list(seams), "deployment_scope": scope, "demo_priority": "p1",
        "requires": [{"kind": req} for req in reqs],
        "requires_structure": _BACKLOG_STRUCTURE.get(sid, []),
        "required_modalities": list(mods),
        "direction_expect": direction,
        "verdict": {"owner": owner, "layer": layer, "first_steps": list(steps)},
        "operator_phrase": op, "manager_phrase": mgr,
        "false_positives": list(fps),
    }
    for (sid, title, domain, seams, scope, reqs, mods, direction, owner, layer, steps, op, mgr, fps) in [
        ("ent.wan-edge.path-asymmetry-return-drop", "Asymmetric routing / return-path drop", "ent.wan-edge",
         ("WAN_SDWAN", "CARRIER_INTERCONNECT", "CLOUD_APP"), "hybrid",
         ("flow_one_directional", "return_path_drop|fw_state_mismatch"), ("passive_flow",),
         "forward-path -> return-path -> sessions", "netops", "L3/L4 (path symmetry)",
         (
             "Compare the forward and return route between the two addresses. Different paths through different firewalls confirm the condition; the same path rules it out.",
             "On the return firewall, look for drops with no matching session. Present means route the replies back through the first firewall; absent means check the next hop.",
         ),
         "Possible loss on the return path: requests leave on one path and replies come back on another, where a firewall drops them. Requests that never arrive are a different fault.",
         "Requests may be reaching a service while its replies are lost on the way back.",
         ("host firewall", "app not listening", "SYN rate limiting", "incomplete flow collection")),
        ("ent.wan-edge.qos-policing-drop", "QoS/policing drops", "ent.wan-edge",
         ("WAN_SDWAN",), "hybrid",
         ("qos_drops|if_discards", "probe_rtt_anomaly|probe_loss"), ("device_telemetry",),
         "qos-class -> prioritized-traffic -> voice/video", "netops", "L2/L3 (QoS)",
         (
             "On the WAN edge, read drops per QoS class and policer. Drops in one class name the policer to review; drops in all classes mean the link is full.",
             "Compare that class's rate with its allowance and with the provider's contract. Above the allowance means resize it or move the application; below it means check the markings.",
         ),
         "Possible drops by a QoS policer: one class of packets exceeds its allowance and is discarded while others pass. Drops in every class point to a full link instead.",
         "Some types of application, such as voice or video, may be degraded by a priority setting.",
         ("endpoint codec issue", "conferencing provider issue", "Wi-Fi impairment")),
        ("ent.wan-edge.sdwan-policy-misroute", "SD-WAN policy sends traffic to wrong path", "ent.wan-edge",
         ("WAN_SDWAN", "CLOUD_APP"), "hybrid",
         ("sdwan_policy_change|path_change", "app_latency_high|probe_rtt_anomaly"), ("control_plane",),
         "sdwan-policy -> path-selection -> app-traffic", "sdwan_vendor", "L3/L4 (SD-WAN policy)",
         (
             "On the SD-WAN controller, compare the application's preferred path with the one it uses now. Different, with the preferred path healthy, points to the policy; preferred path unhealthy means the failover is correct.",
             "Read the last policy change and which sites it covers. If this application was not meant to change, ask its owner to correct it.",
         ),
         "Possible wrong path chosen by SD-WAN policy: an application uses a slower path than intended after a policy change. A failover away from a bad circuit looks the same but is correct behaviour.",
         "An application may be using a slower path than intended.",
         ("DPI/app-ID misclassification", "expected failover", "provider brownout")),
        ("ent.fabric.mlag-vpc-peerlink-issue", "MLAG/vPC peer-link inconsistency", "ent.fabric",
         ("DC_FABRIC",), "onprem_only",
         ("mlag_peerlink_issue|mlag_keepalive_fail", "mac_flap|lacp_inconsistent"), ("control_plane",),
         "mlag-pair -> dual-homed-endpoints -> services", "netops", "L2 (MLAG/vPC)",
         (
             "On both switches, read the peer-link, keepalive and consistency state. Peer link down with keepalive up points to the cables between them; both down points to a switch failure.",
             "If a consistency check failed, compare the setting it names on both switches and correct the one that differs from the design.",
         ),
         "Possible fault between a switch pair (MLAG/vPC): the two switches disagree, so devices connected to both may lose one path. Devices connected to one switch only may be cut off.",
         "A pair of data centre switches may be out of step, which can interrupt devices connected to them.",
         ("server NIC teaming issue", "maintenance", "hypervisor vSwitch issue")),
        ("ent.fabric.lacp-member-blackhole", "LACP member blackholing", "ent.fabric",
         ("DC_FABRIC", "LAN"), "onprem_only",
         ("lacp_member_bad|if_errors", "probe_loss|flow_partial_loss"), ("device_telemetry",),
         "bundle-member -> hashed-flows -> partial-loss", "netops", "L2 (LACP)",
         (
             "Read errors and LACP state on each member of the bundle, on both ends. The member with rising errors or a different state is the one to remove.",
             "Confirm the other members can carry the load, then take that member out. Failures that stop confirm it; failures that continue mean look beyond the bundle.",
         ),
         "Possible bad member in a link bundle: the bundle stays up, but connections placed on one member are lost. A fault on all members would take the bundle down.",
         "Some connections may fail because one of several parallel links is faulty.",
         ("ECMP path issue", "server NIC issue", "sampling bias")),
        ("ent.fabric.storage-network-latency", "Storage/iSCSI/NFS network degradation", "ent.fabric",
         ("DC_FABRIC",), "hybrid",
         ("storage_latency_high|tcp_retransmit_high", "app_latency_high|vm_datastore_warning"), ("device_telemetry",),
         "storage-path -> datastore -> VM/app", "netops", "L2-L4 (storage network)",
         (
             "Compare delay measured on the array with delay measured on the server. High on both points to the array; high on the server only points to the network between them.",
             "On the storage VLAN's ports, check drops, errors and MTU. An MTU difference or rising drops names the port to correct.",
         ),
         "Possible delay on the storage network: servers wait for storage because packets are lost or resent. High delay inside the array itself is a storage fault, not a network one.",
         "Applications may be slow because their storage responds slowly.",
         ("array-side IO saturation", "backup jobs", "VM snapshot consolidation")),
        ("ent.cloud.nat-gateway-route-misconfig", "Cloud NAT route/IGW issue", "ent.cloud",
         ("CLOUD_APP",), "cloud_only",
         ("cloud_egress_fail|route_missing_nexthop", "cloud_flow_log|cloud_health"), ("control_plane",),
         "private-subnet -> nat/igw -> external-dependencies", "netops", "L3 (cloud egress)",
         (
             "In the private subnet's route table, check the default route. Missing, or pointing to a deleted gateway, is the fault; correct means check the NAT gateway itself.",
             "Check that the NAT gateway is available and sits in a subnet with its own route to the internet gateway. If it does not, correct that subnet's route.",
         ),
         "Possible missing route to the internet for private cloud subnets: outgoing connections fail because the subnet has no working route to a NAT gateway. Incoming connections may still work.",
         "Some cloud systems may be unable to reach outside services.",
         ("destination rate limit", "proxy requirement", "missing IAM endpoint permission")),
        ("ent.cloud.nat-connection-limit", "Cloud NAT connection exhaustion", "ent.cloud",
         ("CLOUD_APP",), "cloud_only",
         ("cloud_nat_alloc_fail", "app_conn_fail|flow_timeout"), ("control_plane",),
         "cloud-nat -> outbound-connections -> dependencies", "netops", "L4 (cloud NAT)",
         (
             "Read the NAT gateway's failed allocations and active connections. Failures rising confirm the limit; none rule it out.",
             "Find which hosts and which destination hold the most connections. One application points to missing connection reuse; an even spread means add a gateway or an address.",
         ),
         "Possible cloud NAT limit: the gateway cannot open more connections to one destination, so new ones fail at times. A gateway that is down fails all of them.",
         "Some outgoing cloud connections may fail because a connection limit was reached.",
         ("API provider throttling", "service mesh egress policy", "DNS resolver failure")),
        ("ent.cloud.az-specific-service-impact", "AZ-local impairment", "ent.cloud",
         ("CLOUD_APP",), "cloud_only",
         ("az_health_degraded", "lb_target_unhealthy|probe_loss"), ("control_plane",),
         "one-az -> zonal-dependencies -> service", "cloud_provider", "AZ (zonal)",
         (
             "Compare server health by availability zone. Failures in one zone confirm the pattern; failures spread across zones rule it out.",
             "Read the provider's notices for that zone. If one matches, move load to healthy zones after checking their capacity; if none, check that zone's subnet routes and NAT.",
         ),
         "Possible fault in one cloud availability zone: servers in that zone fail while the others work. Failures in every zone point to the application or the region.",
         "Part of a cloud region may be impaired; copies of the service in other zones may still work.",
         ("uneven deployment", "autoscaling imbalance", "app shard issue")),
        ("ent.cloud.k8s-coredns-failure", "Kubernetes CoreDNS failure", "ent.cloud",
         ("CLOUD_APP",), "hybrid",
         ("k8s_dns_fail", "k8s_pod_restart|dns_latency_high"), ("control_plane",),
         "coredns -> service-discovery -> app-to-app", "app_team", "L7 (cluster DNS)",
         (
             "Check that the CoreDNS pods are running and ready, and read their restart reason. Killed for exceeding its limit means raise the limit; not ready means read their log.",
             "From a pod, look up an internal and an external DNS name. Only external failing points to the upstream resolver; both failing points to CoreDNS.",
         ),
         "Possible DNS fault inside the Kubernetes cluster: pods cannot resolve names although they are running. Names failing outside the cluster as well point to the upstream resolver.",
         "Applications in the cluster may be unable to find the services they depend on.",
         ("application wrong hostname", "external DNS outage", "namespace search path issue")),
        ("ent.cloud.k8s-network-policy-deny", "Kubernetes NetworkPolicy/CNI blocks pod traffic", "ent.cloud",
         ("CLOUD_APP",), "hybrid",
         ("k8s_policy_deny|cni_deny", "k8s_event|config_change"), ("control_plane",),
         "network-policy -> pod-to-pod -> app-components", "app_team", "L3/L4 (CNI policy)",
         (
             "List the network policies that select the receiving pod. None allowing the sender explains the block; one that allows it means check the network plugin.",
             "Compare the policy and the pod labels with their last working version. Correct the label or rule that changed after confirming the intended access.",
         ),
         "Possible block by a Kubernetes network policy: pods are running, but the cluster network refuses connections between them. A pod that is not ready is a different fault.",
         "Parts of an application may be blocked from talking to each other by an internal rule.",
         ("wrong service selector", "app port mismatch", "pod readiness issue")),
        ("ent.app.idp-auth-dependency-failure", "Identity provider / OAuth / JWKS dependency failure", "ent.app",
         ("CLOUD_APP",), "cloud_only",
         ("auth_fail_spike|jwks_fetch_fail", "app_error_rate_high"), ("control_plane",),
         "idp-dependency -> auth/tokens -> logins", "app_team", "L7 (identity)",
         (
             "From the application server, open the identity provider's sign-in and key addresses. No answer points to the provider or the path to it; an answer means read the application's authentication error.",
             "If the error is an unknown key or a clock difference, refresh the cached keys or correct the clock. If it is a wrong client or redirect, review the last sign-in configuration change.",
         ),
         "Possible sign-in fault: the application is running but cannot verify users with its identity provider. Wrong passwords for a few users would not cause this.",
         "Users may be unable to sign in, although the application itself is running.",
         ("password/credential issue", "expired client secret", "conditional access policy change")),
        ("ent.app.backend-timeout", "Backend slow behind load balancer", "ent.app",
         ("CLOUD_APP", "DC_FABRIC"), "hybrid",
         ("lb_target_response_slow|app_latency_high", "app_error_rate_high|synthetic_http_fail"), ("device_telemetry",),
         "lb -> backend-response-time -> users", "app_team", "L7 (backend latency)",
         (
             "On the load balancer, read response time per backend. One slow backend points to that server; all slow points to a shared dependency, usually the database.",
             "Check database delay and connections for the slow period. If they are normal, compare response time on servers with and without the last release; a difference points to the release, the time alone does not.",
         ),
         "Possible slow application server: the load balancer reaches it, but it answers too late and the request times out. Lost packets on the path would point to the network instead.",
         "The application may be slow or failing because its servers respond too slowly.",
         ("NAT exhaustion", "WAF block", "client-side timeout too low")),
        ("ent.app.db-dependency-saturation", "Database dependency saturation looks like network issue", "ent.app",
         ("CLOUD_APP", "DC_FABRIC"), "hybrid",
         ("db_saturation|db_latency_high", "app_error_rate_high|app_latency_high"), ("device_telemetry",),
         "db-dependency -> app-latency -> users", "app_team", "L7 (database)",
         (
             "On the database, read connections, CPU, disk wait and the slowest queries for the same minutes. Connections at the limit or one dominant query names the next step for the database owner.",
             "Compare network delay to the database with its query time. High network delay means investigate the path; normal delay means stay with the database.",
         ),
         "Possible overloaded database: queries wait, and the applications that use it look slow. If delay on the network path to the database is normal, the network is not the cause.",
         "Applications may be slow because the database they use is overloaded.",
         ("storage network latency", "firewall idle timeout", "app memory leak")),
        ("ent.security.proxy-swg-egress-failure", "Proxy/SWG egress outage", "ent.security",
         ("WAN_SDWAN", "CLOUD_APP"), "hybrid",
         ("proxy_fail|swg_health_degraded", "synthetic_http_fail|dns_failure_rate"), ("control_plane",),
         "proxy-path -> saas/internet -> users", "netops", "L7 (secure web gateway)",
         (
             "Open the same site through the proxy and, from a permitted host, without it. Only the proxy failing confirms it; both failing points to the internet connection or the site.",
             "Read the proxy's health and its error for one failed request. Overload, authentication and inspection failures each name the next team action.",
         ),
         "Possible fault in the web proxy: internet access fails for users who go through it. If the same site fails without the proxy, the site or the internet connection is at fault.",
         "Users may be unable to reach internet services because the web security gateway is failing.",
         ("SaaS outage", "DNS resolver issue", "client VPN issue")),
    ]
]
BUILTIN_TEMPLATES.extend(P1_BACKLOG_TEMPLATES)

# Wave-2 v1/v2 backlog (owner spec batch 2 — failure-signature-catalog-wave2.md
# carries the full evidence contracts). Same compact disabled-entry pattern.
W2_BACKLOG_TEMPLATES: list[dict] = [
    {
        "id": f"sig.{sid}", "title": title, "domain": domain, "enabled": False,
        "seams": list(seams), "deployment_scope": scope, "demo_priority": "p2",
        "requires": [{"kind": req} for req in reqs],
        "requires_structure": _BACKLOG_STRUCTURE.get(sid, []),
        "required_modalities": list(mods),
        "direction_expect": "", "verdict": {"owner": owner, "layer": layer, "first_steps": list(steps)},
        "operator_phrase": op, "manager_phrase": mgr,
    }
    for (sid, title, domain, seams, scope, reqs, mods, owner, layer, steps, op, mgr) in [
        ("ent.access.pmtud-blackhole", "Campus PMTUD / MTU blackhole", "ent.access", ("LAN", "WAN_SDWAN"), "hybrid",
         ("size_dependent_loss", "tcp_retransmit_high|app_large_transfer_fail"), ("active_probe",), "netops", "L3 (PMTUD)",
         (
             "Between the two hosts, send packets of 1500 bytes and smaller with fragmentation disabled. The largest size that passes is the real limit; if all sizes fail, this is not an MTU fault.",
             "Find the first router whose MTU is below that of its neighbours. Correct it to the design value; if it cannot change, permit ICMP \"fragmentation needed\" or lower the TCP MSS.",
         ),
         "Possible MTU problem inside the campus: small packets pass, but full-size packets are dropped and the sender is never told. If small packets are lost too, look for a different fault.",
         "Large transfers may stall while small requests still work."),
        ("ent.access.duplex-speed-mismatch", "Speed/duplex mismatch", "ent.access", ("LAN",), "onprem_only",
         ("if_fcs_align_errors|if_errors", "lldp_neighbor_change"), ("device_telemetry",), "netops", "L1 (link settings)",
         (
             "On both ends, read the configured and actual speed and duplex. A difference is the fault; matching settings mean replace the cable next.",
             "Set both ends to negotiate automatically, or both to the same fixed values. Errors that stop rising confirm the fix.",
         ),
         "Possible speed or duplex mismatch: one end of a link is fixed and the other negotiates, so frames collide and transfers are slow. A bad cable also causes errors, but usually on both ends.",
         "One network link may be slow because its two ends use different settings."),
        ("ent.access.nac-radius-auth-outage", "802.1X / NAC / RADIUS admission failure", "ent.access", ("LAN", "CLOUD_APP"), "hybrid",
         ("radius_auth_fail_spike", "client_onboarding_fail"), ("control_plane",), "netops", "L2 (admission control)",
         (
             "On the switch, read the login method and the failure reason. If the method uses RADIUS (802.1X), timeouts mean the RADIUS server or the path to it; rejects mean the account, its credentials or the policy.",
             "On timeouts, check the RADIUS service and its second server. On rejects, read the server log for one failed client; the reason it gives names the account or policy to correct.",
         ),
         "Possible network login fault: devices cannot join because the RADIUS server does not answer or refuses them. Devices already joined continue until they must log in again.",
         "New or reconnecting devices may be unable to join the network."),
        ("ent.wan-edge.bfd-false-failover", "BFD instability causing false route failover", "ent.wan-edge",
         ("WAN_SDWAN", "CARRIER_INTERCONNECT"), "hybrid",
         ("bfd_session_flap", "path_change|bgp_adjacency_change"), ("control_plane",), "netops", "L3 (BFD)",
         (
             "Compare the BFD drop times with errors and loss on the same path. Both present means a real path fault; BFD alone points to its timers or a busy router.",
             "Read the BFD interval and multiplier on both ends and the router's load. A very short interval on a busy router explains it: agree a longer one with the peer.",
         ),
         "Possible false failover: fast failure detection (BFD) declares a path dead although it still works. Loss on the path at the same time means the failover was correct.",
         "The network may be switching paths unnecessarily, which causes short interruptions."),
        ("ent.wan-edge.mpls-vrf-rt-mismatch", "MPLS VRF / route-target membership mismatch", "ent.wan-edge",
         ("WAN_SDWAN", "CARRIER_INTERCONNECT"), "hybrid",
         ("vrf_route_missing", "config_change|route_advertisement_change"), ("control_plane",), "carrier", "L3 (MPLS VPN)",
         (
             "On the edge router, compare the VRF's import and export route targets with the design and the far site. A difference is the fault; a match means ask the carrier for their router's values.",
             "Check whether the missing routes appear in another VRF. If they do, the carrier or edge placed them in the wrong one: give the carrier the VRF, the route and the time.",
         ),
         "Possible VPN membership error on the MPLS network: one VRF misses routes because route targets differ between routers. Every VRF affected points to the MPLS network itself.",
         "One business network may be cut off from other sites while the rest works."),
        ("ent.wan-edge.appid-classification-drift", "SD-WAN application-ID drift", "ent.wan-edge", ("WAN_SDWAN",), "hybrid",
         ("appid_mismatch", "path_change"), ("control_plane",), "sdwan_vendor", "L7 (app identification)",
         (
             "On the edge, read how a current session of the application is classified. The wrong name confirms the fault; the right name means check the policy.",
             "Compare the recognition signature version on the edge and the controller. If they differ, compare the name each version gives to the same application; a different name explains the fault.",
         ),
         "Possible wrong application recognition: the SD-WAN edge treats an application as another one and gives it the wrong path. A policy change would move correctly recognised applications instead.",
         "An application may be using the wrong WAN path because it is not recognised."),
        ("ent.fabric.anycast-gateway-inconsistency", "Distributed/anycast gateway inconsistency", "ent.fabric", ("DC_FABRIC",), "onprem_only",
         ("anycast_gw_inconsistent", "arp_fail|probe_loss"), ("control_plane",), "netops", "L3 (anycast gateway)",
         (
             "Compare the shared gateway's address, MAC address and VRF on an affected leaf and a working one. The setting that differs is the fault; no difference means check the host's own ARP entry.",
             "On the affected leaf, check that it has an entry for a failing host. Missing means the leaf did not learn it; present means follow the path to the destination.",
         ),
         "Possible gateway difference between leaf switches: the shared default gateway is wrong or missing on one leaf, so only hosts on that leaf are affected.",
         "Some data centre systems may lose their gateway while others work."),
        ("ent.fabric.overlay-underlay-mtu-mismatch", "Overlay-underlay MTU mismatch", "ent.fabric", ("DC_FABRIC",), "hybrid",
         ("size_dependent_loss", "tcp_retransmit_high"), ("active_probe",), "netops", "L3 (overlay MTU)",
         (
             "Read the MTU on every leaf-to-spine connection. Any one below the host MTU plus 50 bytes is the fault; all large enough rules this out.",
             "Send a full-size packet between two leaves outside the overlay, with fragmentation disabled. Failure confirms the underlay; success means compare the overlay settings.",
         ),
         "Possible MTU too small for VXLAN: the added 50 bytes make full-size packets too large for the links below, which drop them. Small packets pass.",
         "Large transfers between some virtual networks may stall."),
        ("ent.fabric.tcam-fib-exhaustion", "TCAM/FIB resource exhaustion / partial programming", "ent.fabric", ("DC_FABRIC",), "onprem_only",
         ("hw_resource_exhausted", "route_programming_fail"), ("device_telemetry",), "netops", "hardware (forwarding resources)",
         (
             "Read hardware table use for routes and access rules on the switch. At the limit, with failed installs, confirms it; well below the limit rules it out.",
             "Compare the number of routes and rules with last week. A sudden rise names what to remove or summarise.",
         ),
         "Possible full hardware table on a switch: new routes or rules are accepted by software but not installed in hardware, so only some destinations fail.",
         "A switch may have run out of capacity for routes or rules, which affects some connections only."),
        ("ent.middle-mile.expressroute-arp-unresolved", "ExpressRoute ARP unresolved / L2 adjacency issue", "ent.middle-mile",
         ("CARRIER_INTERCONNECT",), "hybrid",
         ("interconnect_peer_unreachable|arp_fail", "bgp_state_anomaly"), ("control_plane",), "netops", "L2 (ER adjacency)",
         (
             "In Azure, read the ExpressRoute ARP table for the peering. No entry for your router means the VLAN or cabling to the provider is wrong; an entry present means check BGP next.",
             "Compare VLAN ID, peer address and mask on your router with the ExpressRoute peering. Correct the one that differs; if they match, ask the connectivity provider to check their handoff.",
         ),
         "Possible layer 2 fault on the Azure ExpressRoute connection: your router and Microsoft's do not learn each other's MAC address, so BGP cannot start.",
         "The private connection to Azure may be down."),
        ("ent.middle-mile.gcp-proxy-arp-wrong-mac", "GCP Partner Interconnect wrong-MAC learning", "ent.middle-mile",
         ("CARRIER_INTERCONNECT",), "hybrid",
         ("arp_wrong_mac", "interconnect_peer_unreachable"), ("control_plane",), "netops", "L2 (partner interconnect)",
         (
             "On your router, compare the MAC address learned for the Google peer with the one the partner gives. Different means something else answers; the same means look at the attachment.",
             "Find that MAC address on your switches and disable proxy ARP on its owner. The peer answering afterwards confirms the fix.",
         ),
         "Possible wrong MAC address learned on the Google Partner Interconnect: another device answers for the peer's address, so packets go to the wrong place.",
         "The private connection to Google Cloud may be sending data to the wrong device."),
        ("ent.cloud.lb-backend-bind-mismatch", "Backend not bound to LB IP/port / guest-agent route issue", "ent.cloud",
         ("CLOUD_APP",), "cloud_only",
         ("lb_backend_not_bound", "lb_target_unhealthy"), ("control_plane",), "app_team", "L4 (backend binding)",
         (
             "On a backend, list the address and port the application listens on. Only 127.0.0.1, or another port, is the fault; the right address means check the local firewall.",
             "If the load balancer keeps its own address in the packet, check that the backend accepts that address. If it does not, restore the guest agent or its local route.",
         ),
         "Possible server not listening for load-balanced requests: the application runs but accepts connections only on a local or different address. A stopped application is a different fault.",
         "The application may be running but not set up to receive users from its load balancer."),
        ("ent.cloud.k8s-ingress-class-drift", "Ingress/service annotations or class drift", "ent.cloud", ("CLOUD_APP",), "hybrid",
         ("ingress_class_mismatch", "k8s_event|deploy_event"), ("control_plane",), "app_team", "L7 (ingress config)",
         (
             "Read the ingress object's class and address. No address, or a class with no controller, is the fault; an address present means check the service behind it.",
             "Compare the object with its last working version. If the class or an annotation changed, ask the application team to restore it; if nothing did, check that the controller is running.",
         ),
         "Possible ingress not handled by any controller: its class or annotations no longer match, so the route to the application is never built.",
         "The application may be running but not published to users."),
        ("ent.wan-edge.internet-pmtud-blackhole", "Internet PMTUD blackhole", "ent.wan-edge",
         ("WAN_SDWAN", "CARRIER_INTERCONNECT"), "hybrid",
         ("size_dependent_loss", "tcp_retransmit_high"), ("active_probe",), "isp", "L3 (internet PMTUD)",
         (
             "To a failing internet destination, send packets from 1500 bytes downwards with fragmentation disabled. The largest that passes is the path limit; a lower limit than on other destinations confirms the pattern.",
             "Check whether your firewall drops incoming ICMP \"fragmentation needed\". If it does, permit it; if not, lower the TCP MSS on the internet edge.",
         ),
         "Possible MTU problem on an internet path: large packets are dropped and the sender is not told, so pages or uploads stall. If small packets are lost too, look for a different fault.",
         "Some internet services may stall on large transfers while small requests work."),
        ("ent.fabric.mac-mobility-storm", "Excessive MAC mobility / live-migration churn", "ent.fabric", ("DC_FABRIC",), "onprem_only",
         ("evpn_mac_move", "mac_flap"), ("control_plane",), "netops", "L2 (endpoint mobility)",
         (
             "Compare the MAC moves with the virtualisation platform's migration log. A match means slow the migrations; no match means look for a loop or duplicate address.",
             "Check that moved hosts are reachable once the moves stop. If one is not, clear its entry on the old leaf.",
         ),
         "Possible excess of workload moves: virtual machines move between hosts faster than the fabric can update their location. One address moving without a migration points to a loop.",
         "Data centre systems may be briefly unreachable while many workloads move."),
        ("ent.fabric.arp-nd-suppression-stale", "Stale ARP/ND suppression cache", "ent.fabric", ("DC_FABRIC",), "onprem_only",
         ("arp_suppression_stale", "arp_fail"), ("control_plane",), "netops", "L2 (ARP suppression)",
         (
             "On the failing leaf, compare the stored location and MAC address of the host with its real ones. Different confirms the old entry; the same rules it out.",
             "Clear that one entry and test the host again. Recovery confirms it; if the old entry returns, check the leaf that still advertises it.",
         ),
         "Possible old address entry on a leaf switch: it still answers for a host that has moved, so packets go to the previous location.",
         "A system that moved within the data centre may be unreachable from some places."),
        ("ent.fabric.microburst-buffer-drop", "Microburst / buffer exhaustion", "ent.fabric", ("DC_FABRIC",), "onprem_only",
         ("queue_burst_drops", "app_latency_high"), ("device_telemetry",), "netops", "L2 (buffers)",
         (
             "Read queue drops and peak buffer use on the suspected port. Drops with a low average load confirm bursts; no drops rule out this port.",
             "Find what sends at those moments. If it is a backup or another scheduled job, spread it out; if many servers answer one at once, move that application to another queue.",
         ),
         "Possible short bursts overflowing a switch buffer: packets are lost in milliseconds although average load looks normal. Constant high load is ordinary congestion.",
         "Some delay-sensitive applications may see brief interruptions during short peaks."),
        ("ent.fabric.server-bonding-mode-mismatch", "Server NIC team / host-bonding mismatch", "ent.fabric",
         ("DC_FABRIC", "LAN"), "onprem_only",
         ("host_bond_mismatch", "lacp_inconsistent"), ("control_plane",), "app_team", "L2 (host bonding)",
         (
             "Compare the server's teaming mode with the switch ports it uses. LACP on one side only is the fault; matching modes mean check each cable.",
             "Confirm only this server is affected. If others on the switch are as well, investigate the switch instead.",
         ),
         "Possible mismatch between a server's network teaming and the switch: one server's connections fail at random. Several servers on the same switch failing points to the switch.",
         "One server may be losing some connections because of its network settings."),
        ("ent.fabric.adc-probe-source-block", "On-prem ADC/NVA LB probe-source blocked", "ent.fabric",
         ("DC_FABRIC", "CLOUD_APP"), "hybrid",
         ("lb_target_unhealthy", "fw_probe_denied"), ("control_plane",), "netops", "L4 (ADC monitor path)",
         (
             "From the load balancer's own monitoring address, request the health page of a server marked down. No answer, while other hosts get one, confirms the block; a bad answer means the server is at fault.",
             "Check the server's local firewall and the firewall between them for that address. If a rule refuses it, ask the rule's owner to restore the intended access; if none does, check the health page itself.",
         ),
         "Possible blocked health checks from a local load balancer: a firewall stops the checks, so working servers are marked down.",
         "The service may be running, but the load balancer cannot confirm it."),
        ("ent.middle-mile.interconnect-jumbo-mtu-mismatch", "Private interconnect jumbo/MTU mismatch", "ent.middle-mile",
         ("CARRIER_INTERCONNECT",), "hybrid",
         ("size_dependent_loss", "tcp_retransmit_high"), ("active_probe",), "netops", "L2/L3 (interconnect MTU)",
         (
             "Compare the MTU on your router, the provider's circuit and the cloud attachment. The lowest value is the real limit; all equal rules this out.",
             "Set both ends to that limit, or lower the TCP MSS, then repeat a large transfer to confirm.",
         ),
         "Possible MTU mismatch on the private cloud connection: large packets are dropped although the connection and its routing are up. If small packets are lost too, look for a different fault.",
         "Large transfers over the private cloud connection may stall."),
        ("ent.middle-mile.tgw-route-propagation-missing", "Transit-gateway / hub route propagation missing", "ent.middle-mile",
         ("CARRIER_INTERCONNECT", "CLOUD_APP"), "hybrid",
         ("hub_route_propagation_missing", "probe_loss|cloud_flow_log"), ("control_plane",), "netops", "L3 (transit hub)",
         (
             "On the hub, compare the attachment's route-table association and propagation with a working attachment. Propagation missing is the fault; present means check the attached network's own route table.",
             "Confirm that only this attachment is affected. If all are, investigate the hub itself.",
         ),
         "Possible missing route at the cloud hub: one network is attached to the transit gateway, but its routes are not passed to the others.",
         "One cloud network may be cut off from the others."),
        ("ent.middle-mile.provider-maintenance-impact", "Provider/cloud-edge maintenance impact", "ent.middle-mile",
         ("CARRIER_INTERCONNECT",), "hybrid",
         ("provider_maintenance_overlap", "probe_loss|probe_rtt_anomaly"), ("control_plane",), "carrier", "provider (external)",
         (
             "Compare the start and end of the failure with the provider's notice and the circuits it lists. This circuit listed, with matching times, supports it; not listed means look for another cause.",
             "Ask the provider to confirm the work affected your circuit. If they say no, check your own side for changes in the same minutes.",
         ),
         "Possible effect of provider maintenance: the failure falls inside work announced by the provider. Matching times alone do not prove it.",
         "The interruption may be caused by a provider's planned work."),
        ("ent.middle-mile.interconnect-lag-member-loss", "Private interconnect bundle member loss", "ent.middle-mile",
         ("CARRIER_INTERCONNECT",), "hybrid",
         ("lag_member_down|lacp_inconsistent", "flow_partial_loss"), ("device_telemetry",), "carrier", "L2 (interconnect LAG)",
         (
             "On both ends, read each member's state and error count. The member that is down or has a rising error count is the one to remove.",
             "Confirm the rest can carry the load, then take it out and test a failing connection again. Open a provider ticket with the member's circuit ID.",
         ),
         "Possible failed member in the private cloud connection's bundle: the bundle stays up with less capacity, and connections on the bad member may fail.",
         "The private cloud connection may be running with reduced capacity."),
        ("ent.cloud.node-pressure-notready", "Node pressure / NotReady churn", "ent.cloud", ("CLOUD_APP",), "hybrid",
         ("k8s_node_notready|node_pressure", "k8s_pod_pending|lb_target_unhealthy"), ("control_plane",), "app_team", "node (capacity)",
         (
             "Read the node's conditions. Memory or disk pressure names what to free; no recent report means check the node and its agent.",
             "Confirm that the failed pods ran on that node. If they ran on several, look for a shared cause instead.",
         ),
         "Possible unhealthy cluster node: Kubernetes moves pods off a node that is short of memory or disk, or stopped reporting. The application itself may be sound.",
         "Some copies of a service may be restarting because a server under them is unhealthy."),
        ("ent.cloud.api-rate-limit-throttling", "Dependency/API throttling masquerading as outage", "ent.cloud",
         ("CLOUD_APP",), "hybrid",
         ("api_throttle_429", "app_error_rate_high"), ("control_plane",), "app_team", "L7 (dependency quota)",
         (
             "Count the 429 answers and compare the call rate with the agreed limit. Above the limit confirms it; below it means ask the provider whether the limit changed.",
             "Check whether the application retries immediately. If it does, ask its team to add a growing delay before asking for a higher limit.",
         ),
         "Possible request limit reached: another service refuses calls because the application sends too many (error 429). Lost packets would not produce that answer.",
         "An application may be failing because a service it uses is limiting its requests."),
        ("ent.cloud.secret-config-drift", "Secret / config drift after deploy", "ent.cloud", ("CLOUD_APP",), "hybrid",
         ("deploy_event|config_change", "app_error_rate_high|k8s_event"), ("control_plane",), "app_team", "L7 (release config)",
         (
             "Compare the settings and secret versions of the failing release with the last working one. The missing or changed item is the next thing for the application team to correct.",
             "If the old version still works with the same dependencies, the release explains the failure and the application team decides on a rollback.",
         ),
         "Possible fault in a new release's configuration: the new version starts with a wrong or missing setting or secret. If the old version fails as well, look for a shared dependency.",
         "An application may be failing because of a recent configuration change."),
        ("ent.cloud.private-dns-forwarding-loop", "Conditional forwarder / hybrid private-DNS loop", "ent.cloud",
         ("CLOUD_APP", "CARRIER_INTERCONNECT"), "hybrid",
         ("dns_forwarding_loop|dns_failure_rate", "private_dns_missing"), ("control_plane",), "netops", "L7 (hybrid DNS)",
         (
             "Follow one failing private name through each DNS resolver's forwarding rule. A rule that points back to an earlier resolver is the loop; none means the zone is missing at the last one.",
             "Change the last resolver to answer the zone itself. The name resolving on both sides confirms the fix.",
         ),
         "Possible DNS forwarding loop: two resolvers send the same private name to each other until the query times out. Public names still resolve.",
         "Some internal names may not resolve."),
    ]
]
BUILTIN_TEMPLATES.extend(W2_BACKLOG_TEMPLATES)

# ---------------------------------------------------------------------------
# Wave 3 (owner spec batch 3 — failure-signature-catalog-wave3.md): 7 new
# fault-boundary families ENABLED, 3 backlog promotions (owner P0), 7 new
# backlog. Uniqueness contract: every entry differs from its nearest reserved
# neighbor in fault boundary + required evidence; the neighbor is recorded
# machine-readably in the discriminator's else_prefer.
WAVE3_TEMPLATES: list[dict] = [
    {
        "id": "sig.ent.access.stp-loop-broadcast-storm",
        "title": "STP loop / broadcast storm",
        "domain": "ent.access",
        "seams": ["LAN", "DC_FABRIC"],
        "deployment_scope": "onprem_only",
        "requires": [
            {"kind": "stp_topology_change", "entity_type": "device"},
            {"kind": "broadcast_storm|mac_move_spike"},
            {"kind": "device_resource_anomaly|if_util_high", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # A contained TC event without storm load is the existing TC family.
            {"absent": {"kind": "link_state_change"}, "within_s": 300,
             "else_prefer": "sig.ent.access.stp-topology-change"},
        ],
        "direction_expect": "l2-loop -> bridge-domain -> site/vlan-meltdown",
        "verdict": {
            "owner": "netops", "layer": "L2 (STP/loop)",
            "first_steps": [
                "On the switches in the VLAN, read the broadcast rate per port. The two ports with the highest incoming rate are on the loop; one port only points to a faulty host.",
                "On those ports, check what was connected or changed last. An unmanaged switch, or a second cable between the same places, confirms the loop; nothing new means follow each port to its far end.",
                "Confirm the port is not the only uplink, disable it, and check that the broadcast rate falls. If it does not, re-enable it and follow the other port.",
            ],
        },
        "operator_phrase": "Possible layer 2 loop: broadcast frames circulate and multiply, which loads every port and switch in the VLAN. High broadcast without topology changes points to one faulty host instead.",
        "manager_phrase": "A local network segment may be flooded, which can slow or stop everything connected to it.",
        "blast_radius": "the affected VLAN/site bridge domain",
        "false_positives": ["maintenance reconvergence", "mass vMotion"],
    },
    {
        "id": "sig.ent.security.fw-aa-session-owner-mismatch",
        # tracker 157 — an active/active firewall pair; attested by the
        # fw_session_owner_mismatch / fw_ha_sync_fail kinds.
        "requires_structure": ["redundancy_group"],
        "title": "Firewall active/active session-owner mismatch",
        "domain": "ent.security",
        "seams": ["LAN", "WAN_SDWAN", "DC_FABRIC", "CLOUD_APP"],
        "deployment_scope": "hybrid",
        "requires": [
            {"kind": "fw_session_owner_mismatch|fw_ha_sync_fail", "entity_type": "device"},
            {"kind": "flow_asymmetry|fw_session_drop"},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # A role CHANGE (failover) is the drift family; here both stay active.
            {"absent": {"kind": "fw_ha_state_change"}, "within_s": 300,
             "else_prefer": "sig.ent.security.fw-ha-failover-drift"},
        ],
        "direction_expect": "cluster-members -> session-ownership -> asymmetric-flows",
        "verdict": {
            "owner": "netops", "layer": "L4 (firewall cluster state)",
            "first_steps": [
                "For one failing connection, find which unit holds the session and which one drops the reply. Different units confirm it; the same unit means read its drop reason.",
                "Read session synchronisation between the units. Not in sync means repair the connection between them first; in sync means check how packets are shared between the units.",
                "Correct the routing or hashing so both directions use one unit, then repeat the connection. If it still fails, read the firewall policy it meets.",
            ],
        },
        "operator_phrase": "Possible session mismatch in an active/active firewall pair: the reply reaches the unit that does not know the session, which drops it.",
        "manager_phrase": "Some connections through a firewall pair may fail while others work.",
        "blast_radius": "flows hashed across the misaligned cluster members",
        "false_positives": ["upstream route asymmetry without a firewall issue", "host stateful filter"],
    },
    {
        "id": "sig.ent.security.proxy-pac-wpad-failure",
        "title": "Proxy PAC/WPAD distribution failure",
        "domain": "ent.security",
        "seams": ["WAN_SDWAN", "CLOUD_APP"],
        "deployment_scope": "hybrid",
        "requires": [
            {"kind": "pac_fetch_fail|wpad_lookup_fail", "entity_type": "service"},
            {"kind": "synthetic_http_fail|app_error_rate_high"},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # The proxy itself being down is the egress-outage family.
            {"absent": {"kind": "proxy_fail|swg_health_degraded"}, "within_s": 300,
             "else_prefer": "sig.ent.security.proxy-swg-egress-failure"},
        ],
        "direction_expect": "pac/wpad-delivery -> client-proxy-config -> saas-paths",
        "verdict": {
            "owner": "netops", "layer": "L7 (proxy discovery)",
            "first_steps": [
                "From an affected client, open the proxy settings (PAC) address. No answer or an error is the fault; a correct file means check that the client uses it.",
                "Set the proxy by hand on one client. If browsing works, the proxy is healthy and only the delivery failed; if not, investigate the proxy.",
                "Check the name record and web server that deliver the file, and what changed on them last.",
            ],
        },
        "operator_phrase": "Possible fault in proxy settings delivery: clients cannot fetch the file that tells them which proxy to use. The proxy itself may be healthy.",
        "manager_phrase": "Some users may be unable to browse because their proxy settings are missing.",
        "blast_radius": "clients depending on the failed PAC/WPAD path",
        "false_positives": ["browser cache", "client VPN split tunnel"],
    },
    {
        "id": "sig.ent.cloud.private-dns-ruleset-gap",
        "title": "Private DNS forwarding ruleset gap",
        "domain": "ent.cloud",
        "seams": ["CLOUD_APP", "CARRIER_INTERCONNECT"],
        "deployment_scope": "hybrid",
        "requires": [
            {"kind": "dns_forward_ruleset_gap", "entity_type": "service"},
            {"kind": "fqdn_probe_fail|synthetic_http_fail"},
            {"kind": "cloud_change", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # Recursion/bouncing between resolvers is the forwarding-LOOP family.
            {"absent": {"kind": "dns_forwarding_loop"}, "within_s": 300,
             "else_prefer": "sig.ent.cloud.private-dns-forwarding-loop"},
        ],
        "direction_expect": "forwarding-ruleset -> private-zone-resolution -> app-dependencies",
        "verdict": {
            "owner": "netops", "layer": "L7 (cloud DNS forwarding)",
            "first_steps": [
                "Check that the DNS forwarding ruleset is linked to the affected network and has a rule for the failing domain. Either one missing is the fault; both present means test the resolver it names.",
                "From that network, send the DNS query directly to the resolver in the rule. An answer means the rule is not applied; no answer means the path to that resolver is blocked.",
            ],
        },
        "operator_phrase": "Possible missing DNS forwarding rule in the cloud: private names fail in one network because no rule sends them to the right resolver. Public names still resolve.",
        "manager_phrase": "Some cloud systems may be unable to find internal services by name.",
        "blast_radius": "private-zone lookups from the unlinked networks",
        "false_positives": ["missing private zone record", "security rule blocking DNS"],
    },
    {
        "id": "sig.ent.cloud.lb-probe-semantics-mismatch",
        "title": "LB health-check protocol / host-header mismatch",
        "domain": "ent.cloud",
        "seams": ["CLOUD_APP"],
        "deployment_scope": "hybrid",
        "requires": [
            {"kind": "lb_probe_semantics_mismatch", "entity_type": "service"},
            {"kind": "lb_target_unhealthy"},
            {"kind": "config_change", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # Probes DENIED before evaluation is the source-blocked family.
            {"absent": {"kind": "cloud_flow_reject|fw_probe_denied"}, "within_s": 300,
             "else_prefer": "sig.ent.cloud.lb-probe-source-blocked"},
            # Backends genuinely failing is the target-health family.
            {"absent": {"kind": "app_error_rate_high|synthetic_http_fail"}, "within_s": 300,
             "else_prefer": "sig.ent.app.lb-target-health-failure"},
        ],
        "direction_expect": "probe-definition -> health-evaluation -> pool-state",
        "verdict": {
            "owner": "app_team", "layer": "L7 (probe semantics)",
            "first_steps": [
                "Compare the health check's protocol, port, path and host name with what the backend serves. The item that differs is the fault; if all match, look for a filter.",
                "Send the same request by hand to one backend. A redirect or error for that host name or path confirms it; a good answer rules it out.",
                "Correct the health check, not the servers, and confirm that they return to healthy.",
            ],
        },
        "operator_phrase": "Possible wrong health check: the load balancer asks for a page, name or port the servers do not serve, so it marks working servers as failed.",
        "manager_phrase": "The service may be running while its load balancer treats it as failed.",
        "blast_radius": "the pool behind the mis-probed VIP",
        "false_positives": ["real backend latency", "DNS failure to the backend name"],
    },
    {
        "id": "sig.ent.cloud.lb-snat-hotspot-imbalance",
        "title": "LB SNAT hot-spot imbalance",
        "domain": "ent.cloud",
        "seams": ["CLOUD_APP"],
        "deployment_scope": "cloud_only",
        "requires": [
            {"kind": "snat_member_hotspot", "entity_type": "service"},
            {"kind": "app_conn_fail|flow_timeout"},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # Uniform exhaustion is the NAT-capacity family.
            {"absent": {"kind": "nat_alloc_fail|cloud_nat_alloc_fail"}, "within_s": 300,
             "else_prefer": "sig.ent.security.nat-snat-exhaustion"},
        ],
        "direction_expect": "member-snat-allocation -> outbound-flows -> dependencies",
        "verdict": {
            "owner": "app_team", "layer": "L4 (SNAT distribution)",
            "first_steps": [
                "Read outgoing (SNAT) allocations per server. One at the limit confirms the imbalance; all near it means the pool is too small.",
                "On that server, find which connections stay open and to where. Missing connection reuse is for the application team; uneven sharing means the outbound rules need changing.",
            ],
        },
        "operator_phrase": "Possible uneven use of outgoing ports: one server behind the load balancer has used all of its ports while others have many free. Every server at its limit is a shortage instead.",
        "manager_phrase": "Some outgoing connections may fail from part of the application's servers.",
        "blast_radius": "outbound flows from the hot-spotted members",
        "false_positives": ["destination throttling", "app connection pool bug"],
    },
    {
        "id": "sig.ent.security.waf-body-limit-block",
        "title": "WAF body-inspection-limit block",
        "domain": "ent.security",
        "seams": ["CLOUD_APP"],
        "deployment_scope": "hybrid",
        "requires": [
            {"kind": "waf_body_limit_hit|waf_oversize_block", "entity_type": "service"},
            {"kind": "synthetic_http_fail|app_error_rate_high"},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # Rule-match blocks without a size boundary are the false-positive family.
            {"absent": {"kind": "waf_block_spike"}, "within_s": 300,
             "else_prefer": "sig.ent.security.waf-rule-false-positive"},
        ],
        "direction_expect": "inspection-limit -> large-requests -> uploads/apis",
        "verdict": {
            "owner": "app_team", "layer": "L7 (WAF inspection limits)",
            "first_steps": [
                "Compare the size of the blocked requests with the WAF's body limit. All above the limit confirms it; mixed sizes point to another rule.",
                "Send a small and a large valid request to the same address. Only the large one failing confirms the limit.",
                "Ask the rule's owner to agree a limit or an exception for that address only. Do not switch inspection off for the whole site.",
            ],
        },
        "operator_phrase": "Possible size limit in the web application firewall (WAF): it blocks requests whose body is larger than it can inspect. Small requests to the same address still work.",
        "manager_phrase": "Users may be unable to upload or submit larger content.",
        "blast_radius": "uploads/API calls above the inspection threshold",
        "false_positives": ["app upload limit", "client timeout"],
    },
]
BUILTIN_TEMPLATES.extend(WAVE3_TEMPLATES)

# Wave-3 backlog (7 new disabled families).
W3_BACKLOG_TEMPLATES: list[dict] = [
    {
        "id": f"sig.{sid}", "title": title, "domain": domain, "enabled": False,
        "seams": list(seams), "deployment_scope": scope, "demo_priority": "p2",
        "requires": [{"kind": req} for req in reqs],
        "requires_structure": _BACKLOG_STRUCTURE.get(sid, []),
        "required_modalities": list(mods),
        "direction_expect": "", "verdict": {"owner": owner, "layer": layer, "first_steps": list(steps)},
        "operator_phrase": op, "manager_phrase": mgr,
    }
    for (sid, title, domain, seams, scope, reqs, mods, owner, layer, steps, op, mgr) in [
        ("ent.wan-edge.qos-marking-mismatch", "QoS marking/classification mismatch", "ent.wan-edge",
         ("WAN_SDWAN", "CARRIER_INTERCONNECT"), "hybrid",
         ("dscp_marking_mismatch", "probe_rtt_anomaly|app_latency_high"), ("control_plane",), "netops", "L2/L3 (QoS marking)",
         (
             "Capture the DSCP mark of the application before and after the WAN edge. A change there names your policy; a correct mark there means ask the provider what they do with it.",
             "Compare the marks with the provider's class table. A mark they do not honour must be mapped to one they do.",
         ),
         "Possible wrong QoS marking: packets carry a mark that puts them in the wrong queue, or the provider changes the mark. The link itself may have free capacity.",
         "Priority applications, such as voice, may be treated as ordinary data."),
        ("ent.wan-edge.route-preference-leak", "Route preference leak / wrong egress", "ent.wan-edge",
         ("WAN_SDWAN", "CARRIER_INTERCONNECT", "CLOUD_APP"), "hybrid",
         ("route_selection_changed", "flow_egress_unexpected|path_change"), ("control_plane",), "netops", "L3 (route preference)",
         (
             "For an affected destination, compare the route in use with the intended one and note which value makes it win. That value names the setting to review.",
             "Find when that route first appeared. If a local change created it, ask its owner to correct it; if a peer sent it, ask the peer to withdraw it and filter it at your edge.",
         ),
         "Possible wrong exit chosen by routing: a more preferred route sends packets out of an unintended link. The intended link may be healthy but unused.",
         "Some applications may be using an unintended and slower network path."),
        ("ent.cloud.kube-proxy-rules-desync", "kube-proxy service rules desync", "ent.cloud",
         ("DC_FABRIC", "CLOUD_APP"), "hybrid",
         ("kube_proxy_desync", "k8s_event"), ("control_plane",), "app_team", "L4 (service proxy)",
         (
             "From two nodes, open the service address and a pod address. Only the service address failing on one node confirms that node's rules; failing on every node points to the service itself.",
             "Read the kube-proxy log on that node and restart kube-proxy there. Recovery confirms it.",
         ),
         "Possible outdated service rules on a Kubernetes node: pods answer directly, but the service address fails from that node.",
         "The application may fail for some users while its running copies are healthy."),
        ("ent.cloud.csi-volume-attach-conflict", "CSI volume attach/mount conflict", "ent.cloud",
         ("DC_FABRIC", "CLOUD_APP"), "hybrid",
         ("volume_attach_fail", "k8s_pod_pending|k8s_event"), ("control_plane",), "app_team", "storage (attach path)",
         (
             "Read the volume attachment and the node that holds it. A node that is gone or not ready explains it; a healthy one means another pod still uses the volume.",
             "Confirm that no running pod uses the volume before detaching it. Detaching a volume in use can lose data.",
         ),
         "Possible storage conflict: a pod cannot start because its volume is still attached to another node. The network is not the cause.",
         "An application may be unable to start because its storage is still in use elsewhere."),
        ("ent.security.fw-zone-binding-drift", "Firewall zone/interface binding policy drift", "ent.security",
         ("LAN", "WAN_SDWAN", "DC_FABRIC", "CLOUD_APP"), "hybrid",
         ("fw_zone_binding_mismatch|fw_policy_mismatch", "config_change"), ("control_plane",), "netops", "L4 (policy context)",
         (
             "Compare the firewall zone of each segment on the path with its setting before the change. The one that differs is the fault; none different means look at the policy itself.",
             "Look up which rule the failing connection meets now. Validate the intended zone with the change owner before restoring it.",
         ),
         "Possible wrong firewall zone: an interface changed zone, so its packets meet a different policy and are refused.",
         "A firewall change may be blocking access that was allowed before."),
        ("ent.security.tls-inspection-trust-break", "TLS inspection trust break", "ent.security",
         ("WAN_SDWAN", "CLOUD_APP"), "hybrid",
         ("tls_inspection_trust_fail", "synthetic_http_fail|app_error_rate_high"), ("control_plane",), "netops", "L6 (middlebox trust)",
         (
             "On an affected client, read who issued the site's certificate. The inspection authority, untrusted by the client, confirms it; the site's own issuer rules it out.",
             "Compare clients that work with those that fail. Install the inspection authority where it is missing; if none trust it, check whether it was renewed.",
         ),
         "Possible trust fault in web inspection: the security gateway re-signs secure sites with a certificate that clients do not trust.",
         "Users may see certificate warnings or be unable to open secure sites."),
        ("ent.cloud.private-dns-zone-shadow", "Overlapping private DNS zone shadowing", "ent.cloud",
         ("CLOUD_APP",), "cloud_only",
         ("dns_zone_shadowing", "dns_answer_mismatch"), ("control_plane",), "netops", "L7 (zone precedence)",
         (
             "List the private DNS zones linked to the affected network that match the failing name. Two matches confirm it, and the longer one wins; one match means look for a wrong record.",
             "Add the missing record to the winning zone, or unlink the zone that should not apply, after confirming who else uses it.",
         ),
         "Possible overlapping private DNS zones: two zones cover the same name, and the wrong one answers.",
         "Some systems may be sent to the wrong internal address."),
    ]
]
BUILTIN_TEMPLATES.extend(W3_BACKLOG_TEMPLATES)

# Wave-3 backlog promotions (owner P0): these wave-2 backlog families are
# enabled now; the ExpressRoute entry gains the owner's hard-required VLAN/
# MACsec parity evidence (vendor-subtype rule: a provider variant must add a
# unique required signal). The jumbo-MTU family gets a probe alternative so
# its evidence contract is disjoint from the campus PMTUD family.
_WAVE3_PROMOTED = {
    "sig.ent.access.pmtud-blackhole",
    "sig.ent.middle-mile.interconnect-jumbo-mtu-mismatch",
    "sig.ent.middle-mile.expressroute-arp-unresolved",
}
for _t in W2_BACKLOG_TEMPLATES:
    if _t["id"] in _WAVE3_PROMOTED:
        _t["enabled"] = True
        _t["demo_priority"] = "p0"
        if _t["id"] == "sig.ent.middle-mile.expressroute-arp-unresolved":
            # W1: Azure's own ARP reading and either end's view of the BGP session.
            _t["requires"] = [
                {"kind": "interconnect_peer_unreachable|arp_fail|cloud_arp_unresolved", "anchor": True},
                {"kind": "bgp_state_anomaly|bgp_adjacency_change|cloud_bgp_session_down"},
                {"kind": "macsec_or_vlan_mismatch", "optional": True}]
            _t["requires_related"] = True
        if _t["id"] == "sig.ent.middle-mile.interconnect-jumbo-mtu-mismatch":
            _t["requires"] = [{"kind": "size_dependent_loss"}, {"kind": "tcp_retransmit_high|probe_loss"}]

# ---------------------------------------------------------------------------
# Port Intelligence / Physical-Layer catalog (#94, owner design
# docs/design/port-intelligence.md). SP/DC optics + fiber-path fault families
# for DC and carrier handoff. Every entry is PHYSICAL-LAYER: look-alikes are
# rampant (dirty fiber vs bad optic vs polarity vs FEC masking), so ALL carry
# allow_root_cause_confirmed=False — the scorer caps them at suspected until
# fiber-path validation or human corroboration lifts them (owner rule: no
# confirmed root cause without ≥2 independent modalities + path grounding).
# domain "ent.spdc" (service-provider / datacenter physical layer).
#
# Compact builder: (id-suffix, name, seams, scope, [required kinds],
# [supporting kinds], [contradicting kinds], required_modalities, owner, layer,
# score_impact, [first_steps/next_checks], operator_phrase, manager_phrase).
_SPDC: list[tuple] = [
    ("mpo-polarity-mismatch", "MPO polarity (Type A/B/C) mismatch",
     ("DC_FABRIC", "CARRIER_INTERCONNECT"), "onprem_only",
     ["mpo_polarity_mismatch", "link_down_no_light"], ["fiber_path_polarity_conflict", "tx_present_rx_absent"],
     ["dom_rx_power_normal", "link_up_stable"], ["device_telemetry"], "colo_provider", "L1 (fiber polarity)",
     "fiber-path consistency",
     (
         "Read transmit and receive light on both ends. Good transmit with no receive on both ends fits wrong polarity; no transmit means the optic is at fault.",
         "Compare the polarity type (A, B or C) of each cable and cassette on the path with the design. The part that differs is the one to change.",
         "Replace it, then read receive light again. Light on every lane confirms the fix.",
     ),
     "Possible wrong polarity on a multi-fibre (MPO) cable: transmit fibres meet transmit fibres, so neither end receives light although both optics work.",
     "A new or changed fibre connection may be wired the wrong way and cannot come up."),
    ("mpo-pinout-gender-mismatch", "MPO pinout / connector gender mismatch",
     ("DC_FABRIC",), "onprem_only",
     ["mpo_gender_mismatch", "link_down_no_light"], ["connector_pinout_conflict"],
     ["dom_rx_power_normal"], ["device_telemetry"], "colo_provider", "L1 (connector gender)",
     "fiber-path consistency",
     (
         "Inspect both halves of each MPO joint. Exactly one side must have pins; two alike confirm the fault.",
         "Replace the wrong cable or cassette and read receive light again. Do not force two pinned connectors together: it damages both.",
     ),
     "Possible wrong MPO connector pairing: two connectors with pins, or two without, do not align the fibres, so light is lost.",
     "A fibre connection may be using the wrong type of connector."),
    ("mpo-row-flip", "MPO row flip (2-row MPO16/32 mis-seat)",
     ("DC_FABRIC",), "onprem_only",
     ["mpo_row_flip", "lane_group_dark"], ["parallel_lane_map_anomaly"],
     ["all_lanes_normal"], ["device_telemetry"], "colo_provider", "L1 (multifiber rows)",
     "fiber-path consistency",
     (
         "Read receive light per lane. One whole row dark fits a reversed row; single lanes dark point to broken fibres.",
         "Check the key position and the lane map at each connector on the path, and correct the one that differs. All lanes lit confirms the fix.",
     ),
     "Possible reversed row on a two-row MPO connector: half of the lanes are dark and the other half are lit.",
     "A fibre connection may be seated wrongly, so only part of it works."),
    ("mpo-missing-fibers", "MPO missing / unpopulated fibers",
     ("DC_FABRIC", "CARRIER_INTERCONNECT"), "onprem_only",
     ["mpo_missing_fibers", "lane_rx_absent_subset"], ["parallel_lane_map_anomaly", "fiber_path_strand_count_low"],
     ["all_lanes_normal"], ["device_telemetry"], "colo_provider", "L1 (fiber count)",
     "fiber-path consistency",
     (
         "List the lanes without receive light and compare them with the cable's fibre count. The same lanes missing on both confirms it; random lanes point to damage.",
         "Check the fibre count of every cable and cassette on the path. If one has fewer fibres than the module uses, replace it.",
     ),
     "Possible cable with too few fibres: some lanes never receive light because no fibre is present for them.",
     "A fibre connection may be using a cable that does not carry all of its channels."),
    # 3.18.0 (owner 2026-12-26). Low light and rising corrected errors are a CONDITION. Dirt,
    # a bend, a damaged fibre, a weak transmitter and a long path all look like this, so the
    # condition has its own signature and names no part.
    ("optical-receive-degraded", "Low receive light with rising bit errors",
     ("DC_FABRIC", "CARRIER_INTERCONNECT"), "hybrid",
     ["dom_rx_power_low", "fec_corrected_rate_high|prefec_ber_rising"], ["multiple_lanes_marginal", "rx_margin_low"],
     ["dom_rx_power_normal"], ["device_telemetry"], "netops", "L1 (receive light)",
     "DOM absolute thresholds",
     (
         "Read transmit power at the far end and receive power at this end, per lane. Low transmit power points to the far module; normal transmit power points to a loss between the two ends.",
         "Compare the measured loss with the design loss of that path. Above the design means test the path section by section; within it means check that the optic type fits the distance.",
         "Compare the readings with their values before the fault. If the drop was sudden, read the work records of that path; if it was slow, check the age and type of the optics.",
     ),
     "Possible weak optical signal: receive light is below its limit and more bit errors need correction. What weakens the light has not been established.",
     "An optical connection has a weak signal and may become unstable. The reason is not yet known."),
    ("mpo-dirty-multifiber", "Dirty multifiber endface",
     ("DC_FABRIC", "CARRIER_INTERCONNECT"), "hybrid",
     ["endface_contamination_suspected", "dom_rx_power_low"], ["fec_corrected_rate_high", "rx_margin_low", "multiple_lanes_marginal"],
     ["dom_rx_power_normal", "single_lane_only"], ["device_telemetry"], "colo_provider", "L1 (endface cleanliness)",
     "DOM absolute thresholds",
     (
         "Clean the connector that the inspection found dirty and inspect it again before reconnecting. Then read light and corrected errors: a recovery confirms it.",
         "If nothing changes, inspect the far end and each patch panel in turn, then have the cable tested.",
     ),
     "Possible dirty MPO connector: an inspection found dirt on its end face, and receive light is low.",
     "A fibre connection may be weakened by a dirty connector."),
    ("mpo-broken-strand", "Broken / high-loss individual strand",
     ("DC_FABRIC", "CARRIER_INTERCONNECT"), "hybrid",
     ["fiber_path_strand_fault", "single_lane_rx_absent|lane_divergence_high"], ["lane_group_others_normal"],
     ["all_lanes_low_uniform"], ["device_telemetry"], "colo_provider", "L1 (single strand)",
     "lane symmetry/divergence",
     (
         "Note the lane without light and move the cable to another module. The same lane dark means the cable is at fault; a different result points to the module.",
         "Test that fibre section by section through the patch panels. The section where the light is lost is the one to replace.",
     ),
     "Possible broken fibre in a multi-fibre cable: a fibre test found a fault on one strand, and that lane has little or no light.",
     "One fibre in a cable may be damaged, which can reduce or stop the connection."),
    ("mpo-cassette-type-mismatch", "MPO cassette type mismatch",
     ("DC_FABRIC",), "onprem_only",
     ["cassette_type_mismatch", "link_down_no_light|lane_group_dark"], ["fiber_path_polarity_conflict"],
     ["link_up_stable"], ["device_telemetry"], "colo_provider", "L1 (cassette)",
     "fiber-path consistency",
     (
         "Compare the type marked on each cassette with the design for this path. The one that differs is the fault; all correct means check the cables' polarity.",
         "Replace it and read receive light on every lane. Light on all lanes confirms the fix.",
     ),
     "Possible wrong cassette in the patch panel: its internal wiring does not match the rest of the path, so light does not reach the receiver.",
     "A patch-panel part may be the wrong type for this fibre connection."),
    ("patchpanel-crossconnect-error", "Patch-panel cross-connect error",
     ("DC_FABRIC", "CARRIER_INTERCONNECT"), "onprem_only",
     ["crossconnect_endpoint_mismatch", "neighbor_unexpected|link_down_no_light"], ["lldp_neighbor_mismatch", "fiber_path_endpoint_conflict"],
     ["neighbor_as_designed"], ["control_plane"], "colo_provider", "L1 (cross-connect)",
     "fiber-path consistency",
     (
         "Compare what is connected with the cross-connect record. A different far end confirms a wrong patch; nothing at the far end means follow the cable.",
         "Follow the patch from the panel position in the record. If the present connection is in use, find its owner before moving anything; if not, move it to the recorded position.",
         "After the move, check what is seen at the far end. The planned system there confirms the fix.",
     ),
     "Possible wrong patch: the port is connected to a different device than planned, or to nothing.",
     "A cable may be connected to the wrong place in the patch panel."),
    ("patchpanel-label-drift", "Patch-panel label / documentation drift",
     ("DC_FABRIC", "CARRIER_INTERCONNECT"), "hybrid",
     ["label_record_conflict"], ["lldp_neighbor_mismatch", "circuit_id_conflict"],
     ["records_match_discovery"], ["control_plane"], "netops", "L1 (records)",
     "fiber-path consistency",
     (
         "Compare what is connected with the label and the record. If the connection works as intended, correct the record; if not, treat it as a wrong patch.",
         "Check the neighbouring panel positions too. Several differences point to an undocumented change.",
     ),
     "Possible outdated cabling record: the device seen on the port is not the one documented. The connection itself may be working correctly.",
     "The cabling records may be out of date; this does not mean service is affected."),
    ("parallel-optic-lane-swap", "Parallel-optic lane swap",
     ("DC_FABRIC",), "onprem_only",
     ["lane_map_swapped", "pcs_deskew_fault|lane_group_dark"], ["parallel_lane_map_anomaly"],
     ["lane_map_as_designed"], ["device_telemetry"], "colo_provider", "L1 (lane mapping)",
     "lane symmetry/divergence",
     (
         "Compare the lane order received with the order expected. A regular swap points to a cable or cassette type; no difference means check lane skew.",
         "Replace the part that swaps the lanes, then read the lane order again. If the lanes align but the port stays down, check the speed and FEC on both ends.",
     ),
     "Possible swapped lanes in a multi-fibre link: light arrives on every lane but in the wrong order, so the link cannot align them.",
     "A fibre connection may be wired in the wrong order and cannot carry data."),
    ("pam4-lane-skew-excessive", "PAM4 excessive lane skew",
     ("DC_FABRIC", "CARRIER_INTERCONNECT"), "hybrid",
     ["pam4_lane_skew_high", "pcs_deskew_fault"], ["lane_divergence_high", "fec_corrected_rate_high"],
     ["lanes_aligned"], ["device_telemetry"], "netops", "L1/PCS (PAM4 skew)",
     "PCS/deskew/fault indicators",
     (
         "Compare the skew per lane with the limit of the port. Above the limit confirms it; below it means look at errors per lane.",
         "Check whether the lanes take fibres of different length. Put them all in one cable; if the skew stays, test another optic.",
     ),
     "Possible excess of lane skew: the lanes of a high-speed link arrive too far apart in time for the receiver to align them.",
     "A high-speed connection may be unstable because its channels arrive out of step."),
    ("pam4-lane-ber-divergence", "PAM4 per-lane BER divergence",
     ("DC_FABRIC", "CARRIER_INTERCONNECT"), "hybrid",
     ["pam4_lane_ber_divergence", "fec_corrected_rate_high"], ["lane_divergence_high", "rx_margin_low"],
     ["lanes_ber_uniform"], ["device_telemetry"], "netops", "PCS (PAM4 BER)",
     "FEC/BER behavior",
     (
         "Compare errors before correction (pre-FEC BER) per lane. The lane far above the others is the one to follow; an even rise points to the cable or optic.",
         "Move the optic to another cable. The errors staying with the optic means replace it; staying with the cable means test that fibre.",
     ),
     "Possible weak lane in a high-speed link: one or two lanes have many more errors than the rest. Errors on all lanes point to the whole cable or optic.",
     "One channel of a high-speed connection may be failing."),
    ("qsfpdd-single-lane-failure", "QSFP-DD single-lane failure",
     ("DC_FABRIC",), "onprem_only",
     ["single_lane_rx_absent|single_lane_tx_fail", "lane_group_others_normal"], ["dom_lane_bias_anomaly", "fec_corrected_rate_high"],
     ["all_lanes_normal"], ["device_telemetry"], "netops", "L1 (QSFP-DD lane)",
     "lane symmetry/divergence",
     (
         "Read transmit power, laser current and receive light for that lane on both ends. No transmit power points to that module; good transmit but no receive points to a loss between the two ends.",
         "Replace the module, or test the fibre, according to that result. The lane returning confirms it.",
     ),
     "Possible failure of one lane on a QSFP-DD port: one lane has no light or does not transmit while the others work. Whether the module or the fibre is at fault has not been established.",
     "One channel of an optical connection has failed, which can reduce or stop it."),
    ("osfp-incompatible-part", "Transceiver reported as unsupported",
     ("DC_FABRIC",), "onprem_only",
     ["transceiver_unsupported", "link_flap_on_insert|link_down_no_light"], ["part_number_not_qualified", "firmware_incompatible"],
     ["transceiver_supported"], ["device_telemetry"], "netops", "inventory (OSFP compat)",
     "inventory/config compatibility",
     (
         "Compare the module's part number with the vendor's supported list for this platform and software. Not listed confirms it; listed means reseat it and check its light.",
         "Try a supported module in the same port. If it works, the first module is the fault; if not, test the port.",
     ),
     "Possible unsupported optic: the device reports that it does not support the module, and the link is down or dropped when it was inserted.",
     "An optical module may not be supported by the device it is installed in."),
    ("high-power-module-thermal-throttle", "Transceiver temperature high while errors rise",
     ("DC_FABRIC",), "onprem_only",
     ["dom_temperature_high", "fec_corrected_rate_high|link_flap"], ["thermal_margin_low", "dom_lane_bias_anomaly"],
     ["dom_temperature_normal"], ["device_telemetry"], "netops", "thermal (module)",
     "thermal/power envelope",
     (
         "Read the module's temperature against its warning limit, and the temperature of the modules beside it. All hot means check the airflow; one hot means check that module.",
         "Check the fans, filters and empty slots of the device. Heat explains a link problem only if errors or drops were recorded and stop as the port cools.",
     ),
     "Possible heat problem in an optic: its temperature is above the warning level while errors or link drops rise. Whether the heat causes them has not been established.",
     "An optical module may be overheating, which can interrupt its connection."),
    ("fec-masking-highspeed", "FEC masking a degrading high-speed link",
     ("DC_FABRIC", "CARRIER_INTERCONNECT"), "hybrid",
     ["fec_corrected_rate_high", "prefec_ber_rising"], ["rx_margin_low", "postfec_ber_watch"],
     ["fec_corrected_rate_baseline"], ["device_telemetry"], "netops", "FEC (masking)",
     "FEC/BER behavior",
     (
         "Compare errors before and after correction with their values last week. A rise before correction with none after means there is still time; any uncorrected errors mean act now.",
         "Read transmit and receive light on both ends. Low light means find where on the path it is lost; normal light means compare lanes and error-correction settings on both ends.",
         "If correction still holds, plan the repair for the next maintenance window; if it does not, repair now.",
     ),
     "Possible link weakening behind error correction: errors before correction rise, but correction still repairs them, so no data is lost yet.",
     "A high-speed connection still works but may be close to failing."),
    ("pcs-lane-deskew-failure", "PCS lane deskew failure",
     ("DC_FABRIC", "CARRIER_INTERCONNECT"), "hybrid",
     ["pcs_deskew_fault", "pcs_local_fault|pcs_remote_fault"], ["lane_divergence_high", "hi_ber_indication"],
     ["pcs_aligned"], ["device_telemetry"], "netops", "PCS (deskew)",
     "PCS/deskew/fault indicators",
     (
         "Read the lane alignment state and the local and remote fault flags. A local fault means this receiver has the problem; a remote fault means the far one does.",
         "On that end, compare errors and skew per lane. One bad lane means test that lane on another cable; all bad means compare speed and error-correction settings, then test the optic.",
     ),
     "Possible lane alignment failure: the receiver reports that it cannot align the lanes, and the port reports a fault. What misaligns them has not been established.",
     "A high-speed connection may be down. Which part is at fault is not yet known."),
    ("dwdm-mux-demux-attenuation", "DWDM mux/demux attenuation",
     ("CARRIER_INTERCONNECT",), "hybrid",
     ["dom_rx_power_low", "mux_demux_insertion_loss_high"], ["fiber_path_budget_exceeded", "channel_specific_loss"],
     ["dom_rx_power_normal"], ["device_telemetry"], "carrier", "L1 (DWDM mux/demux)",
     "DOM absolute thresholds",
     (
         "Compare the channel's power before and after the filter with the design loss. Above the design confirms it; within the design means look at the fibre.",
         "Compare it with the other channels. One weak channel points to its filter port; all weak points to the shared fibre or its connector.",
         "If the loss is in the filter, give the optical transport team the channel, both power values and the time.",
     ),
     "Possible loss in a wavelength filter (DWDM mux or demux): a channel leaves it weaker than the design allows.",
     "Optical transport equipment may be weakening a connection."),
    ("channel-frequency-misalignment", "Channel frequency / grid misalignment",
     ("CARRIER_INTERCONNECT",), "hybrid",
     ["carrier_freq_offset_high", "coherent_osnr_low|dom_rx_power_low"], ["optical_frequency_mismatch", "channel_specific_loss"],
     ["carrier_freq_aligned"], ["device_telemetry"], "carrier", "L1 (optical grid)",
     "coherent PM",
     (
         "Compare the transceiver's frequency with the one assigned to the channel. Different is the fault; the same means ask the transport team about the filter.",
         "Tune it to the assigned frequency in agreement with the transport team, then check signal quality (OSNR) and errors. If they recover, the tuning was the cause.",
     ),
     "Possible wrong optical frequency: the channel is off its assigned position, so filters on the line cut part of it.",
     "An optical channel may be tuned wrongly, which weakens the connection."),
    ("roadm-filter-edge-impairment", "ROADM filter-edge impairment",
     ("CARRIER_INTERCONNECT",), "hybrid",
     ["roadm_filter_edge_penalty", "coherent_osnr_low|prefec_ber_rising"], ["carrier_freq_offset_high", "channel_specific_loss"],
     ["coherent_osnr_normal"], ["device_telemetry"], "carrier", "L1 (ROADM filtering)",
     "coherent PM",
     (
         "Compare signal quality (OSNR) and errors on this channel with others on the same route. Only wide or edge channels being worse supports it; all worse points to an amplifier.",
         "Ask the transport team for the number of filters and the channel width on the route. If the channel is close to a filter edge, they can recentre it or widen the filter.",
     ),
     "Possible narrow filtering on the optical line: the signal passes several ROADM filters, and each one trims its edges.",
     "An optical connection may be weakened by equipment along the transport route."),
    ("edfa-saturation-or-gain-tilt", "EDFA saturation or gain tilt",
     ("CARRIER_INTERCONNECT",), "hybrid",
     ["edfa_gain_tilt|edfa_saturation", "coherent_osnr_low|dom_rx_power_abnormal"], ["multi_channel_power_skew", "amplifier_alarm"],
     ["edfa_gain_flat"], ["device_telemetry"], "carrier", "L1 (amplifier)",
     "DOM absolute thresholds",
     (
         "Compare power per channel before and after the amplifier. A slope across the channels means tilt; all low means saturation or low input.",
         "Check whether channels were added or removed at that time. If they were, ask the transport team to rebalance the amplifier; if not, have it tested.",
     ),
     "Possible optical amplifier fault: channels leave the amplifier at uneven or low power. One weak channel alone points to its own filter or optic.",
     "An optical amplifier may be weakening several connections at once."),
    ("coherent-osnr-degradation", "Coherent OSNR degradation",
     ("CARRIER_INTERCONNECT",), "hybrid",
     ["coherent_osnr_low", "prefec_ber_rising"], ["coherent_input_power_low", "cd_or_dgd_high", "esnr_low"],
     ["coherent_osnr_normal"], ["device_telemetry", "active_probe"], "carrier", "coherent (OSNR)",
     "coherent PM",
     (
         "Compare the measured OSNR with the minimum for this mode. Near the minimum means act now; well above it means look at the optic or its settings.",
         "Read input power at the same time. Low power points to fibre loss or an amplifier; normal power points to noise added along the line.",
         "If both ends are correct, open a ticket with the optical transport provider with the channel, OSNR, input power and times.",
     ),
     "Possible loss of optical signal quality on a long-distance link: the signal is closer to the noise and errors rise before correction.",
     "A long-distance optical connection may be close to failing."),
    ("cfp-osfp-vendor-interoperability-risk", "CFP/OSFP vendor interoperability risk",
     ("DC_FABRIC", "CARRIER_INTERCONNECT"), "hybrid",
     ["interop_mode_mismatch", "link_flap|prefec_ber_rising"], ["mode_descriptor_mismatch", "vendor_pair_unqualified"],
     ["interop_qualified"], ["device_telemetry"], "netops", "interop (coherent modes)",
     "inventory/config compatibility",
     (
         "Compare speed, modulation and FEC type on both ends. The setting that differs is the fault; all matching means check the vendors' tested pairs.",
         "Set both ends to a mode both vendors support, or use the same model on both. A stable link for an hour confirms it.",
     ),
     "Possible mismatch between two vendors' optics: the ends use different modulation or error-correction settings, so the link is unstable.",
     "Optical modules from two vendors may not work together reliably."),
]

#: The defining clause where it is not the first one of the row.
_SPDC_ABOUT = {"dwdm-mux-demux-attenuation": "mux_demux_insertion_loss_high"}

#: Every required event is read from the device that holds the port, so events of two
#: devices never describe one fault. The other rows need a second end or a patch panel.
_SPDC_ONE_DEVICE = {"fec-masking-highspeed", "high-power-module-thermal-throttle", "optical-receive-degraded",
                    "osfp-incompatible-part", "pcs-lane-deskew-failure"}


def _spdc_template(row: tuple) -> dict:
    (suffix, name, seams, scope, required, supporting, contra, mods,
     owner, layer, score_impact, next_checks, op, mgr) = row
    # Required clauses + the first supporting kind as an optional witness (so the
    # confidence label can reach "likely" and there's a second-modality path).
    # The clause that names the condition is the anchor: low light, a dark link or
    # bit errors alone fit many parts, so they suggest none of them (owner 2026-12-26).
    about = _SPDC_ABOUT.get(suffix, required[0])
    requires = [{"kind": k, "optional": False, **({"anchor": True} if k == about else {})} for k in required]
    if supporting:
        requires.append({"kind": supporting[0], "optional": True})
    return {
        "id": f"sig.ent.spdc.{suffix}", "title": name, "domain": "ent.spdc",
        "seams": list(seams), "deployment_scope": scope, "demo_priority": "p1",
        "allow_root_cause_confirmed": False,  # physical-layer look-alikes — cap at suspected
        "score_impact": score_impact,
        **({"requires_related": True} if suffix in _SPDC_ONE_DEVICE else {}),
        "requires": requires,
        "required_modalities": list(mods),
        "verdict": {"owner": owner, "layer": layer, "first_steps": tuple(next_checks[:5])},
        "next_checks": tuple(next_checks),
        "operator_phrase": op, "manager_phrase": mgr,
        "false_positives": tuple(contra),
        "composition_hints": ("physical-layer incident (attach to the RCA object as supporting/discriminating evidence)",),
    }


SPDC_TEMPLATES: list[dict] = [_spdc_template(r) for r in _SPDC]
BUILTIN_TEMPLATES.extend(SPDC_TEMPLATES)


# ---------------------------------------------------------------------------
# NMS controller-intelligence templates (P4b, design docs/design/nms-integration-
# framework.md). These consume the NORMALIZED controller_* kinds emitted by the
# vendor-controller framework — NEVER per-vendor (a Meraki and a vManage
# tunnel-down are both controller_tunnel_state, so one template covers every
# vendor). Each pairs a controller witness (management_plane, via_controller
# authority) with an OPTIONAL direct-telemetry clause: controller-alone yields
# SUSPECTED (single modality), controller + independent telemetry confirms — the
# "corroborate, don't confirm alone" rule, enforced by the existing gate.
# required_modalities is left empty on purpose: the second corroborating modality
# can be any independent plane (probe/device/control), so the general
# independence gate (≥2 modalities, independent non-fate-shared pair) decides.
# ---------------------------------------------------------------------------
NMS_TEMPLATES: list[dict] = [
    {
        "id": "sig.ent.wan-edge.sdwan-tunnel-controller-corroborated",
        "title": "SD-WAN tunnel fault (controller-witnessed)",
        "domain": "ent.wan-edge",
        "requires": [
            {"kind": "controller_tunnel_state|controller_bfd_down", "entity_type": "path"},
            {"kind": "tunnel_degraded|tunnel_flap|probe_loss|probe_latency_departure",
             "entity_type": "path", "optional": True},
        ],
        "seams": ["WAN_SDWAN"],
        "verdict": {
            "owner": "netops", "layer": "Tunnel/L4",
            "first_steps": [
                "On the edge, read the tunnel and its BFD state now. Down confirms the report; up means the controller's view is late or the tunnel has recovered.",
                "If it is down, check the other tunnels on the same circuit. All down points to the circuit; only this one points to the far site.",
                "Test the circuit's provider gateway from the edge. No answer means open a provider ticket; an answer means check the far edge.",
            ],
        },
        "operator_phrase": "Possible SD-WAN tunnel failure: the controller reports the tunnel or its BFD session as down. The controller's view can be late, so the edge must confirm it.",
        "manager_phrase": "The connection between two sites may be down on one of its WAN paths.",
        "false_positives": ("stale controller state after a recovered flap",),
    },
    {
        "id": "sig.ent.wan-edge.controller-change-induced",
        "title": "Change-induced incident (config/policy push then fault)",
        "domain": "ent.wan-edge",
        "requires": [
            {"kind": "controller_policy_change", "entity_type": "device"},
            {"kind": "tunnel_degraded|tunnel_flap|link_state_change|bgp_adjacency_change|probe_loss|if_util_high|device_resource_anomaly",
             "optional": True},
            # The DEVICE's own record of the same push. A controller says it
            # sent a policy; `%SYS-5-CONFIG_I` / `UI_COMMIT` on the box says it
            # landed — and an on-box change with NO controller push is the
            # out-of-band edit this family exists to catch.
            # Both observers emit it: the trap and, since 2026-12-02 (tracker 220), the syslog line.
            {"kind": "device_config_change", "optional": True},
        ],
        "seams": ["WAN_SDWAN"],
        "verdict": {
            "owner": "netops", "layer": "Change/Config",
            "first_steps": [
                "In the controller's audit log, read what was pushed, by whom and to which sites. If the faulty site and function are not in it, the change is not the cause.",
                "Compare the push time with the first failure. A failure that began before the push rules it out.",
                "If the change covers the fault, compare the failing function's configuration before and after it. A difference that explains the failure goes to the change owner, who decides whether to reverse it.",
            ],
        },
        "operator_phrase": "Possible effect of a change: a configuration or policy was pushed from the controller shortly before the fault. The timing alone does not prove it.",
        "manager_phrase": "A recent configuration change may have caused this problem.",
        "composition_hints": ("what-changed timeline",),
    },
    {
        # tracker 385 (owner decision 2026-11-08): a shutdown on the wrong port is
        # often the root cause, so the evidence stays and is scored AS a change.
        # Unflagged on purpose: E5c (CORR_CONFIG_CHANGE_FAMILY) is off in
        # production, and apply_config_change_family leaves this template alone.
        "id": ADMIN_LINK_CHANGE_TEMPLATE_ID,
        "title": "Interface shut down by an operator, then a fault",
        "domain": "ent.access",
        "seams": ["LAN", "WAN_SDWAN", "DC_FABRIC", "CARRIER_INTERCONNECT"],
        "requires": [
            # The anchor: the fault half alone (any BGP drop, any counter anomaly)
            # says nothing about an operator.
            {"kind": "link_state_change", "entity_type": "interface",
             "attrs": {"link_cause": "admin"}, "anchor": True},
            # attrs_not: the shutdown must not double as its own effect, or a lone
            # admin trap would score 1.0.
            {"kind": ADMIN_LINK_CHANGE_FAULT_KINDS, "attrs_not": {"link_cause": "admin"}},
        ],
        "required_modalities": ["control_plane"],
        # Capped at suspected: shutting a port makes its own traffic drop, so the
        # trap plus an independent SNMP anomaly on that port is what any PLANNED
        # shutdown looks like. Two observers agreeing says the port went down, not
        # that the shutdown caused a fault, and the engine does not order them.
        "allow_root_cause_confirmed": False,
        "confirm_cap_reason": (
            "confirmed capped to suspected: a shutdown causes its own traffic drop and the "
            "engine does not order the change against the fault, so a person must confirm "
            "it was unintended (allow_root_cause_confirmed=false)"),
        "verdict": {
            "owner": "netops", "layer": "Change/Config",
            "first_steps": [
                "Find who shut the interface and when, in the change log or the device's login accounting. A failure that began before that time rules it out.",
                "Compare it with the approved maintenance: the right port, in the right window. If both match, the failure is expected and its owner should confirm it.",
                "If it was not intended, ask the owner to bring the interface back up, then check that the failure ends.",
            ],
        },
        "operator_phrase": "An operator shut down this interface shortly before the fault. Whether that caused the fault, or was part of approved work, has not been established.",
        "manager_phrase": "Someone turned off a network port, and a problem may have started because of it.",
        "blast_radius": "whatever depends on the shut interface",
        "false_positives": (
            "the shutdown may be the remediation for the fault rather than its cause — the engine does not order the change against the fault",
        ),
        "composition_hints": ("what-changed timeline",),
    },
    {
        "id": "sig.ent.campus.controller-device-unreachable",
        "title": "Device unreachable (controller-reported)",
        "domain": "ent.campus",
        "requires": [
            {"kind": "controller_device_unreachable", "entity_type": "device"},
            {"kind": "link_state_change|probe_loss|device_resource_anomaly", "optional": True},
        ],
        "seams": ["LAN", "WAN_SDWAN"],
        "verdict": {
            "owner": "netops", "layer": "Reachability/L3",
            "first_steps": [
                "Test the device's management address from another place. An answer means only the controller's path failed; no answer means check the device and its uplink.",
                "Read the uplink port on the neighbouring switch. Down points to the device or its cable or power; up means the device runs but its management does not answer.",
                "If the device is down, check its power and console. If it is running, check the route and filters between it and the controller.",
            ],
        },
        "operator_phrase": "Possible device failure: the controller can no longer reach the device. It may still carry users' data if only its management path failed.",
        "manager_phrase": "A network device may be down, or only out of contact with its management system.",
        "false_positives": ("controller-to-device management path loss with the device still forwarding",),
    },
    # Owner 2026-11-25 (ENGINE_SEMVER 3.9.0): an SD-WAN CONTROLLER node itself
    # (vManage / vSmart / vBond, or another vendor's controller by role) running hot.
    # Anchored on device_resource_anomaly whose node the connector STATES is a
    # controller (`node_role`, signals.CLAUSE_ATTR_KEYS). What reaches the window
    # is sustained by construction: the resource dwell (resource_dwell.py) holds a
    # threshold raise until it has stood 300 s with no clear (event time on the
    # polled lanes), so a flap across the line never anchors it. Lab, 7 days: the
    # controllers' and edges' relayed cpu-usage events sat in 1,164 objects as
    # controller_alarm, a kind no template reads (vBond alone in 462).
    {
        "id": SDWAN_CONTROLLER_RESOURCE_TEMPLATE_ID,
        "title": "SD-WAN controller overloaded (sustained CPU or memory)",
        "domain": "ent.wan-edge",
        "seams": ["WAN_SDWAN"],
        "deployment_scope": "hybrid",
        "requires": [
            {"kind": "device_resource_anomaly", "entity_type": "device",
             "attrs": {"node_role": "controller"}, "anchor": True},
            # What an overloaded controller does to the edges that rely on it.
            {"kind": "controller_control_connection_loss|sdwan_control_down|controller_bfd_down",
             "optional": True},
        ],
        "required_modalities": [],
        "direction_expect": "controller resources -> control connections -> overlay routes and policy",
        "causal_chain": [
            {"stage": "SD-WAN controller resources", "root": True,
             "witness": "device_resource_anomaly",
             "unobserved_note": "No sustained CPU or memory reading from the controller"},
            {"stage": "Edge control connections",
             "witness": "controller_control_connection_loss|sdwan_control_down|controller_bfd_down",
             "unobserved_note": "No edge has lost its control connection (yet)"},
        ],
        "verdict": {
            "owner": "netops", "layer": "control-plane (SD-WAN controller)",
            "first_steps": [
                "On the controller named here, see which program uses the CPU or memory. If it is a backup, export or upgrade, it ends by itself; if it is anything else, read its log.",
                "Compare its load with the same hour last week. A steady rise means it is too small for the number of edges; a sudden one means look for what started then.",
                "Watch the edges' control connections to it. If they start to drop, move edges to another controller before adding capacity.",
            ],
        },
        "operator_phrase": "Possible overload of an SD-WAN controller: it is short of CPU or memory. The edges that rely on it may be slow to get route and policy updates, or lose their control connection to it.",
        "manager_phrase": "One of the systems that runs the SD-WAN may be overloaded; sites could be slow to receive changes or briefly lose contact with it.",
        "blast_radius": "the edges that use this controller: their control connections, and the overlay routes, policy or onboarding it provides",
        "false_positives": (
            "a planned heavy job on the controller (backup, statistics export, upgrade) that finishes on its own",
        ),
    },
]
BUILTIN_TEMPLATES.extend(NMS_TEMPLATES)


# ── external SaaS / application-experience (synthetic Digital-Experience lane) ──
# Keyed on the semantic synthetic_* kinds emitted by synthetic_normalize.py from
# collectors/synthetics.go. A synthetic failure alone satisfies the one required
# clause (coverage 1.0) but is single-modality → SUSPECTED; an independent
# passive-flow collapse or an LB/app 5xx supplies the 2nd modality → CONFIRMED.
# This is EXTERNAL Digital-Experience correlation, not APM (no traces/spans/RUM).
APP_EXPERIENCE_TEMPLATES: list[dict] = [
    {
        "id": "sig.ent.app.saas-experience-degraded",
        "title": "SaaS / application experience degraded (external synthetic)",
        "domain": "ent.app",
        "seams": ["CLOUD_APP"],
        "deployment_scope": "hybrid",
        "demo_priority": "p0",
        "requires": [
            {"kind": "synthetic_http_fail|synthetic_http_5xx|synthetic_http_4xx|"
                     "synthetic_http_latency_high|synthetic_tls_fail|synthetic_dns_fail|"
                     # 3.20.0: a lost ping is a path reading; it never tested an application
                     "synthetic_tcp_connect_fail|synthetic_timeout|"
                     "synthetic_tcp_probe_fail"},
            {"kind": "flow_volume_anomaly|lb_5xx|"
                     "lb_target_unhealthy|app_error_rate_high|"
                     # the provider's own resource telemetry (CloudWatch / Azure
                     # Monitor) — independent of our probes and of the app's logs
                     "cloud_resource_anomaly", "optional": True},
            {"kind": "synthetic_cert_expired|synthetic_cert_expiring", "optional": True},
        ],
        "required_modalities": ["active_probe"],
        "discriminators": [
            # A coincident local link-down means the app symptom is collateral of a
            # network fault — defer to it rather than blaming the application.
            {"absent": {"kind": "link_state_change"}, "within_s": 300,
             "else_prefer": "sig.ent.access.local-link-fault"},
            # 3.20.0: every check of one place failed together. Look there first.
            {"absent": {"kind": "probe_loss", "attrs": {"all_checks_failed": "yes"}}, "within_s": 600,
             "else_prefer": "sig.ent.access.checking-side"},
        ],
        "direction_expect": "service -> application -> users",
        "verdict": {
            "owner": "app_team", "layer": "L7 (application experience)",
            "first_steps": [
                "Compare the result from every check location. One failing means investigate that site's connection; all failing means investigate the application.",
                "Read the step at which the check fails: name lookup, connection, certificate or server answer. That step names the next team.",
                "Look for errors on the application's own servers in the same minutes. Errors there confirm the application; none means test the path and the provider.",
            ],
        },
        "operator_phrase": "Possible application failure as seen by outside checks. One check location failing may be that location's own fault; several failing point to the application or its provider.",
        "manager_phrase": "Users may be unable to reach this application; the reason has not been established.",
        "blast_radius": "Users of the affected SaaS/application at the reporting site(s)",
        "false_positives": ("single-vantage local issue", "planned provider maintenance", "client-side DNS/proxy problem"),
    },
]
BUILTIN_TEMPLATES.extend(APP_EXPERIENCE_TEMPLATES)


# ── cloud edge dependency attribution (Wave 3 #9) ─────────────────────────────
# The Service Dependency Map (cloud_dependency.py) ties each edge device — DNS,
# WAF, LB, firewall/subnet — to the application in ONE request path. When an
# app-experience symptom (cloud_health) grounds TOGETHER with an on-path edge
# device's fault (they now share one correlation object via the dependency edge),
# these templates NAME the responsible tier as the probable cause — instead of the
# generic app-dependency-down. They out-rank the generic signature because they
# explain MORE of the evidence (two matched clauses vs one; the scorer's
# specificity tie-break). They fire ONLY when both the impact AND the on-path
# device fault are present in the same object — an OFF-path device fault never
# grounds into the app's object, so it is never (falsely) attributed here.
#
# Honesty of the verdict is delegated to the existing gate, NOT asserted here:
#   * inventory-only dependency edge → rank-6 inferred → object has no
#     authoritative edge → run_window caps the tier at SUSPECTED (named, not
#     confirmed): config says the device fronts the app, but we did not OBSERVE it.
#   * flow-observed dependency edge (authoritative) + an INDEPENDENT witness (a
#     customer/synthetic probe — the cloud API is a single vantage) → CONFIRMED.
# DNS is a NAME dependency, never a data-path hop, so a DNS-attributed verdict
# only leaves 'suspected' when an independent DNS probe corroborates.
CLOUD_EDGE_ATTRIBUTION_TEMPLATES: list[dict] = [
    {
        "id": "sig.ent.app.edge-lb-5xx",
        "title": "Load balancer returning 5xx on the application's edge",
        "domain": "ent.app",
        "seams": ["CLOUD_APP"],
        "deployment_scope": "hybrid",
        "requires": [
            # the impact: the application's experience is degraded.
            {"kind": "cloud_health"},
            # the on-path cause: the LB in front of this app is emitting 5xx.
            {"kind": "cloud_lb_log"},
            # an INDEPENDENT customer/synthetic witness (the cloud API is a single
            # vantage — this second, independent observer is what lifts the verdict off
            # the cloud-only suspected ceiling to CONFIRMED via the independence gate).
            {"kind": "probe_loss|probe_rtt_anomaly|synthetic_icmp_loss|synthetic_http_fail|synthetic_timeout", "optional": True},
        ],
        "direction_expect": "load-balancer -> application -> users",
        "verdict": {
            "owner": "app_team", "layer": "L7 (load balancer / app edge)",
            "first_steps": [
                "Read the error code in the load balancer's log. 503 means no healthy server; 504 means the server answered too late; 502 means it closed the connection.",
                "If the code is 503, read why each server failed its health check. If it is 502 or 504, read the application's log and response time for the same minutes.",
                "If every server failed at once, list the releases and security-rule changes in that period. A matching time is only a lead: ask the owner whether the change touches the failing request before anyone reverses it.",
            ],
        },
        "operator_phrase": "Possible failure at the application's load balancer: it answers users with server errors (5xx). The error code tells a load balancer without healthy servers from a slow application.",
        "manager_phrase": "Users may be seeing errors because the application's front end cannot get an answer from its servers.",
        "blast_radius": "All users reaching the application through this load balancer",
        "false_positives": ("a brief target-group flap during a deploy", "a single unhealthy target with the rest serving"),
    },
    {
        "id": "sig.ent.app.edge-waf-block",
        "title": "WAF blocking legitimate traffic to the application",
        "domain": "ent.app",
        "seams": ["CLOUD_APP"],
        "deployment_scope": "hybrid",
        "requires": [
            {"kind": "cloud_health"},
            # the on-path cause: the web ACL in front of this app is BLOCKing.
            {"kind": "cloud_waf_log"},
            # an INDEPENDENT customer/synthetic witness (the cloud API is a single
            # vantage — this second, independent observer is what lifts the verdict off
            # the cloud-only suspected ceiling to CONFIRMED via the independence gate).
            {"kind": "probe_loss|probe_rtt_anomaly|synthetic_icmp_loss|synthetic_http_fail|synthetic_timeout", "optional": True},
        ],
        "direction_expect": "waf -> application -> users",
        "verdict": {
            "owner": "netops", "layer": "L7 (WAF / app edge)",
            "first_steps": [
                "In the WAF log, find the rule that blocks most requests, with a sample address and URL. Normal pages from many normal users point to a false positive; attack strings mean it works correctly.",
                "Read what the last change to that rule altered. If the altered condition matches the blocked requests, it explains them; the time alone does not. No such change means look for a new application release.",
                "Ask the rule's owner to set only that rule to count. If the users recover and the requests are valid, tune the rule.",
            ],
        },
        "operator_phrase": "Possible valid users blocked by the web application firewall (WAF) in front of the application. The blocks may also be a real attack that the firewall stopped correctly.",
        "manager_phrase": "Some users may be blocked by the application's web security filter.",
        "blast_radius": "Users whose requests match the blocking WAF rule",
        "false_positives": ("a genuine attack the WAF is correctly blocking", "a noisy scanner inflating block counts"),
    },
    {
        "id": "sig.ent.app.edge-firewall-reject",
        "title": "Security group / NACL rejecting traffic to the application",
        "domain": "ent.app",
        "seams": ["CLOUD_APP"],
        "deployment_scope": "hybrid",
        "requires": [
            {"kind": "cloud_health"},
            # the on-path cause: a boundary REJECT (SG/NACL drop) into the app.
            {"kind": "cloud_flow_log"},
            # an INDEPENDENT customer/synthetic witness (the cloud API is a single
            # vantage — this second, independent observer is what lifts the verdict off
            # the cloud-only suspected ceiling to CONFIRMED via the independence gate).
            {"kind": "probe_loss|probe_rtt_anomaly|synthetic_icmp_loss|synthetic_http_fail|synthetic_timeout", "optional": True},
        ],
        # Look-alike killer: a DX/VPN/route state change (cloud_change on a cloud
        # resource) in the window means the boundary REJECT is the private-
        # connectivity outage's SYMPTOM — routes withdrew, so the boundary drops
        # what it can no longer deliver — not an SG/NACL misconfiguration. That
        # story belongs to private-connectivity-down (same guard app-dependency-
        # down carries): this template is contradicted and the connectivity
        # signature is scored as the forced competitor.
        "discriminators": [
            {"absent": {"kind": "cloud_change|cloud_audit", "entity_type": "cloud_resource"},
             "within_s": 600,
             "else_prefer": "sig.ent.cloud.private-connectivity-down"},
        ],
        "direction_expect": "firewall/subnet -> application -> users",
        "verdict": {
            "owner": "netops", "layer": "L3/L4 (security group / NACL)",
            "first_steps": [
                "In the flow log, check that the refused source, destination and port are the application's own. If they are not, this is not the cause.",
                "Compare the security group and network ACL with their version before the incident. A change names the rule and its author; none means the application's port or address may have changed.",
                "Validate the intended firewall policy with its owner before changing the rule. If the rule should allow it, include the health-check source addresses as well.",
            ],
        },
        "operator_phrase": "Possible block at the application's subnet: a security group or network ACL refuses its connections. Refused connections on unrelated ports are normal and prove nothing.",
        "manager_phrase": "A network access rule may be blocking users from the application.",
        "blast_radius": "Traffic to the application through the affected subnet boundary",
        "false_positives": ("expected rejects of scanner / out-of-scope traffic", "a health-check source that was never allowed"),
    },
    {
        "id": "sig.ent.app.edge-dns-failure",
        "title": "DNS resolution failing for a name the application depends on",
        "domain": "ent.app",
        "seams": ["CLOUD_APP"],
        "deployment_scope": "hybrid",
        "requires": [
            {"kind": "cloud_health"},
            # the on-path cause: NXDOMAIN/SERVFAIL for a name the app depends on.
            {"kind": "cloud_dns_log"},
            # an INDEPENDENT customer/synthetic witness (the cloud API is a single
            # vantage — this second, independent observer is what lifts the verdict off
            # the cloud-only suspected ceiling to CONFIRMED via the independence gate).
            {"kind": "probe_loss|probe_rtt_anomaly|synthetic_icmp_loss|synthetic_http_fail|synthetic_timeout", "optional": True},
        ],
        "direction_expect": "dns-name -> application -> users",
        "verdict": {
            "owner": "netops", "layer": "L7 (DNS)",
            "first_steps": [
                "Read the failing DNS name and its answer code. NXDOMAIN means the record is missing; SERVFAIL means the zone's servers failed; refused means the resolver may not ask.",
                "Look up the same DNS name from another network. Failing there too points to the record or zone; working there points to this network's resolver.",
                "Compare the zone with its last change. If the record was removed or moved, confirm the intended value with its owner before restoring it.",
            ],
        },
        "operator_phrase": "Possible DNS fault for a name the application depends on: the lookup fails, so the application cannot connect. The servers behind the name may be healthy.",
        "manager_phrase": "The application may be failing because a name it relies on cannot be found.",
        "blast_radius": "Users resolving the affected name for this application",
        "false_positives": ("a client-side resolver problem at one site", "a name deliberately retired but still queried"),
    },
]
BUILTIN_TEMPLATES.extend(CLOUD_EDGE_ATTRIBUTION_TEMPLATES)

# ── Wireless (#128 Phase 3, docs/Wireslessdesign.md §17) ─────────────────────
# The discriminator is the load-bearing half of every pair: each look-alike
# names its competitor, so the engine scores BOTH instead of collapsing them.
# "Wireless not the cause" is deliberately NOT a template — when wireless is
# healthy it contributes no fault signals and the authoritative edges lead
# elsewhere; the correct implementation of "don't blame wireless" is no code.
# The LAN seam tag follows the owner ruling (2026-07-26): wireless is part of
# the LAN domain. All kinds arrive on the controller lane at Phase 3 (a lone
# management-plane witness caps at suspected — the second, independent witness
# is the AP-uplink switch port telemetry, which these templates require or
# mark optional exactly where the report says it matters).
WIRELESS_TEMPLATES: list[dict] = [
    {
        "id": "sig.ent.wireless.ap-down-power",
        "title": "AP down — power/uplink path (PoE or switch port)",
        "domain": "ent.wireless",
        "requires": [
            # Anchor (owner 2026-11-24 audit): the AP being down is what the
            # template is about; a lone switch-port change is a link event.
            {"kind": "wireless_ap_down", "entity_type": "access_point", "anchor": True},
            # The INDEPENDENT witness: the access switch reports the AP's
            # uplink port down. This is what separates power/cable from an AP
            # software fault — and what lets the verdict confirm at all (B2).
            {"kind": "link_state_change", "entity_type": "interface"},
        ],
        # The uplink witness arrives on the syslog lane (control_plane) — the
        # second modality that lets this family confirm at all (report B2).
        "required_modalities": ["management_plane", "control_plane"],
        "seams": ["LAN"],
        "verdict": {
            "owner": "netops", "layer": "L1/PoE",
            "first_steps": [
                "On the access point's switch port, read the link state and power (PoE) use. No power drawn points to the cable, the access point or the switch's power budget; power drawn means test the data path.",
                "Check whether the port was disabled by a protection rule or by an operator. If so, find that reason first; if not, test the cable.",
                "Connect a spare access point to the same cable. If it starts, replace the old one; if it does not, repair the cable or port.",
            ],
        },
        "operator_phrase": "Possible loss of power or cable to an access point: it went offline together with its switch port.",
        "manager_phrase": "One Wi-Fi access point may have lost power or its cable, which can weaken Wi-Fi near it.",
        "false_positives": ("a planned switch reboot taking the port down",),
    },
    {
        "id": "sig.ent.wireless.ap-software-fault",
        "title": "AP down, no event from its switch port",
        "domain": "ent.wireless",
        "requires": [
            {"kind": "wireless_ap_down", "entity_type": "access_point"},
            # A failing AP commonly flaps its CAPWAP join before dying —
            # supporting evidence when present, never required.
            {"kind": "wireless_ap_join_flap", "entity_type": "access_point", "optional": True},
        ],
        "required_modalities": ["management_plane"],
        "discriminators": [
            # If the uplink port ALSO went down, this is the power/path case.
            {"absent": {"kind": "link_state_change", "entity_type": "interface"},
             "within_s": 600, "else_prefer": "sig.ent.wireless.ap-down-power"},
        ],
        "seams": ["LAN"],
        "verdict": {
            "owner": "netops", "layer": "device",
            "first_steps": [
                "On the controller, read why the access point left and whether it reports a crash or restart. A crash names the software to check; no reason means test the path between them.",
                "Check that the access point still draws power and has an address. Both present means it runs; restarts in between point to its software or hardware.",
                "Collect its log before restarting it. If it returns and fails again, replace it or upgrade its software.",
            ],
        },
        "operator_phrase": "Possible fault in the access point or on its path to the controller: it left the controller, and no event was received from its switch port. That does not prove the port is up.",
        "manager_phrase": "Wi-Fi may be weak or missing near one access point.",
    },
    {
        "id": "sig.ent.wireless.rf-co-channel-interference",
        "title": "Wi-Fi channel busy",
        "domain": "ent.wireless",
        "requires": [
            {"kind": "wireless_channel_util_high", "entity_type": "radio"},
            {"kind": "wireless_retry_rate_high", "entity_type": "radio", "optional": True},
        ],
        "required_modalities": ["management_plane"],
        "discriminators": [
            # Low RSSI at clients says coverage hole, not airtime congestion.
            {"absent": {"kind": "wireless_coverage_low_rssi"},
             "within_s": 900, "else_prefer": "sig.ent.wireless.rf-coverage-hole"},
        ],
        "seams": ["LAN"],
        "verdict": {
            "owner": "netops", "layer": "RF",
            "first_steps": [
                "On the controller, compare channel use and the channel number on nearby access points. Several busy ones on one channel confirm it; one busy radio points to its own clients.",
                "Look for networks that are not yours on that channel. If they fill it, move your radios to another channel; if your own do, spread the channels or lower the power.",
                "After the change, read channel use again in the busy hour. Below 50 percent confirms the fix; if it stays high, count the clients per radio.",
            ],
        },
        "operator_phrase": "Possible crowded Wi-Fi channel: the channel is busy, so clients wait for airtime. Whether your own access points, a neighbour's network or many clients fill it has not been established.",
        "manager_phrase": "Wi-Fi may be slow in one area because its channel is crowded.",
        "false_positives": ("a one-off burst from a large file transfer",),
    },
    {
        "id": "sig.ent.wireless.rf-coverage-hole",
        "title": "RF coverage hole (weak signal area)",
        "domain": "ent.wireless",
        "requires": [
            {"kind": "wireless_coverage_low_rssi"},
            {"kind": "wireless_retry_rate_high|wireless_roam_storm", "optional": True},
            # A hole is often OPENED by a down radio nearby — corroborating
            # when present (and the consumer of the radio-transition lane).
            {"kind": "wireless_radio_down", "entity_type": "radio", "optional": True},
        ],
        "required_modalities": ["management_plane"],
        "seams": ["LAN"],
        "verdict": {
            "owner": "netops", "layer": "RF",
            "first_steps": [
                "List the clients with weak signal and the access point each one uses. Many in one place confirm a gap; one client alone means check that client.",
                "Check that every access point and radio near them is on and at its usual power. One that is down explains the gap: restore it.",
                "If all are on, compare the area with the last Wi-Fi survey. New walls or shelves mean add or move an access point.",
            ],
        },
        "operator_phrase": "Possible gap in Wi-Fi coverage: clients in one area receive a weak signal. One client alone points to that device.",
        "manager_phrase": "Wi-Fi may be weak in part of the site.",
    },
    {
        "id": "sig.ent.wireless.rf-non-wifi-interference",
        "title": "Non-Wi-Fi interference on the channel",
        "domain": "ent.wireless",
        "requires": [
            {"kind": "wireless_interference|wireless_noise_high"},
        ],
        "required_modalities": ["management_plane"],
        "discriminators": [
            # High WIFI-attributed utilization means co-channel, not non-Wi-Fi.
            {"absent": {"kind": "wireless_channel_util_high"},
             "within_s": 900, "else_prefer": "sig.ent.wireless.rf-co-channel-interference"},
        ],
        "seams": ["LAN"],
        "verdict": {
            "owner": "netops", "layer": "RF",
            "first_steps": [
                "On the affected radio, compare noise with Wi-Fi channel use. High noise and low use confirm it; high use means the channel is crowded instead.",
                "Compare the times with equipment in the area. Noise at fixed hours points to a machine; constant noise points to a camera or transmitter.",
                "Move the radio to a clean channel. If the noise follows on every channel, find the source with a spectrum analyser.",
            ],
        },
        "operator_phrase": "Possible interference that is not Wi-Fi, such as a microwave oven, a camera or a radio device: noise is high while Wi-Fi use is low.",
        "manager_phrase": "Something other than Wi-Fi may be disturbing the wireless network in one area.",
    },
    {
        "id": "sig.ent.wireless.capwap-instability",
        "title": "AP join/CAPWAP instability (AP↔controller path)",
        "domain": "ent.wireless",
        "requires": [
            {"kind": "wireless_ap_join_flap", "entity_type": "access_point"},
            {"kind": "probe_loss|if_util_high|if_errors", "optional": True},
        ],
        "required_modalities": ["management_plane"],
        "discriminators": [
            # If the controller itself is unreachable, that's the WLC event,
            # not per-AP tunnel instability.
            {"absent": {"kind": "controller_device_unreachable"},
             "within_s": 600, "else_prefer": "sig.ent.wireless.wlc-failover"},
        ],
        "seams": ["LAN"],
        "verdict": {
            "owner": "netops", "layer": "L2/Tunnel",
            "first_steps": [
                "List the access points that left, with their switch and the reason. All on one switch points to that switch or uplink; all over the site points to the controller.",
                "Test the path from one of them to the controller for loss. Loss means follow it switch by switch; none means check the controller.",
                "On the controller, read CPU, memory and the number of joins. Near a limit means spread the access points or add capacity.",
            ],
        },
        "operator_phrase": "Possible unstable connection between access points and their controller: they leave and rejoin repeatedly. Access points on one switch only point to that switch.",
        "manager_phrase": "Wi-Fi may drop repeatedly at some access points.",
    },
    {
        "id": "sig.ent.wireless.wlc-failover",
        # tracker 157 — a WLC CLUSTER. The clause alternation admits a bare
        # controller_device_unreachable, which is equally true of a standalone
        # controller; only wireless_wlc_member_failover attests the cluster.
        "requires_structure": ["redundancy_group"],
        "title": "Controller failover / controller loss",
        "domain": "ent.wireless",
        "requires": [
            {"kind": "wireless_wlc_member_failover|controller_device_unreachable"},
            {"kind": "wireless_ap_join_flap", "optional": True},
        ],
        "required_modalities": ["management_plane"],
        "seams": ["LAN"],
        "verdict": {
            "owner": "netops", "layer": "device",
            "first_steps": [
                "On the remaining controller, read its role and the number of access points. All present means the failover worked; some missing means find why those did not join.",
                "On the failed controller, check power, console and the last restart reason. A crash means collect its log before restarting it.",
                "Until the pair is restored, treat a second failure as an outage. Plan the repair now, not at the next window.",
            ],
        },
        "operator_phrase": "Possible failure of one wireless controller: its partner may have taken over. If the access points joined the partner, service continues without a spare.",
        "manager_phrase": "A wireless controller may have failed; Wi-Fi can continue on the backup.",
        "false_positives": ("a planned controller upgrade rebooting members in sequence",),
    },
    {
        "id": "sig.ent.wireless.onboarding-auth-radius",
        "title": "Client onboarding fails at authentication (AAA path)",
        "domain": "ent.wireless",
        "requires": [
            {"kind": "wireless_onboarding_auth_failure"},
            {"kind": "dns_failure_rate|probe_loss", "entity_type": "service", "optional": True},
        ],
        "required_modalities": ["management_plane"],
        "seams": ["LAN"],
        "verdict": {
            "owner": "netops", "layer": "L2/AAA",
            "first_steps": [
                "On the controller, read the security method of that Wi-Fi network. 802.1X (Enterprise) or MAC authentication means RADIUS takes part, so continue below; a shared password means it does not, so compare the password and the security mode.",
                "Where RADIUS takes part, read the failure reason for several clients. Timeouts mean test the RADIUS server and the path to it; rejects mean read the reason in the server's log.",
                "For rejects, act on the reason the server gives: an expired account, a refused credential or a policy rule each names what the identity team must check. A change at the same time is only a lead until that reason matches it.",
            ],
        },
        "operator_phrase": "Possible Wi-Fi login fault: clients connect to the radio but fail at authentication. Where the network uses 802.1X, timeouts point to the RADIUS server and rejects to accounts, certificates or policy.",
        "manager_phrase": "Users may see the Wi-Fi network but be unable to log in to it.",
        "false_positives": ("a single user with expired credentials",),
    },
    {
        "id": "sig.ent.wireless.onboarding-dhcp-exhaustion",
        "title": "Client onboarding fails at addressing (DHCP scope)",
        "domain": "ent.wireless",
        "requires": [
            {"kind": "wireless_onboarding_dhcp_failure"},
            # Address-less clients cycle: disconnect/re-associate churn rides
            # along when a scope exhausts. Supporting, never required.
            {"kind": "wireless_client_disconnect_storm", "optional": True},
        ],
        "required_modalities": ["management_plane"],
        "seams": ["LAN"],
        "verdict": {
            "owner": "netops", "layer": "L3/DHCP",
            "first_steps": [
                "On the DHCP server, read free addresses in the scope of that Wi-Fi network and search the log for one failing client. None free supports a full pool. A request with no offer points to the server; no request points to the relay or the path.",
                "If the log shows no request, check the DHCP relay on that VLAN's gateway. Missing or wrong explains it; correct means look for a filter.",
                "If none are free, shorten the lease time or enlarge the scope, then confirm that a new client gets an address.",
            ],
        },
        "operator_phrase": "Possible address shortage on Wi-Fi: clients log in but receive no IP address. One client alone points to that device.",
        "manager_phrase": "Users may connect to Wi-Fi but have no network access.",
    },
]
BUILTIN_TEMPLATES.extend(WIRELESS_TEMPLATES)



# ══ EXPOSURE STORY family — REMOVED (ENGINE_SEMVER 3.12.0, 2026-12-03) ═══════
#
# `sig.ent.security.exposure-story` and `sig.ent.security.hardening-drift-story`
# folded a security VERDICT (a known exposure, a failed hardening control) into a
# network object as a "context story". Owner decision 2026-12-03: security is
# self-contained — no hardening, compliance, advisory or config-drift verdict is
# correlation evidence (INVARIANTS §48). The `security` evidence class is gone
# from signals.EVIDENCE_CLASSES, so neither template could match any more. The
# third story (`threat-signal-story`) went in 3.11.0 with the threat lane.
#
# NOT removed: the firewall / NAT / WAF / proxy `sig.ent.security.*` templates
# above — those read NETWORK faults (a firewall failover, NAT exhaustion, a WAF
# block) from network lanes, not security verdicts. The generic `context_story`
# template field stays (scoring.py), unused by any template today; old persisted
# objects still carry `"context_story": true` on these two ids until they age
# out of retention, and the UI / Iris keep reading that flag until then.


# ── E5c: the config-change family (flag CORR_CONFIG_CHANGE_FAMILY) ─────────────
#
# signals.py says why. This is the catalog half: a PURE rewrite of the raw
# template dicts, applied by builtin_catalog() only while the family is in
# force, so the OFF catalog — and its `catalog_version` — is the same object it
# always was, and ON gets its own version (rank_memo keys stay apart).

CHANGE_INDUCED_TEMPLATE_ID = "sig.ent.wan-edge.controller-change-induced"


def _is_change_context(clause: dict) -> bool:
    return clause.get("kind") == "device_config_change" and bool(clause.get("optional"))


def apply_config_change_family(raw: list[dict]) -> list[dict]:
    """E5c: the network change-induced signatures accept a configuration change
    from ANY observer, and a change-induced incident REQUIRES a fault.

    (a) change-induced: `[change family (device), fault (required)]` — a change
        with no fault is routine work, not an incident (it scores half
        coverage, where today a lone controller push scores 1.0).
    (b) every optional "what changed?" clause (`device_config_change`: the
        adjacency flaps, the hardening-drift story) widens to the family.
        Optional stays optional, and scoring keeps those hits out of the
        verdict gate, so a controller's MANAGEMENT-plane audit record can raise
        coverage on a BGP flap but never be its second confirming plane.
    Pure: returns new dicts, never mutates `raw`."""
    out: list[dict] = []
    for t in raw:
        tid = t.get("id")
        if tid == CHANGE_INDUCED_TEMPLATE_ID:
            t = dict(t)
            t["title"] = "Change-induced incident (configuration change then fault)"
            t["requires"] = [
                {"kind": CONFIG_CHANGE_KINDS, "entity_type": "device"},
                {"kind": CHANGE_INDUCED_FAULT_KINDS},
            ]
            t["operator_phrase"] = (
                "Possible effect of a change: the configuration of this device changed "
                "shortly before the fault. The timing alone does not prove it.")
        elif any(_is_change_context(c) for c in t.get("requires", ())):
            t = dict(t)
            t["requires"] = [
                {**c, "kind": CONFIG_CHANGE_KINDS} if _is_change_context(c) else c
                for c in t["requires"]
            ]
        out.append(t)
    return out


#: Significance PR 4d (stage [6]): the conditional first steps of the flag-on catalog,
#: template id -> ((step index, need clause), ...). Kind-level only in PR 4 (plan
#: decision 0.5, contradiction C4): no closed attr carries the OSPF neighbour state
#: (the parsers fold EXSTART into state=down), so the EXSTART/MTU step keys on the A4
#: `ospf_adjacency_not_full` kind — an adjacency that stayed short of FULL.
SIGNIFICANCE_STEP_NEEDS: dict[str, tuple[tuple[int, dict], ...]] = {
    "sig.ent.access.ospf-adjacency-flap": (
        (2, {"kind": "ospf_adjacency_not_full", "entity_type": "device"}),
    ),
}

#: Significance PR 4d, coverage audit D13 (tracker 528): template id -> the required
#: clause kind that becomes its anchor in the flag-on catalog. The congestion template
#: needs `if_util_high`, which no producer emits, so before this a lone probe_loss
#: ranked it at 0.5 coverage. Anchored, it leaves the ranking until utilisation is seen.
SIGNIFICANCE_ANCHORS: dict[str, str] = {
    "sig.ent.wan-edge.congestion": "if_util_high",
}

#: Significance PR 5b (stage [6], flag CORR_SIGNIFICANCE): templates that exist ONLY
#: in the flag-on catalog — one per promoted A4 check that has a signature
#: (proactive.PROMOTABLE). Never in BUILTIN_TEMPLATES: that would move the flag-off
#: catalog version `cat-054cedbf9397` and with it FIXTURE_GOLDEN. Each is capped
#: below CONFIRMED: a sustained-state reading is the box's own polled state, and while
#: CORR_ORIGIN_OBSERVER is off that box's syslog would count as a second observer.
SIGNIFICANCE_TEMPLATES: tuple[dict, ...] = (
    {
        # Moved from proactive.PROACTIVE_TEMPLATES (PR 5b): the OSPF polled check
        # (`proactive.ospf.nbr_state_not_full`, D7: the lane that owns the kind).
        "id": "sig.ent.access.ospf-adjacency-stuck",
        "title": "OSPF adjacency stuck short of FULL",
        "domain": "ent.access",
        "allow_root_cause_confirmed": False,
        "confirm_cap_reason": (
            "confirmed capped to suspected: the adjacency's own polled state says it "
            "stayed short of FULL, but why (MTU, area/authentication, a one-way link) "
            "needs both ends' configuration or the interface's own counters — and one "
            "device's polled state and its own log are one observer "
            "(allow_root_cause_confirmed=false)"),
        "requires": [
            {"kind": "ospf_adjacency_not_full", "entity_type": "device"},
            {"kind": "if_errors|if_discards|if_crc|if_state_anomaly|device_resource_saturation|link_state_change",
             "optional": True},
            {"kind": "device_config_change", "optional": True},
        ],
        # The polled lane owns the kind (device telemetry); the syslog twin stays
        # shadow (D7).
        "required_modalities": ["device_telemetry"],
        "discriminators": [
            {"absent": {"kind": "link_state_change"}, "within_s": 300,
             "else_prefer": "sig.ent.access.local-link-fault"},
        ],
        "direction_expect": "control-plane -> route -> service",
        "operator_phrase": (
            "OSPF session that does not complete: the router sees its peer, but the two have not reached the FULL state, so no routes are exchanged. This usually means a different MTU, area or authentication, or a link that works in one direction only."),
        "manager_phrase": "A routing relationship inside the network has not completed, which may affect traffic through it.",
        "verdict": {
            "owner": "netops", "layer": "L3 (IGP)",
            "first_steps": [
                "On both routers, read the OSPF state of this peer. EXSTART or EXCHANGE points to the MTU; INIT means the peer does not hear this router.",
                "Compare IP MTU, area, network type, timers and authentication on both interfaces. The value that differs is the fault; all equal means test the link.",
                "Read the error counters on both ends of the link. Errors on one end only point to loss in that direction; none on either means capture the OSPF packets.",
            ],
        },
    },
)


def apply_significance_catalog(raw: list[dict]) -> list[dict]:
    """Significance PR 4d (stage [6], flag CORR_SIGNIFICANCE): the template edits the
    flag-on catalog carries — the conditional first steps (SIGNIFICANCE_STEP_NEEDS)
    and the D13 anchor (SIGNIFICANCE_ANCHORS) — plus, since PR 5b, the flag-on-only
    templates of promoted A4 checks (SIGNIFICANCE_TEMPLATES, appended). Templates are located by id, clauses
    by kind; a target that is missing raises, so a renamed template is a build break,
    not a silently dropped edit. Pure: returns new dicts, never mutates `raw`."""
    seen: set[str] = set()
    out: list[dict] = []
    for t in raw:
        tid = str(t.get("id", ""))
        needs = SIGNIFICANCE_STEP_NEEDS.get(tid)
        anchor = SIGNIFICANCE_ANCHORS.get(tid)
        if needs is None and anchor is None:
            out.append(t)
            continue
        t = dict(t)
        if needs is not None:
            t["verdict"] = {**t["verdict"], "step_needs": [
                {"index": index, "needs": dict(clause)} for index, clause in needs]}
        if anchor is not None:
            hits = [i for i, c in enumerate(t["requires"])
                    if c.get("kind") == anchor and not c.get("optional")]
            if len(hits) != 1:
                raise ValueError(f"{tid}: expected one required {anchor!r} clause to anchor, "
                                 f"found {len(hits)}")
            t["requires"] = [{**c, "anchor": True} if i == hits[0] else c
                             for i, c in enumerate(t["requires"])]
        seen.add(tid)
        out.append(t)
    missing = sorted((set(SIGNIFICANCE_STEP_NEEDS) | set(SIGNIFICANCE_ANCHORS)) - seen)
    if missing:
        raise ValueError(f"apply_significance_catalog: templates not in the catalog: {missing}")
    # PR 5b: the flag-on-only templates, appended after the edited built-ins. An id
    # already present is a build break, never a silent shadowing.
    ids = {str(t.get("id", "")) for t in out}
    clash = sorted(str(t["id"]) for t in SIGNIFICANCE_TEMPLATES if t["id"] in ids)
    if clash:
        raise ValueError(f"apply_significance_catalog: flag-on template ids clash: {clash}")
    out.extend(dict(t) for t in SIGNIFICANCE_TEMPLATES)
    return out


def builtin_catalog(*, significance: bool | None = None) -> Catalog:
    """The validated built-in set. Import-time safe: validation errors here
    are a build break, not a runtime surprise (guarded by test). With the E5c
    config-change family in force the network change signatures are rewritten
    by apply_config_change_family first.

    Significance PR 4d: `significance` None reads CORR_SIGNIFICANCE (the same flag
    as `EngineConfig.significance`); True applies `apply_significance_catalog` and
    marks the catalog, so `scoring.rank` hides zero-required hypotheses. False is
    the catalog every release before 3.13.0 built, byte for byte."""
    if significance is None:
        significance = significance_enabled()
    raw = BUILTIN_TEMPLATES
    if config_change_family_enabled():
        raw = apply_config_change_family(raw)
    if not significance:
        return load_catalog(raw)
    return Catalog(templates=load_catalog(apply_significance_catalog(raw)).templates,
                   significance=True)
