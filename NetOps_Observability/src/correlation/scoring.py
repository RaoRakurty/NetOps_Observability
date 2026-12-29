# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Hypothesis scoring — pipeline stage [6]+[7] of Correlation Engine v2.

Evaluates the signature catalog over an evidence set (the signals attached to
one correlation object) and returns a ranked, explainable hypothesis list with
the object-level outcome. Pure and deterministic: no IO, no wall-clock — same
evidence + same catalog ⇒ same ranking (replay contract).

Scoring model (#67 §4.5):
    coverage        = satisfied required clauses / total required
                      (+0.1 bonus capped, from optional clauses)
    contradiction   = a discriminator's 'absent' clause matched evidence →
                      score ×0.2 AND the else_prefer competitor is force-listed
    confidence_rank = coverage, × 0.2 when contradicted. It says how much of the
                      signature the evidence matches. It is NOT a probability, and
                      the graph and the direction of its edges are no part of it:
                      they decide which events share a case (stage [5]) and what
                      may confirm (engine._confirm_on_related_evidence).
    verdict tier    = verdicts.assess(satisfying signals, required_modalities)
                      — rank and verdict stay ORTHOGONAL (sacred invariant)

Structural precondition (tracker 157): a template that NAMES a role, tier or
group declares it (``Template.requires_structure``) and is admitted to ranking
only if the evidence ATTESTS that structure. A gate, not a weight — a discount
is out-scored by a strong symptom match, which is precisely how a leaf/spine
signature came to rank top in a topology with no spine.
A discriminator may name a structure too (``Discriminator.attested``): its
contradiction then fires only when the evidence attests it — the SD-WAN
controller fan-in uses this to rule out the edge-local reading.

Object outcome: rank-1 below the confidence floor ⇒ ``undetermined`` with
``evidence_missing`` derived mechanically from the nearest template's
unsatisfied clauses — no forced root cause, ever.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from functools import lru_cache

from canon import IFACE_ABSTAIN, canon_iface_key
from catalog import Catalog, Clause, Template
from signals import (
    CONFIG_CHANGE_KIND_SET,
    CONTROL_LOSS_KINDS,
    EntityType,
    ModalityClass,
    ProbeAuthority,
    Signal,
    clause_attr,
    config_change_family_enabled,
    controller_peer,
    fidelity_weighting_enabled,
    probe_authority_of,
    unvalidated_rule_ids,
    validated_signals,
)
from signals import fidelity_min as weakest_fidelity
from significance import REGISTRY as SIGNIFICANCE_REGISTRY
from significance import RcaRole, SemanticClass
from significance import read as read_significance
from verdicts import Verdict as GateVerdict
from verdicts import VerdictTier, assess, witness_of

#: Routine too, and still what two faults can have in common.
_POSSIBLE_CAUSES = CONFIG_CHANGE_KIND_SET | {
    "bfd_admin_down", "bgp_transit_change", "cloud_audit", "cloud_change", "security_policy_change",
    "wireless_radar_event"}
#: 3.20.0: kinds that say neither that something broke nor what could have broken it (a login,
#: a traffic change). They attach to a case and raise a rank. They never join two cases, name
#: one or continue one (engine), and they never make a cause likely (_independently_supported).
CONTEXT_KINDS: frozenset[str] = frozenset(
    k for k, row in SIGNIFICANCE_REGISTRY.items()
    if row.cls in (SemanticClass.ACTIVITY, SemanticClass.CONTEXT)
    and row.rca in (RcaRole.CONTEXT, RcaRole.NONE)) - _POSSIBLE_CAUSES
#: 3.22.0 (owner 2026-12-28): how busy a device, a port or an application is, beside the kinds
#: above. As supporting evidence it raises a rank and never confirms: it does not show the fault
#: the signature names. A signature that REQUIRES such a kind is about it, and is not affected.
BACKGROUND_KINDS: frozenset[str] = CONTEXT_KINDS | {
    "if_util_high", "device_resource_anomaly", "device_resource_saturation"}
#: Two events of these kinds are one condition only when they are about one session.
SESSION_KINDS: frozenset[str] = frozenset({
    "bgp_adjacency_change", "bgp_state_anomaly", "bgp_session_not_established"})
#: Says whether two ports ("device:port key") are the two ends of one link of the inventory.
FarEnd = Callable[[str, str], bool]

# Config-hash members (P4 replay-driven calibration re-fits; never tuned silently).
CONTRADICTION_PENALTY = 0.2
OPTIONAL_BONUS_PER_CLAUSE = 0.05
OPTIONAL_BONUS_CAP = 0.1
CONFIDENCE_FLOOR = 0.3   # rank-1 below this ⇒ object outcome 'undetermined'
TOP_K = 4

# Active-verification lane (RCA spec item 8). The verify engine's producer
# (verification_producer.py) emits exactly these two kinds; the backend stamps
# corroborates_kinds / refutes_kinds from its CLOSED check table — the scorer
# only ever matches those declarations against clause vocabulary, it never
# invents a mapping.
VERIFICATION_RESULT_KIND = "active_verification_result"
VERIFICATION_HEALTHY_KIND = "active_verification_healthy"


def _attr_kinds(sig: Signal, key: str) -> frozenset[str]:
    """Bounded, fail-closed read of a kinds list from attrs (zero-trust: the
    wire value is validated for shape; anything malformed is empty)."""
    attrs = sig.attrs if isinstance(sig.attrs, dict) else {}
    raw = attrs.get(key, ())
    if not isinstance(raw, (list, tuple)):
        return frozenset()
    return frozenset(str(k) for k in raw[:16] if isinstance(k, str) and k)


def _same_entity(a: Signal, b: Signal) -> bool:
    """Entity co-identity for verification matching: same entity_id or any
    shared grounding token. Absence of overlap never fabricates a match."""
    if a.entity_id and a.entity_id == b.entity_id:
        return True
    return bool(set(a.entity_tokens) & set(b.entity_tokens))


def _object_key(s: Signal) -> tuple[EntityType, str]:
    """The object an event is about. Two sources may spell one port differently (a log line
    says GigabitEthernet0/1, a poll says Gi0/1)."""
    device, colon, port = s.entity_id.partition(":")
    key = canon_iface_key(port) if colon and s.entity_type is EntityType.INTERFACE else ""
    return s.entity_type, f"{device}:{key}" if key and key != IFACE_ABSTAIN else s.entity_id


def _anchor_objects(template: Template, signals: Iterable[Signal]) -> set[tuple[EntityType, str]]:
    return {_object_key(s) for c in template.requires if c.anchor for s in signals if clause_matches(c, s)}


def _on_the_same_port(
    template: Template, signals: tuple[Signal, ...], far_end: FarEnd | None = None,
) -> tuple[Signal, ...]:
    """3.20.0, for every signature since 3.22.0: a reading of a port confirms only a fault of
    that port. Limited are the `confirm_kinds` and every port reading that only supports the
    signature. The port is the one the anchor (else a required event) names; a required event
    that names no port, such as a lost routing neighbor, is confirmed by no port reading.

    A port of ANOTHER device counts when the inventory says it is the other end of the link.
    `far_end` is None where the inventory is not known (the scorer); the engine asks again."""
    required = [c for c in template.requires if not c.optional]
    if template.confirm_kinds:
        ports = _anchor_objects(template, signals)
    else:
        ports = {_object_key(s) for s in signals if s.entity_type is EntityType.INTERFACE
                 and any(clause_matches(c, s) for c in required)}
    devices = {key.partition(":")[0] for _, key in ports}

    def counts(s: Signal) -> bool:
        if s.kind not in template.confirm_kinds and (
                s.entity_type is not EntityType.INTERFACE or any(clause_matches(c, s) for c in required)):
            return True
        key = _object_key(s)
        if key in ports:
            return True
        return bool(ports) and key[1].partition(":")[0] not in devices and (
            far_end is None or any(far_end(p, key[1]) for _, p in ports))

    return tuple(s for s in signals if counts(s))


def _names_device(s: Signal, other: Signal) -> bool:
    """Does `s` name the device of `other` as its peer?"""
    (own, _, peer), device = s.entity_id.partition(":"), other.entity_id.partition(":")[0]
    return device != own and device in {peer, *s.entity_tokens}


def _per_session(signals: tuple[Signal, ...]) -> list[tuple[Signal, ...]]:
    """3.22.0: `signals`, once for each session its events are about. The other events stay in
    each. Two devices report one session when each names the other as its peer (a peer known
    only by an address names no device). Two different sessions that fail together are two
    observations, not one that is confirmed."""
    events = [s for s in signals if s.kind in SESSION_KINDS]
    if len({s.entity_id for s in events}) < 2:
        return [signals]
    out: dict[frozenset[str], tuple[Signal, ...]] = {}
    for one in events:
        same = {s.entity_id for s in events if s.entity_id == one.entity_id
                or (_names_device(s, one) and _names_device(one, s))}
        out.setdefault(frozenset(same), tuple(
            s for s in signals if s.kind not in SESSION_KINDS or s.entity_id in same))
    return [v for _, v in sorted(out.items(), key=lambda kv: sorted(kv[0]))]


def _clause_attrs_hold(clause: Clause, sig: Signal) -> bool:
    """tracker 385: `attrs` (every pair equal; absent fails) and `attrs_not` (no
    pair equal; absent passes). Two None checks for every clause that has neither."""
    if clause.attrs is not None and any(
            clause_attr(sig, k) != v for k, v in clause.attrs.items()):
        return False
    return clause.attrs_not is None or not any(
        clause_attr(sig, k) == v for k, v in clause.attrs_not.items())


def _clause_tag(clause: Clause) -> str:
    """How a contradiction names its discriminator. The bare kind for a kind-only
    clause (byte-identical to every pre-385 template); an attrs-bearing clause
    says which attrs, because "link_state_change" alone would claim that ANY link
    change contradicts the template."""
    pairs = [f"{k}={v}" for k, v in sorted((clause.attrs or {}).items())]
    pairs += [f"{k}!={v}" for k, v in sorted((clause.attrs_not or {}).items())]
    return f"{clause.kind}[{','.join(pairs)}]" if pairs else clause.kind


def clause_matches(clause: Clause, sig: Signal) -> bool:
    """Total predicate: signal vs one clause. Role constraints need per-signal
    topology context the scorer does not have — a role-constrained clause
    matches on the other fields and the gap is declared in the score's notes
    (honest, not silently strict or silently lax).

    That gap used to be the WHOLE story, and it was a hole: a signature could
    name a role and rank in an estate that had none. Since tracker 157 the role
    is no longer decorative — a template carrying one must declare a
    `requires_structure` class (enforced at catalog load), and `rank` refuses
    the template outright unless the evidence attests it. This function is
    unchanged and stays the CLAUSE-level predicate; the structure gate is a
    TEMPLATE-level precondition, evaluated before scoring."""
    if sig.kind not in clause.kinds():
        return False
    if clause.entity_type is not None and sig.entity_type is not clause.entity_type:
        return False
    if not _clause_attrs_hold(clause, sig):
        return False
    return not (clause.min_deviation is not None and sig.kind not in clause.stated_kinds
                and abs(sig.deviation) < clause.min_deviation)


def _verification_corroborates(clause: Clause, sig: Signal) -> bool:
    """Active-verification corroboration (spec item 8): a FAILING read-only
    check names the kinds it corroborates in attrs.corroborates_kinds (stamped
    backend-side from the closed check table). It satisfies a clause when those
    kinds intersect the clause vocabulary — the device's own answer stands in
    as a witness for the phenomenon the clause names. entity_type is still
    enforced; min_deviation is a metric-lane constraint and does not apply to a
    state observation."""
    if sig.kind != VERIFICATION_RESULT_KIND:
        return False
    if clause.entity_type is not None and sig.entity_type is not clause.entity_type:
        return False
    # tracker 385: a verification witness carries no link_cause, so it can never
    # stand in for an `attrs` clause ("an operator did this" is not what a failing
    # read-only check says). The same predicate, not a second rule.
    if not _clause_attrs_hold(clause, sig):
        return False
    return bool(_attr_kinds(sig, "corroborates_kinds") & clause.kinds())


# ── ephemeral causal-chain clauses: ONE object per witness kind ──────────────
#
# THE MEASURED DEFECT (docs/scale/P2_MEMFLAT_ATTRIBUTION_2026-08-29.md §5.2).
# `score_template` and `_template_kinds` used to build a fresh
# `Clause(kind=stage.witness)` on EVERY call. `Clause.kinds()` is memoised by
# object IDENTITY (catalog.py, P2 step 0b), so each of those throwaway clauses
# took a cache slot it could never serve again — and the cache holds a STRONG
# reference, so it pinned them until the 4,096-entry bound cleared the whole
# dict. Measured at the bench's `drained` point: 2,292 pinned Clause objects the
# catalog does not own (2.56 MiB) against 426 the catalog does; the `memo_off`
# leg filled the cache to 4,095 and self-cleared mid-drain. Pure waste — the
# identity cache is excellent everywhere it applies (98.8 % served), so the fix
# is at the CALL SITE, not the cache.
#
# The fix: intern the clause by its witness STRING. A `Clause` with only `kind`
# set is a pure function of that string on a frozen model, so one shared
# instance is VALUE-IDENTICAL to a fresh one — nothing the scorer computes can
# move (pinned by the byte-identity tests in `test_p2_memflat_bounds.py`) — and
# the identity cache now sees a stable id and actually serves it.
#
# Bounded (§9): the key space is the catalog's causal-chain witness vocabulary
# (a few hundred strings, immutable for the life of the catalog). On overflow
# the whole map is cleared and refills, exactly like `_CLAUSE_KINDS_CACHE` — an
# allocation optimisation, never a correctness input.
_WITNESS_CLAUSE_CACHE: dict[str, Clause] = {}
_WITNESS_CLAUSE_CACHE_MAX = 4096


def witness_clause(kind: str) -> Clause:
    """The shared `Clause(kind=<causal-chain witness>)` for one witness kind.

    Value-keyed (the string), unlike `Clause.kinds`'s identity cache — hashing a
    short str is cheap where hashing a frozen pydantic model is not, and a
    stable identity is precisely what makes that downstream cache hit."""
    hit = _WITNESS_CLAUSE_CACHE.get(kind)
    if hit is not None:
        return hit
    clause = Clause(kind=kind)
    if len(_WITNESS_CLAUSE_CACHE) >= _WITNESS_CLAUSE_CACHE_MAX:
        _WITNESS_CLAUSE_CACHE.clear()
    _WITNESS_CLAUSE_CACHE[kind] = clause
    return clause


def _satisfying(clause: Clause, evidence: tuple[Signal, ...]) -> tuple[Signal, ...]:
    # Decision #1: a debug_only / lab probe can never satisfy a clause — it must
    # not attach as supporting evidence nor drive a customer-facing hypothesis.
    return tuple(
        s for s in evidence
        if (clause_matches(clause, s) or _verification_corroborates(clause, s))
        and probe_authority_of(s) is not ProbeAuthority.DEBUG_ONLY
    )


@dataclass(frozen=True)
class HypothesisScore:
    """One template's evaluation — every number traceable to named clauses.
    Renders into corr_objects.hypotheses and the corr_evidence log."""

    template_id: str
    title: str
    coverage: float
    confidence_rank: float
    contradicted: bool
    verdict_gate: GateVerdict
    satisfied: tuple[str, ...]            # clause kinds that matched
    missing: tuple[str, ...]              # required clause kinds that did not
    contradictions: tuple[str, ...]       # discriminator kinds found in evidence
    forced_competitors: tuple[str, ...]   # else_prefer ids that must be shown
    notes: tuple[str, ...]
    owner: str
    first_steps: tuple[str, ...]
    # Every required clause matched, nothing contradicts, and an optional clause matched by
    # a witness that is independent of a required one (3.20.0).
    supporting_hit: bool = False
    # v1 NOC-catalog narration fields, carried verbatim from the template so the
    # AI/UI never re-derive wording (the engine reasons, the AI narrates).
    seams: tuple[str, ...] = ()
    deployment_scope: str = "hybrid"
    operator_phrase: str = ""
    manager_phrase: str = ""
    blast_radius: str = ""
    false_positives: tuple[str, ...] = ()
    # Propagation ladder (owner directive 2026-07-13): the template's declared
    # cascade with each rung marked witnessed (evidence kinds cited) or not
    # (honest unobserved note). Rendered by the UI as "how one failure caused
    # the next"; empty for templates that declare no chain.
    causal_chain: tuple[dict, ...] = ()
    # A7 fidelity weighting (flag CORR_FIDELITY_WEIGHTING, default OFF). Both
    # stay empty with the flag off, and `to_dict` then emits no key for them —
    # which is what makes the OFF path byte-identical (INVARIANTS §10/§10a).
    fidelity_gap: tuple[str, ...] = ()   # rule ids that held CONFIRMATION back
    fidelity_min: str = ""               # weakest fidelity claimed in the evidence
    # Owner D2: the template is a CONTEXT story (co-occurrence, not a cause).
    # A function of the template alone; `to_dict` emits it only when true, so a
    # causal hypothesis's dict is the one it always was.
    context_story: bool = False
    # Significance PR 4d (stage [6]): how many REQUIRED clauses the evidence
    # satisfied. Read only by `rank` (a flag-on catalog hides a hypothesis that
    # satisfied none, plan decision 0.4); never in `to_dict`, so no blob, hash or
    # row carries it. Always len(required) - len(missing), which is how the
    # rank_memo codec rebuilds it.
    required_met: int = 0

    def confidence_label(self) -> str:
        """The lexical confidence label of the owner's taxonomy (voice contract):
        confirmed — the independence gate passed (>=2 modalities/observers,
        an independent pair, required modalities witnessed); likely — every
        required clause matched, a further clause matched by a witness independent
        of a required one, and no contradiction (actionable, gate not yet fully
        met); suspected — anything less. One observer that reports several things,
        and context such as more traffic, stay suspected. Never derived from the
        bare confidence number."""
        if self.verdict_gate.tier.value == "confirmed":
            return "confirmed"
        if not self.missing and self.supporting_hit and not self.contradicted:
            return "likely"
        return "suspected"

    def to_dict(self) -> dict:
        out: dict = {
            "id": self.template_id,
            "title": self.title,
            "coverage": round(self.coverage, 4),
            "confidence": round(self.confidence_rank, 4),
            "confidence_label": self.confidence_label(),
            "contradicted": self.contradicted,
            "satisfied": list(self.satisfied),
            "missing": list(self.missing),
            "contradictions": list(self.contradictions),
            "forced_competitors": list(self.forced_competitors),
            "notes": list(self.notes),
            "seams": list(self.seams),
            "deployment_scope": self.deployment_scope,
            "operator_phrase": self.operator_phrase,
            "manager_phrase": self.manager_phrase,
            "blast_radius": self.blast_radius,
            "false_positives": list(self.false_positives),
            "causal_chain": [dict(s) for s in self.causal_chain],
            "verdict": {
                "owner": self.owner,
                "first_steps": list(self.first_steps),
                **self.verdict_gate.to_dict(),
            },
        }
        if self.fidelity_min:
            # A7 surfaces for the RCA confidence ladder. APPENDED, and only when
            # the flag put a value there, so with the flag OFF this dict is the
            # one it always was — key for key, byte for byte.
            out["verdict"]["fidelity_min"] = self.fidelity_min
            out["verdict"]["fidelity_gap"] = list(self.fidelity_gap)
        if self.context_story:
            # Owner D2 contract (UI / PDF / Iris): render this hypothesis as
            # "Background on this device (not a cause)". Present-only.
            out["context_story"] = True
        return out


def conditional_steps(template: Template, evidence: tuple[Signal, ...]) -> tuple[str, ...]:
    """Significance PR 4d (stage [6]): the template's first steps, each one whose
    `step_needs` clause no signal satisfies left out. A template with no step needs
    (every template of the flag-off catalog) returns `first_steps` itself."""
    verdict = template.verdict
    if not verdict.step_needs:
        return verdict.first_steps
    gated = {n.index: n.needs for n in verdict.step_needs}
    return tuple(step for i, step in enumerate(verdict.first_steps)
                 if i not in gated or _satisfying(gated[i], evidence))


@dataclass(frozen=True)
class ClauseEvidence:
    """RCA v3 E6: WHICH signals made one clause of one template count — the ids
    behind `HypothesisScore.satisfied` / `.contradictions`, which keep only kinds
    and tags. `role` is the corr_evidence role; `subject` the template the row
    belongs to (a discriminator's hits also `discriminates` on its else_prefer
    competitor); `weight` says how the clause counted (required · optional ·
    context — not a witness · discriminator · verification); `tag` is the same
    string scoring wrote (`clause.kind` for supports, the contradiction tag for
    contradicts), so the two can be checked against each other."""

    subject: str
    role: str
    tag: str
    weight: str
    signals: tuple[Signal, ...]
    detail: str = ""


def explain_template(template: Template, evidence: tuple[Signal, ...]) -> tuple[ClauseEvidence, ...]:
    """The signals behind one template's score, by the SAME predicates
    `score_template` uses (`_satisfying`, the attested-structure check, the
    same-entity verification rule). Pure and outside the score: nothing here
    feeds coverage, confidence, the gate or any hash. Parity with
    `score_template` is pinned over the corpus by test_hypothesis_evidence_e6."""
    out: list[ClauseEvidence] = []
    tid = template.id
    required = [c for c in template.requires if not c.optional]
    for clause in required:
        hits = _satisfying(clause, evidence)
        if hits:
            out.append(ClauseEvidence(tid, "supports", clause.kind, "required", hits, _clause_tag(clause)))
    context_only = CONFIG_CHANGE_KIND_SET if config_change_family_enabled() else frozenset()
    for clause in template.requires:
        if not clause.optional:
            continue
        hits = _satisfying(clause, evidence)
        if hits:
            ctx = not _feeds_gate(clause, context_only)
            out.append(ClauseEvidence(tid, "supports", clause.kind,
                                      "context — not a witness" if ctx else "optional",
                                      hits, _clause_tag(clause)))
    attested: frozenset[str] | None = None
    for disc in template.discriminators:
        hits = _satisfying(disc.absent, evidence)
        if not hits:
            continue
        tag = _clause_tag(disc.absent)
        if disc.attested is not None:
            if attested is None:
                attested = evidence_structure(evidence, evidence_kinds(evidence))
            if disc.attested not in attested:
                continue
            tag = f"{tag}@{disc.attested}"
        out.append(ClauseEvidence(tid, "contradicts", tag, "discriminator", hits,
                                  f"prefer {disc.else_prefer}"))
        out.append(ClauseEvidence(disc.else_prefer, "discriminates", tag, "discriminator", hits,
                                  f"rules out {tid}"))
    for ver in sorted((s for s in evidence if s.kind == VERIFICATION_HEALTHY_KIND),
                      key=lambda s: str(s.signal_id)):
        refutes = _attr_kinds(ver, "refutes_kinds")
        if not refutes:
            continue
        for clause in required:
            hit_kinds = clause.kinds() & refutes
            if not hit_kinds:
                continue
            hits = _satisfying(clause, evidence)
            if hits and any(_same_entity(h, ver) for h in hits):
                for k in sorted(hit_kinds):
                    tag = f"{VERIFICATION_HEALTHY_KIND}:{k}"
                    out.append(ClauseEvidence(tid, "contradicts", tag, "verification", (ver,),
                                              "a healthy check on the same entity"))
    return tuple(out)


#: Reason prefix of the 3.15.0 cap (the Go report reads it by this prefix).
INDICATIVE_CAP = "confirmed capped to suspected: a count does not identify the instance"
#: The same, for a signature whose symptom is not tied to the object it names.
SAME_OBJECT_CAP = "confirmed capped to suspected: nothing shows the affected traffic used this object"
OTHER_PORT_CAP = "confirmed capped to suspected: the second measurement is of another port"
#: The second source only says how busy something is.
BACKGROUND_CAP = "background readings do not confirm this fault"
#: From the engine, which knows the links: the port of the other device is not the far end.
FAR_PORT_CAP = "confirmed capped to suspected: nothing shows that the other port is the far end of this link"
OTHER_SESSION_CAP = "confirmed capped to suspected: the two reports are about different BGP sessions"
#: Note on a signature whose required events are present but not related.
UNRELATED_REQUIREMENT = "a required event is in this case, but no observed relationship joins it to the others"


def _only_counted(template: Template, evidence: Iterable[Signal]) -> set[str]:
    """The kinds of the required clauses that only an indicative kind satisfies."""
    counts, out = set(template.indicative_kinds), set()
    for c in template.requires:
        if c.optional or not (c.kinds() & counts):
            continue
        hit = {s.kind for s in evidence if clause_matches(c, s)}
        if hit and hit <= counts:
            out |= hit
    return out


def _feeds_gate(clause: Clause, context_only: frozenset[str]) -> bool:
    """May what an OPTIONAL clause matched witness at the verdict gate? Never a
    `context` clause (3.7.0) and never one that names only configuration changes
    while that family is in force (E5c)."""
    return not clause.context and not (context_only and clause.kinds() <= context_only)


def _independently_supported(required: Iterable[Signal], support: Iterable[Signal]) -> bool:
    """Does one supporting event come from a witness that is independent of a required
    one? A context event never supports, whichever clause names it."""
    others = {witness_of(s) for s in support if s.kind not in CONTEXT_KINDS}
    return bool(others) and any(w.independent_of(o) for w in {witness_of(s) for s in required} for o in others)


def gate_evidence(template: Template, evidence: tuple[Signal, ...]) -> tuple[Signal, ...]:
    """The signals the verdict gate of `template` weighs, exactly as `score_template`
    collects them, less the ones the fidelity rule bars from confirming (A7).
    `confirm_within` re-reads them per related group."""
    context_only = CONFIG_CHANGE_KIND_SET if config_change_family_enabled() else frozenset()
    out: list[Signal] = []
    for clause in template.requires:
        if not clause.optional:
            out.extend(_satisfying(clause, evidence))
        elif _feeds_gate(clause, context_only):
            out.extend(s for s in _satisfying(clause, evidence) if s.kind not in BACKGROUND_KINDS)
    kept = tuple(s for s in _on_the_same_port(template, tuple(out)) if s.kind not in template.indicative_kinds)
    return validated_signals(kept) if fidelity_weighting_enabled() else kept


def confirm_within(
    template: Template, group: tuple[Signal, ...], far_end: FarEnd | None = None,
) -> GateVerdict:
    """The verdict gate over one group of RELATED signals (3.14.0). The same rule as
    the hypothesis's own gate, never a second one that could disagree with it.
    3.22.0: the group holds an event the signature requires, and one session at a time."""
    needed = frozenset(template.required_modalities) or None
    if not ("transit_path" in template.requires_structure and template.confirm_kinds):
        group = _on_the_same_port(template, group, far_end)
    if not any(_satisfying(c, group) for c in template.requires if not c.optional):
        return assess((), required_modalities=needed)
    verdicts = [assess(g, required_modalities=needed) for g in _per_session(group)]
    return next((v for v in verdicts if v.tier is VerdictTier.CONFIRMED), verdicts[0])


def top_evidence_missing(top: HypothesisScore) -> tuple[str, ...]:
    """What the leading hypothesis lacks: its unmet clauses, then its gate's reasons."""
    if top.verdict_gate.tier is VerdictTier.CONFIRMED:
        return ()
    return tuple(dict.fromkeys(
        tuple(f"{top.template_id}: needs {m}" for m in top.missing)
        + tuple(f"{top.template_id}: {r}" for r in top.verdict_gate.reasons)))


def score_template(
    template: Template,
    evidence: tuple[Signal, ...],
    older_rules: bool = False,
) -> HypothesisScore:
    satisfied: list[str] = []
    missing: list[str] = []
    notes: list[str] = []
    matched_signals: list[Signal] = []

    required = [c for c in template.requires if not c.optional]
    optional = [c for c in template.requires if c.optional]

    for clause in required:
        hits = _satisfying(clause, evidence)
        if hits:
            satisfied.append(clause.kind)
            matched_signals.extend(hits)
            if clause.role is not None:
                notes.append(f"role '{clause.role}' unverified (topology context pending stage [5])")
        else:
            missing.append(clause.kind)

    bonus = 0.0
    support: list[Signal] = []
    optional_hit = False
    # E5c: with the config-change family in force, a change matched by an
    # OPTIONAL clause is context — satisfied and supporting, never a witness at
    # the verdict gate (downgrade-only: it can remove a confirming plane, never
    # add one). OFF: the set is empty and nothing below moves.
    context_only = CONFIG_CHANGE_KIND_SET if config_change_family_enabled() else frozenset()
    for clause in optional:
        hits = _satisfying(clause, evidence)
        if hits:
            satisfied.append(clause.kind)
            # 3.7.0: a `context` clause (e.g. traffic volume beside a link fault)
            # supports the rank, never the verdict gate — same rule as E5c.
            if _feeds_gate(clause, context_only):
                support.extend(hits)
            optional_hit = True
            bonus = min(OPTIONAL_BONUS_CAP, bonus + OPTIONAL_BONUS_PER_CLAUSE)

    coverage = (len(required) - len(missing)) / len(required) if required else 0.0
    coverage = min(1.0, coverage + bonus)

    contradictions: list[str] = []
    forced: list[str] = []
    attested: frozenset[str] | None = None   # computed only if a discriminator asks
    for disc in template.discriminators:
        if not _satisfying(disc.absent, evidence):
            continue
        if disc.attested is not None:
            # A structure-conditioned look-alike killer: the `absent` evidence
            # contradicts this reading only when it forms the named structure
            # (e.g. control losses that fan in on one controller). Tagged with
            # the structure so the "ruled out because…" row says why.
            if attested is None:
                attested = evidence_structure(evidence, evidence_kinds(evidence))
            if disc.attested not in attested:
                continue
            contradictions.append(f"{_clause_tag(disc.absent)}@{disc.attested}")
        else:
            contradictions.append(_clause_tag(disc.absent))
        forced.append(disc.else_prefer)
    if "controller_fan_in" in template.requires_structure:
        fan_in = controller_fan_in(evidence)
        if fan_in:
            notes.append(controller_fan_in_note(fan_in))

    # Active-verification refutation (spec item 8): a HEALTHY read-only check
    # battery on an implicated entity is REFUTING evidence. The producer stamps
    # attrs.refutes_kinds from the closed check table; when those kinds
    # intersect a satisfied required clause AND the healthy answer came from
    # the same entity that satisfied it, the template is contradicted through
    # the SAME penalty path as a discriminator — explained-away, never silently
    # dropped (the contradiction string names the verification). Deterministic:
    # signals ordered by signal_id, refuted kinds sorted.
    for ver in sorted(
        (s for s in evidence if s.kind == VERIFICATION_HEALTHY_KIND),
        key=lambda s: str(s.signal_id),
    ):
        refutes = _attr_kinds(ver, "refutes_kinds")
        if not refutes:
            continue
        for clause in required:
            hit_kinds = clause.kinds() & refutes
            if not hit_kinds:
                continue
            hits = _satisfying(clause, evidence)
            if hits and any(_same_entity(h, ver) for h in hits):
                for k in sorted(hit_kinds):
                    tag = f"{VERIFICATION_HEALTHY_KIND}:{k}"
                    if tag not in contradictions:
                        contradictions.append(tag)

    # Propagation ladder: mark each declared rung witnessed/unobserved from the
    # SAME evidence pool (and the same probe-authority filter) the clauses use.
    # Purely descriptive — never feeds coverage or confidence: the ladder shows
    # how the failure propagated, it must not double-count evidence.
    causal_chain = tuple(
        {
            "stage": st.stage,
            "root": st.root,
            "witnessed": bool(hits),
            "kinds": sorted({s.kind for s in hits}),
            "note": "" if hits else st.unobserved_note,
        }
        for st in template.causal_chain
        for hits in (_satisfying(witness_clause(st.witness), evidence),)
    )

    # Asked only where the answer can change the label: it reads every witness.
    supporting_hit = optional_hit if older_rules else (
        not missing and not contradictions and _independently_supported(matched_signals, support))
    background = [s for s in support if s.kind in BACKGROUND_KINDS]
    matched_signals.extend(s for s in support if s.kind not in BACKGROUND_KINDS)

    confidence = coverage
    if contradictions:
        confidence *= CONTRADICTION_PENALTY

    required_modalities = frozenset(template.required_modalities) or None
    gate = assess(matched_signals, required_modalities=required_modalities)
    if background:
        with_it = assess([*matched_signals, *background], required_modalities=required_modalities)
        if not matched_signals:   # nothing but background: say what there is, not "no evidence"
            gate = with_it if with_it.tier is not VerdictTier.CONFIRMED else GateVerdict(
                tier=VerdictTier.SUSPECTED, reasons=(), coverage=replace(with_it.coverage, independent_pair=None))
        if with_it.tier is VerdictTier.CONFIRMED and gate.tier is VerdictTier.SUSPECTED:
            gate = replace(gate, reasons=(
                *gate.reasons, f"{BACKGROUND_CAP}: {', '.join(sorted({s.kind for s in background}))}"))
    # Port-Intelligence cap (#94): physical-layer families with
    # allow_root_cause_confirmed=False never emit CONFIRMED from telemetry
    # alone — the tier is capped at SUSPECTED with the reason on the record
    # (fiber-path validation / human corroboration lifts it later). A context
    # story (owner D2) is capped the same way: co-occurrence is not a cause.
    if gate.tier is VerdictTier.CONFIRMED and (
            not template.allow_root_cause_confirmed or template.context_story):
        default_reason = (
            "confirmed capped to suspected: a context story (co-occurrence on one "
            "node) is background, never a confirmed cause (context_story)"
            if template.allow_root_cause_confirmed else
            "confirmed capped to suspected: physical-layer family requires fiber-path validation or human corroboration (allow_root_cause_confirmed=false)")
        gate = GateVerdict(
            tier=VerdictTier.SUSPECTED,
            coverage=gate.coverage,
            reasons=gate.reasons + (template.confirm_cap_reason or default_reason,),
        )
    # 3.15.0: an aggregate shows that something was refused, blocked or withdrawn,
    # never that it was this connection, request or prefix. A required event known
    # only as a count confirms nothing, whatever else agrees with it.
    if template.indicative_kinds and gate.tier is VerdictTier.CONFIRMED:
        counted = sorted(_only_counted(template, matched_signals))
        if counted:
            gate = GateVerdict(
                tier=VerdictTier.SUSPECTED, coverage=gate.coverage,
                reasons=(*gate.reasons, f"{INDICATIVE_CAP}: {', '.join(counted)}"))
    if gate.tier is VerdictTier.CONFIRMED:
        matched = tuple(matched_signals)
        if template.confirm_kinds and "transit_path" in template.requires_structure:
            anchors = _anchor_objects(template, matched)
            same = any(s.kind in template.confirm_kinds and _object_key(s) in anchors for s in matched)
            why, within = "" if same else SAME_OBJECT_CAP, gate
        else:
            within = confirm_within(template, matched)
            why = "" if within.tier is VerdictTier.CONFIRMED else (
                OTHER_PORT_CAP if len(_on_the_same_port(template, matched)) < len(matched) else OTHER_SESSION_CAP)
        if why:
            needs = f" (needs {'|'.join(template.confirm_kinds)})" if template.confirm_kinds else ""
            gate = GateVerdict(
                tier=VerdictTier.SUSPECTED, coverage=gate.coverage, reasons=(*gate.reasons, why + needs))
        elif within.coverage != gate.coverage:
            gate = replace(gate, reasons=within.reasons, coverage=replace(
                gate.coverage, independent_pair=within.coverage.independent_pair))
    # A7 fidelity cap (flag CORR_FIDELITY_WEIGHTING, default OFF) — the same
    # shape as the #94 cap above, one rung further down the evidence chain: the
    # rule is stated in full in the confirmability.py header. doc_claimed
    # evidence has already done everything SUPPORT means (it matched clauses,
    # it drove coverage and confidence, it is in the evidence log); what it may
    # not do is BE the confirming pair. So the question asked here is exactly
    # that one — would the VALIDATED evidence alone still confirm? — and the
    # answer is computed by re-running the same gate over that subset, never by
    # a second, parallel rule that could disagree with `assess`.
    #
    # COST, stated rather than assumed: with the flag OFF this is one truthiness
    # test plus one function call on the templates that matched anything — the
    # measured hot path (P2) is untouched. With the flag ON it adds an O(matched
    # signals) attrs scan per scored template, and a SECOND `assess` only on the
    # objects that would otherwise confirm. That is a real cost on the storm
    # plane and it must be MEASURED on a graded leg before the flag ships on —
    # never assumed free (INVARIANTS §10a).
    fidelity_gap: tuple[str, ...] = ()
    fidelity_low = ""
    if matched_signals and fidelity_weighting_enabled():
        fidelity_low = weakest_fidelity(matched_signals)
        if gate.tier is VerdictTier.CONFIRMED:
            unvalidated = unvalidated_rule_ids(matched_signals)
            if unvalidated and assess(
                validated_signals(matched_signals),
                required_modalities=required_modalities,
            ).tier is not VerdictTier.CONFIRMED:
                fidelity_gap = unvalidated
                gate = GateVerdict(
                    tier=VerdictTier.SUSPECTED,
                    coverage=gate.coverage,
                    reasons=gate.reasons + ((
                        "confirmed capped to suspected: evidence from "
                        f"unvalidated parser rules: {', '.join(unvalidated)}"),),
                )

    return HypothesisScore(
        template_id=template.id,
        title=template.title,
        coverage=coverage,
        confidence_rank=confidence,
        contradicted=bool(contradictions),
        verdict_gate=gate,
        satisfied=tuple(satisfied),
        missing=tuple(missing),
        contradictions=tuple(contradictions),
        forced_competitors=tuple(forced),
        notes=tuple(notes),
        owner=template.verdict.owner,
        first_steps=conditional_steps(template, evidence),
        supporting_hit=supporting_hit,
        seams=tuple(template.seams),
        deployment_scope=template.deployment_scope,
        operator_phrase=template.operator_phrase,
        manager_phrase=template.manager_phrase,
        blast_radius=template.blast_radius,
        false_positives=tuple(template.false_positives),
        causal_chain=causal_chain,
        fidelity_gap=fidelity_gap,
        fidelity_min=fidelity_low,
        context_story=template.context_story,
        required_met=len(required) - len(missing),
    )


@dataclass(frozen=True)
class RankingResult:
    """Object-level outcome: ranked top-K (+ forced competitors always shown)
    and the headline. ``undetermined`` is a first-class result — affected-path
    confirmation and cause confirmation are independent statements."""

    top_hypothesis: str                   # template id or 'undetermined'
    verdict_tier: VerdictTier
    hypotheses: tuple[HypothesisScore, ...]
    evidence_missing: tuple[str, ...]     # what would confirm (mechanical, not prose)
    catalog_version: str

    def to_dict(self) -> dict:
        return {
            "top_hypothesis": self.top_hypothesis,
            "verdict_tier": self.verdict_tier.value,
            "hypotheses": [h.to_dict() for h in self.hypotheses],
            "evidence_missing": list(self.evidence_missing),
            "catalog_version": self.catalog_version,
        }


# ── tracker 167: the provably-inapplicable fast path ─────────────────────────
#
# THE MEASUREMENT. Post-168 the engine produces correct DEVICE-LOCAL objects
# instead of one estate-wide weld, so object count went from ~1 to ~1,000 per
# replica. `rank()` scores EVERY enabled template against EVERY object, and the
# catalog holds 100 of them. Profiled on the live shape (6,000 nodes → 1,111
# objects): `score_template` 17.98 s cumulative over 111,100 calls — 1,111
# objects x 100 templates — while `build_edges` was 4.11 s of a 29.71 s cycle.
# The dominant cost is O(objects x catalog).
#
# WHY THIS IS NOT A SKIP. `rank()` does not discard low scorers. It derives
# `evidence_missing` from `sorted(scores, key=-coverage)[:2]`, keeps forced
# competitors and contradicted look-alikes visible from `scores[TOP_K:]`, and
# `evidence_missing` is persisted and hashed. Omitting a template would change
# RCA output. So nothing is skipped — instead, a template that CANNOT match is
# scored ANALYTICALLY, because its result is fully determined:
#
#   satisfied ()  ·  missing = every required clause  ·  coverage 0.0
#   no contradictions (a discriminator needs a matching kind too)
#   no notes (the role note is only emitted on a hit)
#   confidence 0.0  ·  gate = assess((), required_modalities)
#
# The expensive part — `_satisfying` over every clause x every signal — is what
# gets skipped, not the template.
#
# SOUNDNESS. The index keys on `kind` alone. `entity_type` and `min_deviation`
# only make a clause STRICTER, so kind-intersection is a sound SUPERSET: a
# template that survives the filter falls through to the real scorer, which
# remains the sole semantic authority. False positives cost CPU; false
# negatives are impossible by construction.
#
# The effective kind set includes what an `active_verification_result` signal
# CORROBORATES (`_verification_corroborates` matches on attrs, not on the
# signal's own kind), so a verification witness can never be indexed away.


def _template_kinds(template: Template) -> frozenset[str]:
    """Every kind this template could possibly react to — required clauses,
    optional clauses, discriminator absences and causal-chain witnesses."""
    ks: set[str] = set()
    for clause in template.requires:
        ks |= clause.kinds()
    for disc in template.discriminators:
        ks |= disc.absent.kinds()
    for stage in template.causal_chain:
        ks |= witness_clause(stage.witness).kinds()
    # Significance PR 4d: a step need's kinds too, so an evidence set that holds
    # one is scored for real and the analytic score below (which can satisfy no
    # need) stays exact. The flag-off catalog declares none.
    for need in template.verdict.step_needs:
        ks |= need.needs.kinds()
    return frozenset(ks)


# Keyed by IDENTITY, not by value. `lru_cache` on the Catalog/Template objects
# looked right and profiled badly: hashing a frozen pydantic model walks every
# field, so a 43,065-object cycle burned 88 M `hash_func` calls (58.75 s)
# computing cache KEYS. The dict holds a strong reference to the cached Catalog
# so its id() cannot be recycled onto a different object while the entry lives;
# it is bounded, and a reloaded catalog is simply a new entry — there is still
# no stale-index path.
_CATALOG_PLAN_CACHE: dict[int, tuple[Catalog, dict, dict]] = {}
_CATALOG_PLAN_CACHE_MAX = 4


def _catalog_plan(catalog: Catalog) -> tuple[dict[str, frozenset[str]],
                                             dict[str, HypothesisScore]]:
    """Everything derived from a catalog that every RCA object needs: the
    kind index, and the analytic score of each template for the case where it
    cannot match. Both are pure functions of the catalog, so both are built
    once and shared."""
    hit = _CATALOG_PLAN_CACHE.get(id(catalog))
    if hit is not None and hit[0] is catalog:
        return hit[1], hit[2]
    templates = catalog.enabled_templates()
    index = {t.id: _template_kinds(t) for t in templates}
    inapplicable = {t.id: _build_inapplicable_score(t) for t in templates}
    if len(_CATALOG_PLAN_CACHE) >= _CATALOG_PLAN_CACHE_MAX:
        _CATALOG_PLAN_CACHE.clear()
    _CATALOG_PLAN_CACHE[id(catalog)] = (catalog, index, inapplicable)
    return index, inapplicable


def _catalog_kind_index(catalog: Catalog) -> dict[str, frozenset[str]]:
    """template id → the kinds it can react to."""
    return _catalog_plan(catalog)[0]


@lru_cache(maxsize=64)
def _empty_gate(required_modalities: frozenset[ModalityClass] | None) -> GateVerdict:
    """`assess` over no matched signals — identical for every inapplicable
    template with the same modality requirement, and measured at 2.30 s across
    111,100 calls before it was memoized."""
    return assess([], required_modalities=required_modalities or None)


def _build_inapplicable_score(template: Template) -> HypothesisScore:
    """The fully-determined score of a template no signal can satisfy.

    Mirrors `score_template` exactly for that case; `test_template_index_167.py`
    pins the two against each other over the whole catalog.

    Built ONCE PER CATALOG (2026-08-22): the result depends on the TEMPLATE
    ALONE — no evidence, no object — so it is the same value for every RCA
    object in the cycle. Profiled on the live 1K shape it was 3,359,070 calls
    (43,065 objects x ~78 elided templates) costing 47.31 s. `HypothesisScore`
    is a frozen dataclass, so sharing one instance across objects is safe —
    nothing can mutate it."""
    required = [c for c in template.requires if not c.optional]
    return HypothesisScore(
        template_id=template.id,
        title=template.title,
        coverage=0.0,
        confidence_rank=0.0,
        contradicted=False,
        verdict_gate=_empty_gate(frozenset(template.required_modalities) or None),
        satisfied=(),
        missing=tuple(c.kind for c in required),
        contradictions=(),
        forced_competitors=(),
        notes=(),
        owner=template.verdict.owner,
        first_steps=conditional_steps(template, ()),
        supporting_hit=False,
        seams=tuple(template.seams),
        deployment_scope=template.deployment_scope,
        operator_phrase=template.operator_phrase,
        manager_phrase=template.manager_phrase,
        blast_radius=template.blast_radius,
        false_positives=tuple(template.false_positives),
        causal_chain=tuple(
            {"stage": st.stage, "root": st.root, "witnessed": False,
             "kinds": [], "note": st.unobserved_note}
            for st in template.causal_chain),
        context_story=template.context_story,
    )


def _inapplicable_score(template: Template) -> HypothesisScore:
    """The analytic score for a template that cannot match. Retained as the
    direct entry point the equivalence oracle pins against `score_template`."""
    return _build_inapplicable_score(template)


def ungrounded_note(template: Template) -> str:
    """The refusal, in the operator's words, recorded on the suppressed
    hypothesis (tracker 157).

    A function of the TEMPLATE alone — it names what the signature REQUIRES,
    not which subset happened to be missing this time — so it is built once per
    catalog and is stable across objects. `structure_gap` is the per-evaluation
    detail for anyone who needs it."""
    needs = ", ".join(template.requires_structure)
    return (f"suppressed: this signature names a {needs} structure and no "
            f"evidence in this object attests one — a verdict the observed "
            f"topology cannot support, so it is excluded from ranking "
            f"(tracker 157)")


def _build_ungrounded_score(template: Template) -> HypothesisScore:
    """The fully-determined score of a template the evidence cannot structurally
    support.

    Byte-identical to `_build_inapplicable_score` except for the note: the
    template is not scored, so it has satisfied nothing, coverage 0.0,
    confidence 0.0, no contradictions and the empty verdict gate. Keeping it in
    the scored LIST (rather than dropping it) is what makes this a RANKING
    exclusion and not a catalog edit — `evidence_missing`'s nearest-template
    derivation and the forced-competitor / contradicted-look-alike rules all
    see the same list they always saw, at the same length and in the same
    order.

    What it does NOT do is guarantee the refusal is RENDERED. A zero-confidence
    row reaches the persisted visible set only if it lands in the top-K by the
    ordinary sort, and a suppressed template no longer contradicts anything, so
    it also stops being pulled up as a "ruled out because…" row. The refusal is
    therefore carried here and COUNTED in `corr_template_ungrounded_total`;
    surfacing it as a visible "suppressed for lack of structure" row would need
    its pre-gate score, which is exactly the work the gate avoids. Named, not
    assumed away.

    Built ONCE PER CATALOG for the same reason `_build_inapplicable_score` is:
    the value depends on the template alone, and `HypothesisScore` is frozen."""
    return replace(_build_inapplicable_score(template),
                   notes=(ungrounded_note(template),))


# Keyed by IDENTITY, exactly like `_CATALOG_PLAN_CACHE` above and for the same
# measured reason (hashing a frozen pydantic model walks every field). Kept
# SEPARATE from `_catalog_plan` rather than widening its tuple: that function's
# arity is part of the tracker-167 test surface, and the structure plan is a
# different question asked of the same catalog. Two small dicts, one identity
# check each, no shared state.
_CATALOG_STRUCTURE_CACHE: dict[int, tuple[Catalog, dict, dict]] = {}
_CATALOG_STRUCTURE_CACHE_MAX = 4


def _catalog_structure_plan(catalog: Catalog) -> tuple[dict[str, frozenset[str]],
                                                       dict[str, HypothesisScore]]:
    """Everything the structural gate needs from a catalog: each enabled
    template's declared structure as a SET (the gate is a subset test), and the
    analytic ungrounded score of every template that declares one. Both are pure
    functions of the catalog, so both are built once and shared.

    Only templates that DECLARE a structure appear in either map — a catalog
    with no declarations costs two empty dicts and one dict lookup per
    template."""
    hit = _CATALOG_STRUCTURE_CACHE.get(id(catalog))
    if hit is not None and hit[0] is catalog:
        return hit[1], hit[2]
    # `str(c)` not `c`: the field's type is the StructureClass Literal, and the
    # gate compares against the plain-str set `evidence_structure` returns.
    declared = {t.id: frozenset(str(c) for c in t.requires_structure)
                for t in catalog.enabled_templates() if t.requires_structure}
    ungrounded = {t.id: _build_ungrounded_score(t)
                  for t in catalog.enabled_templates() if t.requires_structure}
    if len(_CATALOG_STRUCTURE_CACHE) >= _CATALOG_STRUCTURE_CACHE_MAX:
        _CATALOG_STRUCTURE_CACHE.clear()
    _CATALOG_STRUCTURE_CACHE[id(catalog)] = (catalog, declared, ungrounded)
    return declared, ungrounded


# tracker 385: template id -> its anchor clauses, for the gate in `rank`. Built once
# per catalog, identity-keyed exactly like the two plans above; holds only the
# templates that declare an anchor, so the hot path pays one dict lookup per
# template.
_CATALOG_ANCHOR_CACHE: dict[int, tuple[Catalog, dict[str, tuple[Clause, ...]]]] = {}
_CATALOG_ANCHOR_CACHE_MAX = 4


def _catalog_anchor_plan(catalog: Catalog) -> dict[str, tuple[Clause, ...]]:
    hit = _CATALOG_ANCHOR_CACHE.get(id(catalog))
    if hit is not None and hit[0] is catalog:
        return hit[1]
    anchors = {t.id: anchored for t in catalog.enabled_templates()
               for anchored in (tuple(c for c in t.requires if c.anchor),) if anchored}
    if len(_CATALOG_ANCHOR_CACHE) >= _CATALOG_ANCHOR_CACHE_MAX:
        _CATALOG_ANCHOR_CACHE.clear()
    _CATALOG_ANCHOR_CACHE[id(catalog)] = (catalog, anchors)
    return anchors


def evidence_kinds(evidence: tuple[Signal, ...]) -> frozenset[str]:
    """The kinds this evidence pool can satisfy a clause with.

    Includes the kinds an active-verification RESULT corroborates: that path
    matches on `attrs.corroborates_kinds`, not on the signal's own kind, so a
    kind-only view of the pool would index the witness away (false negative —
    the one failure mode this design forbids). DEBUG_ONLY probes are excluded
    exactly as `_satisfying` excludes them."""
    ks: set[str] = set()
    for s in evidence:
        if probe_authority_of(s) is ProbeAuthority.DEBUG_ONLY:
            continue
        ks.add(s.kind)
        if s.kind == VERIFICATION_RESULT_KIND:
            ks |= _attr_kinds(s, "corroborates_kinds")
    return frozenset(ks)


# ── tracker 157: the structural grounding gate ───────────────────────────────
#
# THE DEFECT. `clause_matches` tests (kind, entity_type, min_deviation) — it
# cannot test the TOPOLOGY. So a signature that NAMES a role, tier or group
# ranks wherever those kinds co-occur, whether or not the estate has the
# structure it names. Measured on the live corpus (2026-08-30, 30 h):
# `sig.ent.fabric.spine-leaf-path-degradation` is the TOP hypothesis on 9,890
# objects of which 6,338 implicate exactly ONE device — a purely local port
# fault ranked as a leaf/spine fabric path degradation. `seams` does not stop
# it: `seams` is a tie-break AFFINITY (engine `_break_ties_by_seam_affinity`),
# not a matching gate. Catalog-wide the shape dominates: of 100 enabled
# templates exactly 2 constrained `role` at all, and 79 declared a seam with no
# structural predicate of their own.
#
# A GATE, NOT A WEIGHT. A confidence discount would be defeated by exactly the
# case that produced the bug — a strong symptom match out-scores the penalty.
# So a template that declares `requires_structure` is admitted to ranking only
# when the evidence ATTESTS every class it declares; otherwise it is scored
# ANALYTICALLY at zero with the refusal recorded in its notes (below) and
# counted into `corr_template_ungrounded_total`. Same list, same length, same
# order: the template is excluded from RANKING, never from the record.
#
# WHERE THE STRUCTURE COMES FROM, and why it is this and nothing else. `rank`
# sees one thing: the evidence. Not the seam inventory, not the adjacency map,
# not device metadata — those are engine context that `rank` is deliberately
# pure of, and the level-1 rank memo (`rank_memo.py`) is keyed on the evidence
# projection ALONE. So the gate reads the ONE structural signal the evidence
# genuinely carries: the SIGNAL KIND. A kind like `fhrp_state_change` or
# `mlag_keepalive_fail` is only ever emitted BY a member OF the group it
# describes — the device is telling us its own structure. That is an
# observation, not a config assertion, which is the bar this fix was held to.
#
# Because the gate is a pure function of `evidence_kinds(ev)` — an input the
# rank key already carries verbatim (rank_memo.py, "Per-signal inputs `rank`
# reads": `sig.kind`, first row) — the memo stays sound with NO change to its
# key. A gated verdict cannot be served from a memo entry minted under
# different structural evidence, because different attesting kinds are a
# different key.
#
# WHAT FAILS CLOSED, EXPLICITLY. `device_tier` has an EMPTY attesting set, so
# it is never attested and every template requiring it is always suppressed.
# That is not an oversight: `Signal` carries no role/tier field, and a survey of
# every `attrs` key over 5,345,497 archived signals (netops.corr_signals_archive,
# 30 h of the production mix, 2026-08-30) returned none — observer_kind, tag,
# state, interface, peer, the aggregation-plane keys, syslog fields, flow
# fields. The platform DOES classify device roles, but that lives in the Go
# topology view (`src/backend/topology/roles.go`) and never reaches the
# evidence plane. Until it does, a leaf/spine or WAN-edge claim is a claim the
# topology cannot support, and the honest answer is to withhold it. When a role
# source lands, it becomes a non-empty entry in this table and the gate opens
# with no template edit.
STRUCTURE_ATTESTING_KINDS: dict[str, frozenset[str]] = {
    # A named topology TIER. Nothing in the evidence plane attests one — see
    # above. Empty ⇒ fails closed, deliberately and visibly.
    "device_tier": frozenset(),
    # Membership of a redundancy / aggregation group. Every kind here is
    # emitted by a device ABOUT the group it belongs to: a standalone box has
    # no FHRP state, no MLAG keepalive, no LACP member and no cluster peer.
    "redundancy_group": frozenset({
        "fhrp_state_change", "fhrp_dual_active",
        "fw_ha_state_change", "fw_sync_fail", "fw_ha_sync_fail",
        "fw_session_owner_mismatch",
        "mlag_peerlink_issue", "mlag_keepalive_fail",
        "lacp_member_bad", "lacp_inconsistent", "lag_member_down",
        "host_bond_mismatch", "ecmp_member_loss",
        "wireless_wlc_member_failover",
    }),
    # An overlay / encapsulation structure over an underlay: a VXLAN-EVPN
    # fabric or a tunnel. Each kind names the encapsulation itself, so it
    # cannot be produced by a native-path fault.
    "overlay_encap": frozenset({
        "vtep_state_change", "vni_reachability_fail", "evpn_route_missing",
        "evpn_mac_move", "arp_suppression_stale", "anycast_gw_inconsistent",
        "tunnel_degraded", "tunnel_flap", "tunnel_down",
        "controller_tunnel_state",
        "ipsec_tunnel_status", "ipsec_underlay_status",
        "ipsec_negotiation_fail", "ipsec_sa_rekey_fail",
    }),
}


# The one class attested by an entity's SHAPE rather than by a kind. A path or
# segment entity is named `<near>-><far>`, both ends non-empty and distinct —
# the same decomposition `engine.Node.device_part` uses to tell a leg from a
# device-local entity (engine.py: `if "->" in eid: return None`). Every
# path/segment entity in the live corpus and in every fixture is that shape.
# The FACT it attests is modest and exact: the platform measured a leg between
# two points here. It is a floor, not a role.
STRUCTURE_ENTITY_ATTESTED: frozenset[str] = frozenset({"transit_path"})
_TRANSIT_ENTITY_TYPES = frozenset({EntityType.PATH, EntityType.SEGMENT})


def _attests_transit_leg(evidence: tuple[Signal, ...]) -> bool:
    """True iff some non-debug path/segment signal names two distinct endpoints.

    Short-circuits on the first hit: on the live shape most objects carry no
    path entity at all, so this is a type check over the evidence and nothing
    more."""
    for s in evidence:
        if s.entity_type not in _TRANSIT_ENTITY_TYPES:
            continue
        if probe_authority_of(s) is ProbeAuthority.DEBUG_ONLY:
            continue
        near, sep, far = s.entity_id.partition("->")
        if sep and near and far and near != far:
            return True
    return False


# ── SD-WAN controller fan-in (structure class `controller_fan_in`) ──────────
#
# THE OUTAGE (lab, 2026-11-10). The vSmart was shut down. Every edge lost its
# control connection to it, so OMP, centralized policy (and with it the cflowd
# flow-export config) and BFD all went away at once — and the engine saw N
# unrelated symptoms, because no signature could tell "every edge lost the SAME
# controller" from "one edge lost its controllers". The edge-local reading
# (sig.ent.wan-edge.sdwan-control-connection-loss) was the only one on offer.
#
# THE TEMPLATE IT ADMITS caps itself at suspected (allow_root_cause_confirmed=
# false): the fan-in says the sessions died, not that the controller rather than
# a shared path to it failed.
#
# THE FACT ATTESTED. Two or more DISTINCT edges, as one lane spells them, each
# report losing their control connection to the SAME controller. Structural
# fan-in: independent devices converging on one shared element (owner D1,
# docs/design/NMS_FIRST_PLAN_2026-10-24.md) — the common element is the
# candidate cause. It is an observation, not inventory: each edge names the far
# end of the session it lost (`signals.controller_peer`).
#
# WHY PER LANE. A device's syslog hostname, its SNMP/trap id and the controller's
# system-ip are three spellings of ONE box until stage-[1] canonicalisation is on
# (CORR_IDENTITY_CANON, default off). Counting across lanes would let one edge
# reporting through three lanes attest a fan-in by itself. Within one lane a
# device is spelled one way, so two distinct ids there are two edges. The cost is
# a missed fan-in when each edge is seen through a different lane only — fail
# closed: the edge-local reading stays.
#
# THE TRANSPORT LOOK-ALIKE, FAIL-CLOSED. An edge whose own transport fails loses
# EVERY controller at once: the vSmart AND the vManage/vBond. So an edge id that
# reports losing controllers of two or more distinct peer types (in any lane: one
# id is one box, and canonicalisation makes the lanes share ids) is a
# shared-transport signature, not a witness of one controller failing, and it is
# not counted toward any fan-in. When the same edges lose a vSmart and a vManage
# together, nothing is attested: no controller verdict, and the edge-local
# reading is not demoted. Edges that lost only one kind of controller still
# count, so a vSmart outage seen beside one site's WAN failure still fans in.
#
# WHAT IT STILL DOES NOT ATTEST. Positive contrast: "the other sessions stayed
# up" is not on the bus, and an edge reporting only its vSmart loss (its vManage
# loss unreported, or typed "") is indistinguishable from a vSmart outage. The
# template keeps the look-alike under `false_positives`.
#
# MEMO SOUNDNESS. Reads kind, entity_type, entity_id (already keyed) plus
# `source` and the (peer, peer_type) pair, which rank_memo.signal_projection
# carries for CONTROL_LOSS_KINDS signals only.
CONTROLLER_FAN_IN_MIN_EDGES = 2
#: The class attested by a fan-in COUNT rather than by a kind or an entity shape.
STRUCTURE_FAN_IN_ATTESTED: frozenset[str] = frozenset({"controller_fan_in"})


def controller_fan_in(evidence: tuple[Signal, ...]) -> tuple[tuple[str, str, int], ...]:
    """Every controller ≥ CONTROLLER_FAN_IN_MIN_EDGES distinct edges lost, as
    ``(peer, peer_type, edges)`` sorted by (-edges, peer).

    ``edges`` is the largest per-lane count of distinct reporting devices,
    leaving out every edge id that lost controllers of >=2 distinct peer types,
    in any lane (the transport look-alike, above); ``peer_type`` joins the distinct
    types the reports gave ("" when none did). DEBUG_ONLY evidence is excluded,
    as everywhere in the scorer. Pure and total: malformed attrs name no
    controller (`signals.controller_peer`)."""
    lanes: dict[tuple[str, str], set[str]] = {}
    types: dict[str, set[str]] = {}
    edge_types: dict[str, set[str]] = {}
    for s in evidence:
        if s.kind not in CONTROL_LOSS_KINDS or s.entity_type is not EntityType.DEVICE:
            continue
        if probe_authority_of(s) is ProbeAuthority.DEBUG_ONLY:
            continue
        peer, ptype = controller_peer(s)
        if not peer:
            continue
        lane = s.source.value
        lanes.setdefault((lane, peer), set()).add(s.entity_id)
        if ptype:
            types.setdefault(peer, set()).add(ptype)
            edge_types.setdefault(s.entity_id, set()).add(ptype)
    best: dict[str, int] = {}
    for (_lane, peer), edges in lanes.items():
        counted = sum(1 for e in edges if len(edge_types.get(e, ())) < 2)
        best[peer] = max(best.get(peer, 0), counted)
    return tuple(sorted(
        ((peer, "|".join(sorted(types.get(peer, ()))), n)
         for peer, n in best.items() if n >= CONTROLLER_FAN_IN_MIN_EDGES),
        key=lambda r: (-r[2], r[0])))


_PEER_TYPE_DISPLAY = {"vsmart": "vSmart", "vbond": "vBond", "vmanage": "vManage"}


def controller_fan_in_note(fan_in: tuple[tuple[str, str, int], ...]) -> str:
    """The hypothesis note naming the controller(s) the edges converged on — the
    X of "possibly because of X". Deterministic: `controller_fan_in` order, at
    most four controllers named."""
    parts = []
    for peer, ptype, n in fan_in[:4]:
        label = "/".join(_PEER_TYPE_DISPLAY.get(t, t) for t in ptype.split("|") if t)
        parts.append(f"{n} edges lost their control connection to controller {peer}"
                     + (f" ({label})" if label else ""))
    more = len(fan_in) - 4
    return ("controller fan-in: " + "; ".join(parts)
            + (f"; and {more} more controller(s)" if more > 0 else ""))


def evidence_structure(evidence: tuple[Signal, ...],
                       present: frozenset[str]) -> frozenset[str]:
    """The structural classes THIS evidence attests.

    Three mechanisms. The first two read fields the rank memo's key already
    carries (`sig.kind`, `sig.entity_type`, `sig.entity_id`); the third adds the
    (lane, controller) pair the projection carries for control-loss kinds:

      * KIND-attested (`STRUCTURE_ATTESTING_KINDS`) — takes the already-computed
        `evidence_kinds(ev)`, so the DEBUG_ONLY exclusion and the
        active-verification corroboration lane are inherited exactly: a
        verification result that corroborates `fhrp_state_change` attests the
        group the same as the device's own report, and a lab probe attests
        nothing.
      * ENTITY-attested (`STRUCTURE_ENTITY_ATTESTED`) — a measured leg.
      * FAN-IN-attested (`controller_fan_in`) — ≥2 edges lost the same
        controller. Scanned only when a control-loss kind is present.

    Pure and total. Monotone (adding evidence can only add classes) for every
    class but `controller_fan_in`, which an edge's second controller type
    withdraws on purpose (the transport look-alike)."""
    attested = {cls for cls, ks in STRUCTURE_ATTESTING_KINDS.items()
                if ks & present}
    if _attests_transit_leg(evidence):
        attested.add("transit_path")
    if CONTROL_LOSS_KINDS & present and controller_fan_in(evidence):
        attested |= STRUCTURE_FAN_IN_ATTESTED
    return frozenset(attested)


def structure_gap(template: Template, attested: frozenset[str]) -> tuple[str, ...]:
    """The structural classes this template declares and the evidence does NOT
    attest — empty when the template is grounded (or declares nothing). Sorted,
    so the recorded reason is deterministic."""
    return tuple(sorted(c for c in template.requires_structure if c not in attested))


# ── tracker 167: SELECTIVITY MEASUREMENT ─────────────────────────────────────
#
# The fast path above shipped unmeasured — nothing counted how many templates it
# actually elides on live evidence, so its value was an argument, not a number.
# Two plain counters (no labels) make the ratio computable from the exposition:
#
#     selectivity = corr_template_scored_total / corr_template_candidates_total
#
#   candidates — enabled templates CONSIDERED by a `rank()` call; exactly what a
#                pre-167 build would have pushed through `score_template`.
#   scored     — those that survived the kind index and were really scored.
#
# WHERE THEY COUNT, and why that is the honest decision point:
#   • Incremented ONCE per `rank()` call, from loop-local ints — the counters are
#     two module ints, so there is no per-template call and no allocation.
#   • A rank-memo HIT never reaches `rank()` (engine.py consults the memo first),
#     so a served-from-memo component contributes to NEITHER counter. That is
#     deliberate: this ratio measures the INDEX, and the memo has its own
#     `corr_rank_memo` series. Mixing them would flatter both.
#   • A retry that re-ranks the same component is a genuine second evaluation and
#     counts once per evaluation — there is no retry loop inside `rank()` itself,
#     so a single call can never double-count a template.
# Counters are monotonic process-lifetime totals; read them as a rate/ratio.
#
# MEASURED OFFLINE, 2026-08-30, before these counters ever ran live: the
# archived evidence pools of the scale-run corpus (ClickHouse
# netops.corr_signals_archive, last 24 h, 4.64 M signals grouped by
# `archived_for` into 21,197 real objects → 55 distinct kind sets) replayed
# through `rank()` and read off these counters: 419,339 / 2,119,700 =
# **19.78 %** — the index elides 80.2 % of template scorings on the
# production mix. The live counters are what keep that number honest as the
# catalog and the traffic mix move.
_TEMPLATE_SCORED_TOTAL = 0
_TEMPLATE_CANDIDATES_TOTAL = 0

# ── tracker 157: the refusal is observable ───────────────────────────────────
#
# A suppression nobody can count is indistinguishable from a bug. This counter
# is the number of (rank() x template) evaluations where a template SURVIVED the
# kind index — its evidence was there, it would have been scored — and was then
# refused because the evidence attests none of the structure it names.
#
# WHERE IT SITS RELATIVE TO THE 167 COUNTERS. `scored` and `ungrounded` are
# disjoint and 167's ratio keeps its old meaning:
#
#     candidates  = scored + ungrounded + (nothing the evidence could reach)
#     selectivity = scored / candidates      (as before — 'really scored')
#
# so the difference between a pre-157 and a post-157 `scored` is exactly this
# counter. A template that is BOTH unreachable by kind and ungrounded is
# counted in neither — the index already accounts for it, and counting a
# refusal that cost nothing would flatter the number. Read it as a rate: a
# spike means the catalog is being asked for verdicts the estate's topology
# cannot support (an inventory gap, a mis-scoped tenant), which is worth an
# operator's attention in its own right.
_TEMPLATE_UNGROUNDED_TOTAL = 0


# A7. Objects (not hypotheses) whose verdict the fidelity rule capped: counted
# once per `rank()`, and only when the CAP decided the object's tier — i.e. the
# hypothesis that became the top one was capped. A hypothesis capped somewhere
# down the ranking changed no verdict the operator sees, so counting it would
# overstate the rule's reach. Zero and flat while the flag is off, which is the
# honest reading of "the rule is not in force".
_FIDELITY_CAPPED_TOTAL = 0


def fidelity_weighting_stats() -> dict:
    """Snapshot for /healthz + /metrics: is the rule in force, and how many
    objects has it capped? Read-only plain values."""
    return {
        "enabled": fidelity_weighting_enabled(),
        "flag": "CORR_FIDELITY_WEIGHTING",
        "capped_objects": _FIDELITY_CAPPED_TOTAL,
    }


def fidelity_weighting_metric_lines() -> tuple[str, ...]:
    """The A7 counter as exposition lines — the metric NAME stays owned by the
    module that counts it. Declared even when the flag is OFF, so the series
    reads as "in force, nothing capped" / "not in force" rather than going
    missing from the dashboard (§10 / test_parser_shadow_metrics_a3's rule)."""
    st = fidelity_weighting_stats()
    return (
        ("# HELP corr_fidelity_capped_total RCA objects whose verdict was capped "
         "to suspected because the confirming pair rested on unvalidated "
         "(doc_claimed) parser rules (CORR_FIDELITY_WEIGHTING)."),
        "# TYPE corr_fidelity_capped_total counter",
        f"corr_fidelity_capped_total {st['capped_objects']}",
        ("# HELP corr_fidelity_weighting_enabled 1 when the A7 fidelity "
         "weighting rule is in force (flag CORR_FIDELITY_WEIGHTING)."),
        "# TYPE corr_fidelity_weighting_enabled gauge",
        f"corr_fidelity_weighting_enabled {1 if st['enabled'] else 0}",
    )


def reset_fidelity_weighting_stats() -> None:
    """Zero the A7 counter. Tests and offline measurement runs only."""
    global _FIDELITY_CAPPED_TOTAL
    _FIDELITY_CAPPED_TOTAL = 0


def template_scoring_stats() -> dict[str, int]:
    """Snapshot of the template-gate counters for the metrics exposition:
    ``{"scored": …, "candidates": …, "ungrounded": …}`` (tracker 167 + 157).
    Read-only; a plain dict of ints so the caller can never reach back into the
    counters."""
    return {"scored": _TEMPLATE_SCORED_TOTAL,
            "candidates": _TEMPLATE_CANDIDATES_TOTAL,
            "ungrounded": _TEMPLATE_UNGROUNDED_TOTAL}


def template_scoring_metric_lines() -> tuple[str, ...]:
    """The two counters as Prometheus exposition lines, so the metric NAMES stay
    owned by the module that counts and `_metrics_text()` needs a single
    `*template_scoring_metric_lines(),`. Plain counters — no labels."""
    st = template_scoring_stats()
    return (
        ("# HELP corr_template_scored_total Templates actually scored by rank() "
         "(survived the tracker-167 kind index)."),
        "# TYPE corr_template_scored_total counter",
        f"corr_template_scored_total {st['scored']}",
        ("# HELP corr_template_candidates_total Enabled templates considered per "
         "rank() evaluation — what a pre-167 build would have scored. Selectivity "
         "= corr_template_scored_total / corr_template_candidates_total."),
        "# TYPE corr_template_candidates_total counter",
        f"corr_template_candidates_total {st['candidates']}",
        ("# HELP corr_template_ungrounded_total Templates refused by the "
         "tracker-157 structural gate — the evidence attests none of the "
         "role/tier/group structure the signature names, so it was excluded "
         "from ranking. Disjoint from corr_template_scored_total; counted only "
         "when the kind index would otherwise have scored the template."),
        "# TYPE corr_template_ungrounded_total counter",
        f"corr_template_ungrounded_total {st['ungrounded']}",
    )


def reset_template_scoring_stats() -> None:
    """Zero the selectivity and grounding counters. Tests and offline
    measurement runs only — the engine never calls this (a counter that resets
    in production would make the ratio unreadable)."""
    global _TEMPLATE_SCORED_TOTAL, _TEMPLATE_CANDIDATES_TOTAL
    global _TEMPLATE_UNGROUNDED_TOTAL
    _TEMPLATE_SCORED_TOTAL = 0
    _TEMPLATE_CANDIDATES_TOTAL = 0
    _TEMPLATE_UNGROUNDED_TOTAL = 0


def _symptom_only(t: Template, evidence: tuple[Signal, ...]) -> bool:
    """Whether a signature with a required event MISSING was matched by service measurements
    and nothing else. A failed check fits every cause that can stop traffic: without an event
    that speaks for this one (an optional one counts: a policy that was just edited) it is a
    guess."""
    hits = [s for c in t.requires for s in _satisfying(c, evidence)]
    return bool(hits) and all(read_significance(s.kind).impact_bearing for s in hits)


def rank(catalog: Catalog, evidence: tuple[Signal, ...] | list[Signal],
         narrowed: Mapping[str, tuple[Signal, ...]] | None = None) -> RankingResult:
    """Score every enabled template; rank by confidence with deterministic
    tie-break (template id) so equal scores never flap between runs.

    `narrowed` (3.15.0): template id -> the evidence that template may read, for the
    `requires_related` templates whose required events are not all related. The caller
    owns topology; ranking itself stays a pure function of its arguments."""
    global _TEMPLATE_SCORED_TOTAL, _TEMPLATE_CANDIDATES_TOTAL
    global _TEMPLATE_UNGROUNDED_TOTAL, _FIDELITY_CAPPED_TOTAL
    ev = tuple(evidence)
    older_rules = not catalog.significance   # such a catalog belongs to an old case (replay only)
    # tracker 167: score only the templates the evidence could possibly reach;
    # the rest get their fully-determined zero score analytically. Same list,
    # same order, same values — see the module note above.
    present = evidence_kinds(ev)
    index, inapplicable = _catalog_plan(catalog)
    # tracker 157: and of the templates the evidence CAN reach, admit only those
    # whose named structure the evidence attests. Both maps are empty for a
    # catalog that declares no structure, so the gate is a dict lookup that
    # cannot fire.
    declared, ungrounded_score = _catalog_structure_plan(catalog)
    attested = evidence_structure(ev, present) if declared else frozenset()
    anchors = _catalog_anchor_plan(catalog)
    templates = catalog.enabled_templates()
    scores: list[HypothesisScore] = []
    append = scores.append          # bound once: this loop runs catalog-sized
    scored = 0                      # per rank(), and rank() runs per component
    ungrounded = 0
    for t in templates:
        # tracker 385: an unattested anchor removes the template from THIS ranking
        # altogether, rather than scoring it zero: rows are ordered by id among
        # ties, so even a zero row would displace a visible competitor or the
        # "nearest template" checklist on evidence that has nothing to do with it.
        anchored = anchors.get(t.id)
        if anchored is not None and not all(_satisfying(c, ev) for c in anchored):
            continue
        reachable = bool(index[t.id] & present)
        need = declared.get(t.id)
        if need is not None and not need <= attested:
            # The structure this signature names is not in evidence. It is
            # excluded from RANKING (analytic zero, refusal on the record) —
            # never discounted, because a strong symptom match would out-score
            # a discount and re-create the defect.
            #
            # The refusal is decided BEFORE the kind index so that the score
            # this template EMITS does not depend on whether the index elided
            # it: tracker 167's invariant is that the fast path changes no
            # byte of the output, and an index that swapped the ungrounded note
            # for a bare inapplicable score would have broken it.
            #
            # It is COUNTED only when the index would have let it through —
            # the interesting number is "would have been scored, and was
            # refused for lack of structure", not "was never going to match
            # anyway", which the index already accounts for.
            append(ungrounded_score[t.id])
            if reachable:
                ungrounded += 1
        elif reachable:
            if narrowed and t.id in narrowed:
                s = score_template(t, narrowed[t.id], older_rules)
                append(replace(s, notes=(*s.notes, UNRELATED_REQUIREMENT)))
            else:
                append(score_template(t, ev, older_rules))
            scored += 1
        else:
            append(inapplicable[t.id])
    _TEMPLATE_SCORED_TOTAL += scored
    _TEMPLATE_CANDIDATES_TOTAL += len(templates)
    _TEMPLATE_UNGROUNDED_TOTAL += ungrounded
    if catalog.significance:
        # Significance PR 4d (stage [6], plan decision 0.4): a hypothesis that
        # satisfied NO required clause is not a competing explanation, it is a
        # template that happens to share an optional clue (or an analytic zero, or
        # a structure-gate refusal row). Hidden — even when a visible template
        # names it as a forced competitor — so it never fills TOP_K, never becomes
        # a "ruled out because" row and never feeds the nearest-template
        # `evidence_missing`. With nothing left the empty branch below answers
        # undetermined, no hypotheses, no evidence_missing. A template that
        # satisfied any required clause keeps its row and its place in the order,
        # so the top hypothesis cannot change (only the D13 anchor moves one).
        scores = [s for s in scores if s.required_met > 0]
        # 3.20.0 (owner review 2026-12-27): a lone failed ping was headlined "IPsec tunnel
        # down", and twenty other causes fit it as well. It is no explanation either: a list
        # of them, by the alphabet, would send the reader to a part that nothing points at.
        scores = [s for s in scores if not (
            s.missing and (tpl := catalog.get(s.template_id)) is not None
            and _symptom_only(tpl, (narrowed or {}).get(tpl.id, ev)))]
    # Equal confidence → prefer the MORE SPECIFIC explanation (more matched
    # clauses = more of the evidence explained); template id only as the final
    # deterministic tie-break. Keeps a broad single-clause look-alike from
    # shadowing a multi-witness signature it ties with.
    #
    # Owner D2: a CONTEXT story (co-occurrence on one node, not a cause) never
    # takes the headline while any causal template is viable (at or above the
    # floor): it sorts after every one of them, whatever its own confidence.
    # Where nothing causal is viable it sorts as before, and may lead — capped at
    # suspected by score_template. Confidence numbers are never touched.
    #
    # Owner 2026-11-24 (ENGINE_SEMVER 3.7.0): at EXACTLY equal confidence, a
    # hypothesis the evidence can CONFIRM sorts ahead of one capped at suspected,
    # BEFORE the specificity key — link down + same-port errors + a BGP drop is a
    # confirmable local link fault, and last-mile's extra clue (it needs a probe to
    # confirm) must not take the headline from it on a 3-to-2 clause count. It only
    # reorders exact ties (it sits after −confidence); no number is touched.
    causal_viable = any(not s.context_story and s.confidence_rank >= CONFIDENCE_FLOOR
                        for s in scores)
    scores.sort(key=lambda s: (bool(causal_viable and s.context_story),
                               -s.confidence_rank,
                               s.verdict_gate.tier is not VerdictTier.CONFIRMED,
                               -len(s.satisfied), s.template_id))

    # Forced competitors must appear in the visible set even if low-ranked
    # (competing hypotheses by construction — §4.5).
    visible: list[HypothesisScore] = scores[:TOP_K]
    visible_ids = {s.template_id for s in visible}
    forced_ids = {fid for s in visible for fid in s.forced_competitors}
    for s in scores[TOP_K:]:
        if s.template_id in forced_ids and s.template_id not in visible_ids:
            visible.append(s)
            visible_ids.add(s.template_id)
    # And the converse: a CONTRADICTED look-alike whose discriminator handed the
    # win to a visible template stays visible too — it is the "ruled out
    # because…" row (anti-black-box), and must not silently fall off just
    # because the catalog grew enough 0.5-scorers to fill TOP_K.
    for s in scores[TOP_K:]:
        if s.contradicted and s.template_id not in visible_ids and visible_ids & set(s.forced_competitors):
            visible.append(s)
            visible_ids.add(s.template_id)
            visible_ids.add(s.template_id)
    # Owner D2: a MATCHED context story stays visible even when the causal
    # templates sorted ahead of it fill TOP_K — it is the "Background on this
    # device (not a cause)" band, and dropping it would hide evidence the object
    # holds. Only at or above the floor: an unmatched one is not background.
    for s in scores[TOP_K:]:
        if s.context_story and s.confidence_rank >= CONFIDENCE_FLOOR and s.template_id not in visible_ids:
            visible.append(s)
            visible_ids.add(s.template_id)

    if not scores or scores[0].confidence_rank < CONFIDENCE_FLOOR:
        # No forced root cause. evidence_missing = the unsatisfied required
        # clauses of the NEAREST templates (best coverage first) — "what would
        # confirm", derived from data.
        nearest = sorted(scores, key=lambda s: (-s.coverage, s.template_id))[:2]
        missing = tuple(dict.fromkeys(
            f"{s.template_id}: needs {m}" for s in nearest for m in s.missing
        ))
        return RankingResult(
            top_hypothesis="undetermined",
            verdict_tier=VerdictTier.UNDETERMINED,
            hypotheses=tuple(visible),
            evidence_missing=missing,
            catalog_version=catalog.version_hash(),
        )

    top = scores[0]
    # Signature-specific evidence_missing: when a template matched but the
    # verdict can't confirm, the real gap is usually NOT an unsatisfied clause
    # (coverage may be 1.0) but the verdict gate's shortfall — a missing second
    # modality, a single observer, or a fate-shared pair. Surface both so the
    # checklist is actionable per-object, never the old catalog-wide boilerplate.
    if top.fidelity_gap:
        # A7: this object's tier is `suspected` BECAUSE of the fidelity rule.
        _FIDELITY_CAPPED_TOTAL += 1
    top_missing = top_evidence_missing(top)
    return RankingResult(
        top_hypothesis=top.template_id,
        verdict_tier=top.verdict_gate.tier,   # rank ≠ verdict: tier comes from the gate
        hypotheses=tuple(visible),
        evidence_missing=top_missing,
        catalog_version=catalog.version_hash(),
    )
