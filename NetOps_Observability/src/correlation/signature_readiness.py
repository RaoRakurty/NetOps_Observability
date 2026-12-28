# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""How far each enabled signature really gets, one step at a time.

coverage.py answers "does an event of this name exist". That is not the same as
"this signature can match": a clause also names an object type and sometimes a size,
and a signature can be ruled out by the very record that satisfies it. This module
checks each step separately, from the producers, and never lets one stand for the
next:

  telemetry      some collector observes the condition
  normalized     and an event is produced from it
  satisfiable    and that event has the object type and size the clause asks for,
                 without the signature's own exclusion firing on the same record
  replayed       and the signature came out on top of the real engine in a test
  confirmable    and two independent kinds of measurement can support it
  production     and it was seen on collected data — never set here: a test is not
                 production, and no field in the repository records it

``python3 signature_readiness.py`` prints the table; ``--contract`` prints what every
signature declares as JSON (`contract`); ``--write`` updates
docs/design/signature-coverage-matrix.md.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import controller_events
import producers
import synthetic_normalize
from catalog import Catalog, Clause, Template, builtin_catalog
from cloud_producers import CLOUD_KINDS
from confirmability import audit_template
from coverage import EMITTED_KINDS, NORMALIZATION_PENDING
from coverage_areas import AREAS, Area
from derived_events import BGP_PEER_FLAP, DNS_FAILURE_RATE, IF_UTIL_HIGH, TUNNEL_FLAP
from signals import EntityType
from significance import REGISTRY, Lifecycle

E = EntityType
HERE = Path(__file__).parent

#: Object types an event can carry, for the lanes that decide it in code. A kind
#: missing here has no static answer and is reported as "not checked", never assumed.
_CODE_TYPES: dict[str, frozenset[EntityType]] = {
    "probe_loss": frozenset({E.PATH}), "probe_rtt_anomaly": frozenset({E.PATH}),
    "bgp_state_anomaly": frozenset({E.DEVICE}), "igp_state_anomaly": frozenset({E.DEVICE}),
    "device_resource_anomaly": frozenset({E.DEVICE}), "cloud_resource_anomaly": frozenset({E.DEVICE}),
    "flow_volume_anomaly": frozenset({E.INTERFACE, E.APP}),
    BGP_PEER_FLAP: frozenset({E.DEVICE}), TUNNEL_FLAP: frozenset({E.PATH}), IF_UTIL_HIGH: frozenset({E.INTERFACE}),
    **{k: frozenset({E.INTERFACE}) for k in producers.INTERFACE_METRIC_KINDS.values()},
    **{k: frozenset({E.SERVICE, E.APP}) for k in synthetic_normalize.SEMANTIC_KINDS},
    **{k: frozenset({E.SERVICE, E.APP}) for k in
       ("lb_5xx", "lb_target_unhealthy", "app_error_rate_high", "app_latency_high", "lb_4xx_high")},
    # cloud_signal: an APP-default kind falls back to the resource when no app is named.
    **{k: frozenset({t, E.CLOUD_RESOURCE} if t is E.APP else {t}) for k, (_, _, t) in CLOUD_KINDS.items()},
    DNS_FAILURE_RATE: frozenset({E.DEVICE}),
}

#: Events measured against a baseline (episodes.py). Everything else states a fact and
#: has deviation 0, so it can never meet a clause's min_deviation.
_BASELINED = frozenset(producers.INTERFACE_METRIC_KINDS.values()) | {
    "probe_rtt_anomaly", "bgp_state_anomaly", "igp_state_anomaly", "device_resource_anomaly",
    "cloud_resource_anomaly", "flow_volume_anomaly"}

#: A failed web check is also reported as 100 % loss on the same path
#: (producers.probe_signals), so these never arrive without probe_loss.
_COMES_WITH_LOSS = frozenset(synthetic_normalize.SEMANTIC_KINDS) - {
    synthetic_normalize.SYNTHETIC_CERT_EXPIRED, synthetic_normalize.SYNTHETIC_CERT_EXPIRING,
    synthetic_normalize.SYNTHETIC_HTTP_LATENCY_HIGH, synthetic_normalize.DNS_LATENCY_HIGH}


def produced_types(kind: str) -> frozenset[EntityType] | None:
    """The object types `kind` can arrive with, or None when no table states it."""
    out: set[EntityType] = set(_CODE_TYPES.get(kind, ()))
    for r in producers.RULES:
        if r.kind == kind and not r.shadow:
            out |= {EntityType(str(getattr(x, "value", x))) for x in (r.entity_type, r.emit.entity_type_else if r.emit else "") if x}
    if kind in controller_events._ENTITY_BY_KIND:
        out.add(controller_events._ENTITY_BY_KIND[kind])
    return frozenset(out) or None


def clause_gap(c: Clause) -> str:
    """Why no event that exists today can satisfy this clause ("" when one can)."""
    live = c.kinds() & EMITTED_KINDS
    if not live:
        return "no event: " + " or ".join(sorted(c.kinds()))
    why = []
    for k in sorted(live):
        types = produced_types(k)
        if c.entity_type is not None and types is not None and c.entity_type not in types:
            why.append(f"{k} is reported on a {'/'.join(sorted(t.value for t in types))}, not a {c.entity_type.value}")
        elif c.min_deviation is not None and k not in _BASELINED and k not in c.stated_kinds:
            why.append(f"{k} has no baseline, so it never reaches {c.min_deviation:g} deviations")
        else:
            return ""
    return "; ".join(why)


def self_excluded(t: Template) -> str:
    """The signature's own exclusion fires on the record a mandatory clause needs."""
    loss = [d for d in t.discriminators if "probe_loss" in d.absent.kinds()
            and (d.absent.attrs_not or {}).get("loss_basis") != "service"
            and d.absent.min_deviation is None and d.absent.entity_type in (None, E.PATH) and d.attested is None]
    if not loss:
        return ""
    for c in t.requires:
        live = c.kinds() & EMITTED_KINDS
        if not c.optional and live and live <= _COMES_WITH_LOSS:
            return f"needs {' or '.join(sorted(live))} and excludes packet loss, but a failed check is also reported as loss"
    return ""


def producible(spec: dict) -> bool:
    """Whether a fixture's signal is one a producer can make: the event exists, on that
    object type. (A deviation needs no check here: `clause_gap` already refuses a
    signature that asks for one no event has.)"""
    kind = str(spec.get("kind") or "")
    types = produced_types(kind)
    return kind in EMITTED_KINDS and (types is None or EntityType(spec.get("entity_type", "device")) in types)


#: Signatures replayed in a test file, from events made by the real producers.
REPLAYED_HERE = {
    "test_group_a_events.py": ("sig.ent.wan-edge.routing-instability", "sig.ent.wan-edge.sdwan-tunnel-degraded"),
    "test_signature_corrections.py": (
        "sig.ent.wan-edge.congestion", "sig.ent.cloud.region-degradation", "sig.ent.app.tls-cert-expired",
        "sig.ent.access.dns-local-resolver-failure", "sig.ent.middle-mile.private-interconnect-missing-prefix",
        "sig.ent.security.nat-snat-exhaustion", "sig.ent.cloud.sg-nacl-block", "sig.ent.cloud.route-table-blackhole",
        "sig.ent.security.waf-rule-false-positive", "sig.ent.middle-mile.expressroute-arp-unresolved",
        "sig.ent.cloud.lb-probe-source-blocked"),
}


def replayed() -> dict[str, str]:
    """Signatures a replay puts on top of the real engine FROM EVENTS A PRODUCER CAN
    MAKE. Every signature has a fixture; many are built from events nothing emits,
    which proves the scoring and says nothing about the product."""
    out: dict[str, str] = {}
    for p in sorted((HERE / "fixtures").glob("*.json")):
        fx = json.loads(p.read_text())
        top = str((fx.get("expect") or {}).get("top") or "")
        if top.startswith("sig.") and all(producible(x) for x in fx.get("signals", ())):
            out.setdefault(top, f"fixtures/{p.name}")
    for test, sids in REPLAYED_HERE.items():
        for sid in sids:
            out.setdefault(sid, test)
    return out


def rows(catalog: Catalog | None = None) -> list[dict]:
    cat = catalog or builtin_catalog()
    seen = replayed()
    out = []
    for t in cat.enabled_templates():
        need = [c for c in t.requires if not c.optional]
        gaps = [g for g in map(clause_gap, need) if g]
        own = self_excluded(t)
        normalized = all(c.kinds() & EMITTED_KINDS for c in need)
        satisfiable = not gaps and not own
        a = audit_template(t)
        out.append({
            "id": t.id, "title": t.title, "priority": t.demo_priority,
            "telemetry": all(c.kinds() & (EMITTED_KINDS | frozenset(NORMALIZATION_PENDING)) for c in need),
            "normalized": normalized, "satisfiable": satisfiable,
            "replayed": seen.get(t.id, "") if satisfiable else "",
            "confirmable": satisfiable and a["max_possible_verdict"] == "confirmed" and not a["confirm_capped"],
            "production": None,
            "gap": "; ".join([*gaps, *([own] if own else [])]),
        })
    return out


# ── the contract: what a signature declares, read from where it is declared ───

#: The answers to "how far is this supported". Nothing is `LIVE`: the repository holds no
#: record of a fault seen on a live network.
LIVE, REPLAY, PARTIAL, BLOCKED = ("supported and live-validated", "replay only", "partially supported",
                                  "blocked by telemetry")

#: What a report may say of the cause. Two sources confirm the fault, never its cause
#: (internal/rca/rca_claims.go), and a background story names none.
_CAUSE = {False: "possible", True: "none"}

_ENDS = {Lifecycle.CLEAR_KIND: "a clear event", Lifecycle.DWELL_WATCH: "a clear event",
         Lifecycle.EPISODE: "back within its baseline", Lifecycle.STATE_REPORT: "the next state report",
         Lifecycle.RECOVERY: "it is the recovery"}


def state(r: dict) -> str:
    return (LIVE if r["production"] else REPLAY if r["replayed"] else PARTIAL if r["satisfiable"] else BLOCKED)


def _clause(c: Clause) -> dict:
    return {"any_of": sorted(c.kinds() & EMITTED_KINDS), "not_produced": sorted(c.kinds() - EMITTED_KINDS),
            "anchor": c.anchor, **({"min_deviation": c.min_deviation} if c.min_deviation is not None else {})}


def contract(t: Template, r: dict) -> dict:
    """What one signature declares, item by item. An empty list or "" means that it does
    not declare it; `gaps` names those items, and nothing is filled in here."""
    need = [c for c in t.requires if not c.optional]
    main = next((c for c in need if c.anchor), need[0])
    live = sorted({k for c in need for k in c.kinds() & EMITTED_KINDS})
    against = {k for d in t.discriminators for k in d.absent.kinds()}
    types = {main.entity_type} if main.entity_type else {x for k in main.kinds() for x in produced_types(k) or ()}
    out = {
        "id": t.id,
        "condition": t.title,
        "applies_to": {"area": t.domain, "deployment": t.deployment_scope, "seams": list(t.seams),
                       "structure": list(t.requires_structure)},
        "resource": sorted(x.value for x in types),
        "required": [_clause(c) for c in need],
        "context": [_clause(c) for c in t.requires if c.optional],
        "relationship": ("one event" if len(need) == 1 else
                         "events joined by an observed relationship" if t.requires_related else ""),
        "confirmed_on": list(t.confirm_kinds),
        "timing": {k: REGISTRY[k].dwell or ("against its baseline" if k in _BASELINED else "as reported")
                   for k in live if k in REGISTRY},
        "excluded_by": sorted(against & EMITTED_KINDS),
        "exclusion_never_fires": sorted(against - EMITTED_KINDS),
        "look_alikes": list(t.false_positives),
        "ends_with": {k: _ENDS.get(REGISTRY[k].lifecycle, "") for k in live if k in REGISTRY},
        "max_claim": {"fault": "confirmed" if r["confirmable"] else "suspected",
                      "cause": _CAUSE[t.context_story],
                      "impact": sorted({k for c in t.requires for k in c.kinds() & EMITTED_KINDS
                                        if k in REGISTRY and REGISTRY[k].impact_bearing})},
        "next_step": t.verdict.first_steps[0],
        "state": state(r),
        "evidence": r["replayed"],
    }
    out["gaps"] = [name for name, missing in (
        ("no relationship between the required events", not out["relationship"]),
        ("no exclusion that can fire", not out["excluded_by"]),
        ("no look-alike named", not out["look_alikes"] and not against),
        ("the end of the fault is not reported", not any(out["ends_with"].values())),
    ) if missing]
    return out


def contracts(catalog: Catalog | None = None) -> list[dict]:
    cat = catalog or builtin_catalog()
    by_id = {r["id"]: r for r in rows(cat)}
    return [contract(t, by_id[t.id]) for t in cat.enabled_templates()]


def area_state(a: Area, by_id: dict[str, dict]) -> str:
    """The state of one part of a network. A part that is only half covered is never more
    than `PARTIAL`, however well its signatures do."""
    states = {state(by_id[f"sig.ent.{s}"]) for s in a.signatures}
    if states <= {BLOCKED}:
        return PARTIAL if set(a.events) & EMITTED_KINDS else BLOCKED
    return states.pop() if len(states) == 1 and not a.open else PARTIAL


_MARK = {LIVE: "", REPLAY: "", PARTIAL: " (no replay)", BLOCKED: " (blocked)"}


def areas_markdown(rs: list[dict]) -> str:
    by_id = {r["id"]: r for r in rs}
    lines = ["| Part of the network | State | Signatures | Events without a signature of their own | What is open |", "|---|---|---|---|---|"]
    layer = ""
    for a in AREAS:
        if a.layer != layer:
            layer = a.layer
            lines.append(f"| **{layer}** | | | | |")
        sigs = ", ".join(f"`{s}`" + _MARK[state(by_id[f"sig.ent.{s}"])] for s in a.signatures)
        lines.append(f"| {a.name} | {area_state(a, by_id)} | {sigs or 'none'} | {', '.join(f'`{k}`' for k in a.events) or '-'} | {a.open or '-'} |")
    return "\n".join(lines) + "\n"


def summary(rs: list[dict]) -> dict[str, int]:
    c: Counter[str] = Counter(enabled=len(rs))
    for r in rs:
        for k in ("telemetry", "normalized", "satisfiable", "replayed", "confirmable"):
            c[k] += bool(r[k])
        c["blocked"] += not r["normalized"]
        c["blocked_p0"] += not r["normalized"] and r["priority"] == "p0"
        c["event_exists_but_cannot_match"] += r["normalized"] and not r["satisfiable"]
    return dict(c)


def markdown(rs: list[dict]) -> str:
    y = lambda v: "yes" if v else "no"
    lines = ["| Signature | Priority | Telemetry | Event produced | Can match | Replayed | Can be confirmed | Seen in production | What is missing |",
             "|---|---|---|---|---|---|---|---|---|"]
    for r in sorted(rs, key=lambda r: (r["satisfiable"], r["priority"], r["id"])):
        lines.append(f"| {r['title']} (`{r['id'].removeprefix('sig.ent.')}`) | {r['priority'].upper()} | {y(r['telemetry'])} | "
                     f"{y(r['normalized'])} | {y(r['satisfiable'])} | {y(r['replayed'])} | {y(r['confirmable'])} | not recorded | {r['gap'].replace('|', '/')} |")
    return "\n".join(lines) + "\n"


DOC = HERE.parent.parent / "docs" / "design" / "signature-coverage-matrix.md"

_STEPS = (
    ("enabled", "Enabled"), ("telemetry", "A collector observes the condition"),
    ("normalized", "An event is produced for every required condition"),
    ("satisfiable", "The event has the object type and size the signature asks for"),
    ("replayed", "Came out on top of the real engine in a replay, from events the product can produce"),
    ("confirmable", "Two independent kinds of measurement can support it"),
    ("blocked", "Blocked: a required event is never produced"), ("blocked_p0", "Blocked and priority P0"),
    ("event_exists_but_cannot_match", "Every event exists, but the signature still cannot match"),
)


def document(rs: list[dict]) -> str:
    n = summary(rs)
    head = """<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Signature coverage matrix

Generated by `python3 src/correlation/signature_readiness.py --write`. Do not edit.
`test_emitted_kinds_drift.py` fails when this file and the code differ.

"Can match" means a test can make the signature match. It does not mean the fault was
ever diagnosed on a live network: the repository holds no record of that, so the last
step is "not recorded" for every signature.

| Step | Signatures |
|---|---|
"""
    states = Counter(area_state(a, {r["id"]: r for r in rs}) for a in AREAS)
    areas = ("\n## By part of the network\n\n"
             "From `coverage_areas.py`; the state is computed. \"Replay only\" means that the engine puts the\n"
             "signature first in a test, from events the product can produce. \"Partially supported\" means that\n"
             "something is open: a missing event, a signature no test puts first, or a part no signature covers.\n"
             "\"Blocked by telemetry\" means that no event says it. No part is validated on a live network.\n\n"
             + "".join(f"- {s}: {states[s]} of {len(AREAS)}\n" for s in (LIVE, REPLAY, PARTIAL, BLOCKED)) + "\n" + areas_markdown(rs))
    return (head + "".join(f"| {label} | {n.get(k, 0)} |\n" for k, label in _STEPS) + areas
            + "\n## Every enabled signature\n\n" + markdown(rs))


if __name__ == "__main__":
    import sys
    table = rows()
    if "--write" in sys.argv[1:]:
        DOC.write_text(document(table), encoding="utf-8")
        print(f"wrote {DOC}")
    elif "--contract" in sys.argv[1:]:
        print(json.dumps(contracts(), indent=1))
    else:
        print("\n".join(f"- {k.replace('_', ' ')}: {v}" for k, v in summary(table).items()), end="\n\n")
        print(markdown(table), end="")
