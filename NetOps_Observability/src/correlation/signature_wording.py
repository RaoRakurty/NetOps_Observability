# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""The rules for the text a signature shows an engineer or a manager.

A signature can lead a case with only part of its evidence, so its text describes
a possible fault; it never says that evidence was seen. The report states what was
seen. `problems()` applies the rules that a machine can judge; whether a sentence
is good engineering is still a reviewer's decision
(docs/design/signature-wording-audit.md).

`contract()` is what the Go report is tested against: it hides a step that names a
protocol the case has no evidence for (internal/rca/rca_actions.go), so a word in
a step decides whether an engineer ever sees it.

    python3 signature_wording.py --write    # refresh src/contracts/signature_steps.json
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from collections.abc import Iterable
from pathlib import Path

from catalog import Template, _template_canon, builtin_catalog
from confirmability import KIND_MODALITY
from proactive import PROACTIVE_TEMPLATES

CONTRACT = Path(__file__).resolve().parent.parent / "contracts" / "signature_steps.json"

#: Phrases the owner ruled out (2026-12-24), and the overclaims and filler found
#: in the first audit of all signatures.
BANNED = (
    "is under review", "remaining risk", "rule is wrong", "root cause is", "proven", "certainly", "definitely",
    "the tell", "fingerprint", "leading explanation", "probable cause", "is the probable", "consistent with",
    "aligns with", "appears tied to", "we have localised", "we are correlating", "masquerading", "both witnesses",
    "blast radius", "sanity check", "look into", "investigate further", "as needed", "if possible", "etc",
)
#: A step says what its result means.
OUTCOME = re.compile(r"\b(means?|points?|confirms?|rules? (?:it|this|out|the|that)|if|explains?|supports?|names?|is the fault"
                     r"|is the (?:one|real|loop|next)|until|above|below|do not|rises?|after)\b", re.IGNORECASE)
#: Signatures whose required evidence itself is the stated fact: an operator's
#: shutdown, or a state read at every poll.
STATES_A_FACT = frozenset({"sig.ent.access.admin-link-change-induced", "sig.ent.access.ospf-adjacency-stuck",
                           "sig.ent.wan-edge.bgp-session-stuck", "sig.ent.fabric.isis-adjacency-stuck",
                           "sig.ent.device.resource-saturation"})
UNCERTAIN = re.compile(r"\b(may|might|can|could|does not mean)\b", re.IGNORECASE)
#: Steps that change the network or a service. They need a check before them.
CHANGES = re.compile(r"^(shut|disable|clamp|replace|restart|move|clear|dampen|swap|drain|isolate|fail over|re-enable|remove)\b", re.IGNORECASE)


#: What a step may not conclude (owner 2026-12-24): each pattern reads one result as
#: proof of something it does not show.
UNSOUND = (
    (re.compile(r"(?:free addresses|addresses are free)[^.]*\b(?:mean|not arriving|do not arrive|check the)", re.IGNORECASE),
     "free addresses do not show whether a request reached the DHCP server"),
    (re.compile(r"\b(?:compare|match)[^.]*\b(?:time|minute|first (?:failure|block|slow minute))\b[^.]*\b(?:change|release|rollout)\b"
                r"[^.]*\.\s*(?:A|If they) match\w*[^.]*\b(?:points? to|names?|means?|ask)\b", re.IGNORECASE),
     "a change at the same time does not show that the change is the cause"),
    (re.compile(r"\b(?:traffic|errors?)\b[^.]*\b(?:fell|lower|rose|more)\b[^.]*\busers are affected", re.IGNORECASE),
     "a change in traffic or errors does not show that users are affected"),
)


def problems(t: Template) -> list[str]:
    out: list[str] = []
    texts = [("operator", t.operator_phrase), ("manager", t.manager_phrase),
             *((f"step {i + 1}", s) for i, s in enumerate(t.verdict.first_steps))]
    for where, text in texts:
        low = text.lower()
        out += [f"{where}: says {b!r}" for b in BANNED if re.search(rf"\b{re.escape(b)}\b", low)]
        if "—" in text or "->" in text or "→" in text:
            out.append(f"{where}: joins clauses with a dash or an arrow; write sentences")
        if text and not text.rstrip().endswith("."):
            out.append(f"{where}: is not a sentence")
        if len(text) > 330:
            out.append(f"{where}: {len(text)} characters; the limit is 330")
    if t.operator_phrase and t.id not in STATES_A_FACT and not re.match(r"Possib(le|ly) ", t.operator_phrase):
        out.append("operator: states a fault as fact; a signature can lead with part of its evidence")
    if t.manager_phrase and not UNCERTAIN.search(t.manager_phrase):
        out.append("manager: states an effect on users as fact")
    steps = t.verdict.first_steps
    if len(steps) < 2:
        out.append("steps: fewer than two")
    out += [f"step {i + 1}: does not say what the result means" for i, s in enumerate(steps) if not OUTCOME.search(s)]
    out += [f"step {i + 1}: {why}" for i, s in enumerate(steps) for rx, why in UNSOUND
            if rx.search(s) and ("DHCP" not in why or "DHCP" in " ".join(steps))]
    text = " ".join(steps).lower()
    if "radius" in text and not re.search(r"802\.1x|login method|security method", steps[0], re.IGNORECASE):
        out.append("step 1: RADIUS advice before the authentication method is known")
    if CHANGES.match(steps[0]):
        out.append("step 1: changes the network before checking anything")
    return out


def all_templates() -> list[Template]:
    """Every signature that can lead a case, with the optional ones switched on."""
    seen = {t.id: t for t in builtin_catalog(significance=True).templates}
    for raw in PROACTIVE_TEMPLATES:
        seen.setdefault(str(raw["id"]), Template.model_validate(raw))
    return sorted(seen.values(), key=lambda t: t.id)


def _kinds(clauses: Iterable[str]) -> list[list[dict[str, str]]]:
    return [[{"kind": k, "lane": KIND_MODALITY[k].value if k in KIND_MODALITY else ""} for k in c.split("|")]
            for c in clauses]


def contract() -> dict[str, dict]:
    return {t.id: {
        "required": _kinds(c.kind for c in t.requires if not c.optional),
        "optional": _kinds(c.kind for c in t.requires if c.optional),
        "steps": list(t.verdict.first_steps),
    } for t in all_templates()}


def logic_hash(templates: Iterable[Template]) -> str:
    """What the signatures decide, without what they say: a wording change must
    leave this unchanged."""
    out = []
    for t in sorted(templates, key=lambda t: t.id):
        d = _template_canon(t)  # fields a signature does not use are left out
        d["verdict"].setdefault("step_needs", [])
        for k in ("operator_phrase", "manager_phrase", "next_checks"):
            d.pop(k)
        d["verdict"].pop("first_steps")
        out.append(d)
    return hashlib.sha256(json.dumps(out, sort_keys=True).encode()).hexdigest()[:16]


def rendered() -> str:
    return json.dumps(contract(), indent=1, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    if "--write" in sys.argv:
        CONTRACT.write_text(rendered(), encoding="utf-8")
    bad = [f"{t.id}: {p}" for t in all_templates() for p in problems(t)]
    print("\n".join(bad) or f"{len(all_templates())} signatures, no problems")
