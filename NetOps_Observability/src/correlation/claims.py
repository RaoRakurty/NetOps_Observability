# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""The Fault claim of one case — stage [8] output (RCA claims C4-2).

Owner governance policies 2 and 4 (2026-12-20): a fault seen by two independent
sources is a CONFIRMED FAULT, never a confirmed cause, and every surface words a
case from ONE claim model. That model is Go `internal/rca/rca_claims.go`; the
report recomputes it from the persisted hypotheses blob. The case LIST reads the
narrow `corr_current` projection, which never carries the blob (#100), and the
verdict tier alone is not the claim: `main._seed_verdict_floor` keeps a case's
published tier at confirmed after an ownership handoff while this replica's own
hypotheses carry no independent pair. So the engine records the claim beside the
tier, in `corr_objects.fault_claim` and `corr_current.fault_claim`.

This module is that rule, a line-for-line mirror of Go `ClaimsFromMeta(meta)
.Fault.State`, which is `verdictClaims` over the causal ranking under
`headlineVerdict`:

* Background stories (`context_story`, or the fallback ids of objects persisted
  before the flag existed — Go `noclabel.IsContextStory`) are removed first.
* The verdict is the object tier, unless the persisted top was a background
  story: then it is the causal leader's own gate tier (unknown → suspected when
  it has evidence, else undetermined), capped at the object tier; no causal
  hypothesis → undetermined.
* No causal top, or a contradicted top with no live hypothesis left → observed.
* Confirmed verdict → confirmed only with two distinct non-empty observers in the
  top's independent pair, else suspected (a pair-less confirmed tier is the
  floor-carried or a malformed record, downgraded, never trusted).
* Suspected verdict, or a top labelled likely → suspected. Otherwise observed.

Parity is not a claim: `internal/rca/testdata/fault_claim_parity.json` is read
by both `TestFaultClaimParityFixture` (Go) and `test_fault_claim_c4.py`.

PURE: no IO, no clock. Outside every hash and the blob, like the corr_current
badges, so no object identity, version or replay pin moves (ENGINE_SEMVER does
not move).
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any

FAULT_OBSERVED = "observed"
FAULT_SUSPECTED = "suspected"
FAULT_CONFIRMED = "confirmed"
FAULT_CLAIMS = frozenset({FAULT_OBSERVED, FAULT_SUSPECTED, FAULT_CONFIRMED})

# Go `noclabel.contextStoryFallbackIDs`: background-story templates persisted
# BEFORE the engine emitted `"context_story": true` (both retired in 3.12.0;
# kept so a stored blob reads the same in both languages).
CONTEXT_STORY_FALLBACK_IDS = frozenset({
    "sig.ent.security.exposure-story",
    "sig.ent.security.hardening-drift-story",
})

_TIER_RANK = {"undetermined": 0, "suspected": 1, "confirmed": 2}


def _str(v: Any) -> str:
    return v if isinstance(v, str) else ""


def _strs(v: Any) -> list[str]:
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def _num(v: Any) -> float:
    # bool is an int subclass; Go would refuse it for a float64 field.
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return 0.0
    return float(v)


def _verdict(h: Mapping[str, Any]) -> Mapping[str, Any]:
    v = h.get("verdict")
    return v if isinstance(v, Mapping) else {}


def _is_context(h: Mapping[str, Any]) -> bool:
    return h.get("context_story") is True or _str(h.get("id")).strip() in CONTEXT_STORY_FALLBACK_IDS


def _live(h: Mapping[str, Any]) -> bool:
    return h.get("contradicted") is not True and (
        _num(h.get("confidence")) > 0 or len(_strs(h.get("satisfied"))) > 0)


def _distinct_non_empty(xs: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for x in xs:
        x = x.strip()
        if x and x not in seen:
            seen.add(x)
            out.append(x)
    return out


def _headline_verdict(object_tier: str, everything: list[Mapping[str, Any]],
                      causal: list[Mapping[str, Any]]) -> str:
    """Go `headlineVerdict`."""
    if not everything or not _is_context(everything[0]):
        return object_tier
    if not causal:
        return "undetermined"
    h = causal[0]
    t = _str(_verdict(h).get("verdict_tier")).strip().lower()
    if t not in _TIER_RANK:
        t = "suspected" if (_strs(h.get("satisfied")) or _num(h.get("confidence")) > 0) else "undetermined"
    if _TIER_RANK[t] > _TIER_RANK.get(object_tier, 0):
        return object_tier
    return t


def fault_claim(object_tier: str, hypotheses: Sequence[Mapping[str, Any]]) -> str:
    """The Fault claim of a case from its row tier and its ranking's hypotheses
    (the blob's `ranking.hypotheses`, dicts in rank order). Total: any shape it
    cannot read is treated as no evidence (observed), never as a fault."""
    tier = _str(object_tier).strip().lower()
    everything = [h for h in hypotheses if isinstance(h, Mapping)]
    causal = [h for h in everything if not _is_context(h)]
    verdict = _headline_verdict(tier, everything, causal)
    if not causal:
        return FAULT_OBSERVED
    top = causal[0]
    if top.get("contradicted") is True and not any(_live(h) for h in causal):
        return FAULT_OBSERVED
    if verdict == "confirmed":
        pair = _distinct_non_empty(_strs(_verdict(top).get("independent_pair")))
        return FAULT_CONFIRMED if len(pair) >= 2 else FAULT_SUSPECTED
    if verdict == "suspected" or _str(top.get("confidence_label")).lower() == "likely":
        return FAULT_SUSPECTED
    return FAULT_OBSERVED


def fault_claim_from_blob(object_tier: str, blob: str | None) -> str:
    """The Fault claim from a serialized hypotheses blob, exactly as the Go report
    reads the stored column: absent or unparseable → no hypotheses."""
    hyps: list[Any] = []
    if blob:
        try:
            doc = json.loads(blob)
        except ValueError:
            doc = None
        ranking = doc.get("ranking") if isinstance(doc, dict) else None
        raw = ranking.get("hypotheses") if isinstance(ranking, dict) else None
        if isinstance(raw, list):
            hyps = raw
    return fault_claim(object_tier, hyps)


def hypothesis_view(h: Any) -> dict:
    """The subset of `HypothesisScore.to_dict()` the rule reads, built WITHOUT the
    full dict (a heartbeat touch never builds the blob). Every expression is the
    one `to_dict` uses; test_fault_claim_c4.py pins the projection over the golden
    fixtures."""
    out: dict = {
        "id": h.template_id,
        "confidence": round(h.confidence_rank, 4),
        "confidence_label": h.confidence_label(),
        "contradicted": h.contradicted,
        "satisfied": list(h.satisfied),
        "verdict": {
            "verdict_tier": h.verdict_gate.tier.value,
            "independent_pair": (list(h.verdict_gate.coverage.independent_pair)
                                 if h.verdict_gate.coverage.independent_pair else None),
        },
    }
    if h.context_story:
        out["context_story"] = True
    return out


def fault_claim_from_ranking(object_tier: str, hypotheses: Sequence[Any]) -> str:
    """The Fault claim from a snapshot's ranking (`HypothesisScore` objects)."""
    return fault_claim(object_tier, [hypothesis_view(h) for h in hypotheses])


def weaker(a: str, b: str) -> str:
    """The weaker of two claims (fail-closed combination)."""
    order = {FAULT_OBSERVED: 0, FAULT_SUSPECTED: 1, FAULT_CONFIRMED: 2}
    return a if order.get(a, 0) <= order.get(b, 0) else b
