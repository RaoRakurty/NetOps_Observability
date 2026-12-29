# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""The smallest rise in response time that counts towards a case (engine 3.21.0).

The detector (episodes.py) says how UNUSUAL an answer is for one check: on a path that always
answers in 3.0 to 3.2 ms, 4.5 ms is very unusual and does not matter to anyone. This table
says how LARGE the rise must be.

  rise     = measured answer − usual answer, in ms. The usual answer is the mean the
             detector froze when the episode opened, so a lasting rise cannot hide itself.
  minimum  = the larger of `rise_ms` and `rise_share` × usual answer.
  counts   = rise ≥ minimum. A rise of exactly the minimum counts.

What it changes is ONE step: which results count for a rise that lasts (check_recovery.lasting,
three in a row over two minutes). Before that step the detector is untouched: the event is
written as before, with the measured and the usual answer. A smaller rise that lasts gets its
own record that names the rise and the minimum (`BELOW_ATTR`), so it can be told from one
slow answer, still stands beside a fault as evidence, and opens no case alone. It is not the
detector's noise scale: a minimum there also moves the severity and hides several times as much.

It never touches loss, timeouts, failed checks, or an answer above the response-time budget
an operator set for the check. A profile is what the check itself states. Nothing is guessed
from an address: a private address may be next door or behind a WAN.

The table joins the engine config hash. Change a number → raise `LATENCY_MINIMUM_REV`.
"""
from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

#: 1 = 2026-12-28, the owner's conditional approval of 2 ms or 3 %.
LATENCY_MINIMUM_REV = 1
#: On the record of a rise that lasted while no three answers in a row reached the minimum:
#: when it began.
BELOW_ATTR = "below_minimum_since"
#: Rounding of a measured time is no difference: a rise this close to the minimum reaches it.
_EPSILON_MS = 1e-6


@dataclass(frozen=True)
class LatencyMinimum:
    rise_ms: float
    rise_share: float

    def of(self, usual_ms: float) -> float:
        return max(self.rise_ms, self.rise_share * max(usual_ms, 0.0))


STANDARD = "standard"
#: `standard` is for a check that states no profile. `lan` and `internet` are provisional:
#: judged on generated series, not yet on a measured path of that sort.
PROFILES: Mapping[str, LatencyMinimum] = MappingProxyType({
    STANDARD: LatencyMinimum(2.0, 0.03),
    "lan": LatencyMinimum(1.0, 0.10),        # one site or data centre, usually below 2 ms
    "wan": LatencyMinimum(2.0, 0.03),        # between sites
    "internet": LatencyMinimum(5.0, 0.05),   # to a public service
})

DIGEST = hashlib.sha256(json.dumps(
    [LATENCY_MINIMUM_REV, {k: [v.rise_ms, v.rise_share] for k, v in PROFILES.items()}],
    sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:12]


def profile_of(stated: object) -> str:
    """The profile a check states. Anything that is not in the table is `standard`."""
    name = stated.strip().lower() if isinstance(stated, str) else ""
    return name if name in PROFILES else STANDARD


def budget_of(stated: object) -> float:
    """The response-time budget of a check in ms, 0 when it has none."""
    if isinstance(stated, bool) or not isinstance(stated, (int, float)):
        return 0.0
    return float(stated) if math.isfinite(stated) and stated > 0 else 0.0


@dataclass(frozen=True)
class RiseJudgement:
    """One slow answer against the minimum of its check."""

    rise_ms: float
    minimum_ms: float
    profile: str
    over_budget: bool

    @property
    def counts(self) -> bool:
        return self.over_budget or self.rise_ms >= self.minimum_ms - _EPSILON_MS

    def attrs(self) -> dict[str, object]:
        out: dict[str, object] = {
            "rise_ms": round(self.rise_ms, 3), "minimum_rise_ms": round(self.minimum_ms, 3),
            "latency_profile": self.profile, "latency_minimum_rev": LATENCY_MINIMUM_REV}
        if self.over_budget:
            out["over_latency_budget"] = "yes"
        return out


def reaches_minimum(attrs: object) -> bool:
    """Whether a stored slow answer was large enough to count. An event of an engine before
    3.21.0 carries no judgement and counts, as it did then."""
    if not isinstance(attrs, dict) or "minimum_rise_ms" not in attrs or attrs.get("over_latency_budget"):
        return True
    rise, minimum = attrs.get("rise_ms"), attrs["minimum_rise_ms"]
    return isinstance(rise, (int, float)) and isinstance(minimum, (int, float)) and rise >= minimum


def judge(measured_ms: float, usual_ms: float, profile: object = None, budget_ms: object = None) -> RiseJudgement:
    name, budget = profile_of(profile), budget_of(budget_ms)
    return RiseJudgement(rise_ms=measured_ms - usual_ms, minimum_ms=PROFILES[name].of(usual_ms),
                         profile=name, over_budget=0.0 < budget < measured_ms)
