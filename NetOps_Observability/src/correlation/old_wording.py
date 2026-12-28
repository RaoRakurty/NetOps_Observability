# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Test support: the catalogue as it was before 2026-12-24.

Every signature's text was rewritten that day and the text is part of the
catalogue version, of snapshots and of their hashes. The frozen digests were not
regenerated: their tests put the old text back and must still get the old bytes.
That proves the rewrite changed words and nothing the engine decides.

Engine 3.15.0 corrected twelve signatures the same day (owner approved). Their
earlier matching rules are put back too, so the same digests still prove that nothing
outside those twelve moved. `test_signature_corrections.py` covers the new rules.
Engine 3.20.0 made one more rule stricter: `test_unrelated_events_do_not_support.py`.
"""
from __future__ import annotations

import contextlib
import json
from collections.abc import Iterator
from pathlib import Path

import catalog

BEFORE = Path(__file__).resolve().parent / "fixtures" / "wording" / "before_2026-12-24.json"


DECISIONS_BEFORE = BEFORE.parent / "decisions_before_3.15.0.json"
#: Engine 3.18.0 (owner 2026-12-26): signatures that named a part no event had shown.
DECISIONS_BEFORE_3_18 = BEFORE.parent / "decisions_before_3.18.0.json"
ADDED_IN_3_18 = frozenset({"sig.ent.spdc.optical-receive-degraded"})
#: Engine 3.20.0 (owner review 2026-12-27): what a check of one place, or of a private address, shows.
DECISIONS_BEFORE_3_20 = BEFORE.parent / "decisions_before_3.20.0.json"
ADDED_IN_3_20 = frozenset({"sig.ent.access.checking-side"})
#: Engine 3.20.0: another port of the same device does not confirm a link fault, and the
#: events of five port signatures are of one device.
CHANGED_IN_3_20 = {"sig.ent.access.local-link-fault"} | {
    f"sig.ent.spdc.{s}" for s in ("fec-masking-highspeed", "high-power-module-thermal-throttle",
                                  "optical-receive-degraded", "osfp-incompatible-part", "pcs-lane-deskew-failure")}
_ADDED_IN_3_15 = ("requires_related", "indicative_kinds", "confirm_kinds")


def _with_old_decisions(raw: dict, old: dict) -> dict:
    rules = old.get(str(raw["id"]))
    return raw if rules is None else {**{k: v for k, v in raw.items() if k not in _ADDED_IN_3_15}, **rules}


def _before_3_18(raw: dict, old: dict) -> dict:
    """Also without the defining clause that every port signature got in 3.18.0."""
    if raw["id"] in CHANGED_IN_3_20:
        raw = {k: v for k, v in raw.items() if k not in ("requires_related", "confirm_kinds")}
    if ".spdc." in str(raw["id"]):
        raw = {**raw, "requires": [{k: v for k, v in c.items() if k != "anchor"} for c in raw["requires"]]}
    return {**raw, **old.get(str(raw["id"]), {})}


def _with_old_text(raw: dict, old: dict) -> dict:
    text = old.get(str(raw["id"]))
    if text is None:
        return raw
    out = {**raw, "verdict": {**raw["verdict"], "first_steps": text["first_steps"]}}
    for key in ("operator_phrase", "manager_phrase", "next_checks"):
        out.pop(key, None)
        if text[key]:
            out[key] = text[key]
    return out


@contextlib.contextmanager
def old_wording() -> Iterator[None]:
    old = json.loads(BEFORE.read_text(encoding="utf-8"))
    rules = json.loads(DECISIONS_BEFORE.read_text(encoding="utf-8"))
    earlier = json.loads(DECISIONS_BEFORE_3_18.read_text(encoding="utf-8"))
    before_3_20 = json.loads(DECISIONS_BEFORE_3_20.read_text(encoding="utf-8"))
    saved = catalog.BUILTIN_TEMPLATES, catalog.SIGNIFICANCE_TEMPLATES
    catalog.BUILTIN_TEMPLATES = [
        _with_old_text(_with_old_decisions(_before_3_18({**t, **before_3_20.get(t["id"], {})}, earlier), rules), old)
        for t in saved[0] if t["id"] not in ADDED_IN_3_18 | ADDED_IN_3_20]
    catalog.SIGNIFICANCE_TEMPLATES = tuple(_with_old_text(t, old) for t in saved[1])
    try:
        yield
    finally:
        catalog.BUILTIN_TEMPLATES, catalog.SIGNIFICANCE_TEMPLATES = saved
