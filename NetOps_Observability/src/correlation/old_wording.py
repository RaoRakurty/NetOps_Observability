# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Test support: the catalogue with the text it had before 2026-12-24.

Every signature's text was rewritten that day and the text is part of the
catalogue version, of snapshots and of their hashes. The frozen digests were not
regenerated: their tests put the old text back and must still get the old bytes.
That proves the rewrite changed words and nothing the engine decides.
"""
from __future__ import annotations

import contextlib
import json
from collections.abc import Iterator
from pathlib import Path

import catalog

BEFORE = Path(__file__).resolve().parent / "fixtures" / "wording" / "before_2026-12-24.json"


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
    saved = catalog.BUILTIN_TEMPLATES, catalog.SIGNIFICANCE_TEMPLATES
    catalog.BUILTIN_TEMPLATES = [_with_old_text(t, old) for t in saved[0]]
    catalog.SIGNIFICANCE_TEMPLATES = tuple(_with_old_text(t, old) for t in saved[1])
    try:
        yield
    finally:
        catalog.BUILTIN_TEMPLATES, catalog.SIGNIFICANCE_TEMPLATES = saved
