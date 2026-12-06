# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Pytest: every kind the correlation engine emits has a plain-words label.

An unmatched RCA case is titled by its observed evidence kind (RCA v2 §3.1;
significance PR 2), and that kind can be any kind the engine emits. A kind
without an entry in the Go label table (src/backend/internal/noclabel/kind.go)
reaches the case title and the PDF as its raw engine id ("Bgp state anomaly").
src/contracts/noc_label_parity.json is generated from that table
(NOCLABEL_UPDATE_PARITY=1) and the UI's kindLabel is pinned to it, so checking
the fixture covers the page, the PDF and the title (tracker 533).

A new engine kind fails here until it is given a label in kind.go, the fixture
is regenerated and labels.ts says the same words.
"""
from __future__ import annotations

import json
import os

import source_equivalence as S

FIXTURE = os.path.join(S.ROOT, "src", "contracts", "noc_label_parity.json")


def _labels() -> dict[str, str]:
    with open(FIXTURE, encoding="utf-8") as fh:
        return json.load(fh)["kind_labels"]


def test_fixture_carries_the_kind_table() -> None:
    # a vacuous table would make the totality check below pass on nothing
    assert len(_labels()) > 50


def test_every_emitted_kind_has_a_plain_words_label() -> None:
    emitted, _pending = S.engine_vocabulary()
    assert len(emitted) > 50, "the engine vocabulary read came back (nearly) empty"
    labels = _labels()
    base = {k[: -len("_clear")] if k.endswith("_clear") else k for k in emitted}
    missing = sorted(k for k in base if k not in labels)
    assert not missing, (
        "engine kinds with no plain-words label (add each to "
        "src/backend/internal/noclabel/kind.go, regenerate the fixture with "
        "NOCLABEL_UPDATE_PARITY=1 and mirror labels.ts): " + ", ".join(missing))


def test_labels_are_words_not_ids() -> None:
    # an underscore is engine vocabulary leaking into the label
    leaked = sorted(k for k, v in _labels().items() if "_" in v or not v.strip())
    assert not leaked, "labels that carry an engine id: " + ", ".join(leaked)
