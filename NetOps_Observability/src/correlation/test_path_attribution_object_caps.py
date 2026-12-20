# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""RCA v3 E2 — the object's caps bound its on-path attribution.

The attribution has its own independence gate (path_attribution.py), which never saw
the OBJECT-wide caps (engine._cap_verdict: non-live data, no authoritative edge). A
lab or replay window therefore printed a confirmed attribution on an object capped
to suspected. These tests pin: the object caps reach the attribution (downgrade
only, with the reason); the designed on-path lift is untouched on live data; the
object's verdict, hashes and row stay exactly what they were; a blob with no object
cap is byte-identical (no new key).
"""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from path_attribution import cap_to_object_caps
from test_path_rca_engine import _run, app_symptom, lb_5xx_fault, path_with_onpath_lb
from verdicts import VerdictTier


def _lab(sig):
    return replace(sig, attrs={**(sig.attrs or {}), "data_class": "lab"})


@pytest.mark.parametrize("which", ["symptom", "fault", "both"])
def test_lab_data_never_gives_a_confirmed_attribution(which):
    sym, flt = app_symptom(), lb_5xx_fault()
    if which in ("symptom", "both"):
        sym = _lab(sym)
    if which in ("fault", "both"):
        flt = _lab(flt)
    snap = _run([sym, flt], discovery=(path_with_onpath_lb(),))
    a = snap.attribution
    assert a is not None and a.attributed is not None
    assert snap.ranking.verdict_tier is not VerdictTier.CONFIRMED
    assert a.verdict.tier is VerdictTier.SUSPECTED, "lab data must never confirm the attribution"
    assert a.capped and not a.confidence_lifted
    assert "data_class=lab" in a.object_cap and "data_class=lab" in a.cap_reason
    blob = json.loads(snap.to_object_row(1)["attribution"])
    assert blob["verdict"]["verdict_tier"] == "suspected"
    assert blob["capped"] is True and "data_class=lab" in blob["object_cap"]
    assert blob["confidence_lifted"] is False


def test_live_on_path_lift_is_kept_and_the_blob_has_no_new_key():
    snap = _run([app_symptom(), lb_5xx_fault()], discovery=(path_with_onpath_lb(),))
    a = snap.attribution
    assert a.verdict.tier is VerdictTier.CONFIRMED and a.confidence_lifted and not a.capped
    assert a.object_cap == ""
    blob = json.loads(snap.to_object_row(1)["attribution"])
    assert "object_cap" not in blob, "an uncapped blob must stay byte-identical"


def test_the_cap_never_moves_the_object():
    """Same window with and without the object cap reaching the attribution: the
    object's ranking, hashes and every row field but `attribution` are identical."""
    import engine

    window = [_lab(app_symptom()), _lab(lb_5xx_fault())]
    capped = _run(window, discovery=(path_with_onpath_lb(),))
    orig = engine.cap_to_object_caps
    engine.cap_to_object_caps = lambda attr, reasons: attr
    try:
        uncapped = _run(window, discovery=(path_with_onpath_lb(),))
    finally:
        engine.cap_to_object_caps = orig
    assert uncapped.attribution.verdict.tier is VerdictTier.CONFIRMED  # the defect, reproduced
    assert capped.content_hash() == uncapped.content_hash()
    assert capped.ranking == uncapped.ranking
    rc, ru = capped.to_object_row(1), uncapped.to_object_row(1)
    assert {k: v for k, v in rc.items() if k != "attribution"} == \
        {k: v for k, v in ru.items() if k != "attribution"}
    assert json.loads(rc["attribution"])["path"] == json.loads(ru["attribution"])["path"]


def test_cap_to_object_caps_is_downgrade_only():
    live = _run([app_symptom(), lb_5xx_fault()], discovery=(path_with_onpath_lb(),)).attribution
    assert cap_to_object_caps(live, ()) is live, "no object cap ⇒ unchanged"
    down = cap_to_object_caps(live, ("data_class=replay: non-live evidence", "no authoritative edge: x"))
    assert down.verdict.tier is VerdictTier.SUSPECTED and down.capped
    assert down.object_cap == "data_class=replay: non-live evidence; no authoritative edge: x"
    assert down.baseline == live.baseline and down.attributed == live.attributed
    # never upgrades and never touches a non-confirmed attribution
    assert cap_to_object_caps(down, ("data_class=lab",)) is down
