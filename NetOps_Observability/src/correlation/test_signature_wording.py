# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Every signature's text, enabled or not, follows the writing rules."""
from __future__ import annotations

import pytest

import signature_wording as W
from old_wording import old_wording

ALL = W.all_templates()


@pytest.mark.parametrize("t", ALL, ids=[t.id for t in ALL])
def test_the_text_follows_the_rules(t):
    assert W.problems(t) == []


def test_every_signature_has_its_own_text():
    """Copied text cannot tell two faults apart."""
    for field in ("operator_phrase", "manager_phrase"):
        seen: dict[str, str] = {}
        for t in ALL:
            text = getattr(t, field)
            assert not text or text not in seen, f"{t.id} and {seen.get(text)} share {field}"
            seen[text] = t.id
    steps = [(s, t.id) for t in ALL for s in t.verdict.first_steps]
    assert len({s for s, _ in steps}) == len(steps)


def test_the_rules_catch_the_old_text():
    """The sentences this replaced must fail, or the rules prove nothing."""
    old = ALL[0].model_copy(update={
        "id": "sig.ent.test.old",
        "operator_phrase": "Backend looks healthy — the probable cause is the firewall",
        "manager_phrase": "The firewall is broken.",
        "verdict": ALL[0].verdict.model_copy(update={"first_steps": (
            "Shut the offending port", "Read the current state of Tu1.")})})
    found = " | ".join(W.problems(old))
    for want in ("probable cause", "dash or an arrow", "not a sentence", "states a fault as fact",
                 "effect on users", "does not say what the result means", "changes the network before"):
        assert want in found, want


def test_the_rules_catch_an_unsound_conclusion():
    """The steps the owner rejected on 2026-12-24, as they were written."""
    for steps, want in (
        (("None free means the pool is full; on the DHCP server, free addresses mean the requests are not arriving.",), "free addresses do not show"),
        (("If addresses are free, check the DHCP relay. Missing explains it.",), "free addresses do not show"),
        (("Compare the first failure time with the last release. A match means ask the application team to review it.",), "does not show that the change is the cause"),
        (("Compare the first block with the rule's last change. A match points to the change.",), "is the cause"),
        (("Read the failure reason. Timeouts mean test the RADIUS server.",), "before the authentication method"),
    ):
        t = ALL[0].model_copy(update={"verdict": ALL[0].verdict.model_copy(update={"first_steps": steps})})
        assert want in " | ".join(W.problems(t)), steps


def test_the_contract_the_go_report_reads_is_current():
    assert W.CONTRACT.read_text(encoding="utf-8") == W.rendered(), \
        "run: python3 signature_wording.py --write"


def test_rewriting_the_text_changed_no_decision():
    """The catalogue version covers the text, so it moved on 2026-12-24
    (cat-27e5adfadf2b to cat-054cedbf9397). This hash leaves the text out and is the
    one the catalogue had before. A change here is a change of matching or verdict
    logic and needs the owner's approval."""
    with old_wording():
        assert W.logic_hash(W.all_templates()) == "0e391df1b90b9ad2"
    # Engine 3.15.0 (owner approved 2026-12-24): the twelve signatures named in
    # fixtures/wording/decisions_before_3.15.0.json. The hash above proves no other moved.
    # Engine 3.18.0 (owner approved 2026-12-26): the signatures named in
    # fixtures/wording/decisions_before_3.18.0.json, and one new (`old_wording.ADDED_IN_3_18`).
    # Every port signature also got its defining clause (`anchor`), so that one reading
    # does not suggest it. Before 3.18.0: 28b29ed8e7e8aebd.
    # Engine 3.20.0 (owner review 2026-12-27, approval of the rules pending), three changes:
    # the two signatures named in fixtures/wording/decisions_before_3.20.0.json, one new
    # (`old_wording.ADDED_IN_3_20`), and the six of `old_wording.CHANGED_IN_3_20`: another
    # port of the same device does not confirm a link fault, as the comment in the catalogue
    # said since 2026-11-24, and the events of five port signatures are of one device.
    # Before 3.20.0: 69d454d675198a28.
    assert W.logic_hash(ALL) == "4d4df19d55b48e37"
