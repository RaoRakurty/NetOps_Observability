# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""The shared-cause step in shadow: own facts only, contained, and logged once per change."""
from __future__ import annotations

import itertools
import json
import logging
import os
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from entity_resolver import EntityResolver
from network_state import MAX_FACTS_AGE_S, NetworkState
from shared_cause_shadow import NEAR_S, SharedCauseShadow

NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
EDGES = [f"10.0.0.{i}" for i in range(1, 6)]
PAIRS = list(itertools.combinations(EDGES, 2))
NOBODY = EntityResolver.from_rows([], [], [])


def tunnel(tenant, a, b, transport, state):
    return {"tenant_id": tenant, "fact": "tunnel", "tunnel": f"{a}/{transport}|{b}/{transport}", "state": state}


def signal(a, b, transport, after=0.0):
    return SimpleNamespace(kind="controller_bfd_down", entity_id="x", metric_name="", ts=NOW + timedelta(seconds=after),
                           attrs={"tunnel_id": f"{a}/{transport}|{b}/{transport}@ci"})


@pytest.fixture()
def shadow(tmp_path):
    return SharedCauseShadow(NetworkState(tmp_path / "facts.json"), enabled=True)


def write(shadow, rows, as_of=NOW):
    state = shadow.state
    state.path.write_text(json.dumps({"as_of": as_of.isoformat(), "facts": rows}), encoding="utf-8")
    os.utime(state.path, (state._mtime + 10, state._mtime + 10))
    return state.refresh()


def answers(caplog):
    return [json.loads(r.getMessage().split("answer=")[1]) for r in caplog.records if "answer=" in r.getMessage()]


def test_off_unless_asked_for(monkeypatch):
    monkeypatch.delenv("CORR_SHARED_CAUSE_SHADOW", raising=False)
    assert not SharedCauseShadow().enabled


def test_a_case_gets_its_answer_beside_the_engines(shadow, caplog):
    caplog.set_level(logging.INFO)
    write(shadow, [tunnel("a", *p, "net-two", "up") for p in PAIRS])
    shadow.observe_case("a", "case-1", [signal(*p, "net-one") for p in PAIRS], "sig.other", NOBODY)
    (told,) = answers(caplog)
    assert [c["object"] for c in told["down"]["causes"]] == ["transport:net-one"]
    assert "engine=sig.other" in caplog.text and shadow.answers["one"] == 1


def test_an_outage_cut_into_many_cases_gets_one_answer(shadow, caplog):
    """The lab on 2026-12-29: one transport was lost, and nearly every case held a single tunnel."""
    caplog.set_level(logging.INFO)
    window = [signal(*p, "net-one", after=i) for i, p in enumerate(PAIRS)]
    around = shadow.losses([*window, SimpleNamespace(kind="login_activity", ts=NOW)])
    assert len(around) == len(window)
    for i, s in enumerate(window):
        shadow.observe_case("a", f"alone-{i}", [s], "", NOBODY)
        shadow.observe_case("a", f"case-{i}", [s], "", NOBODY, around)
    told = answers(caplog)
    assert all(t["down"]["causes"][0]["instead"] for t in told[::2])                 # one tunnel alone: either end, or the tunnel
    for t in told[1::2]:
        (cause,) = t["down"]["causes"]
        assert (cause["object"], cause["instead"], cause["explains"], t["down"]["own"]) == ("transport:net-one", [], len(PAIRS), 1)


def test_a_case_is_not_told_of_an_unrelated_fault_beside_it(shadow, caplog):
    caplog.set_level(logging.INFO)
    beside = SimpleNamespace(kind="link_state_change", entity_id="far-switch:Ethernet1/1", metric_name="", ts=NOW, attrs={})
    around = shadow.losses([*(signal(*p, "net-one") for p in PAIRS), beside])
    shadow.observe_case("a", "tunnels", [signal(*PAIRS[0], "net-one")], "", NOBODY, around)
    shadow.observe_case("a", "port", [beside], "", NOBODY, around)
    tunnels, port = ([c["object"] for c in t["down"]["causes"]] for t in answers(caplog))
    assert tunnels == ["transport:net-one"] and len(port) == 1 and port[0] != "transport:net-one"


@pytest.mark.parametrize("told_by", ["event", "reading"])
def test_a_recovery_does_not_change_what_the_cause_was(shadow, caplog, told_by):
    """Found on the stored lab cases: after two minutes the tunnels came back, and that cleared the transport."""
    caplog.set_level(logging.INFO)
    lost = [signal(*p, "net-one", after=i) for i, p in enumerate(PAIRS[:-1])]          # the last one was never reported
    if told_by == "event":
        back = [SimpleNamespace(**{**vars(signal(*p, "net-one", after=120)), "kind": "controller_bfd_down_clear"}) for p in PAIRS]
    else:
        back = []
        write(shadow, [tunnel("a", *p, "net-one", "up") for p in PAIRS], as_of=NOW + timedelta(seconds=120))
    shadow.observe_case("a", "c", [*lost, *back], "", NOBODY, shadow.losses(lost))
    (cause,) = answers(caplog)[0]["down"]["causes"]
    assert (cause["object"], cause["explains"]) == ("transport:net-one", len(lost))


def test_what_came_up_before_the_fault_still_speaks_against_a_cause(shadow, caplog):
    caplog.set_level(logging.INFO)
    up = SimpleNamespace(**{**vars(signal(*PAIRS[-1], "net-one", after=-60)), "kind": "controller_bfd_down_clear"})
    at_one_site = [signal(*p, "net-one") for p in PAIRS if EDGES[0] in p]
    shadow.observe_case("a", "c", [up, *at_one_site], "", NOBODY, shadow.losses(at_one_site))
    (cause,) = answers(caplog)[0]["down"]["causes"]
    assert cause["object"] != "transport:net-one" and EDGES[0] in cause["object"]


def test_losses_that_open_no_case_are_named(shadow, caplog):
    caplog.set_level(logging.INFO)
    lost = [signal(*p, "net-one") for p in PAIRS]
    around = shadow.losses(lost)
    shadow.observe_window("a", around, [], NOBODY)
    shadow.observe_window("a", around, [], NOBODY)                      # nothing new was lost: not asked again
    assert shadow.no_case == 1 and "no case holds the 10 losses explained by transport:net-one" in caplog.text
    later = shadow.losses([*lost, signal(EDGES[0], "10.0.0.9", "net-one", after=5)])
    shadow.observe_window("a", later, lost[:1], NOBODY)                 # a case holds one of them
    assert shadow.no_case == 1
    shadow.observe_window("b", around, [], NOBODY)                      # each tenant is asked by itself
    assert shadow.no_case == 2 and shadow.errors == 0


def test_one_loss_or_none_is_no_shared_cause(shadow):
    shadow.observe_window("a", (), [], NOBODY)
    shadow.observe_window("a", shadow.losses([signal(*PAIRS[0], "net-one")]), [], NOBODY)
    assert shadow.no_case == 0 and shadow.errors == 0


def test_what_was_lost_long_before_is_not_put_together(shadow, caplog):
    caplog.set_level(logging.INFO)
    around = shadow.losses([signal(*p, "net-one", after=-NEAR_S - 1) for p in PAIRS[1:]])
    shadow.observe_case("a", "c", [signal(*PAIRS[0], "net-one")], "", NOBODY, around)
    assert answers(caplog)[0]["down"]["failed"] == 1


def test_a_case_that_lost_nothing_is_not_told_of_what_others_lost(shadow, caplog):
    caplog.set_level(logging.INFO)
    write(shadow, [tunnel("a", *p, "net-one", "down") for p in PAIRS])
    around = shadow.losses([signal(*p, "net-one") for p in PAIRS])
    shadow.observe_case("a", "c", [SimpleNamespace(kind="probe_rtt_anomaly", entity_id="x", metric_name="", ts=NOW, attrs={})], "", NOBODY, around)
    assert answers(caplog) == []


def test_the_same_answer_is_logged_once(shadow, caplog):
    caplog.set_level(logging.INFO)
    for _ in range(3):
        shadow.observe_case("a", "case-1", [signal(*p, "net-one") for p in PAIRS], "", NOBODY)
    assert len(answers(caplog)) == 1


def test_one_tenants_facts_never_answer_for_another(shadow, caplog):
    """Both use the same addresses. In tenant b everything works, in tenant a one transport is down."""
    caplog.set_level(logging.INFO)
    told = write(shadow, [tunnel("a", *p, "net-one", "down") for p in PAIRS] + [tunnel("b", *p, "net-one", "up") for p in PAIRS]
                 + [{"tenant_id": "a", "fact": "name", "device": "secret-edge", "also": EDGES[0]}, {"fact": "tunnel"}])
    assert told == ("a", "b")
    for t in told:
        shadow.observe_standing(t, NOW.timestamp(), NOBODY)
    assert len(answers(caplog)) == 1 and "tenant=a" in caplog.text and "tenant=b" not in caplog.text
    assert shadow.state.spelling("b", NOBODY)["device"](EDGES[0]) == EDGES[0]
    assert shadow.state.spelling("a", NOBODY)["device"](EDGES[0]) == "secret-edge"
    assert shadow.state.rows("") == [] == shadow.state.rows("global")


def test_a_tunnel_read_as_working_before_the_event_does_not_clear_its_transport(shadow, caplog):
    caplog.set_level(logging.INFO)
    write(shadow, [tunnel("a", *p, t, "up") for p in PAIRS for t in ("net-one", "net-two")],
          as_of=datetime(2026, 1, 2, 3, 0, 0, tzinfo=timezone.utc))
    shadow.observe_case("a", "c", [signal(*p, "net-one") for p in PAIRS[:-1]], "", NOBODY)      # one message was lost
    (cause,) = answers(caplog)[0]["down"]["causes"]
    assert (cause["object"], cause["silent"]) == ("transport:net-one", 1)


def test_old_facts_say_nothing_about_now(shadow, caplog):
    caplog.set_level(logging.INFO)
    write(shadow, [tunnel("a", *p, "net-one", "down") for p in PAIRS])
    shadow.observe_standing("a", NOW.timestamp() + MAX_FACTS_AGE_S + 1, NOBODY)
    assert answers(caplog) == []


@pytest.mark.parametrize("text", ["", "[]", '{"facts": 3}', '{"facts": []}', '{"as_of": "odd", "facts": []}'])
def test_a_broken_file_is_counted_and_read_as_no_change(shadow, text):
    shadow.state.path.write_text(text, encoding="utf-8")
    assert shadow.state.refresh() == () and shadow.state.errors == 1


def test_no_file_is_no_error(shadow):
    assert shadow.state.refresh() == () and shadow.state.errors == 0


def test_a_failure_inside_never_reaches_the_case(shadow):
    shadow.observe_case("a", "c", [SimpleNamespace(kind="controller_bfd_down", entity_id="x", metric_name="", ts=NOW, attrs=object())], "", None)
    shadow.state._table = object()
    shadow.observe_case("a", "c", [signal(*PAIRS[0], "net-one")], "", NOBODY)
    assert shadow.losses([signal(*PAIRS[0], "net-one")]) == ()
    assert shadow.errors == 2


def test_every_metric_has_its_help_and_type(shadow):
    lines = shadow.metrics_lines()
    names = {x.split("{")[0].split(" ")[0] for x in lines if not x.startswith("#")}
    assert all(any(x.startswith(f"# {k} {n} ") for x in lines) for n in names for k in ("HELP", "TYPE"))
