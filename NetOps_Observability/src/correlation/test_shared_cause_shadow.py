# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""The shared-cause step in shadow: own facts only, contained, and logged once per change."""
from __future__ import annotations

import itertools
import json
import logging
import os
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from entity_resolver import EntityResolver
from network_state import MAX_FACTS_AGE_S, NetworkState
from shared_cause_shadow import SharedCauseShadow

NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
EDGES = [f"10.0.0.{i}" for i in range(1, 6)]
PAIRS = list(itertools.combinations(EDGES, 2))
NOBODY = EntityResolver.from_rows([], [], [])


def tunnel(tenant, a, b, transport, state):
    return {"tenant_id": tenant, "fact": "tunnel", "tunnel": f"{a}/{transport}|{b}/{transport}", "state": state}


def signal(a, b, transport):
    return SimpleNamespace(kind="controller_bfd_down", entity_id="x", metric_name="", ts=NOW,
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
    assert shadow.errors >= 1


def test_every_metric_has_its_help_and_type(shadow):
    lines = shadow.metrics_lines()
    names = {x.split("{")[0].split(" ")[0] for x in lines if not x.startswith("#")}
    assert all(any(x.startswith(f"# {k} {n} ") for x in lines) for n in names for k in ("HELP", "TYPE"))
