# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""One case for what one cause took down: when it is worth a case, what the case is called,
what it never claims, and that nothing changes while it is off."""
from __future__ import annotations

import asyncio
import itertools
import json
import os
import re
from collections import Counter
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import common_cause as cc
import dependencies as d
import main
import replay
import shared_cause
from catalog import builtin_catalog
from common_causes import CommonCauses
from engine import (
    ComponentMemo,
    EngineConfig,
    build_nodes,
    prepare_run_window,
    run_window,
)
from entity_resolver import EntityResolver
from hypothesis_evidence import HypEvidenceStats, hypothesis_evidence_rows
from network_state import NetworkState, known_at
from path_graph import RANK
from producers import syslog_control_signal
from test_affected_monotone_187 import (
    lifecycle,  # noqa: F401 — the fixture: an engine with an empty window
)

NOW = datetime(2026, 1, 2, 3, 0, tzinfo=timezone.utc)
EDGES = [f"10.0.0.{i}" for i in range(1, 7)]
PAIRS = list(itertools.permutations(EDGES, 2))
TABLE, CAT = d.load_table(), builtin_catalog()
ON, OFF = EngineConfig(shared_cause=True), EngineConfig(shared_cause=False)
NOBODY = EntityResolver.from_rows([], [], [])


def said(edge, text, at=0.0, tenant="t1"):
    ts = NOW + timedelta(seconds=at)
    s = syslog_control_signal({"hostname": edge, "message": text, "tenant_id": tenant, "timestamp": ts.isoformat()}, tenant, ts)
    assert s is not None, text
    return replace(s, ts=ts, attrs={**s.attrs, "origin_device": edge})


def bfd(a, b, color, at=0.0, state="down", **kw):
    return said(a, f'%Viptela-{a}-ftmd-6-INFO-1400002: Notification: bfd-state-change severity-level:major host-name:"{a}" system-ip:{a} '
                f'src-ip:192.0.2.1 dst-ip:192.0.2.2 proto:ipsec src-port:12346 dst-port:12346 local-system-ip:{a} local-color:"{color}" '
                f'remote-system-ip:{b} remote-color:"{color}" new-state:{state} deleted:false flap-reason:timeout', at, **kw)


def control(edge, controller, color, at=0.0):
    return said(edge, f'%Viptela-{edge}-vdaemon-6-INFO-1400002: Notification: control-connection-state-change severity-level:major '
                f'host-name:"{edge}" system-ip:{edge} personality:vedge peer-type:vsmart peer-system-ip:{controller} public-ip:192.0.2.9 '
                f'public-port:12346 src-color:{color} remote-color:default uptime:"0:00:10:00" new-state:down', at)


def omp(edge, controller, at=0.0):
    return said(edge, f"%Viptela-{edge}-OMPD-3-ERRO-400002: vSmart peer {controller} state changed to Init", at)


def outage(color, at=0.0, pairs=PAIRS):
    return [bfd(a, b, color, at + i * 0.1) for i, (a, b) in enumerate(pairs)]


def tid(a, b, color):
    return "|".join(sorted((f"{a}/{color}", f"{b}/{color}")))


def up(color, pairs=PAIRS):
    return [{"fact": "tunnel", "tunnel": tid(a, b, color), "state": "up"} for a, b in pairs]


def judge(window, facts=()):
    return cc.judge(tuple(window), TABLE, {}, lambda records, newest: known_at(facts, newest))


def cases(window, facts=(), cfg=ON, **kw):
    w = tuple(sorted(window, key=lambda s: (s.ts, str(s.signal_id))))
    return run_window(w, CAT, (), cfg, causes=judge(w, facts) if cfg.shared_cause else (), **kw)


def _event(s):
    row = {k: v for k, v in s.to_ch_row().items() if k in _READ}
    attrs = {k: v for k, v in json.loads(row["attrs"]).items() if k not in ("parser_rev", "rules_hash")}      # they move with every new rule
    return {**row, "attrs": json.dumps(attrs, sort_keys=True), "ts": s.ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3], "attached": True}


def as_the_backend_reads(case):
    """One case as the API reads it from the store: the object, its events and its relations."""
    blob = json.loads(case.hypotheses_blob())
    return {
        "meta": {"correlation_id": case.correlation_id, "state": "open", "verdict_tier": case.ranking.verdict_tier.value,
                 "top_hypothesis": case.ranking.top_hypothesis, "evidence_missing": json.dumps(list(case.ranking.evidence_missing)),
                 "affected": json.dumps({"devices": sorted({n.entity_id for n in case.nodes})}),
                 "hypotheses": json.dumps({"ranking": {"hypotheses": blob["ranking"]["hypotheses"][:2]},
                                           "grounding_context": {"shared_cause": blob["grounding_context"]["shared_cause"]}}, sort_keys=True)},
        "signals": [_event(s) for n in case.nodes for s in n.signals],
        "edges": [{k: v for k, v in e.to_ch_row("t1", case.correlation_id, 1).items() if k in _READ} for e in case.edges],
    }


_READ = {"signal_id", "ts", "kind", "entity_type", "entity_id", "source", "observer_id", "observer_type", "severity", "modality_class", "attrs",
         "metric_name", "value", "baseline", "from_node", "to_node", "grounding_kind", "grounding_ref"}


def title(case):
    return case.ranking.hypotheses[0].title


# ── the outage that started this ─────────────────────────────────────────────

@pytest.mark.parametrize("color", ["biz-internet", "mpls", "private3"])
def test_a_transport_that_fails_is_one_case_with_its_name(color):
    lost = outage(color)
    (case,) = cases(lost)
    top = case.ranking.hypotheses[0]
    assert (case.ranking.top_hypothesis, top.title) == (f"sig.shared-cause.transport|WAN transport {color} is down", f"WAN transport {color} is down")
    assert top.operator_phrase == f"15 tunnels were lost within 3 s, reported by 6 devices. All of them need {color}."
    assert case.ranking.verdict_tier.value == "suspected" and top.confidence_label() == "suspected"
    assert {n.key for n in case.nodes} == {n.key for n in build_nodes(tuple(lost))}   # every loss is inside
    assert top.owner == "carrier" and top.first_steps and case.ranking.evidence_missing[0].startswith(f"a check of {color}")
    assert case.significance.current == "under_watch"


def test_what_the_other_transport_does_makes_it_likely():
    (case,) = cases(outage("one"), up("two") + [{**f, "state": "listed"} for f in up("one")])
    top = case.ranking.hypotheses[0]
    assert (title(case), top.confidence_label()) == ("WAN transport one is down", "likely")
    assert top.operator_phrase.endswith("Nothing that needs it is known to have kept working. Not affected: two.")
    assert case.ranking.verdict_tier.value == "suspected"      # likely is a label, never a confirmation


def test_the_effects_of_the_lost_transport_are_in_the_same_case():
    window = outage("one") + [control(e, "10.0.1.1", "one", 5) for e in EDGES] + [omp(e, "10.0.1.1", 30) for e in EDGES[:3]]
    (case,) = cases(window)
    assert title(case) == "WAN transport one is down"
    stages = {s["stage"]: s["witnessed"] for s in case.ranking.hypotheses[0].causal_chain}
    assert next(iter(stages)) == "WAN transport" and not stages["WAN transport"]
    assert stages["Tunnels"] and stages["Connections to controllers"] and stages["Routing sessions with controllers"]


# ── what must not get a name ─────────────────────────────────────────────────

def test_two_transports_at_once_do_not_blame_one_of_them():
    (case,) = cases(outage("one") + outage("two", 2))
    assert title(case) == "WAN transports one and two are down"
    assert "They failed at about the same time. Correlix sees nothing that one and two share" in case.ranking.hypotheses[0].operator_phrase
    assert case.ranking.hypotheses[0].confidence_label() == "suspected"


def test_one_transport_at_one_site_is_not_the_transport():
    here = [(a, b) for a, b in PAIRS if EDGES[0] in (a, b)]
    (case,) = cases(outage("one", pairs=here))
    assert title(case) != "WAN transport one is down"
    (case,) = cases(outage("one", pairs=here), [f for f in up("one") if EDGES[0] not in f["tunnel"]] + up("two"))
    assert title(case) == f"WAN transport one is down at {EDGES[0]}"


def test_equally_good_answers_are_both_told_and_neither_is_the_title():
    """Every edge lost the one controller over the one transport: either of them explains it."""
    (case,) = cases([control(e, "10.0.1.1", "one", i) for i, e in enumerate(EDGES)])
    top = case.ranking.hypotheses[0]
    assert title(case) == "6 connections to controllers were lost at about the same time"
    assert top.operator_phrase.endswith("Each of these alone would explain all of them: 10.0.1.1 or one.")
    assert (top.owner, top.confidence_label(), top.template_id) == ("netops", "suspected", "sig.shared-cause.several")


def test_what_failed_in_any_case_is_named_and_what_can_be_behind_it_is_told():
    """A hub and its spokes lose their tunnels over one transport. The hub's connection to it is gone
    whether its port, the hub itself or the whole transport failed."""
    hub = [(a, b) for a, b in PAIRS if EDGES[0] in (a, b)]
    (case,) = cases(outage("one", pairs=hub))
    top = case.ranking.hypotheses[0]
    assert title(case) == "WAN transport one is down at 10.0.0.1"
    assert top.operator_phrase.endswith("All of them need one at 10.0.0.1. Nothing that needs it is known to have kept working. "
                                        "Behind it can be 10.0.0.1 or one: nothing tells them apart yet.") or \
        top.operator_phrase.endswith("All of them need one at 10.0.0.1. Behind it can be 10.0.0.1 or one: nothing tells them apart yet.")
    assert (top.owner, top.confidence_label()) == ("netops", "suspected")


@pytest.mark.parametrize("window", [
    outage("one", pairs=PAIRS[:1]),
    [bfd(EDGES[0], b, "one") for b in EDGES[1:]],                                       # one device only
    [bfd(a, b, "one", i * 400) for i, (a, b) in enumerate(PAIRS[:8])],                  # not at the same time
], ids=["one tunnel", "one witness", "one after the other"])
def test_too_little_is_no_common_cause(window):
    assert judge(window) == ()


def test_most_of_the_tunnels_kept_quiet():
    some = [(a, b) for a, b in itertools.combinations(EDGES, 2)][::4]
    assert judge(outage("one", pairs=some), [{**f, "state": "listed"} for f in up("one")]) == ()


def test_a_few_losses_beside_the_outage_do_not_accuse_what_they_share():
    """All edges lose the controller over the lost transport, two of them over the other one too. The
    two are too few to accuse the controller, and what the transport explains does not count twice."""
    window = (outage("one") + [control(e, "10.0.1.1", "one", 5) for e in EDGES]
              + [control(e, "10.0.1.1", "two", 6) for e in EDGES[:2]])
    assert [c.object for c in judge(window)] == ["transport:one"]


def test_a_tunnel_that_works_clears_the_transport():
    lost = [p for p in PAIRS if set(p) != {EDGES[4], EDGES[5]}]
    assert "transport:one" not in {c.object for c in judge(outage("one", pairs=lost), up("one", [(EDGES[4], EDGES[5])]))}


def test_what_was_down_before_does_not_speak_for_the_transport():
    old = [bfd(EDGES[0], EDGES[1], "one", -800)]
    rest = [p for p in PAIRS if set(p) != {EDGES[0], EDGES[1]}]
    (c,) = judge(old + outage("one", pairs=rest), [{**f, "state": "listed"} for f in up("one")])
    assert (c.object, c.lost, c.silent) == ("transport:one", 14, 0)


def test_two_outages_in_one_window_are_told_apart():
    found = judge(outage("one") + outage("two", 600))
    assert {c.object for c in found} == {"transport:one", "transport:two"}
    told = cc.tell_case(found)
    assert "did not fail at the same time" in told.phrase


def test_unrelated_losses_beside_it_stay_out():
    other = omp("10.9.9.9", "10.0.1.7")
    found = cases([*outage("one"), other])
    named = [c for c in found if c.causes]
    assert len(named) == 1 and not any("10.9.9.9" in n.key for n in named[0].nodes)


# ── the engine ───────────────────────────────────────────────────────────────

def test_off_is_exactly_the_engine_before():
    window = outage("one") + [control(e, "10.0.1.1", "one", 5) for e in EDGES]
    for case in cases(window, cfg=OFF):
        assert not case.causes and "shared_cause" not in case.hypotheses_blob()
    assert OFF.config_hash() != ON.config_hash()
    assert not cc.enabled() and not EngineConfig().shared_cause


def test_warnings_that_open_nothing_alone_open_the_case_of_their_cause():
    window = [replace(s, kind="tunnel_down") for s in outage("one")]
    assert not cases(window, cfg=OFF) and [title(c) for c in cases(window)] == ["WAN transport one is down"]


def test_the_config_hash_moves_with_the_table_only_when_on(monkeypatch):
    off, on = OFF.config_hash(), ON.config_hash()
    monkeypatch.setattr(cc, "digest", lambda: "another")
    assert (OFF.config_hash() == off, ON.config_hash() == on) == (True, False)


def test_a_replay_needs_no_state_of_the_network():
    (case,) = cases(outage("one") + [control(e, "10.0.1.1", "one", 5) for e in EDGES], up("two"))
    row = {"correlation_id": case.correlation_id, "tenant_id": "t1", "version": 1, "top_hypothesis": case.ranking.top_hypothesis,
           "top_confidence": case.top_confidence(), "verdict_tier": case.ranking.verdict_tier.value,
           "hypotheses": case.hypotheses_blob(), "engine_version": case.engine_ver, "catalog_version": case.ranking.catalog_version,
           "topology_version": case.topology_version, "node_count": len(case.nodes),
           "signal_count": sum(len(n.signals) for n in case.nodes), "trigger_signal": case.trigger_signal}
    stored = replay.StoredObject.from_rows(row, [e.to_ch_row("t1", case.correlation_id, 1) for e in case.edges])
    assert stored.causes() == case.causes
    report = replay.replay(stored, [s for n in case.nodes for s in n.signals], CAT)
    assert report.clean, report.to_dict()


def test_the_losses_are_the_stored_evidence_of_their_cause():
    (case,) = cases(outage("one") + [control(e, "10.0.1.1", "one", 5) for e in EDGES])
    stats = HypEvidenceStats()
    rows = [r for r in hypothesis_evidence_rows(case, CAT, 1, stats) if r["subject_id"] == case.ranking.top_hypothesis]
    known = {str(s.signal_id) for n in case.nodes for s in n.signals}
    assert Counter(r["note"].split()[0] for r in rows) == {"clause=controller_bfd_down": 8, "clause=controller_control_connection_loss": 6}
    assert {r["role"] for r in rows} == {"supports"} and {r["signal_id"] for r in rows} <= known and stats.unknown_template == 0


def test_the_same_events_in_any_order_give_the_same_case():
    window = outage("one") + outage("two", 1)
    assert cases(window)[0].hypotheses_blob() == cases(window[::-1])[0].hypotheses_blob()


def test_the_links_it_adds_group_and_never_confirm():
    (case,) = cases(outage("one"))
    added = [e for e in case.edges if e.grounding.ref.startswith("cause:")]
    assert added and not any(e.grounding.authoritative for e in added)
    assert {RANK[e.grounding.relation.method] for e in added} == {6} and {e.w_topo for e in added} == {ON.w_topo_inferred}
    assert {e.grounding.ref for e in added} == {"cause:transport:one"} and "path_graph" not in case.hypotheses_blob()


def test_a_better_supported_signature_keeps_the_first_place():
    (case,) = cases(outage("one") + [control(e, "10.0.1.1", "one", 5) for e in EDGES])
    first = case.ranking.hypotheses[1]
    likely = replace(first, supporting_hit=True, missing=(), contradicted=False)
    held = replace(case.ranking, top_hypothesis=likely.template_id, hypotheses=(likely,))
    got = cc.named(held, case.causes, {n.key: n.signals for n in case.nodes})
    assert [h.template_id for h in got.hypotheses] == [likely.template_id, "sig.shared-cause.transport|WAN transport one is down"]
    assert got.top_hypothesis == likely.template_id


def test_a_change_of_the_answer_is_a_new_version_and_not_a_memo_hit():
    window = tuple(sorted(outage("one"), key=lambda s: (s.ts, str(s.signal_id))))
    memo, prep = ComponentMemo(), prepare_run_window(window, (), ON)
    keys = frozenset(n.key for n in prep.nodes)
    suspected, likely = judge(window), judge(window, up("two") + [{**f, "state": "listed"} for f in up("one")])
    a, = run_window(window, CAT, (), ON, causes=suspected, prep=prep, memo=memo, cohort_keys=keys)
    b, = run_window(window, CAT, (), ON, causes=suspected, prep=prep, memo=memo, cohort_keys=frozenset())
    c, = run_window(window, CAT, (), ON, causes=likely, prep=prep, memo=memo, cohort_keys=frozenset())
    assert a is b and c is not b and a.material_hash() != c.material_hash()


def test_losses_that_opened_nothing_are_judged_again_with_a_cause():
    window = tuple(sorted(outage("one"), key=lambda s: (s.ts, str(s.signal_id))))
    memo, prep = ComponentMemo(), prepare_run_window(window, (), ON)
    memo.judged(frozenset(n.key for n in prep.nodes), (), False)
    assert len(run_window(window, CAT, (), ON, causes=judge(window), prep=prep, memo=memo, cohort_keys=frozenset())) == 1


def test_under_a_storm_the_case_is_still_one():
    (case,) = [c for c in cases(outage("one"), storm_mode=True) if not c.storm_aggregate]
    assert title(case) == "WAN transport one is down"


FIXTURE = Path(__file__).parents[1] / "backend/internal/rca/testdata/shared_cause.golden.json"


def test_the_backend_is_tested_with_what_the_engine_writes():
    """The Go report is tested on these cases. CORR_WRITE_FIXTURES=1 writes them again."""
    few = list(itertools.permutations(EDGES[:4], 2))
    back = [replace(s, ts=s.ts + timedelta(seconds=120)) for s in (bfd(a, b, "one", i * 0.1, "up") for i, (a, b) in enumerate(few))]
    written = {name: as_the_backend_reads(case) for name, (case,) in {
        "one transport": cases(outage("one", pairs=few), up("two", few) + [{**f, "state": "listed"} for f in up("one", few)]),
        "two transports": cases(outage("one", pairs=few) + outage("two", 2, few)),
        "either": cases([control(e, "10.0.1.1", "one", i) for i, e in enumerate(EDGES)]),
    }.items()}
    written["one transport"]["recoveries"] = [_event(s) for s in back]
    text = json.dumps(written, indent=1, sort_keys=True) + "\n"
    if os.environ.get("CORR_WRITE_FIXTURES"):
        FIXTURE.write_text(text, encoding="utf-8")
    assert json.loads(FIXTURE.read_text(encoding="utf-8")) == json.loads(text)


# ── the running side ─────────────────────────────────────────────────────────

def write(path, rows, as_of):
    path.write_text(json.dumps({"as_of": as_of.isoformat(), "facts": rows}), encoding="utf-8")


def test_a_tenant_is_judged_with_its_own_network_only(tmp_path):
    state = NetworkState(tmp_path / "facts.json")
    write(state.path, [{**f, "tenant_id": "other"} for f in up("one")] + [{**f, "tenant_id": "t1"} for f in up("two")], NOW + timedelta(seconds=60))
    state.refresh()
    service = CommonCauses(state)
    (c,) = service.of("t1", tuple(outage("one")), NOBODY)
    assert (c.object, c.tested, c.unaffected) == ("transport:one", False, ("two",))
    assert service.of("other", tuple(outage("one", pairs=PAIRS[:4])), NOBODY) == ()     # there the tunnels work
    assert service.of("third", (), NOBODY) == () and service.errors == 0


def test_a_failure_of_this_step_loses_no_case(tmp_path, caplog):
    service = CommonCauses(NetworkState(tmp_path / "none.json"))
    service.state.spelling = lambda *a: 1 / 0
    assert service.of("t1", tuple(outage("one")), NOBODY) == ()
    assert service.errors == 1 and "judged one by one" in caplog.text
    assert "corr_shared_cause_errors_total 1" in service.metrics_lines()


def test_too_many_losses_are_counted_and_not_kept_quiet(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(shared_cause, "MAX_FAILED", 10)
    service = CommonCauses(NetworkState(tmp_path / "none.json"))
    assert service.of("t1", tuple(outage("one")), NOBODY) == ()
    assert service.errors == 1 and "too many objects: 15 failed" in caplog.text


def test_an_old_reading_says_nothing(tmp_path):
    state = NetworkState(tmp_path / "facts.json")
    write(state.path, [{**f, "tenant_id": "t1"} for f in up("two")], NOW - timedelta(hours=2))
    state.refresh()
    (c,) = CommonCauses(state).of("t1", tuple(outage("one")), NOBODY)
    assert (c.tested, c.unaffected) == (False, ())


def _live(ch, monkeypatch, tmp_path, window, on=True):
    """Two cycles of the running engine over this window; the last stored row of every open case."""
    monkeypatch.setattr(main, "ENGINE_CFG", EngineConfig(shared_cause=on))
    state = NetworkState(tmp_path / "none.json")
    monkeypatch.setattr(main, "NETWORK_STATE", state)
    monkeypatch.setattr(main, "COMMON_CAUSES", CommonCauses(state))
    now = datetime.now(timezone.utc) - timedelta(seconds=30)
    for part in (window[: len(window) // 2], window[len(window) // 2:]):
        for s in part:
            main.WINDOW_BUFFER.append(replace(s, ts=now + (s.ts - NOW)))
        asyncio.run(main.engine_cycle())
    rows = {r["correlation_id"]: r for r in ch.objects}
    return [r for r in rows.values() if r["state"] == "open"]


def test_the_running_engine_opens_one_case_for_the_outage(lifecycle, monkeypatch, tmp_path):  # noqa: F811
    (row,) = _live(lifecycle, monkeypatch, tmp_path, outage("one"))
    assert row["top_hypothesis"] == "sig.shared-cause.transport|WAN transport one is down"
    assert json.loads(row["hypotheses"])["grounding_context"]["shared_cause"][0]["lost"] == 15
    assert main.COMMON_CAUSES.found == 1 and main.COMMON_CAUSES.errors == 0


def test_the_running_engine_without_the_switch_judges_nothing(lifecycle, monkeypatch, tmp_path):  # noqa: F811
    rows = _live(lifecycle, monkeypatch, tmp_path, outage("one"), on=False)
    assert not any("shared-cause" in r["top_hypothesis"] or "shared_cause" in r["hypotheses"] for r in rows)
    assert main.COMMON_CAUSES.slowest_s == 0.0


@pytest.mark.parametrize("other,found", [("t2", 0), ("t1", 1)])
def test_the_running_engine_never_adds_up_the_losses_of_two_tenants(lifecycle, monkeypatch, tmp_path, other, found):  # noqa: F811
    """Two tunnels of each tenant are too few for a cause. In one tenant the four are enough."""
    mine = [bfd(a, b, "one", i, tenant="t1") for i, (a, b) in enumerate([(EDGES[0], EDGES[1]), (EDGES[1], EDGES[2])])]
    rest = [bfd(a, b, "one", 3 + i, tenant=other) for i, (a, b) in enumerate([(EDGES[2], EDGES[3]), (EDGES[4], EDGES[5])])]
    rows = _live(lifecycle, monkeypatch, tmp_path, mine + rest)
    assert sum("shared-cause" in r["top_hypothesis"] for r in rows) == main.COMMON_CAUSES.found == found


def test_the_rules_name_no_technology():
    code = re.sub(r'""".*?"""|#.*', "", Path(cc.__file__).read_text(encoding="utf-8"), flags=re.DOTALL).lower()
    words = ["cisco", "sdwan", "sd-wan", "bfd", "omp", "ipsec", "mpls", "internet", "tunnel", "transport", "vmanage", "vsmart", "bgp"]
    assert [w for w in words if w in code] == []


def test_every_answer_a_reader_can_get_is_complete():
    for name, t in TABLE.types.items():
        if t.says:
            assert t.says.first and t.says.confirm and t.says.owner in ("netops", "carrier"), name
            assert all(x.endswith(".") for x in t.says.first), name
    with pytest.raises((KeyError, ValueError)):
        cc.CommonCause.from_dict({"object": "transport:x"})


def test_a_port_is_told_as_its_own_device_writes_it():
    """Two devices can write one spelling differently, and a message can shorten what a table spells out."""
    spelling = NetworkState(None).spelling("t1", EntityResolver.from_rows([], [], []))
    names: dict[str, str] = {}
    cc._learn_ports(names, "a", ("Gi2", None, "GigabitEthernet2"), spelling)
    cc._learn_ports(names, "b", ("ge-0/0/0",), spelling)
    cc._learn_ports(names, "c", ("ge0/0/0", "ge0_0/0", ""), spelling)
    say = d.load_table().types["port"].says.one
    told = [d.tell(d.load_table(), f"port:{dev}:{spelling['port'](p)}", say, names)
            for dev, p in (("a", "Gi2"), ("b", "ge-0/0/0"), ("c", "ge0/0/0"), ("d", "ge-0/0/0"))]
    assert told == ["Port GigabitEthernet2 on a is down", "Port ge-0/0/0 on b is down", "Port ge0/0/0 on c is down", "Port ge0/0/0 on d is down"]
