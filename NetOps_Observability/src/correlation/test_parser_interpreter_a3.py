# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""A3 — the catalog becomes the executor.

W1b made every fact ABOUT a parser branch a row of a table while the branch
bodies stayed hand-written Python. A3 moved the GRAMMAR into those rows, put
them in `telemetry-catalog/events.yaml` (the same file the catalog's own
conformance reader uses), baked them into a checked-in generated module because
the image does not ship the catalog, and replaced the branches with a generic
interpreter.

What this file proves, in the order the change has to be trusted:

  1. THE BAKE       the checked-in module IS the catalog (drift guard), the bake
                    is deterministic, and a hand-edit of the generated file is
                    caught by the hash it carries.
  2. THE SCHEMA     a row that is incomplete, misspelt, or lying about its screen
                    coverage does not bake at all.
  3. PARITY         the interpreter and the FROZEN pre-A3 branch code agree on
                    every one of the 1,115 golden-corpus entries — kind, entity,
                    state, tokens, native_id, signal_id, severity, attrs.
  4. ORDER          order is behaviour: swap two rules and a near-miss line
                    classifies differently, and the hash moves.
  5. SHADOW (A8)    a `shadow: true` row is evaluated and COUNTED and emits
                    nothing, changing no output.
  6. COST           the interpreter is within 1.5x of the branch code on the
                    corpus — parsing is on the ingest hot path.
  7. ONE COPY       events.yaml carries the grammar exactly once, and the
                    catalog's conformance reader executes the same rows.
"""
from __future__ import annotations

import copy
import json
import math
import os
import re
import statistics
import sys
import time
from datetime import datetime, timezone
from unittest import mock

import pytest

import parser_rules
import producers as P
import rule_model
from rule_model import (
    Ctx,
    RuleError,
    compile_guard,
    compile_rule,
    compile_template,
    fields_read,
    pinned_values,
    rules_hash,
)
from signals import DeadLetter

HERE = os.path.dirname(os.path.abspath(__file__))
CATALOG_DIR = os.path.abspath(os.path.join(HERE, "..", "..", "telemetry-catalog"))
GOLDEN = os.path.join(HERE, "fixtures", "parser_golden_corpus.jsonl")

sys.path.insert(0, os.path.join(HERE, "fixtures"))
sys.path.insert(0, CATALOG_DIR)

bake = pytest.importorskip("bake_rules")
baseline = pytest.importorskip("parser_branch_baseline")

T0 = datetime(2026, 9, 2, 10, 0, 0, tzinfo=timezone.utc)
TS = "2026-09-02T10:00:00.000Z"


@pytest.fixture(autouse=True)
def _clean_counters():
    P.reset_parser_counters()
    yield
    P.reset_parser_counters()


@pytest.fixture(scope="module")
def catalog():
    return bake.load()


@pytest.fixture(scope="module")
def golden() -> list[dict]:
    with open(GOLDEN, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def syslog_ev(tag: str, msg: str, severity: str = "notice", host: str = "leaf1") -> dict:
    return {"hostname": host, "appname": tag, "message": msg,
            "severity": severity, "timestamp": TS}


# ══ 1. the bake ══════════════════════════════════════════════════════════════

def test_the_checked_in_module_is_a_fresh_bake(catalog):
    """THE DRIFT GUARD. `parser_rules.py` is generated; if events.yaml moved and
    nobody re-baked, the runtime is parsing with rules that are not the spec.
    Same shape as the docs-corpus drift test: regenerate, compare, fail loud."""
    data, rows = catalog
    fresh = bake.render(data, rows)
    with open(os.path.join(HERE, "parser_rules.py"), encoding="utf-8") as fh:
        current = fh.read()
    assert current == fresh, (
        "src/correlation/parser_rules.py is STALE vs telemetry-catalog/"
        "events.yaml — run `python3 telemetry-catalog/bake_rules.py`")


def test_the_bake_is_deterministic(catalog):
    """Two bakes of one catalog must be byte-equal, or `--check` is a coin toss
    and the drift guard means nothing."""
    data, rows = catalog
    assert bake.render(data, rows) == bake.render(*bake.load())


def test_a_hand_edit_of_the_generated_module_cannot_hide(catalog):
    """The generated file carries the hash the BAKE computed; the module
    recomputes it at import and `producers` refuses to load on a mismatch. So
    editing a rule in the generated file (instead of the catalog) is fatal, not
    silent."""
    assert parser_rules.BAKED_RULES_HASH == parser_rules.RULES_HASH
    assert P.RULES_HASH == parser_rules.BAKED_RULES_HASH
    _data, rows = catalog
    runtime = [r for r in rows if r["lane"] in bake.RUNTIME_LANES]
    assert (rules_hash((compile_rule(r) for r in runtime), parser_rules.PACK_DIGEST)
            == P.RULES_HASH)


def test_the_catalog_only_rows_never_reach_the_runtime(catalog):
    """`lane: catalog` is how a family the canonical-event schema covers, and no
    correlation lane consumes, stays OUT of the image: zero hot-path cost, one
    grammar. Promoting one is an explicit `lane:` change, never an accident."""
    _data, rows = catalog
    catalog_only = {r["rule_id"] for r in rows if r["lane"] == "catalog"}
    assert catalog_only, "the fixture for this test disappeared"
    assert catalog_only.isdisjoint({r.rule_id for r in P.RULES})


def test_the_rule_count_is_what_the_lanes_add_up_to():
    assert len(P.RULES) == len(P._SYSLOG_RULES) + len(P._PORT_RULES) + len(P._TRAP_RULES)
    # 38 through A9 · 40 since A9b (`trap.config.change` emits;
    # `syslog.config.change` shipped SHADOW until 2026-12-02, tracker 220) · 41 since
    # tracker 376 (`trap.bgp.cisco_bgp4`) · 42 since tracker 377 (`trap.bgp.nokia_ng`)
    # · 59 with tracker 387's trap-pack block · 71 with its syslog pack (12 rows)
    # · 72 with PR 10's known_benign row for the SSH banner probe
    # · 93 with 387 §6a wave 1 (Nokia SR OS 11, Cisco IOS XR / IOS / NX-OS 5, Junos 5)
    # · 94 with the SD-WAN SNMP-agent poll-error known_benign row
    # · 95 with the SONiC orchagent link row (387 wave 2)
    # · 100 with 387's final syslog wave (the SD-WAN gateway lost, two rows; three
    #   known_benign: fp-um default MAC, kernel hrtimer, OSPF DD in 2-Way).
    # · 102 with tracker 388's syslog link cause (SR Linux port/subinterface state, the
    #   SONiC portmgrd shutdown).
    # · 103 with 387 vendor wave 2 (the Comware V7 PHY_UPDOWN link row).
    # · 106 with significance PR 1 (trap.config.read known_benign, trap.bfd.session.admin_down,
    #   NX-OS syslog.nxos.bfd.admin_down).
    # · 109 with trackers 525 / 532 d (trap.fhrp.hsrp by literal OID, the Viptela BFD
    #   deliberate-down rows trap.sdwan.bfd.admin_down and syslog.sdwan.bfd.admin_down).
    # · 115 with an SD-WAN edge's BFD and OMP changes written as sentences (2026-12-30).
    # · 129 with FortiGate SD-WAN: the pack's 12 rows and the two tunnel traps (2026-12-31).
    # · 141 with Versa SD-WAN: the pack's 8 rows and the four traps (2026-12-31).
    # · 151 with Palo Alto PAN-OS: the pack's 7 rows and three traps (2026-12-31).
    # · 154 with Prisma SD-WAN: three traps (2026-12-31).
    assert len(P.RULES) == 154


# ══ 2. the schema ════════════════════════════════════════════════════════════


def _row(catalog, rule_id: str) -> dict:
    _data, rows = catalog
    return copy.deepcopy(next(r for r in rows if r["rule_id"] == rule_id))


def _families(catalog) -> dict:
    return (catalog[0].get("families") or {})


def _expect_rejected(catalog, row: dict, needle: str) -> None:
    with pytest.raises(bake.BakeError) as exc:
        bake.validate_row(row, _families(catalog), set())
    assert needle in str(exc.value)


def test_the_real_catalog_validates(catalog):
    """The canary: every other rejection test below is meaningless if the real
    rows do not pass the same validator."""
    data, rows = catalog
    seen: set[str] = set()
    for row in rows:
        bake.validate_row(row, data["families"], seen)
    assert len(seen) == len(rows)


def test_an_unknown_row_key_is_rejected(catalog):
    row = _row(catalog, "syslog.link.state_change")
    row["entitiy_type"] = "device"        # a typo must not be silently ignored
    _expect_rejected(catalog, row, "unknown key")


def test_a_missing_required_key_is_rejected(catalog):
    row = _row(catalog, "syslog.link.state_change")
    del row["guard"]
    _expect_rejected(catalog, row, "missing required key")


def test_a_row_must_declare_its_family_even_when_it_has_none(catalog):
    row = _row(catalog, "syslog.link.state_change")
    del row["family"]
    _expect_rejected(catalog, row, "must declare `family`")


def test_a_family_that_does_not_exist_is_rejected(catalog):
    row = _row(catalog, "syslog.link.state_change")
    row["family"] = "no_such_family"
    _expect_rejected(catalog, row, "not defined in `families:`")


def test_a_pattern_src_that_is_not_in_its_own_guard_is_rejected(catalog):
    """The screen contract. `pattern_src` is what the ingest pre-filter screens
    this rule by; if it is not actually a gate of the rule, the screen advertises
    coverage for something that is gone."""
    row = _row(catalog, "syslog.mac.flap")
    row["pattern_src"] = r"\bnot-in-the-guard\b"
    _expect_rejected(catalog, row, "pattern_src is not a `re` node")


def test_a_lower_case_marker_is_rejected(catalog):
    """The screen matches an UPPER-CASED classification token, so a lower-case
    marker would silently never screen anything in."""
    row = _row(catalog, "syslog.link.state_change")
    row["markers"] = ["updown"]
    _expect_rejected(catalog, row, "UPPER-CASE")


def test_a_duplicate_rule_id_is_rejected(catalog):
    row = _row(catalog, "syslog.link.state_change")
    with pytest.raises(bake.BakeError) as exc:
        bake.validate_row(row, _families(catalog), {row["rule_id"]})
    assert "duplicate rule_id" in str(exc.value)


def test_an_unknown_lane_is_rejected(catalog):
    row = _row(catalog, "syslog.link.state_change")
    row["lane"] = "somewhere_else"
    _expect_rejected(catalog, row, "lane")


def test_a_runtime_rule_without_a_native_id_is_rejected(catalog):
    """Identity is not optional: a runtime rule with no native_id would emit
    signals that cannot be de-duplicated."""
    row = _row(catalog, "syslog.link.state_change")
    del row["emit"]["native_id"]
    _expect_rejected(catalog, row, "emit.native_id")


def test_an_unknown_emit_key_is_rejected(catalog):
    row = _row(catalog, "syslog.link.state_change")
    row["emit"]["severty"] = "high"
    _expect_rejected(catalog, row, "unknown emit key")


def test_a_conditional_entity_needs_its_else_branch(catalog):
    row = _row(catalog, "syslog.link.state_change")
    row["emit"]["entity"]["when"] = {"truthy": "$ifname"}
    _expect_rejected(catalog, row, "no `else`")


@pytest.mark.parametrize("bad_guard", [
    {"nosuchop": ["msg", "x"]},
    {"contains": ["msg", "x"], "any": []},       # two keys = ambiguous
    "not-a-mapping",
])
def test_an_unrecognized_guard_node_is_rejected(catalog, bad_guard):
    """An unknown node must RAISE, never evaluate to False: a guard that
    silently never fires is a branch nobody noticed was deleted."""
    row = _row(catalog, "syslog.link.state_change")
    row["guard"] = bad_guard
    row.pop("pattern_src", None)
    with pytest.raises(bake.BakeError):
        bake.validate_row(row, _families(catalog), set())


def test_an_unknown_regex_flag_is_rejected():
    with pytest.raises(RuleError):
        compile_guard({"re": ["msg", "x", "mux"]})


def test_a_family_without_labels_or_join_on_is_rejected():
    with pytest.raises(bake.BakeError):
        bake.validate_family("f", {"join_on": ["device"]})
    with pytest.raises(bake.BakeError):
        bake.validate_family("f", {"labels": {"device": "hostname"}})


# ══ 3. PARITY — the interpreter vs the frozen branch code ════════════════════


def _shot(sig) -> dict | None:
    if sig is None:
        return None
    attrs = sig.attrs if isinstance(sig.attrs, dict) else {}
    return {
        "kind": sig.kind,
        "entity_type": sig.entity_type.value,
        "entity_id": sig.entity_id,
        "tokens": list(sig.entity_tokens),
        "native_id": sig.native_id,
        "signal_id": str(sig.signal_id),
        "severity": sig.severity.value,
        "metric_name": sig.metric_name,
        "modality_class": sig.modality_class.value,
        "attrs": dict(sorted(attrs.items())),
    }


def _call(fn, ev):
    try:
        return _shot(fn(dict(ev), "t1", T0))
    except DeadLetter as exc:
        return {"error": type(exc).__name__}


LANE_FNS = {
    "syslog": (("syslog_control_signal", P.syslog_control_signal,
                baseline.syslog_control_signal),
               ("port_event_signal", P.port_event_signal,
                baseline.port_event_signal)),
    "trap": (("trap_control_signal", P.trap_control_signal,
              baseline.trap_control_signal),),
}


#: A9 — the ONLY way an entry may sit out the parity run. The frozen branch code
#: in `fixtures/parser_branch_baseline.py` is the pre-A3 parser: a symptom
#: PROMOTED after it was frozen has no branch there to be compared against, and
#: the promotion IS the behaviour change. Such an entry must say so IN THE FILE
#: (`"baseline": "absent"` + a `baseline_reason`), never fail silently and never
#: be dropped from the corpus — it is still replayed byte-identically against
#: its recorded output by `test_parser_provenance_w1b`, and its kind/entity/
#: state are pinned against the syslog counterpart by
#: `test_trap_syslog_parity_a9`.
BASELINE_ABSENT = "absent"


def _skips_baseline(entry: dict) -> bool:
    return entry.get("baseline") == BASELINE_ABSENT


def _tracker380(want: dict | None) -> dict | None:
    """The frozen branch code predates tracker 380. An `up` it emits on a
    device-lane link/adjacency kind is, since 380, the recovery clear
    `<kind>_clear` at info — every other field (entity, tokens, native_id,
    signal_id, attrs) is unchanged. This is the ONE transform the parity proof
    allows, stated here rather than as skipped entries."""
    from aggregation import RECOVERY_CLEAR_BASE
    if (want and "kind" in want and f"{want['kind']}_clear" in RECOVERY_CLEAR_BASE
            and want.get("attrs", {}).get("state") == "up"):
        return {**want, "kind": f"{want['kind']}_clear", "severity": "info"}
    return want


#: Decision 12 (owner 2026-12-19): no free text of the line rides a signal. The
#: frozen branch code still copies it into attrs.text / attrs.message; the
#: interpreter does not. The ONLY other transform the parity proof allows.
FREE_TEXT_ATTRS = ("text", "message")


def _decision12(want: dict | None) -> dict | None:
    if not want or "attrs" not in want:
        return want
    return {**want, "attrs": {k: v for k, v in want["attrs"].items() if k not in FREE_TEXT_ATTRS}}


def _optics(want: dict | None, ev: dict) -> dict | None:
    """3.18.0 (owner 2026-12-26): an optics alarm also carries the lane, reading and limit the
    line states. The frozen branch code never read them; `test_optical_claims.py` checks them."""
    from optical_reading import optical_reading
    stated = optical_reading(want["kind"], str(ev.get("message") or "")) if want and "kind" in want else {}
    return {**want, "attrs": {**want["attrs"], **stated}} if want and stated else want


def test_the_interpreter_and_the_branch_code_agree_on_the_whole_corpus(golden):
    """THE PROOF. Not "the interpreter matches a recorded snapshot" — both sides
    are RUN, on the same events, and every emitted field is compared, provenance
    INCLUDED (the rule that fires must be the same rule)."""
    assert len(golden) >= 1000, f"corpus shrank to {len(golden)} entries"
    mismatches, skipped = [], 0
    for entry in golden:
        if _skips_baseline(entry):
            skipped += 1
            continue
        ev = entry["ev"]
        for name, new_fn, old_fn in LANE_FNS[entry["lane"]]:
            got, want = _call(new_fn, ev), _optics(_decision12(_tracker380(_call(old_fn, ev))), ev)
            if got and any(k in got.get("attrs", {}) for k in FREE_TEXT_ATTRS):
                mismatches.append((name, "free text on the signal (decision 12)", want, got))
            elif got != want:
                mismatches.append((name, ev.get("message") or ev.get("trap_oid"),
                                   want, got))
    assert not mismatches, (
        f"{len(mismatches)} of {len(golden)} corpus events classify differently "
        f"under the interpreter. First: {mismatches[0]}")
    # The skip must never be able to hollow the proof out.
    assert len(golden) - skipped >= 1000, (
        f"{skipped} of {len(golden)} entries opted out of the parity run — the "
        "baseline comparison is no longer proving anything")


def test_every_baseline_skip_is_declared_and_justified(golden):
    """A silent skip is how a parity proof rots. An entry may leave the run ONLY
    by declaring it in the corpus with a reason, and only because the FROZEN
    branch code genuinely has no branch for it — which this test checks by
    running the baseline and asserting it really does classify differently."""
    skipped = [e for e in golden if _skips_baseline(e)]
    assert skipped, ("no entry skips the baseline — if the last post-freeze "
                     "promotion was reverted, delete this test with it")
    for entry in skipped:
        reason = str(entry.get("baseline_reason") or "")
        assert len(reason) > 40, (
            f"a baseline skip needs a REASON, not a flag: {entry['ev']}")
        ev = entry["ev"]
        # A syslog entry runs two lanes and only one claims a given line, so the claim
        # is that SOME lane differs (the trap lane has one, so nothing moves for it).
        assert any(_call(new_fn, ev) != _call(old_fn, ev)
                   for _name, new_fn, old_fn in LANE_FNS[entry["lane"]]), (
            f"this entry claims the frozen branch code cannot classify it, but the "
            f"two agree — remove the skip. {ev}")


def test_the_baseline_skips_are_exactly_the_post_freeze_promotions(golden):
    """Pins WHICH rules are allowed to sit out, so a future promotion cannot
    quietly join the list: the set is stated here and in the corpus, and the two
    must agree."""
    allowed = {
        "trap.ospf.adjacency_change", "trap.isis.adjacency_change",
        "trap.stp.topology_change", "trap.fhrp.state_change",
        # A9b. The TRAP half since A9b; the SYSLOG half since tracker 220
        # (owner, 2026-12-02), when `syslog.config.change` left shadow and began
        # to emit — the frozen code never typed a CONFIG_I line.
        "trap.config.change", "syslog.config.change",
        # CISCO-BGP4-MIB decoded (2026-11-03): a decoded cbgp* trap is held OUT
        # of the event_type BGP rule until one-signal-per-transition identity
        # exists (tracker 374), so the one synthetic, pre-decoded corpus entry
        # now lands on the generic alarm net where the frozen code typed it.
        "trap.generic.device_alarm",
        # tracker 376: CISCO-BGP4-MIB session transitions, typed by a rule the
        # frozen code never had.
        "trap.bgp.cisco_bgp4",
        # tracker 377: Nokia TIMETRA-BGP-MIB IPv6 session transitions.
        "trap.bgp.nokia_ng",
        # tracker 378: link traps carrying Cisco locIfReason gain link_cause /
        # link_reason; only the five 378 entries skip — every other link trap
        # in the corpus stays IN the parity run (it carries no reason varbind).
        "trap.link.state_change",
        # tracker 387: the trap-pack block, rules the frozen code never had.
        "trap.sdwan.cpu_threshold", "trap.sdwan.cpu_threshold.clear",
        "trap.sdwan.memory_threshold", "trap.sdwan.memory_threshold.clear",
        "trap.sdwan.control_connection", "trap.sdwan.control_connection.clear",
        "trap.sdwan.omp", "trap.sdwan.omp.clear", "trap.sdwan.omp_tloc_change",
        "trap.sdwan.bfd", "trap.sdwan.bfd.clear", "trap.sdwan.interface", "trap.sdwan.bgp_peer",
        "trap.bfd.session", "trap.bfd.session.clear",
        "trap.resource.cpu_threshold", "trap.resource.cpu_threshold.clear",
        # significance PR 1: BFD AdminDown (diag 7), a row the frozen code never had.
        # (trap.config.read is known_benign: it emits nothing, so it never skips.)
        "trap.bfd.session.admin_down",
        # trackers 525 / 532 d: cHsrpStateChange by literal OID (the two A9 HSRP entries
        # now carry the wire shape) and the Viptela on-demand idle teardown.
        "trap.fhrp.hsrp", "trap.sdwan.bfd.admin_down",
        # 2026-12-31: the FortiGate tunnel traps by literal OID.
        "trap.fortios.tunnel.up", "trap.fortios.tunnel.down",
        "trap.versa.path.state", "trap.versa.link.state_change", "trap.versa.nexthop.down", "trap.versa.ipsec.state",
        "trap.panos.tunnel.state", "trap.panos.link.state_change", "trap.panos.bgp.state",
        "trap.prisma.link.state", "trap.prisma.circuit.state", "trap.prisma.bgp.state",
        # tracker 387 vendor wave 2: the Comware V5 LINK_UPDOWN / LINEPROTO_UPDOWN pack
        # fixtures are answered by the vendor-neutral link row, which now also names the
        # port of a `<if> link status is DOWN.` line; the frozen code read it as `unknown`.
        "syslog.link.state_change",
        # tracker 387: vendor-pack rows. Read from the pack files, so adding a vendor
        # does not touch this list.
        *(r["rule_id"] for p in bake.load_packs() for r in p.get("rules") or []
          if not r.get("known_benign")),
    }
    fired = set()
    for entry in golden:
        if not _skips_baseline(entry):
            continue
        for _name, new_fn, _old in LANE_FNS[entry["lane"]]:
            sig = _call(new_fn, entry["ev"])
            if sig is not None and "error" not in sig:
                fired.add(new_fn(dict(entry["ev"]), "t1", T0).attrs["rule_id"])
    assert fired == allowed, f"unexpected baseline-skipping rules: {fired ^ allowed}"


def test_the_corpus_exercises_every_rule(golden):
    """A parity run that never reaches a rule proves nothing about it.

    A SHADOW row is "reached" when its guard matches, not when it emits — it
    never emits by construction — so it is counted through `SHADOW_HITS`, which
    is the same signal `corr_parser_shadow_hits_total` exports. Reading emission
    alone would leave a shadow row permanently uncovered and the gap invisible.
    """
    before = dict(P.SHADOW_HITS)
    before_benign = dict(P.KNOWN_BENIGN_HITS)
    fired: set[str] = set()
    for entry in golden:
        for _name, fn, _old in LANE_FNS[entry["lane"]]:
            try:
                sig = fn(dict(entry["ev"]), "t1", T0)
            except DeadLetter:
                continue
            if sig is not None:
                fired.add(sig.attrs["rule_id"])
    fired |= {rid for rid, n in P.SHADOW_HITS.items() if n > before.get(rid, 0)}
    fired |= {rid for rid, n in P.KNOWN_BENIGN_HITS.items() if n > before_benign.get(rid, 0)}
    missing = sorted({r.rule_id for r in P.RULES} - fired)
    assert not missing, f"the corpus never fires: {missing}"


# ══ 4. ORDER IS BEHAVIOUR ════════════════════════════════════════════════════

# A NEAR MISS: %CLNS-5-ADJCHANGE satisfies BOTH the IS-IS guard (CLNS ∧ ADJ) and
# the catch-all routing guard (ADJCHANGE). Only the ORDER of the two rows decides
# which one claims it — which is exactly why `rules_hash` covers the order.
NEAR_MISS = syslog_ev("%CLNS-5-ADJCHANGE", "IS-IS adjacency 1921.6800.1001 to state Down")


def test_the_near_miss_classifies_by_order(monkeypatch):
    before = P.syslog_control_signal(dict(NEAR_MISS), "t1", T0)
    assert before is not None and before.kind == "isis_adjacency_change"

    ids = [r.rule_id for r in P._SYSLOG_RULES]
    i = ids.index("syslog.isis.adjacency_change")
    j = ids.index("syslog.routing.adjacency_change")
    swapped = list(P._SYSLOG_RULES)
    swapped[i], swapped[j] = swapped[j], swapped[i]
    monkeypatch.setattr(P, "_SYSLOG_PLAN", P._plan(tuple(swapped)))

    after = P.syslog_control_signal(dict(NEAR_MISS), "t1", T0)
    assert after is not None
    assert after.kind == "routing_adjacency_change", (
        "moving the catch-all adjacency rule ahead of IS-IS did NOT change the "
        "classification — the interpreter is not honouring table order")
    assert after.attrs["rule_id"] == "syslog.routing.adjacency_change"


@pytest.mark.parametrize("guard,want", [
    ({"eq": ["oid", "1.2"]}, {"1.2"}),
    ({"equals_any": ["oid", ["1.2", "1.3"]]}, {"1.2", "1.3"}),
    ({"all": [{"eq": ["$state", "raise"]}, {"eq": ["oid", "1.2"]}]}, {"1.2"}),
    # True for other values too: never a reason to skip the rule.
    ({"any": [{"eq": ["oid", "1.2"]}, {"eq": ["name", "linkDown"]}]}, None),
    ({"all": [{"any": [{"eq": ["oid", "1.2"]}, {"eq": ["name", "x"]}]}]}, None),
    ({"not": {"eq": ["oid", "1.2"]}}, None),
    ({"contains": ["oid", "1.2"]}, None),
    ({"eq": ["name", "1.2"]}, None),
    (None, None),
])
def test_a_rule_is_pinned_only_when_its_guard_needs_the_value(guard, want):
    assert pinned_values(guard, "oid") == want


def test_the_trap_walk_split_by_oid_chooses_the_same_rule(golden):
    """The split skips rules, so it must never skip the one that claims a trap. Every trap of
    the corpus, and each of them again under every OID that some rule needs, goes through the
    whole table and through the split one."""
    traps = [e["ev"] for e in golden if e["lane"] == "trap"]
    oids = sorted(P._TRAP_PLAN_BY_OID)
    assert len(oids) > 30 and len(P._TRAP_PLAN_OTHER) < len(P._TRAP_PLAN) / 2

    def split(ev):
        try:
            sig = P.trap_control_signal(dict(ev), "t1", T0)
        except DeadLetter as exc:
            return type(exc).__name__, dict(P.SHADOW_HITS), dict(P.KNOWN_BENIGN_HITS)
        rule = sig.attrs["rule_id"] if sig is not None else None
        return rule, _shot(sig), dict(P.SHADOW_HITS), dict(P.KNOWN_BENIGN_HITS)

    def whole(ev):
        with pytest.MonkeyPatch.context() as m:
            m.setattr(P, "_trap_plan", lambda *_type: P._TRAP_PLAN)
            return split(ev)

    # One event per shape is enough for the cross product; the corpus itself runs in full.
    shapes = {(e.get("trap_name"), e.get("event_type"), e.get("event_state")): e for e in traps}
    crossed = [{**ev, "trap_oid": oid} for ev in shapes.values() for oid in oids]
    # A type too long to be remembered takes the other way and must get the same answer.
    long = [{**ev, "event_type": str(ev.get("event_type") or "") + " " * P._TRAP_TYPE_MAX_CHARS} for ev in shapes.values()]
    for ev in traps + crossed + long:
        P.reset_parser_counters()
        got = split(ev)
        P.reset_parser_counters()
        assert got == whole(ev), ev


@pytest.mark.parametrize("value, text", [("down", "down"), ("", ""), (None, ""), (True, "True"), (7, "7")])
def test_a_test_on_a_var_reads_it_as_text(value, text):
    """`eq` and `ne` on a `$var` have a reading of their own; it must be the one of every other operator."""
    ctx = Ctx({}, {"x": value}, lambda _c: None)
    for want in ("down", "", "True", "7", "None"):
        assert compile_guard({"eq": ["$x", want]})(ctx) is (text == want) is compile_guard({"equals_any": ["$x", [want]]})(ctx)
        assert compile_guard({"ne": ["$x", want]})(ctx) is (text != want) is compile_guard({"not_in": ["$x", [want]]})(ctx)


@pytest.mark.parametrize("guard, want", [
    ({"eq": ["oid", "1.2"]}, {"oid"}),
    ({"any": [{"equals_any": ["oid", ["1.2"]]}, {"all": [{"contains": ["etype", "link"]}, {"not": {"re": ["name", "x"]}}]}]}, {"oid", "etype", "name"}),
    ({"all": [{"eq": ["oid", "1.2"]}, {"eq": ["$state", "raise"]}]}, {"oid", "$state"}),
    ({"truthy": "$peer"}, {"$peer"}),
    ({"always": True}, set()),
    # The severity decides here, or nobody knows what does: never remembered.
    ({"severity_floor": "trap"}, None),
    ({"any": [{"eq": ["oid", "1.2"]}, {"severity_floor": "trap"}]}, None),
    ({"not": {"var_true": "established"}}, None),
    ({"new_operator": ["oid", "1.2"]}, None),
    (None, None),
])
def test_what_decides_a_guard_is_read_from_its_spec(guard, want):
    assert fields_read(guard) == want


def test_the_memory_of_trap_types_is_bounded():
    """The type is text from the network, so neither the number nor the length may grow with it."""
    P._trap_plan_of_type.cache_clear()
    for i in range(3000):
        P._trap_plan("1.3.6.1.4.1.99999.1", f"name{i}", "")
    P._trap_plan("1.3.6.1.4.1.99999.1", "x" * P._TRAP_TYPE_MAX_CHARS, "")
    seen = P._trap_plan_of_type.cache_info()
    assert seen.currsize == seen.maxsize == 1024 and seen.misses == 3000
    assert "trap.generic.device_alarm" not in P._TRAP_BY_TYPE, "the severity of each trap decides"


def test_the_split_keeps_the_declared_order():
    place = {id(entry[2]): i for i, entry in enumerate(P._TRAP_PLAN)}
    types = [P._trap_plan(oid, name, "") for oid in (*P._TRAP_PLAN_BY_OID, "") for name in ("", "linkDown", "newRoot")]
    for plan in (*P._TRAP_PLAN_BY_OID.values(), P._TRAP_PLAN_OTHER, *types):
        at = [place[id(entry[2])] for entry in plan]
        assert at == sorted(at) and at[-1] == len(P._TRAP_PLAN) - 1, "the alarm net stays last"


def test_swapping_two_rules_moves_the_hash():
    swapped = (P.RULES[1], P.RULES[0]) + P.RULES[2:]
    assert rules_hash(swapped) != P.RULES_HASH


def test_the_grammar_is_part_of_the_digest(catalog):
    """A3 widened `digest_fields` to the guard/extract/emit trees. Editing a
    regex inside a rule must move the hash even though every W1b-era field is
    untouched — that is the whole point of moving the grammar into the row."""
    row = _row(catalog, "syslog.link.state_change")
    row["guard"]["all"][1]["contains"][1] = "UPDOWNX"
    mutant = tuple(compile_rule(row) if r.rule_id == row["rule_id"] else r
                   for r in P.RULES)
    assert rules_hash(mutant) != P.RULES_HASH


# ══ 5. SHADOW ROWS (A8) ══════════════════════════════════════════════════════

SHADOW_ROW = {
    "rule_id": "syslog.test.shadow_candidate",
    "lane": "syslog", "source": "syslog", "kind": "device_alarm",
    "entity_type": "device", "family": None, "vendors": ["generic"],
    "markers": ["UPDOWN"], "generic": False, "shadow": True,
    "guard": {"contains": ["ctoken", "UPDOWN"]},
    "extract": {"state": {"const": "down"}},
    "emit": {"kind": "device_alarm", "metric": "device_alarm",
             "modality": "control_plane", "severity": "high",
             "entity": {"type": "device", "id": "{host}"},
             "native_id": "{host}|shadow|{ts_ms}",
             "tokens": [{"t": "{host}"}], "attrs": {"state": {"var": "state"}}},
}
LINK_EV = syslog_ev("%LINK-3-UPDOWN", "Interface GigabitEthernet0/1, changed state to down")


@pytest.fixture
def shadowed(monkeypatch):
    """The shadow row placed AHEAD of the rule that really owns this line, so a
    shadow that emitted would be impossible to miss."""
    rule = compile_rule(SHADOW_ROW)
    assert rule.shadow
    rules = list(P._SYSLOG_RULES)
    rules.insert(0, rule)
    monkeypatch.setattr(P, "_SYSLOG_PLAN", P._plan(tuple(rules)))
    monkeypatch.setitem(P.SHADOW_HITS, rule.rule_id, 0)
    monkeypatch.setitem(P.RULE_HITS, rule.rule_id, 0)
    return rule


def test_a_shadow_rule_emits_nothing_and_falls_through(shadowed):
    sig = P.syslog_control_signal(dict(LINK_EV), "t1", T0)
    assert sig is not None
    assert sig.kind == "link_state_change", (
        "the shadow row claimed the line — a shadow must never emit")
    assert sig.attrs["rule_id"] == "syslog.link.state_change"


def test_a_shadow_rule_counts_its_hits(shadowed):
    for _ in range(3):
        P.syslog_control_signal(dict(LINK_EV), "t1", T0)
    assert P.SHADOW_HITS[shadowed.rule_id] == 3, (
        "a shadow row that is not counted measures nothing, which is its only job")
    assert P.RULE_HITS[shadowed.rule_id] == 0, (
        "a shadow row must not appear in the emitted-rule hit counter")


def test_a_shadow_miss_is_not_counted(shadowed):
    P.syslog_control_signal(
        dict(syslog_ev("%BGP-5-ADJCHANGE", "neighbor 10.0.0.1 Down")), "t1", T0)
    assert P.SHADOW_HITS[shadowed.rule_id] == 0


def test_shadow_hits_are_exported_and_resettable(shadowed):
    P.syslog_control_signal(dict(LINK_EV), "t1", T0)
    assert P.parser_stats()["shadow_hits"][shadowed.rule_id] == 1
    P.reset_parser_counters()
    assert P.parser_stats()["shadow_hits"][shadowed.rule_id] == 0


def test_a_shadow_rule_does_not_move_the_promotion_rate(shadowed):
    """The promotion rate is typed-over-admitted. A shadow row admits nothing,
    so it must not enter either side of that fraction."""
    P.syslog_control_signal(dict(LINK_EV), "t1", T0)
    assert P.semantic_promotion_rate() == 1.0
    assert P.parser_stats()["promotion_window_used"] == 1


def test_shadow_is_a_first_class_catalog_field(catalog):
    """It survives the round trip: a row can declare it, the bake keeps it, and
    the digest covers it (so turning shadow off is a rule change)."""
    row = _row(catalog, "syslog.link.state_change")
    row["shadow"] = True
    assert compile_rule(row).shadow
    assert compile_rule(row).digest_fields() != P.RULES_BY_ID[row["rule_id"]].digest_fields()
    bad = _row(catalog, "syslog.link.state_change")
    bad["shadow"] = "yes"
    _expect_rejected(catalog, bad, "must be a boolean")


def test_the_shipped_shadow_rows_are_exactly_the_declared_ones():
    """Pinned so a shadow row cannot be left switched on by accident: shipping
    one is a deliberate act, and this line is where you record it.

    `syslog.config.change` (A9b) was the first, shadow from 2026-09-03 for a
    WORKLOAD reason: `%SYS-5-CONFIG_I` is 35 of the 100 noise slots of the
    ratified V1 profile. The owner promoted it on 2026-12-02 (tracker 220) and
    versioned the profile to V2 (`EVENT_MIX_NOISE_V2`). None ships today; the A8
    contract is still proven below, on a demoted copy of that row."""
    assert [r.rule_id for r in P.RULES if r.shadow] == []


def _demoted(rule_id: str):
    """The syslog plan with ONE row demoted to shadow — the A8 mechanism, with no
    shipped shadow row to exercise it on."""
    from dataclasses import replace
    rules = tuple(replace(r, shadow=True) if r.rule_id == rule_id else r
                  for r in P._SYSLOG_RULES)
    return P._plan(rules)


def test_a_shadow_row_emits_nothing_and_still_counts_itself(monkeypatch):
    """The A8 contract: the guard matches (the hit is counted, and
    `corr_parser_shadow_hits_total` exports it), evaluation continues, and the
    parser emits exactly what it would with the row absent — here nothing,
    because a config-change line is below the alarm floor."""
    ev = syslog_ev("%SYS-5-CONFIG_I", "Configured from console by admin on vty0")
    assert P.syslog_control_signal(dict(ev), "t1", T0) is not None   # as shipped
    monkeypatch.setattr(P, "_SYSLOG_PLAN", _demoted("syslog.config.change"))
    monkeypatch.setattr(P, "SHADOW_HITS", {"syslog.config.change": 0})
    assert P.syslog_control_signal(dict(ev), "t1", T0) is None
    assert P.SHADOW_HITS["syslog.config.change"] == 1


def test_a_shadow_row_contributes_nothing_to_the_ingest_screen():
    """A9b. The screen is what keeps the classifiers off the ~95 % of syslog
    that can never promote, so every literal in it admits more raw lines into
    both producers. A row that EMITS NOTHING must not buy that, and an emitting
    row must: the screen is derived from the NON-shadow syslog rows, so
    promotion moves the screen, the generated admission VRL and `rules_hash`
    together. Since 2026-12-02 no row is shadow, so the property is stated
    directly: the screen is exactly the non-shadow rows' markers (plus the
    pack and severity literals the derivation adds), and the promoted
    `syslog.config.change` marker is IN it."""
    non_shadow = {m.lower() for r in P.RULES
                  if r.lane == "syslog" and not r.shadow for m in r.markers}
    assert P._SYSLOG_SCREEN_LITERALS is not None
    assert non_shadow <= set(P._SYSLOG_SCREEN_LITERALS)
    assert set(P._CP_GUARD_MARKERS) == {m for r in P._SCREEN_RULES for m in r.markers}
    assert all(not r.shadow for r in P._SCREEN_RULES)
    assert "config_i" in set(P._SYSLOG_SCREEN_LITERALS)
    assert P.syslog_promotable(dict(
        syslog_ev("%SYS-5-CONFIG_I", "Configured from console by admin on vty0")))


# ══ 6. COST ══════════════════════════════════════════════════════════════════

#: The gate. Parsing is on the ingest hot path — 900k raw lines produce 44k
#: signals on the ratified 2.5k workload, and `handle.syslog` was measured at
#: 789 s of engine time. A tidier parser that costs 3x is not an improvement.
BENCH_RATIO = 1.5

#: The trap lane gets a looser budget, deliberately and with the reason stated.
#: It is EMISSION-dominated — every corpus trap classifies, so ~35 interpreter
#: dispatches per event land on top of a 36-46 us branch path that had them all
#: inline — and it carries orders of magnitude less volume than syslog: traps
#: arrive in the tens per second where syslog arrives in the tens of thousands.
#: MEASURED 1.40x on an idle box and up to 1.65x on a contended one; the budget
#: is set above that spread so this gate reports a real regression rather than
#: the neighbours on the CI runner. The gates that matter (the corpus as a whole
#: and the syslog lane) stay at 1.5x.
#:
#: A9 RE-MEASURED, budget UNCHANGED. The four promoted trap rows add four guards
#: that an unclassified trap now walks before reaching the generic net. Measured
#: on the pre-A9 trap corpus with the four rows plan-patched in and out:
#: 56.13 -> 56.54 us/event, ratio 1.57 -> 1.58 — **0.41 us/event, 0.7 %**. The
#: guards are OID/name equality and short substring tests; the lane's cost is
#: dominated by EMISSION (the generic alarm's content rendering + sha256), which
#: A9 did not touch. So the budget stays where it is: widening it would have
#: hidden the next real regression behind a change that did not cause one.
TRAP_BENCH_RATIO = 2.0


#: THE HARNESS (tracker 234). The gate used to be a SINGLE `process_time` sample
#: per side, taken one after the other. Its own scatter was +/-0.25 on a loaded
#: box — wider than the difference it was being asked to detect — so it failed
#: about one run in ten on a parser that had not regressed, and a real 6 %
#: regression would have hidden inside the same noise. A gate that cannot
#: measure is not a gate; it is a coin toss that occasionally blocks a merge.
#:
#: What replaces it is drift-cancelling, and each of the three parts earns its
#: place:
#:
#:   * MIN OF `BENCH_INNER` per side. A minimum is the run least disturbed by
#:     everything else on the machine — noise only ever adds time.
#:   * `BENCH_ROUNDS` rounds, each timing BOTH sides. A monotone drift (thermal
#:     throttling, a neighbour ramping up) then lands on both sides of the same
#:     round rather than on whichever side happened to run second.
#:   * The sides ALTERNATE which runs first, and the reported figure is the
#:     MEDIAN of the per-round ratios. Alternation cancels the residual
#:     first-mover advantage; the median discards the round that caught a
#:     scheduler event.
#:
#: All of it inside ONE process, on ONE corpus, so the two sides see the same
#: interpreter state, the same warmed caches and the same allocator.
BENCH_ROUNDS = 7
BENCH_INNER = 5
#: Single warm-up passes per side; their minimum sizes the timed sample.
BENCH_WARM = 3

#: Seconds of work one TIMED SAMPLE must contain, and why there is a floor at
#: all. The trap corpus is 240 events at ~40-65 us, so one pass over it is ~10-15
#: ms — close enough to the scheduler's slice that a single context switch moves
#: it 20 %. Measured with one pass per sample, the trap lane's five round ratios
#: came out 1.69 / 2.21 / 1.64 / 1.23 / 1.79: a scatter of 0.98 on a quantity
#: whose real value is 1.67. The corpus is therefore REPEATED inside each sample
#: until the sample is at least this long, so both lanes are timed over
#: comparable work rather than over comparable event counts.
BENCH_SAMPLE_SECONDS = 0.05


def _bench(fns, events, repeats: int = 5, reps: int = 1) -> float:
    """CPU time (`process_time`), best of N.

    Wall clock on a shared CI box measures the neighbours, not the parser: the
    same pair of runs swung between 1.3x and 2.2x on wall clock while CPU time
    held steady within a few percent. Best-of-N because a min is the run least
    disturbed by everything else on the machine.

    `reps` passes over the corpus make up ONE timed sample (see
    BENCH_SAMPLE_SECONDS); the returned figure is always per single pass, so a
    ratio is unaffected by it.
    """
    best = float("inf")
    for _ in range(repeats):
        t0 = time.process_time()
        for _ in range(reps):
            for ev in events:
                for fn in fns:
                    try:
                        fn(ev, "t1", T0)
                    except DeadLetter:
                        pass
        best = min(best, time.process_time() - t0)
    return best / reps


class LaneCost:
    """One lane's measured A/B, and everything a reader needs to judge it."""

    __slots__ = ("count", "lane", "ratio", "ratios", "reps", "slowest_warm",
                 "us_new", "us_old")

    def __init__(self, lane, ratio, ratios, us_new, us_old, count,
                 reps=1, slowest_warm=0.0):
        self.lane, self.ratio, self.ratios = lane, ratio, ratios
        self.us_new, self.us_old, self.count = us_new, us_old, count
        # The sample sizing `_measure` actually used, recorded so the gate on
        # the gate checks it against the SAME timing it was derived from
        # (tracker 490) instead of against a fresh pass taken at a different
        # moment, under a different load.
        self.reps, self.slowest_warm = reps, slowest_warm

    @property
    def old_seconds(self) -> float:
        """The branch code's cost over this lane's corpus (median, seconds) —
        the weight this lane carries in the corpus-wide ratio."""
        return self.us_old * self.count / 1e6

    @property
    def spread(self) -> float:
        """The harness's OWN scatter — the range of the rounds after the single
        best and single worst are dropped. Printed on every run, because a
        margin is only meaningful beside the precision that produced it.

        TRIMMED, not the raw max-min, and the reason is measured rather than
        assumed. On a 4-core box under load 17 (the lab box with three other
        suites running) one round in seven catches a contention event and lands
        20-40 % off: an observed syslog set was 1.43/1.18/1.19/1.24/0.96 — raw
        range 0.47, trimmed range 0.06, true value ~1.20. Gating on the raw
        range would make this test a load meter. Dropping ONE outlier at each
        end is the smallest trim that survives that, and it cannot hide a real
        spread: two bad rounds still show.
        """
        rs = sorted(self.ratios)
        if len(rs) >= 3:
            rs = rs[1:-1]
        return rs[-1] - rs[0]

    def detail(self) -> str:
        return (f"{self.us_new:.1f} vs {self.us_old:.1f} us/event over "
                f"{self.count}, round ratios "
                f"{'/'.join(f'{r:.2f}' for r in self.ratios)}, "
                f"scatter {self.spread:.3f}")


def _measure(golden, lane: str) -> LaneCost:
    """The drift-cancelling A/B for one lane. See the harness note above."""
    events = [e["ev"] for e in golden if e["lane"] == lane]
    new = [f for _n, f, _o in LANE_FNS[lane]]
    old = [f for _n, _f, f in LANE_FNS[lane]]
    # Warm both sides' caches, and size the sample off the SLOWER side so both
    # are timed over at least BENCH_SAMPLE_SECONDS of work. The size comes from
    # the BEST of BENCH_WARM single passes per side — the same estimator the
    # timed samples use. Sizing off ONE cold pass over-estimated a pass on a
    # busy runner, so `reps` came out too small and a timed sample held less
    # than the floor it promises (PR #94 CI, 2026-10-25: the gate on the gate
    # caught it). Single passes stay repeats=1 so they remain distinguishable
    # from the timed samples.
    warm_new = min(_bench(new, events, repeats=1) for _ in range(BENCH_WARM))
    warm_old = min(_bench(old, events, repeats=1) for _ in range(BENCH_WARM))
    slowest = max(warm_new, warm_old, 1e-6)
    reps = max(1, math.ceil(BENCH_SAMPLE_SECONDS / slowest))
    ratios, news, olds = [], [], []
    for i in range(BENCH_ROUNDS):
        if i % 2:                                  # alternate the first mover
            o = _bench(old, events, BENCH_INNER, reps)
            n = _bench(new, events, BENCH_INNER, reps)
        else:
            n = _bench(new, events, BENCH_INNER, reps)
            o = _bench(old, events, BENCH_INNER, reps)
        ratios.append(n / o)
        news.append(n)
        olds.append(o)
    return LaneCost(lane, statistics.median(ratios), ratios,
                    statistics.median(news) * 1e6 / len(events),
                    statistics.median(olds) * 1e6 / len(events), len(events),
                    reps=reps, slowest_warm=slowest)


@pytest.fixture(scope="module")
def cost(golden) -> dict[str, LaneCost]:
    """ONE measurement per lane for the whole cost section.

    The three gates below are three questions about the SAME run, not three
    independent noisy draws — so they can never disagree with each other, and
    the section costs one measurement instead of three.
    """
    return {lane: _measure(golden, lane) for lane in ("syslog", "trap")}


#: The gate. Parsing is on the ingest hot path — 900k raw lines produce 44k
#: signals on the ratified 2.5k workload, and `handle.syslog` was measured at
#: 789 s of engine time. A tidier parser that costs 3x is not an improvement.
BENCH_RATIO = 1.5

#: The trap lane gets a looser budget, deliberately and with the reason stated.
#: It is EMISSION-dominated — every corpus trap classifies, so ~35 interpreter
#: dispatches per event land on top of a 36-46 us branch path that had them all
#: inline — and it carries orders of magnitude less volume than syslog: traps
#: arrive in the tens per second where syslog arrives in the tens of thousands.
#: MEASURED 1.40x on an idle box and up to 1.65x on a contended one; the budget
#: is set above that spread so this gate reports a real regression rather than
#: the neighbours on the CI runner. The gates that matter (the corpus as a whole
#: and the syslog lane) stay at 1.5x.
#:
#: A9 RE-MEASURED, budget UNCHANGED. The four promoted trap rows add four guards
#: that an unclassified trap now walks before reaching the generic net. Measured
#: on the pre-A9 trap corpus with the four rows plan-patched in and out:
#: 56.13 -> 56.54 us/event, ratio 1.57 -> 1.58 — **0.41 us/event, 0.7 %**. The
#: guards are OID/name equality and short substring tests; the lane's cost is
#: dominated by EMISSION (the generic alarm's content rendering + sha256), which
#: A9 did not touch. So the budget stays where it is: widening it would have
#: hidden the next real regression behind a change that did not cause one.
#:
#: 234 RE-MEASURED, budgets UNCHANGED — and this time the margin moved instead.
#: The emission lever the row identified was taken in `producers._build_signal`:
#: the per-signal work whose answer is fixed at import (eleven reads off a
#: non-slotted dataclass, two string->enum dict lookups, a fidelity property
#: call, and a whole second dict allocated and merged for four constant
#: provenance keys) is now resolved once into the slotted `_Emission` the plan
#: carries. Drift-cancelled median over the corpus: syslog 1.31 -> 1.22, trap
#: 1.75 -> 1.67. Neither budget was widened to make this pass, which is the
#: point: option (b) on the row — ratify a looser number — was not taken.
TRAP_BENCH_RATIO = 2.0


def _report(label: str, ratio: float, budget: float, detail: str) -> None:
    """Print the measured ratio on a PASS too.

    A gate that only speaks when it fails leaves its own margin invisible:
    tracker 234 was opened because nobody could see how far this number had
    drifted toward the budget until it started tripping. `pytest -s` now shows
    it on every run.
    """
    print(f"[cost] {label}: {ratio:.3f}x of the branch code "
          f"(budget {budget:.2f}x) — {detail}")


def _corpus_ratio(cost: dict[str, LaneCost]) -> float:
    """The corpus-wide ratio, built from the DRIFT-CANCELLED lane ratios.

    Tracker 490. This used to be `sum(median(new)) / sum(median(old))`: medians
    of each side taken independently across the rounds, which throws away the
    round pairing the whole harness exists to keep — the new side's median and
    the old side's median can come from different rounds, i.e. from different
    load. Measured at load 12 it printed 1.197x for a corpus whose two lanes
    were 1.26x and 1.68x: a figure below BOTH lanes, which a real weighted ratio
    can never be, so under another load pattern it could equally land above
    the budget while both lanes pass.

    It is now each lane's median PAIRED ratio, weighted by that lane's share of
    the branch code's cost — the same quantity (new/old over the corpus) when
    nothing moves, and always between the lane ratios.
    """
    weight = sum(c.old_seconds for c in cost.values())
    return sum(c.ratio * c.old_seconds for c in cost.values()) / weight


def test_the_corpus_ratio_is_a_weighted_mean_of_the_lane_ratios():
    """Deterministic pin for `_corpus_ratio`: bounded by the lanes, weighted by
    the branch code's cost, and exactly new/old when every round agrees."""
    a = LaneCost("syslog", 1.2, [1.2], us_new=120.0, us_old=100.0, count=1000)
    b = LaneCost("trap", 1.8, [1.8], us_new=90.0, us_old=50.0, count=200)
    r = _corpus_ratio({"syslog": a, "trap": b})
    assert 1.2 < r < 1.8
    want = (120.0 * 1000 + 90.0 * 200) / (100.0 * 1000 + 50.0 * 200)
    assert r == pytest.approx(want)
    # The 490 failure shape: per-side medians from different rounds can no
    # longer push the corpus figure outside the lanes it is made of.
    skew = LaneCost("trap", 1.8, [1.8], us_new=10.0, us_old=50.0, count=200)
    assert 1.2 <= _corpus_ratio({"syslog": a, "trap": skew}) <= 1.8


def test_the_interpreter_is_within_1_5x_of_the_branch_code(cost):
    """THE COST GATE, over the whole corpus — both lanes, every event.

    The frozen pre-A3 branch code is the denominator (see
    fixtures/parser_branch_baseline.py), so this is the real question: does
    running the catalog cost materially more than running the hand-written
    chain it replaced?
    """
    ratio = _corpus_ratio(cost)
    per_lane = {lane: f"{c.ratio:.2f}x over {c.count}" for lane, c in cost.items()}
    _report("corpus", ratio, BENCH_RATIO, str(per_lane))
    assert ratio <= BENCH_RATIO, (
        f"the interpreter costs {ratio:.2f}x the branch code over the corpus "
        f"(per lane: {per_lane})")


def test_the_hot_syslog_lane_is_within_1_5x(cost):
    """The lane that actually matters: 95 % of ingest volume is syslog, and the
    control-plane classifier is where the P3 measurement put 789 s of engine
    time. Gated on its own so a regression here cannot hide behind the trap
    lane's small event count."""
    c = cost["syslog"]
    _report("syslog", c.ratio, BENCH_RATIO, c.detail())
    assert c.ratio <= BENCH_RATIO, (
        f"syslog lane: the interpreter costs {c.ratio:.2f}x the branch code "
        f"({c.detail()})")


def test_the_trap_lane_stays_inside_its_stated_budget(cost):
    """See TRAP_BENCH_RATIO for why this budget is looser than the syslog one.
    It is still a gate: a change that made trap classification 3x would be red
    here, and the number is written down rather than assumed."""
    c = cost["trap"]
    _report("trap", c.ratio, TRAP_BENCH_RATIO, c.detail())
    assert c.ratio <= TRAP_BENCH_RATIO, (
        f"trap lane: the interpreter costs {c.ratio:.2f}x the branch code "
        f"({c.detail()})")


#: The scatter the OLD gate had, and therefore the number the new harness has to
#: beat. Tracker 234 measured the single-sample `process_time` comparison at
#: +/-0.25 on a loaded box — wider than the difference it was being asked to
#: detect, which is why it failed about one run in ten on a parser that had not
#: regressed and would equally have passed a real 6 % regression.
#:
#: It is a REPORTED diagnostic, not an assertion, and that is deliberate: an
#: assertion on measured scatter is itself a flaky test — it turns "the box is
#: busy" into a red build, which is the defect this row exists to remove, wearing
#: a different hat. What IS asserted is the harness's CONSTRUCTION
#: (`test_the_cost_harness_is_drift_cancelling_by_construction`), which is
#: deterministic, plus the medians the construction makes trustworthy. Every run
#: prints the scatter beside the ratio so a reader can see the precision the
#: verdict was reached with.
OLD_HARNESS_SCATTER = 0.25


def test_the_cost_harness_is_drift_cancelling_by_construction(golden):
    """THE GATE ON THE GATE (tracker 234), checked structurally.

    The budgets above are only gates if the number under them is a measurement
    rather than a draw. This asserts the four properties that make it one, by
    RECORDING what `_measure` actually does — a harness that quietly went back
    to a single sample, or stopped alternating, would still produce a plausible
    ratio and nothing else would notice.

      1. both sides are timed in EVERY round (drift lands on both, not on
         whichever ran second);
      2. the sides ALTERNATE which goes first (cancels the residual first-mover
         advantage);
      3. every timed sample is a MIN over several passes (a minimum is the pass
         least disturbed by the rest of the machine) and holds at least
         BENCH_SAMPLE_SECONDS of work (the trap corpus is 15 ms a pass — one
         scheduler event moves it 20 %);
      4. the reported figure is the MEDIAN of the per-round ratios, so one bad
         round cannot decide the verdict.
    """
    calls: list[tuple[int, int, int, float]] = []   # (side, repeats, reps, seconds)
    real = _bench

    def recording(fns, events, repeats: int = 5, reps: int = 1) -> float:
        took = real(fns, events, repeats, reps)
        calls.append((id(fns[0]), repeats, reps, took))
        return took

    trap_events = [e["ev"] for e in golden if e["lane"] == "trap"]
    new_first = id(LANE_FNS["trap"][0][1])
    old_first = id(LANE_FNS["trap"][0][2])

    with mock.patch.object(sys.modules[__name__], "_bench", recording):
        cost = _measure(golden, "trap")

    warm = [c for c in calls if c[1] == 1]      # the single warm-up/sizing passes
    timed = [c for c in calls if c[1] != 1]
    assert len(timed) == BENCH_ROUNDS * 2, (
        f"{len(timed)} timed samples for {BENCH_ROUNDS} rounds — a round must "
        "time BOTH sides or a machine drift lands on one of them")
    for i in range(BENCH_ROUNDS):
        pair = timed[2 * i:2 * i + 2]
        assert {p[0] for p in pair} == {new_first, old_first}, (
            f"round {i} timed the same side twice: {pair}")
        # 2. alternation.
        want = old_first if i % 2 else new_first
        assert pair[0][0] == want, (
            f"round {i} started with the wrong side — the harness stopped "
            "alternating, so the first-mover advantage is no longer cancelled")
    # 3. min-of-N over a sample big enough to measure.
    assert {p[1] for p in timed} == {BENCH_INNER} and BENCH_INNER > 1
    reps = {p[2] for p in timed}
    assert len(reps) == 1, f"the two sides were timed over different work: {reps}"
    # The sample is sized from warm passes of BOTH sides, BENCH_WARM each...
    assert len(warm) == 2 * BENCH_WARM and {w[0] for w in warm} == {new_first, old_first}
    # ...and holds at least BENCH_SAMPLE_SECONDS of work by the SAME timing the
    # size was derived from. Tracker 490: this used to compare `reps` against a
    # fresh pass timed after the measurement, i.e. at a different moment under a
    # different load — two process_time samples on a loaded box differ by more
    # than 2x, so the 0.5 floor tripped on a harness that was correct. Checking
    # the harness's own arithmetic is deterministic and loses nothing: a harness
    # that stopped sizing (reps=1 on a 15 ms pass) still fails here.
    best_warm = max(min(w[3] for w in warm if w[0] == side) for side in (new_first, old_first))
    assert cost.slowest_warm == max(best_warm, 1e-6), (
        "the sample was not sized off the slower side's best warm pass")
    assert reps.pop() == cost.reps == max(
        1, math.ceil(BENCH_SAMPLE_SECONDS / cost.slowest_warm))
    assert cost.reps * cost.slowest_warm >= BENCH_SAMPLE_SECONDS * (1 - 1e-9), (
        "a timed sample is too short to measure through the scheduler")
    assert trap_events, "the trap corpus is empty — nothing was measured"
    # 4. the reported figure is the median of the rounds, not one of them.
    assert len(cost.ratios) == BENCH_ROUNDS
    assert cost.ratio == pytest.approx(statistics.median(cost.ratios))


# ══ 6c. THE EMISSION PLAN (tracker 234) ══════════════════════════════════════
#
# The cost lever the row identified was in `producers._build_signal`: per-signal
# work whose answer is fixed at import. It is now resolved once into the slotted
# `_Emission` each lane plan carries. Precomputation is the classic place for a
# silent divergence — the fast path answering a question the catalog no longer
# asks — so what it precomputed is pinned against the rule row it came from, and
# the provenance it writes is pinned against the `_prov` helper the FROZEN branch
# baseline still calls.


def test_the_emission_plan_is_what_the_catalog_row_says():
    """Every value `_Emission` resolved at import must still be the value the
    rule's own `emit:` block declares. A precomputation that drifts from its
    source is worse than no precomputation: it is the catalog silently not
    being the parser."""
    plans = {"syslog": P._SYSLOG_PLAN, "port": P._PORT_PLAN, "trap": P._TRAP_PLAN}
    seen = 0
    for lane, plan in plans.items():
        for _guard, _reads, rule, em in plan:
            assert rule.lane == lane
            emit = rule.emit
            assert em.kind == emit.kind
            assert em.metric == emit.metric_name
            assert em.modality is P._MODALITIES[emit.modality]
            assert em.entity_type is P._ENTITY_TYPES[emit.entity_type]
            assert em.entity_type_else is P._ENTITY_TYPES[
                emit.entity_type_else or emit.entity_type]
            assert em.attr_plan is emit.attr_plan
            assert em.omit_empty == emit.omit_empty
            assert em.tokens_only == emit.tokens_only
            assert em.tokens_fallback == emit.tokens_fallback
            assert em.content_tag == emit.content_tag
            assert em.rule_id == rule.rule_id
            assert em.fidelity == rule.fidelity
            assert em.generic == rule.generic
            assert em.source == rule.source
            seen += 1
    assert seen == len(P.RULES)


def test_the_emission_object_cannot_grow_a_per_event_attribute():
    """`__slots__` is the point — an emitter that could stash per-event state on
    the shared plan object would be a cross-event data leak, not a speedup."""
    _g, _r, _rule, em = P._TRAP_PLAN[0]
    assert not hasattr(em, "__dict__")
    with pytest.raises(AttributeError):
        em.leaked = "per-event state"       # type: ignore[attr-defined]


def test_the_emitter_writes_exactly_the_provenance_the_frozen_helper_returns():
    """`_prov` builds the four provenance keys as a dict; the emitter now writes
    them straight into the attrs it is already building. The frozen branch
    baseline still calls `_prov`, so the two must agree KEY FOR KEY — otherwise
    the parity run would be comparing two different provenance stamps and
    calling it agreement."""
    for rule_id in ("trap.link.state_change", "syslog.bgp.neighbor_state",
                    "trap.generic.device_alarm"):
        rule = P.RULES_BY_ID.get(rule_id)
        if rule is None:                     # a rule renamed out from under us
            continue
        want = P._prov(rule)
        assert set(want) == {"rule_id", "parser_rev", "rules_hash", "fidelity"}
        assert want["rule_id"] == rule.rule_id
        assert want["parser_rev"] == P.PARSER_REV
        assert want["rules_hash"] == P.RULES_HASH_TAG
        assert want["fidelity"] == rule.fidelity


def test_both_provenance_paths_count_the_hit_the_same_way():
    """The accounting moved into `_count_emission` so ONE implementation serves
    both callers. This proves it: `_prov` and a real emission move the same
    counters by the same amount."""
    trap = {"device": "leaf9", "trap_oid": "1.3.6.1.6.3.1.1.5.3",
            "trap_name": "linkDown", "event_type": "", "authenticated": True,
            "timestamp": TS, "varbinds": []}
    rule = P.RULES_BY_ID["trap.link.state_change"]

    P.reset_parser_counters()
    P._prov(rule)
    via_helper = (dict(P.RULE_HITS), dict(P.GENERIC_FALLBACKS),
                  P.semantic_promotion_rate())

    P.reset_parser_counters()
    sig = P.trap_control_signal(dict(trap), "t1", T0)
    assert sig is not None and sig.attrs["rule_id"] == rule.rule_id
    via_emitter = (dict(P.RULE_HITS), dict(P.GENERIC_FALLBACKS),
                   P.semantic_promotion_rate())

    assert via_helper == via_emitter
    P.reset_parser_counters()


def test_a_generic_fallback_still_counts_as_a_fallback_through_the_emitter():
    """The `generic` flag reaches the counter through `_Emission` now, not
    through the Rule. A generic rule that stopped counting as one would silently
    inflate the semantic-promotion rate — the number the parser's own health is
    read from."""
    P.reset_parser_counters()
    sig = P.trap_control_signal(
        {"device": "leaf9", "trap_oid": "1.3.6.1.4.1.9.9.999.0.7",
         "trap_name": "someVendorThing", "event_type": "", "severity": "critical",
         "authenticated": True, "timestamp": TS, "varbinds": []}, "t1", T0)
    assert sig is not None and sig.kind == "device_alarm"
    assert P.GENERIC_FALLBACKS["trap"] == 1
    assert P.semantic_promotion_rate() == 0.0
    P.reset_parser_counters()


def test_the_expensive_derivations_stay_lazy():
    """`msg.upper()` on a 2 KB device string, and the trap content rendering, are
    built only if a rule actually asks. A line that classifies as nothing must
    not pay for either."""
    ev = syslog_ev("%SYS-6-CONFIG", "nothing interesting here", severity="info")
    ctx = Ctx({"ev": ev, "msg": ev["message"], "tag": "%SYS-6-CONFIG",
               "ctoken": "%SYS-6-CONFIG"}, {"host": "h", "ts_ms": 0}, lambda: None)
    assert "msg_u" not in ctx.base
    assert ctx.field("msg_u") == "NOTHING INTERESTING HERE"
    assert "msg_u" in ctx.base          # memoized, derived once


def test_an_extraction_only_the_catalog_reads_is_never_run_by_the_producer():
    """`isis_adjacency_change` carries an `ifname` grammar for the catalog's
    canonical `ifName` label; the Signal does not use it, so ingest must not pay
    for that regex."""
    sig = P.syslog_control_signal(dict(syslog_ev(
        "-", "isis|8808|EV|isisAdjacencyChange|W: the adjacency with system "
             "0100.0000.0011, using interface ethernet-1/1.0, moved to state DOWN.")),
        "t1", T0)
    assert sig is not None and sig.kind == "isis_adjacency_change"
    assert "ifname" not in sig.attrs
    rule = P.RULES_BY_ID["syslog.isis.adjacency_change"]
    assert "ifname" in rule.extract, "the catalog label grammar went missing"


# ══ 7. ONE COPY OF THE GRAMMAR ═══════════════════════════════════════════════

GRAMMAR_KEYS = ("match_tag", "grammars", "state", "target_state_re", "severity")


def test_no_family_row_carries_a_second_copy_of_the_grammar(catalog):
    """The regression this whole change exists to prevent. Before A3 the family
    rows held `match_tag` / `grammars` / `state` AND producers.py held the same
    regexes; the two drifted. A family row now carries the CORRELATION contract
    only."""
    for name, fam in _families(catalog).items():
        offending = sorted(set(fam) & set(GRAMMAR_KEYS))
        assert not offending, (
            f"family {name!r} re-declares grammar key(s) {offending} — the "
            "grammar belongs to its `rules:` row, once")


def test_the_conformance_reader_runs_the_same_rows():
    """`parse_events.py` is the catalog's own interpreter. It must be reading the
    rule table, not a private copy: the rule that classifies a line there is the
    rule that stamps provenance here."""
    parse_events = pytest.importorskip("parse_events")
    cat = parse_events.EventCatalog.load()
    assert {r.rule_id for r in cat.rules} <= {r["rule_id"] for r in bake.load()[1]}
    ev = {"hostname": "edge1", "appname": "%BGP-5-NBR_RESET",
          "message": "Neighbor 10.0.0.200 reset (BGP Notification received)"}
    event = parse_events.parse_event(dict(ev), cat)
    sig = P.syslog_control_signal(dict(ev, severity="warning", timestamp=TS), "t1", T0)
    assert event is not None and sig is not None
    assert event["rule_id"] == sig.attrs["rule_id"] == "syslog.bgp.route_churn"
    assert event["state"] == sig.attrs["state"] == "churn"
    assert event["labels"]["peer"] == sig.attrs["peer"] == "10.0.0.200"


def test_the_one_known_divergence_is_declared_and_bounded(catalog):
    """`bgp_adjacency_change` reads its transition target in the CONFORMANCE
    reader and not in the executable rule — an old defect that predates A3 and
    that closing would re-classify stored signals. It is recorded IN the row
    (`target_scope: catalog`) instead of hidden in a second grammar, and this
    test is the ceiling on how many such divergences may exist."""
    _data, rows = catalog

    def scopes(node, out):
        if isinstance(node, dict):
            for k, v in node.items():
                if k == "scan" and v.get("target_scope") == "catalog":
                    out.append(v)
                else:
                    scopes(v, out)
        elif isinstance(node, list):
            for v in node:
                scopes(v, out)
        return out

    diverging = sorted(r["rule_id"] for r in rows if scopes(r.get("extract"), []))
    assert diverging == ["syslog.bgp.adjacency_change"], (
        "a NEW spec/implementation divergence appeared. Either fix the rule "
        "(and re-bake the golden corpus) or record it here deliberately.")

    parse_events = pytest.importorskip("parse_events")
    flap_up = {"hostname": "leaf2", "appname": "%BGP-5-ADJCHANGE",
               "message": "peer 10.0.0.2 old state Idle new state Established"}
    assert parse_events.parse_event(dict(flap_up))["state"] == "up"
    sig = P.syslog_control_signal(dict(flap_up, severity="notice", timestamp=TS),
                                  "t1", T0)
    assert sig is not None and sig.attrs["state"] == "down"


# ══ 8. the lane entry point ══════════════════════════════════════════════════

def test_classify_routes_each_lane():
    assert P.classify(dict(LINK_EV), "syslog", "t1", T0).kind == "link_state_change"
    assert P.classify(
        dict(syslog_ev("%OPTICS-3-LOS", "no light detected on Ethernet4")),
        "port", "t1", T0).kind == "link_down_no_light"
    assert P.classify(
        {"device": "leaf9", "trap_oid": "1.3.6.1.6.3.1.1.5.1",
         "trap_name": "coldStart", "timestamp": TS}, "trap", "t1", T0
    ).kind == "device_restart"


def test_an_unknown_lane_raises_rather_than_classifying_nothing():
    """A typo must not read as "this event matched no rule" — that is a silent
    evidence hole, which §10 forbids."""
    with pytest.raises(ValueError, match="unknown parser lane"):
        P.classify(dict(LINK_EV), "sylsog", "t1", T0)
    with pytest.raises(ValueError, match="unknown parser lane"):
        P.classify(dict(LINK_EV), "catalog", "t1", T0)


# ══ 9. the DSL itself ════════════════════════════════════════════════════════

def _ctx(**base) -> Ctx:
    base.setdefault("ev", {})
    return Ctx(base, {"host": "sw1", "ts_ms": 7}, lambda: None)


def test_a_token_whose_vars_are_empty_is_dropped_not_stubbed():
    """`vlan{vlan}` with no VLAN must vanish, not become the token `vlan` — a
    stub like that welded every switch in the estate together (tracker 168)."""
    rule = P.RULES_BY_ID["syslog.evpn.mac_move"]
    sig = P.syslog_control_signal(dict(syslog_ev(
        "%EVPN-3-BLACKLISTED_DUPLICATE_MAC", "duplicate host detected")), "t1", T0)
    assert sig is not None and sig.attrs["rule_id"] == rule.rule_id
    assert sig.entity_tokens == ("leaf1",)
    assert not any(t.startswith("vlan") for t in sig.entity_tokens)


def test_a_device_local_token_is_qualified_with_its_device():
    sig = P.syslog_control_signal(dict(syslog_ev(
        "%HSRP-5-STATECHANGE", "Vlan10 Grp 1 state Standby -> Active")), "t1", T0)
    assert sig is not None
    assert sig.entity_tokens == ("leaf1", "leaf1:Vlan10", "leaf1:grp1")


def test_an_unknown_local_name_is_not_a_token():
    """`_device_local` dropped "unknown"; the declarative form must too, or every
    FHRP event with an unparsed interface grows a fake `<host>:unknown` node."""
    sig = P.syslog_control_signal(dict(syslog_ev(
        "%VRRP-6-STATECHANGE", "state Backup -> Master")), "t1", T0)
    assert sig is not None
    assert sig.attrs["interface"] == "unknown"
    assert "leaf1:unknown" not in sig.entity_tokens


def test_a_template_default_fills_only_an_empty_var():
    sig = P.syslog_control_signal(dict(syslog_ev(
        "%BGP-5-ADJCHANGE", "session went Down, no peer named")), "t1", T0)
    assert sig is not None
    assert sig.native_id == "leaf1|bgp_adj|?|down|1788343200000"


def test_the_reason_picker_skips_vendor_bookkeeping():
    """Cisco trails "(afi 0)" and Junos "(External AS 65001)" alongside the real
    reason, so the LAST non-bookkeeping parenthesis wins."""
    sig = P.syslog_control_signal(dict(syslog_ev(
        "%BGP-3-NOTIFICATION",
        "received from neighbor 10.0.0.200 (External AS 65001) 6/4 "
        "(Administrative Reset) 0 bytes")), "t1", T0)
    assert sig is not None
    assert sig.attrs["reason"] == "Administrative Reset"
    assert sig.attrs["code"] == "6/4"


def test_a_guard_reading_an_undeclared_var_fails_loudly():
    g = compile_guard({"truthy": "$nope"})
    with pytest.raises(RuleError, match="undeclared var"):
        g(_ctx(msg="x"))


def test_a_rule_reading_a_field_its_lane_does_not_build_is_rejected(catalog):
    """A field access is INLINED by the compiler (`c.base[field]`), so a typo
    would surface as a KeyError on a production line. The bake refuses it
    instead: each lane declares its haystacks and a row may only read those."""
    row = _row(catalog, "syslog.link.state_change")
    row["guard"] = {"contains": ["oid", "X"]}       # a trap field, on the syslog lane
    row.pop("pattern_src", None)
    _expect_rejected(catalog, row, "does not build")


def test_a_lazy_field_is_still_reachable_by_name():
    """`msg_u` / `ctoken_msg_u` are derived, not built by the lane, and must
    still resolve — they are how the SR-Linux nil-appname rules classify."""
    g = compile_guard({"contains": ["msg_u", "REMOTEPEER"]})
    assert g(_ctx(msg="lldp remotePeerRemoved on interface ethernet-1/1"))
    assert not g(_ctx(msg="nothing here"))


# ══ 6a. GUARD FUSION (tracker 234) ═══════════════════════════════════════════

# The cost gate above is met by COMPILING a guard subtree into one closure with
# an inline loop, instead of a Python call per node and per leaf. Two things
# have to hold for every fused shape, and both are pinned here:
#
#   * the shape must actually FUSE — a silent fall-back to the general tree is a
#     lost optimisation that no other test would notice; and
#   * the fused closure must answer exactly what the TREE answers, for every
#     combination of operand values.
#
# The second is checked against a reference evaluator rather than against
# hand-written expectations, so what is proved is "same as the tree", not "same
# as what the author believed the tree did".


def _c(field: str, lit: str) -> dict:
    return {"contains": [field, lit]}


def _ref_guard(node: dict, c: Ctx) -> bool:
    """The meaning the fused closures must keep: a plain recursive walk."""
    op, arg = next(iter(node.items()))
    if op == "all":
        return all(_ref_guard(n, c) for n in arg)
    if op == "any":
        return any(_ref_guard(n, c) for n in arg)
    if op == "not":
        return not _ref_guard(arg, c)
    if op == "contains":
        return str(arg[1]) in c.text(str(arg[0]))
    if op == "eq":
        return c.text(str(arg[0])) == str(arg[1])
    if op == "equals_any":
        return c.text(str(arg[0])) in {str(v) for v in arg[1]}
    if op == "re":
        return re.search(str(arg[1]), c.text(str(arg[0]))) is not None
    raise AssertionError(f"reference evaluator has no {op!r}")   # pragma: no cover


#: (closure name, guard node). The name is the CONTRACT: it says which of the
#: compiler's paths the shape earns.
FUSED_SHAPES = [
    # a flat list of eager leaves → one loop over a (kind, field, value) table
    ("_all_contains", {"all": [_c("ctoken", "A"), _c("ctoken", "B")]}),
    ("_all_contains", {"all": [_c("ctoken", "A"), {"eq": ["tag", "T"]}]}),
    ("_any_contains", {"any": [_c("ctoken", "A"), _c("msg", "B")]}),
    ("_any_contains", {"any": [{"equals_any": ["tag", ["T", "U"]]},
                               {"equals_any": ["ctoken", ["A", "AB"]]}]}),
    # one level of nesting → a table of GROUPS, bare leaves as one-element ones
    ("_all_of_any", {"all": [{"any": [_c("ctoken", "A"), _c("msg", "B")]},
                             _c("ctoken", "C")]}),
    ("_all_of_any", {"all": [{"any": [_c("ctoken", "A"), {"eq": ["tag", "T"]}]},
                             {"equals_any": ["tag", ["T", "U"]]}]}),
    ("_any_of_all", {"any": [{"all": [_c("ctoken", "A"), _c("msg", "B")]},
                             _c("ctoken", "C")]}),
    ("_any_of_all", {"any": [{"equals_any": ["tag", ["T"]]},
                             {"all": [_c("ctoken", "A"), _c("ctoken", "B")]}]}),
]

#: The shapes that must NOT fuse. Each names the property that stops it — a
#: fusion that swallowed one of these would be reading a haystack that is not
#: there, or evaluating an operand the tree would have skipped.
UNFUSED_SHAPES = [
    # a `re` leaf is not a table entry
    ("_all", {"all": [_c("ctoken", "A"), {"re": ["msg", "b."]}]}),
    # `not` is a NODE, not a leaf
    ("_all", {"all": [_c("ctoken", "A"), {"not": _c("ctoken", "B")}]}),
    ("_any", {"any": [_c("ctoken", "A"), {"not": _c("msg", "B")}]}),
    # a LAZY field is derived on first use, not a plain `base` index
    ("_any", {"any": [_c("msg_u", "A"), _c("ctoken", "B")]}),
    # three levels: exactly one level of nesting is fused
    ("_any", {"any": [{"all": [{"any": [_c("ctoken", "A")]}, _c("msg", "B")]},
                      _c("ctoken", "C")]}),
]

ALL_SHAPES = FUSED_SHAPES + UNFUSED_SHAPES
_SHAPE_IDS = [f"{i}-{name}" for i, (name, _n) in enumerate(ALL_SHAPES)]

#: Operand values chosen so every leaf of every shape above is decided both
#: ways, including the empty string (a haystack the lane built but left empty).
_OPERANDS = [
    {"ctoken": ct, "msg": m, "tag": tg}
    for ct in ("", "A", "B", "AB", "C", "ABC")
    for m in ("", "B", "xBy")
    for tg in ("", "T", "U")
]


@pytest.mark.parametrize("name,node", ALL_SHAPES, ids=_SHAPE_IDS)
def test_a_guard_compiles_to_the_closure_its_shape_earns(name, node):
    assert compile_guard(node).__name__ == name


@pytest.mark.parametrize("_name,node", ALL_SHAPES, ids=_SHAPE_IDS)
def test_a_compiled_guard_answers_exactly_what_the_tree_answers(_name, node):
    """THE FUSION PROOF. Every shape, fused or not, against every combination of
    its operands, compared with the recursive evaluator."""
    guard = compile_guard(node)
    for base in _OPERANDS:
        got = guard(_ctx(**base))
        want = _ref_guard(node, _ctx(**base))
        assert got == want, f"{node} on {base}: fused={got} tree={want}"


def test_the_group_table_is_the_declared_order():
    """`all` stops at the first failing GROUP and `any` at the first satisfied
    one, so the table has to be the tree's operand list in the tree's order.
    The equivalence test above cannot see a reordering — these leaves are pure —
    so the ORDER is pinned directly, on the table itself."""
    node = [{"any": [_c("ctoken", "A"), _c("ctoken", "B")]},
            _c("ctoken", "C"), {"any": [_c("msg", "D")]}]
    k = rule_model._CONTAINS
    assert rule_model._fused_groups(node, "any") == (
        ((k, "ctoken", "A"), (k, "ctoken", "B")),
        ((k, "ctoken", "C"),),
        ((k, "msg", "D"),),
    )


def test_a_flat_shape_does_not_become_a_group_table():
    """Nothing nested = the flat fusion already covers it with ONE loop instead
    of two, so the group form must decline and let it."""
    flat = [_c("ctoken", "A"), _c("ctoken", "B")]
    assert rule_model._fused_groups(flat, "any") is None
    assert compile_guard({"all": flat}).__name__ == "_all_contains"


@pytest.mark.parametrize("leaf", [
    {"contains": ["msg_u", "A"]},       # derived on first use
    {"contains": ["$peer", "A"]},       # an extraction, resolved through the memo
])
def test_a_lazy_field_or_a_var_never_reaches_a_fused_table(leaf):
    """Both forms are compiled to a plain `c.base[field]` index once fused —
    which is exactly what neither of these can be read with."""
    assert rule_model._fused_contains([leaf, _c("ctoken", "B")]) is None
    assert rule_model._fused_groups([{"any": [leaf]}, _c("ctoken", "B")],
                                    "any") is None


def test_a_lazy_field_leaf_reads_through_the_derivation_not_the_base_index():
    """A `contains` on an EAGER field compiles to `c.base[field]`; a lazy one
    must go through `Ctx.field`, which derives and memoizes it. A base index
    would KeyError on the first line that touched it."""
    g = compile_guard({"contains": ["msg_u", "ADJ"]})
    c = _ctx(msg="bgp adj down")
    assert "msg_u" not in c.base
    assert g(c)
    assert c.base["msg_u"] == "BGP ADJ DOWN"        # derived once, memoized


@pytest.mark.parametrize("node,want", [
    ({"re": ["msg", "ad[jk]"]}, True),
    ({"re": ["msg", "^nope"]}, False),
    ({"eq": ["tag", "%BGP-5-ADJCHANGE"]}, True),
    ({"ne": ["tag", "%BGP-5-ADJCHANGE"]}, False),
    ({"equals_any": ["tag", ["x", "%BGP-5-ADJCHANGE"]]}, True),
    ({"not_in": ["tag", ["%BGP-5-ADJCHANGE"]]}, False),
    ({"truthy": "msg"}, True),
    ({"truthy": "ctoken"}, False),
])
def test_an_eager_operand_leaf_reads_the_same_value_as_the_general_reader(node, want):
    """These leaves index `c.base` directly instead of calling the reader. The
    value they see must be the reader's."""
    c = _ctx(msg="bgp adj down", tag="%BGP-5-ADJCHANGE", ctoken="")
    assert compile_guard(node)(c) is want


class _Tagged(str):
    """A str SUBCLASS — what `v.__class__ is str` deliberately does not match."""


def _var_ctx(**lane_vars) -> Ctx:
    return Ctx({"ev": {}, "msg": "x", "ctoken": "", "tag": ""},
               dict(lane_vars), lambda: None)


def test_a_var_operand_goes_through_the_memo_not_the_base_index():
    c = _var_ctx(host="sw1", peer="10.0.0.9")
    assert compile_guard({"contains": ["$peer", "0.0.0"]})(c)
    assert not compile_guard({"eq": ["$peer", "10.0.0.1"]})(c)


def test_a_str_subclass_var_takes_the_general_coercion():
    """The reader short-circuits on `v.__class__ is str` because that is what
    every extraction returns today. A subclass MISSES that check by design and
    must fall through to the coercion below it — same answer, one branch later."""
    c = _var_ctx(host="sw1", peer=_Tagged("10.0.0.9"))
    assert compile_guard({"contains": ["$peer", "0.0.0"]})(c)
    assert compile_guard({"eq": ["$peer", "10.0.0.9"]})(c)


@pytest.mark.parametrize("value,want", [
    ("peer1", "peer1"),
    (_Tagged("peer1"), "peer1"),        # str subclass: coerced, not dropped
    (_Tagged(""), "-"),                 # ...and an EMPTY one still takes the default
    ("", "-"),
    (None, "-"),
    (0, "0"),
    (7, "7"),
    (True, "True"),
])
def test_a_template_var_renders_the_same_whatever_its_type(value, want):
    """Both template shapes carry the same `v.__class__ is str` short-circuit,
    so both are checked against the spellings the DSL allows."""
    one, _names = compile_template("{a|-}")
    many, _more = compile_template("[{a|-}]")
    assert one(_var_ctx(a=value)) == want
    assert many(_var_ctx(a=value)) == f"[{want}]"


# ══ 6b. THE `re` GUARD'S LITERAL SCREEN (tracker 234) ════════════════════════

# A `re` guard whose pattern is an alternation with bounded gaps
# (`A|B[^\n]{0,80}C`) is the one shape CPython's `re` cannot answer with its
# literal prescan — it walks the subject once per alternative. The twelve port
# rules are all that shape and measured 53 of `port_event_signal`'s 67 us/event,
# so those guards first test a set of literals a match MUST contain, derived by
# `regex_screen.pattern_screen` (the same derivation the ingest prefilter is
# built from).
#
# The screen is a NECESSARY condition, never a sufficient one, so the ONE thing
# that can go wrong is it rejecting a line the regex would have matched — a
# silently dropped signal. That is what this section proves, on the corpus and
# against the unscreened closure.

#: A pattern from the shipped port table: an alternation of long literals.
_SCREENED_PAT = ("unsupported\\s+transceiver|unqualified\\s+(sfp|transceiver|optic)"
                 "|not\\s+qualified|UNSUPPORTED_TRANSCEIVER")


def _re_guards_of_the_shipped_table() -> list[str]:
    pats: list[str] = []

    def walk(node):
        if not isinstance(node, dict) or len(node) != 1:
            return
        op, arg = next(iter(node.items()))
        if op in ("all", "any"):
            for child in arg:
                walk(child)
        elif op == "not":
            walk(arg)
        elif op == "re":
            pats.append(str(arg[1]))

    for rule in P.RULES:
        if rule.guard_src:
            walk(rule.guard_src)
    return pats


def test_the_screen_never_rejects_a_line_the_regex_matches(golden):
    """SOUNDNESS, over every shipped `re` guard and every corpus line: the
    screen is a necessary condition, so `regex matches => screen passes`. The
    other direction is allowed to be loose — a screen that passes a line the
    regex then rejects costs microseconds; one that rejects a line the regex
    would have matched drops a signal in silence."""
    pats = _re_guards_of_the_shipped_table()
    assert pats, "no `re` guard in the shipped table — nothing to prove here"
    texts: list[str] = []
    for entry in golden:
        ev = entry["ev"]
        texts.append(str(ev.get("message") or ""))
        texts.append(str(ev.get("appname") or ""))
        texts.append(f"{ev.get('message') or ''} {ev.get('facility') or ''} "
                     f"{ev.get('event_type') or ''} {ev.get('appname') or ''}")
    screened = 0
    for pat in pats:
        lits = rule_model._screen_of(pat)
        if lits is None:                    # fails OPEN, nothing to check
            continue
        screened += 1
        rx = re.compile(pat)
        for text in texts:
            if rx.search(text) is None:
                continue
            low = text.lower()
            assert any(lit in low for lit in lits), (
                f"UNSOUND screen: {pat!r} matched {text!r} but its literals "
                f"{sorted(lits)} rejected it")
    assert screened >= 5, (
        f"only {screened} of {len(pats)} shipped patterns are screened — if the "
        "table changed shape, re-measure before trusting the cost gate")


def test_a_screened_guard_answers_what_the_unscreened_one_does():
    guard = compile_guard({"re": ["pctoken", _SCREENED_PAT]})
    assert guard.__name__ == "_re_screened"
    rx = re.compile(_SCREENED_PAT)
    for text in ("unsupported transceiver in Et1/1", "UNSUPPORTED_TRANSCEIVER",
                 "unqualified sfp", "unqualified optic seen", "not  qualified",
                 "not qualified", "transceiver ok", "qualified", "", "all good"):
        assert guard(_ctx(pctoken=text)) is (rx.search(text) is not None), text


def test_a_pattern_whose_screen_would_not_pay_keeps_the_plain_regex():
    """The screen costs a fold and a literal scan, so it is taken ONLY when the
    literals are selective. `(Gi|Te|Fa|Po)` screens to two-character literals
    that pass nearly every line — pure added work — and a pattern with no
    mandatory literal at all is unscreenable and must fail OPEN."""
    for pat in (r"\b((?:Gi|Te|Fa|Po)[\d][\w/.\-]*)\b", r"[A-Z]+[0-9]*"):
        assert rule_model._screen_of(pat) is None
        assert compile_guard({"re": ["msg", pat]}).__name__ == "<lambda>"


def test_a_lazy_field_or_var_operand_is_never_screened():
    """The screen caches the folded haystack under `base`; an operand that is
    not a plain base index does not have one."""
    for ref in ("msg_u", "$peer"):
        assert compile_guard({"re": [ref, _SCREENED_PAT]}).__name__ == "<lambda>"


def test_the_folded_haystack_is_derived_once_for_the_whole_lane():
    """Twelve port rules read the same `pctoken`. The fold has to happen once
    per EVENT, not once per rule, or the screen costs more than it saves."""
    g1 = compile_guard({"re": ["pctoken", r"local\s+fault|LOCAL_FAULT"]})
    g2 = compile_guard({"re": ["pctoken", r"remote\s+fault|REMOTE_FAULT"]})
    ctx = _ctx(pctoken="Xcvr REMOTE_FAULT raised")
    key = rule_model._LOW + "pctoken"
    assert key not in ctx.base
    assert not g1(ctx)
    assert ctx.base[key] == "xcvr remote_fault raised"      # folded, memoized
    assert g2(ctx)


def test_the_screen_cache_key_cannot_collide_with_a_lane_field():
    """It is stored in `base` beside the lane's own haystacks, so it must be a
    name no catalog row can ever declare."""
    assert rule_model._LOW.startswith("\x00")
    for lane_fields in rule_model.LANE_FIELDS.values():
        assert not any(f.startswith("\x00") for f in lane_fields)
