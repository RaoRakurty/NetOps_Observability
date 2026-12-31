# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Pytest: the rule table and its bake (A3).

`events.yaml` is now the SOURCE of the correlation engine's parser, not a
mirror of it. Two things therefore have to be true from inside this directory,
independently of the engine's own suite:

  * the catalog is WELL FORMED — every row complete, no unknown keys, every
    guard/extraction/emission tree compiles;
  * the checked-in generated module IS this catalog — because the image ships
    the module and not the YAML, a stale bake means production is parsing with
    rules that are not the spec.
"""
from __future__ import annotations

import copy
import os
import re
import subprocess
import sys

import pytest

import bake_rules as B

HERE = os.path.dirname(os.path.abspath(__file__))


@pytest.fixture(scope="module")
def loaded():
    return B.load()


@pytest.fixture(scope="module")
def rows(loaded):
    return loaded[1]


def test_the_catalog_loads_and_validates(loaded):
    data, rows = loaded
    assert data["parser_rev"], "events.yaml must declare a parser_rev"
    assert rows, "the rule table is empty"


def test_the_lanes_are_the_declared_ones(rows):
    assert {r["lane"] for r in rows} <= set(B.LANES)
    runtime = [r for r in rows if r["lane"] in B.RUNTIME_LANES]
    # 38 through A9 · 40 since A9b (`syslog.config.change`, `trap.config.change`)
    # · 41 since tracker 376 (`trap.bgp.cisco_bgp4`) · 42 since 377 (`trap.bgp.nokia_ng`)
    # · 59 with 387's trap-pack block (13 Cisco SD-WAN, 2 BFD-STD, 2 CISCO-PROCESS)
    # · 71 with 387's syslog pack (the Cisco SD-WAN pack's 12 rows)
    # · 72 with PR 10's known_benign row for the SSH banner probe
    # · 93 with 387 §6a wave 1: Nokia SR OS 11, Cisco IOS XR / IOS / NX-OS 5, Junos 5
    # · 94 with the SD-WAN SNMP-agent poll-error known_benign row
    # · 95 with the SONiC orchagent link row (387 wave 2)
    # · 100 with 387's final syslog wave: the SD-WAN gateway lost (two rows, one per line
    #   shape) and three known_benign rows (fp-um default MAC, kernel hrtimer, OSPF DD 2-Way).
    # · 102 with tracker 388's syslog link cause: SR Linux port/subinterface state and the
    #   SONiC portmgrd shutdown.
    # · 103 with 387 vendor wave 2: the Comware V7 PHY_UPDOWN link row.
    # · 106 with significance PR 1: the config-READ known_benign trap row
    #   (`trap.config.read`) and the BFD AdminDown rows (`trap.bfd.session.admin_down`,
    #   NX-OS `syslog.nxos.bfd.admin_down`).
    # · 109 with trackers 525 / 532 d: `trap.fhrp.hsrp` (CISCO-HSRP-MIB by literal OID)
    #   and the Viptela BFD deliberate-down rows (`trap.sdwan.bfd.admin_down`, the
    #   pack's `syslog.sdwan.bfd.admin_down`).
    # · 115 with an SD-WAN edge's BFD and OMP changes written as sentences (2026-12-30).
    # · 129 with FortiGate SD-WAN: the pack's 12 rows and the two tunnel traps (2026-12-31).
    # · 141 with Versa SD-WAN: the pack's 8 rows and the four traps (2026-12-31).
    # · 151 with Palo Alto PAN-OS: the pack's 7 rows and three traps (2026-12-31).
    # · 154 with Prisma SD-WAN: three traps (2026-12-31).
    assert len(runtime) == 154, (
        f"{len(runtime)} runtime rules — if that is intended, re-pin this "
        "count and the golden corpus in src/correlation")


def test_every_rule_id_is_unique(rows):
    ids = [r["rule_id"] for r in rows]
    assert len(ids) == len(set(ids))


def test_every_rule_id_is_prefixed_by_its_lane(rows):
    """`rule_id` is a metric label and an operator-facing string; a row whose id
    disagrees with its lane makes the /metrics series unreadable."""
    for r in rows:
        prefix = "catalog" if r["lane"] == "catalog" else r["source"]
        assert r["rule_id"].startswith(prefix + "."), (
            f"{r['rule_id']!r} does not start with {prefix!r}")


def test_every_family_is_implemented_by_at_least_one_rule(loaded):
    """A family with no rule is a canonical-event schema nothing can produce —
    the catalog would claim coverage it does not have."""
    data, rows = loaded
    implemented = {r["family"] for r in rows if r["family"]}
    orphans = sorted(set(data["families"]) - implemented)
    assert not orphans, f"families with no rule: {orphans}"


def test_the_emit_kind_defaults_to_the_row_kind(rows):
    """The twelve port rules share ONE `emit` anchor and differ only in their
    `kind`; the bake must fill it per row, not leak one row's kind into all of
    them (YAML anchors alias the SAME dict object)."""
    port = [r for r in rows if r["lane"] == "port"]
    assert len(port) == 12
    assert len({r["emit"]["kind"] for r in port}) == 12
    for r in rows:
        assert r["emit"]["kind"] == r["kind"]


def test_the_bake_is_deterministic(loaded):
    data, rows = loaded
    assert B.render(data, rows) == B.render(*B.load())


def test_the_checked_in_module_matches_this_catalog(loaded):
    """THE DRIFT GUARD, from the catalog's side."""
    data, rows = loaded
    with open(B.TARGET, encoding="utf-8") as fh:
        current = fh.read()
    assert current == B.render(data, rows), (
        "src/correlation/parser_rules.py is stale — run `python3 bake_rules.py`")


def test_the_check_flag_is_green():
    """The exact command CI runs, run as a test — so `--check` itself cannot rot
    (an exit code nobody exercises is not a gate)."""
    proc = subprocess.run(
        [sys.executable, os.path.join(HERE, "bake_rules.py"), "--check"],
        capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_check_fails_on_a_stale_target(tmp_path, loaded):
    """MUTANT on the guard: point `--check` at a file that is NOT the bake and
    it must exit non-zero. Otherwise the drift guard is decoration."""
    stale = tmp_path / "parser_rules.py"
    stale.write_text("# not the bake\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, os.path.join(HERE, "bake_rules.py"), "--check",
         "--out", str(stale)],
        capture_output=True, text=True, check=False)
    assert proc.returncode == 1
    assert "STALE" in proc.stderr


def test_a_missing_target_is_reported_not_crashed(tmp_path):
    proc = subprocess.run(
        [sys.executable, os.path.join(HERE, "bake_rules.py"), "--check",
         "--out", str(tmp_path / "nope.py")],
        capture_output=True, text=True, check=False)
    assert proc.returncode == 1
    assert "does not exist" in proc.stderr


# ── the validator rejects, rather than baking something half-right ───────────

def _row(rows, rule_id):
    return copy.deepcopy(next(r for r in rows if r["rule_id"] == rule_id))


@pytest.mark.parametrize("mutate,needle", [
    (lambda r: r.update(nonsense=1), "unknown key"),
    (lambda r: r.pop("kind"), "missing required key"),
    (lambda r: r.update(lane="nowhere"), "lane"),
    (lambda r: r.update(source="carrier-pigeon"), "source"),
    (lambda r: r.update(entity_type="planet"), "entity_type"),
    (lambda r: r.update(family="ghost_family"), "not defined in `families:`"),
    (lambda r: r.update(severity="apocalyptic"), "severity"),
    (lambda r: r.update(markers=["lowercase"]), "UPPER-CASE"),
    (lambda r: r.update(vendors="cisco"), "list of strings"),
    (lambda r: r.update(shadow="maybe"), "must be a boolean"),
    (lambda r: r.update(guard={"telepathy": []}), "does not compile"),
    (lambda r: r["emit"].update(sevverity="high"), "unknown emit key"),
    (lambda r: r["emit"].pop("metric"), "emit.metric"),
])
def test_a_malformed_row_does_not_bake(loaded, mutate, needle):
    data, rows = loaded
    row = _row(rows, "syslog.link.state_change")
    mutate(row)
    with pytest.raises(B.BakeError) as exc:
        B.validate_row(row, data["families"], set())
    assert needle in str(exc.value)


def test_an_unknown_top_level_key_is_rejected(tmp_path):
    """A misspelt section (`rule:` for `rules:`) would bake an EMPTY table and
    ship a parser that classifies nothing. It must be loud."""
    import yaml
    bad = tmp_path / "events.yaml"
    bad.write_text(yaml.safe_dump({"version": 1, "parser_rev": "x",
                                   "rules": [], "families": {},
                                   "typo_section": {}}), encoding="utf-8")
    with pytest.raises(B.BakeError, match="unknown top-level key"):
        B.load(str(bad))


def test_a_catalog_without_a_parser_rev_is_rejected(tmp_path):
    import yaml
    bad = tmp_path / "events.yaml"
    bad.write_text(yaml.safe_dump({"version": 1, "rules": [], "families": {}}),
                   encoding="utf-8")
    with pytest.raises(B.BakeError, match="parser_rev"):
        B.load(str(bad))


def test_an_extraction_may_not_shadow_a_lane_var(loaded):
    """`msg` / `tag` / `host` are seeded by the lane before any extraction runs,
    so a row declaring one would ship a grammar that never executes — silently.
    Silence is the failure mode this catalog exists to remove."""
    data, rows = loaded
    row = _row(rows, "syslog.link.state_change")
    row["extract"]["tag"] = {"const": "hijacked"}
    with pytest.raises(B.BakeError, match="shadow a lane var"):
        B.validate_row(row, data["families"], set())


def test_omit_empty_may_only_name_an_attr_the_row_emits(loaded):
    """`emit.omit_empty` (tracker 218) is how an OPTIONAL field says "the device
    did not send this" by being ABSENT rather than empty. A row that lists a key
    it never builds is claiming a conditional field nothing produces — a claim
    that could never fire, and therefore never be noticed."""
    data, rows = loaded
    row = _row(rows, "trap.link.state_change")
    row["emit"]["omit_empty"] = ["admin_status", "not_a_field_this_rule_emits"]
    with pytest.raises(B.BakeError, match="not_a_field_this_rule_emits"):
        B.validate_row(row, data["families"], set())


def test_omit_empty_must_be_a_list(loaded):
    """A bare string would iterate CHARACTERS and silently name no attr at
    all — the shape that makes a guard inert instead of loud."""
    data, rows = loaded
    row = _row(rows, "trap.link.state_change")
    row["emit"]["omit_empty"] = "admin_status"
    with pytest.raises(B.BakeError, match="omit_empty"):
        B.validate_row(row, data["families"], set())


def test_the_two_link_rows_are_the_only_ones_that_drop_an_attr(rows):
    """A narrow, deliberate exception stays narrow. If `omit_empty` spreads, an
    absent key stops meaning "the device did not report it"."""
    declaring = {r["rule_id"] for r in rows if (r.get("emit") or {}).get("omit_empty")}
    # tracker 376: cbgp FSM states are optional varbinds — the same "the device
    # did not send it" meaning.
    assert declaring == {"trap.link.state_change",
                         "trap.link.state_change.event_type",
                         "trap.bgp.cisco_bgp4",
                         "trap.bgp.nokia_ng",
                         # tracker 387: the same meaning, per optional varbind.
                         "trap.sdwan.cpu_threshold", "trap.sdwan.cpu_threshold.clear",
                         "trap.sdwan.memory_threshold", "trap.sdwan.memory_threshold.clear",
                         "trap.sdwan.control_connection", "trap.sdwan.control_connection.clear",
                         "trap.sdwan.omp", "trap.sdwan.omp.clear", "trap.sdwan.omp_tloc_change",
                         "trap.sdwan.bfd", "trap.sdwan.bfd.clear", "trap.sdwan.interface",
                         "trap.sdwan.bgp_peer", "trap.bfd.session", "trap.bfd.session.clear",
                         # significance PR 1: the AdminDown row omits a session it cannot name.
                         "trap.bfd.session.admin_down",
                         # tracker 532 d: the Viptela teardown row, the fault row's optional
                         # varbinds; tracker 525: an HSRP trap whose row index is missing
                         # names no group or ifIndex.
                         "trap.sdwan.bfd.admin_down", "trap.fhrp.hsrp",
                         # 2026-12-30: the same optional fields of an edge's own message, a
                         # tunnel whose two ends or a colour it does not name.
                         "syslog.sdwan.bfd.down", "syslog.sdwan.bfd.up", "syslog.sdwan.bfd.admin_down",
                         "syslog.sdwan.control_connection.down", "syslog.sdwan.control_connection.up",
                         "syslog.sdwan.bfd_text.down", "syslog.sdwan.bfd_text.up",
                         "syslog.sdwan.bfd_changed.down", "syslog.sdwan.bfd_changed.up",
                         "syslog.sdwan.omp.down", "syslog.sdwan.omp.up",
                         # tracker 388: a link UP names no cause, so the key is absent,
                         # the trap rows' meaning on the syslog twin.
                         "syslog.junos.link.state_change",
                         # tracker 388: SR Linux names a reason only on a down line, so an
                         # up line carries neither the cause nor the reason.
                         "syslog.srlinux.link.state_change",
                         # 2026-12-31: FortiOS writes "N/A" or nothing for a tunnel, port,
                         # address or measured value that its message does not have.
                         "syslog.fortios.tunnel.closed", "syslog.fortios.tunnel.down",
                         "syslog.fortios.tunnel.up", "syslog.fortios.tunnel.dpd",
                         "syslog.fortios.check.state", "syslog.fortios.check.route",
                         "syslog.fortios.sla.state", "syslog.fortios.sla.missed",
                         "trap.fortios.tunnel.up", "trap.fortios.tunnel.down",
                         # 2026-12-31: the same for what a Versa line or trap leaves out.
                         "syslog.versa.path.state", "syslog.versa.path.sla", "syslog.versa.ipsec.state",
                         "trap.versa.path.state", "trap.versa.link.state_change", "trap.versa.nexthop.down",
                         # 2026-12-31: the same for what a PAN-OS line or trap leaves out.
                         "syslog.panos.tunnel.state", "syslog.panos.route_monitor.state", "trap.panos.tunnel.state",
                         "trap.prisma.link.state", "trap.prisma.circuit.state"}


def test_a_pattern_src_must_be_a_live_node_of_its_own_guard(loaded):
    """The ingest screen screens this rule BY `pattern_src`. If it is not
    actually a gate of the rule, the screen advertises coverage for a gate that
    no longer exists — the exact drift the derivation was built to stop."""
    data, rows = loaded
    row = _row(rows, "syslog.evpn.mac_move")
    row["pattern_src"] = r"\bdoes-not-appear\b"
    with pytest.raises(B.BakeError, match="pattern_src"):
        B.validate_row(row, data["families"], set())


def test_every_registered_pattern_src_is_screenable(rows):
    """Soundness of the screen itself: a `pattern_src` the literal extractor
    cannot read makes the whole pre-filter fail OPEN (correct but free of
    value). Catch it here, where it is cheap to fix."""
    sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "src", "correlation")))
    from regex_screen import pattern_screen
    for r in rows:
        if r.get("pattern_src"):
            assert pattern_screen(r["pattern_src"]), (
                f"{r['rule_id']}: pattern_src is unscreenable, which silently "
                "disables the ingest pre-filter")


# Decision 12 (owner 2026-12-19): no screen, API response or export may show what a
# tenant's hiding rules hide. The engine reads a line BEFORE the router's hiding
# rules run, so a signal attr copied from the line's free text carries a password,
# key or address into corr_signals, and from there out through the events feed and
# the incident detail. An attr may hold what a pattern picked out of the line (an
# interface, a peer, a state), never the line itself or a slice of it.
_FREE_TEXT_VARS = frozenset({"msg", "msg_u", "message", "pctoken", "ctoken", "ctoken_msg_u"})


def _free_text_names(row):
    names = set(_FREE_TEXT_VARS)
    for name, spec in (row.get("extract") or {}).items():
        if isinstance(spec, dict) and spec.get("var") in names:
            names.add(name)
    return names


def _free_text_attrs(rows):
    leaks = []
    for r in rows:
        free = _free_text_names(r)
        for key, spec in ((r.get("emit") or {}).get("attrs") or {}).items():
            if key in ("text", "message") or (isinstance(spec, dict) and spec.get("var") in free):
                leaks.append(f"{r['rule_id']}: attrs.{key}")
    return leaks


def test_no_signal_attr_carries_the_lines_free_text(rows):
    leaks = _free_text_attrs(rows)
    assert not leaks, "free text of the line rides the signal: " + ", ".join(leaks)


@pytest.mark.parametrize("extract,attr", [
    ({"snippet": {"var": "msg", "slice": 64}}, {"detail": {"var": "snippet"}}),
    ({}, {"detail": {"var": "msg"}}),
    ({}, {"text": {"var": "tag"}}),
])
def test_the_free_text_guard_is_not_vacuous(rows, extract, attr):
    """A row that copies the line (or a slice of it) back onto the signal is caught."""
    row = copy.deepcopy(next(r for r in rows if r["rule_id"] == "syslog.generic.device_alarm"))
    row.setdefault("extract", {}).update(extract)
    row["emit"]["attrs"].update(attr)
    assert _free_text_attrs([row]) == [f"syslog.generic.device_alarm: attrs.{next(iter(attr))}"]


# ── the patterns of the packs, as Vector and the engine read them ────────────

@pytest.mark.parametrize("pattern, plain", [
    (r"\w{1,3}", "[0-9A-Za-z_]{1,3}"),
    (r"[\w.-]+", "[0-9A-Za-z_.-]+"),
    (r"[^\d\]x]\d", r"[^0-9\]x][0-9]"),
    (r"\\w\[\w]", r"\\w\[[0-9A-Za-z_]]"),      # an escaped backslash and an escaped bracket stay what they are
    (r"\W\D\s\S\b", r"\W\D\s\S\b"),
    ("", ""),
])
def test_plain_classes(pattern, plain):
    assert B.plain_classes(pattern) == plain


def test_no_pattern_of_a_pack_repeats_a_unicode_class():
    """Vector keeps every repeat of a pattern in memory, and a Unicode class is hundreds of ranges.
    The three vendors of December 2026 added 100 MB to each copy of the transform that way."""
    packs = B.load_packs()
    rows = [B._bake_grammar(p, g, set()) for p in packs for g in p.get("grammars") or ()]
    assert len(rows) > 60
    for row in rows:
        assert not re.search(r"(?<!\\)(?:\\\\)*\\[wd]", row["pattern"]), row["id"]


def test_plain_classes_read_the_same_names():
    """For a name in ASCII the two spellings are one pattern."""
    for g in (g for p in B.load_packs() for g in p.get("grammars") or ()):
        a, b = re.compile(g["pattern"], re.ASCII), re.compile(B.plain_classes(g["pattern"]), re.ASCII)
        assert a.groupindex == b.groupindex
        for f in (f for p in B.load_packs() for f in p.get("fixtures") or ()):
            ma, mb = a.search(f["message"]), b.search(f["message"])
            assert (ma and ma.groupdict()) == (mb and mb.groupdict()), g["id"]
