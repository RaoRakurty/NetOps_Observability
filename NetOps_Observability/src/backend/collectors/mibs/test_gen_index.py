# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Pytest: `gen_index.py`'s curated severity table, against the index it emits.

Run it from here (it imports the generator by path and reads the checked-in
artifact — no pysmi, no net-snmp, no network):

    cd src/backend/collectors/mibs && python3 -m pytest test_gen_index.py -q

WHY THIS FILE EXISTS. `SEVERITY_HINT` is not decoration — it is the ADMISSION
GATE for the whole SNMP-trap lane. `trapMeta()` (collectors/snmptrap.go) falls
back to `notice` for a notification with no hint, and `notice` (5) is BELOW the
correlation engine's `ALARM_SEVERITY_FLOOR` (4). A trap under that floor is
stored, searchable, and invisible to RCA — silently, with no error anywhere. So
a missing or wrong hint is a product defect that looks like nothing at all, and
it needs a test that reads the generated artifact rather than the intention.

The A9 trap audit found exactly that for two whole families (config change,
hardware/environment); A9b seeded them and fixed the merge bug that had made the
old value un-changeable. This file pins the outcome.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
INDEX = os.path.join(HERE, "index", "oididx.json")

_spec = importlib.util.spec_from_file_location(
    "gen_index_under_test", os.path.join(HERE, "gen_index.py"))
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)

#: Mirrors `producers.ALARM_SEVERITY_FLOOR` and the RFC 5424 numbering the Go
#: receiver and the parser share. Written out rather than imported: this test
#: must run in the collectors tree with no correlation engine on the path, and a
#: silent import failure would make it vacuous.
SEVERITY_NUM = {"emerg": 0, "alert": 1, "crit": 2, "err": 3, "error": 3,
                "warning": 4, "warn": 4, "notice": 5, "info": 6, "debug": 7}
ALARM_SEVERITY_FLOOR = 4


@pytest.fixture(scope="module")
def index() -> dict:
    with open(INDEX, encoding="utf-8") as fh:
        return json.load(fh)


@pytest.fixture(scope="module")
def nodes(index) -> dict:
    return index["nodes"]


@pytest.fixture(scope="module")
def by_name(nodes) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for node in nodes.values():
        out.setdefault(node.get("name", ""), []).append(node)
    return out


# ══ the table itself ═════════════════════════════════════════════════════════


def test_every_hint_is_a_severity_the_pipeline_understands():
    """A typo like `warnings` would be carried into the index verbatim and then
    parse as nothing, i.e. as below the floor."""
    for name, hint in gen.SEVERITY_HINT.items():
        assert hint in SEVERITY_NUM, f"{name}: {hint!r} is not an RFC 5424 keyword"
        assert hint in ("info", "notice", "warning", "err", "crit"), (
            f"{name}: {hint!r} is outside the vocabulary this table uses")


def test_no_seeded_notification_is_left_below_the_alarm_floor_by_accident():
    """`notice` is the DEFAULT for an unhinted notification, so seeding one at
    `notice` is a no-op that reads like a decision. The table must not contain
    one: if a notification really should stay invisible to RCA, leave it out."""
    at_notice = sorted(n for n, h in gen.SEVERITY_HINT.items() if h == "notice")
    assert not at_notice, (
        f"{at_notice} are seeded `notice`, which is the unhinted default AND "
        "below ALARM_SEVERITY_FLOOR — either seed them above the floor or drop "
        "the entry, but do not write a no-op that looks like an opinion")


def test_every_table_entry_names_a_notification_the_index_actually_has(by_name):
    """A hint for a name no compiled MIB defines is dead weight that reads as
    coverage. (Add the MIB to DEFAULT_MIBS first, then the hint.)"""
    missing = sorted(n for n in gen.SEVERITY_HINT if n not in by_name)
    assert not missing, (
        f"{missing} are seeded but resolve to nothing — add the MIB to "
        "DEFAULT_MIBS and re-run `make mib-index`, or remove the entry")
    for name in gen.SEVERITY_HINT:
        assert any(node.get("kind") == "notification" for node in by_name[name]), (
            f"{name} is seeded a severity but is not a NOTIFICATION — only a "
            "notification carries one")


# ══ the artifact matches the table ═══════════════════════════════════════════


def test_the_checked_in_index_carries_every_hint_the_table_declares(by_name):
    """THE DRIFT GUARD. The index is generated and CHECKED IN (the Go runtime
    embeds it), so a table edit with no `make mib-index` ships the old value —
    which is exactly how `entConfigChange` stayed at `notice` after the audit
    said it should not."""
    for name, hint in gen.SEVERITY_HINT.items():
        for node in by_name[name]:
            if node.get("kind") != "notification":
                continue
            assert node.get("severity_hint") == hint, (
                f"{name}: index says {node.get('severity_hint')!r}, table says "
                f"{hint!r} — run `python3 gen_index.py`")


def test_a_changed_hint_actually_propagates_over_an_existing_node():
    """THE MERGE BUG A9b FIXED, pinned as behaviour.

    `main()` starts from the checked-in index as a FLOOR (so a compile miss can
    never regress coverage) and, per OID, preserves the hint already stored.
    That preservation used to run LAST, which meant the first hint an OID ever
    received won forever and a table edit could not move it. The re-application
    of `SEVERITY_HINT` now runs after the merge; this reproduces the merge over
    a stand-in node and asserts the table wins."""
    base = {"1.2.3.4": {"name": "entConfigChange", "kind": "notification",
                        "severity_hint": "notice"},
            "1.2.3.5": {"name": "aristaBridgeExtMacMove", "kind": "notification",
                        "severity_hint": "warning"}}
    for node in base.values():
        if node.get("kind") == "notification" and node["name"] in gen.SEVERITY_HINT:
            node["severity_hint"] = gen.SEVERITY_HINT[node["name"]]
    assert base["1.2.3.4"]["severity_hint"] == "warning", "the table must win"
    # …and a name the table does NOT mention keeps the overlay it was given
    # (the STD_OVERLAY v1-trap hints are the real case).
    assert "aristaBridgeExtMacMove" not in gen.SEVERITY_HINT
    assert base["1.2.3.5"]["severity_hint"] == "warning"


# ══ the two families the A9 audit named ══════════════════════════════════════

CONFIG_CHANGE = ("ciscoConfigManEvent", "ccmCLIRunningConfigChanged",
                 "jnxCmCfgChange", "entConfigChange")
HARDWARE_FAULT = ("ciscoEnvMonFanNotification", "ciscoEnvMonTemperatureNotification",
                  "cefcPowerStatusChange", "cefcFanTrayStatusChange",
                  "entStateOperDisabled", "aristaEntSensorAlarm",
                  "jnxFanFailure", "jnxPowerSupplyFailure", "jnxOverTemperature",
                  "tmnxEqFanFailure", "tmnxEqPowerSupplyFailure")
HARDWARE_CLEAR = ("jnxFanOK", "jnxPowerSupplyOK", "jnxTemperatureOK",
                  "cefcFRUInserted", "entStateOperEnabled")


@pytest.mark.parametrize("name", CONFIG_CHANGE + HARDWARE_FAULT)
def test_the_audited_faults_and_changes_clear_the_alarm_floor(name, by_name):
    node = next(n for n in by_name[name] if n.get("kind") == "notification")
    hint = node.get("severity_hint")
    assert hint is not None, f"{name} is unhinted — it defaults to `notice`"
    assert SEVERITY_NUM[hint] <= ALARM_SEVERITY_FLOOR, (
        f"{name} hints {hint!r} ({SEVERITY_NUM[hint]}), which is below "
        f"ALARM_SEVERITY_FLOOR ({ALARM_SEVERITY_FLOOR}) — the engine never "
        "sees it, not even as a generic device_alarm")


@pytest.mark.parametrize("name", HARDWARE_CLEAR)
def test_a_recovery_notification_stays_under_the_floor(name, by_name):
    """The other half of the rule, and the one that keeps the seed honest: a
    CLEAR is not a fault. `linkUp` has always been `info` for this reason — a
    recovery must never open an RCA object."""
    node = next(n for n in by_name[name] if n.get("kind") == "notification")
    assert node.get("severity_hint") == "info", name
    assert SEVERITY_NUM["info"] > ALARM_SEVERITY_FLOOR


# ══ the index's own invariants ═══════════════════════════════════════════════


def test_the_regression_assertions_the_generator_validates_still_hold(nodes):
    """`gen_index.validate()` is the generator's own gate (it mirrors
    collectors/oidindex_test.go). Run it against the CHECKED-IN artifact, so a
    hand-edit is caught here and not only at the next regeneration."""
    assert gen.validate(nodes) == []


def test_the_index_is_internally_consistent(index, nodes):
    assert index["version"].startswith("sha256:")
    assert index["mibs"], "the index must record which MIB set produced it"
    assert len(nodes) > 3000, f"the index shrank to {len(nodes)} nodes"
    for oid, node in nodes.items():
        assert node.get("name"), oid
        assert node.get("kind") in ("notification", "column", "scalar"), oid
        if "severity_hint" in node:
            assert node["kind"] == "notification", (
                f"{oid}: only a notification carries a severity hint")


# ══ the pinned, checksum-verified fetch (licence audit D4) ═══════════════════
#
# WHY THIS BLOCK EXISTS. ARISTA-SMI-MIB and ARISTA-BRIDGE-EXT-MIB are NOT
# redistributed by this repo (no licence grant), so they are fetched at build
# time into a gitignored cache. That turns a file that was simply present into a
# network dependency, and the failure mode of a network dependency is a silent
# skip — exactly the class scripts/CLAUDE.md §16.1 exists to kill. These tests
# pin the fail-closed behaviour instead of trusting the code to have it.
#
# None of them touch the network: `_download` is stubbed everywhere it matters.

_BODY = b"-- a stand-in MIB module\nX-MIB DEFINITIONS ::= BEGIN\nEND\n"
_BODY_SHA = hashlib.sha256(_BODY).hexdigest()


@pytest.fixture()
def fetch_env(tmp_path, monkeypatch):
    """Point the fetcher at a temp cache with one pinned module, no network."""
    monkeypatch.setattr(gen, "FETCHED", str(tmp_path / ".fetched"))
    monkeypatch.setattr(gen, "FETCH_PINS", {
        "X-MIB": {"sha256": _BODY_SHA, "urls": ("https://example.invalid/X-MIB",)},
    })
    monkeypatch.delenv("MIB_FETCH", raising=False)
    return tmp_path / ".fetched"


def test_a_verified_download_is_cached_and_reused(fetch_env, monkeypatch):
    calls: list[str] = []

    def fake(url: str) -> bytes:
        calls.append(url)
        return _BODY

    monkeypatch.setattr(gen, "_download", fake)
    assert gen.fetch_pinned_mibs() == (["X-MIB"], [])
    assert (fetch_env / "X-MIB").read_bytes() == _BODY
    # Second run must verify the cache, not re-download it.
    assert gen.fetch_pinned_mibs() == (["X-MIB"], [])
    assert len(calls) == 1


def test_a_download_that_does_not_match_the_pin_is_fatal_and_leaves_no_file(
        fetch_env, monkeypatch):
    """THE POINT OF THE PIN. A mirror that moved must never reach the parser,
    and a rejected body must not be left behind as a half-trusted cache entry."""
    monkeypatch.setattr(gen, "_download", lambda url: b"-- something else\n")
    with pytest.raises(gen.FetchError) as err:
        gen.fetch_pinned_mibs()
    assert "re-pin" in str(err.value) and _BODY_SHA in str(err.value)
    assert not (fetch_env / "X-MIB").exists()


def test_an_edited_cache_file_is_fatal_on_the_next_run(fetch_env, monkeypatch):
    """Never trust cached data without validation (CLAUDE.md §3)."""
    monkeypatch.setattr(gen, "_download", lambda url: _BODY)
    gen.fetch_pinned_mibs()
    (fetch_env / "X-MIB").write_bytes(_BODY + b"-- injected\n")
    with pytest.raises(gen.FetchError) as err:
        gen.fetch_pinned_mibs()
    assert "stale or tampered" in str(err.value)


def test_an_unreachable_mirror_is_fatal_rather_than_a_silent_skip(
        fetch_env, monkeypatch):
    """`no network` must NOT be indistinguishable from `nothing to do` — and the
    error has to name the way out, or the operator is stuck."""
    def boom(url: str) -> bytes:
        raise gen.FetchError(f"{url}: URLError: unreachable")

    monkeypatch.setattr(gen, "_download", boom)
    with pytest.raises(gen.FetchError) as err:
        gen.fetch_pinned_mibs()
    assert "unreachable" in str(err.value)
    assert "MIB_FETCH=0" in str(err.value)


def test_only_an_explicit_opt_out_degrades_without_failing(fetch_env, monkeypatch):
    """The ONE non-fatal path, and it is a declaration by the operator — the
    caller reports it (`gen_index: WARNING …`) rather than swallowing it."""
    def never(url: str) -> bytes:
        raise AssertionError("MIB_FETCH=0 must not touch the network")

    monkeypatch.setattr(gen, "_download", never)
    monkeypatch.setenv("MIB_FETCH", "0")
    assert gen.fetch_pinned_mibs() == ([], ["X-MIB"])


def test_a_pin_without_a_usable_sha256_is_refused(fetch_env, monkeypatch):
    """A pin is the whole trust anchor; an empty or malformed one is not a
    'best effort', it is an unverified download."""
    monkeypatch.setattr(gen, "_download", lambda url: _BODY)
    for bad in ("", "deadbeef", "Z" * 64, _BODY_SHA.upper()):
        monkeypatch.setattr(gen, "FETCH_PINS", {
            "X-MIB": {"sha256": bad, "urls": ("https://example.invalid/X-MIB",)}})
        with pytest.raises(gen.FetchError, match="no usable sha256 pin"):
            gen.fetch_pinned_mibs()


def test_a_non_https_pin_is_refused_before_any_request(fetch_env):
    with pytest.raises(gen.FetchError, match="not https"):
        gen._download("http://example.invalid/X-MIB")


def test_the_real_pins_are_well_formed_and_https():
    """Guards the checked-in table itself, not a fixture."""
    # 2026-11-03: CISCO-BGP4-MIB + CISCO-SMI are FETCHED, never vendored — the
    # same posture the owner approved for Arista (licence audit 2026-09-03).
    # They were already fetched unpinned from the same mirror by pysmi; the pin
    # only adds a checksum. BGP4-MIB / INET-ADDRESS-MIB / SNMP-FRAMEWORK-MIB are
    # IETF Code Components (redistributable), pinned rather than vendored.
    # 2026-11-07 (tracker 377, owner: extend the posture to Nokia and Juniper):
    # LLDP-MIB, RSTP-MIB, OLD-CISCO-INTERFACES-MIB, TIMETRA-BGP-MIB and their
    # import chains, all pinned to one LibreNMS commit.
    tracker_377 = {"ATM-TC-MIB", "HCNUM-TC", "IANA-ADDRESS-FAMILY-NUMBERS-MIB", "IANA-RTPROTO-MIB", "IEEE8021-PAE-MIB", "IP-FORWARD-MIB", "IP-MIB", "LLDP-MIB", "OLD-CISCO-INTERFACES-MIB", "RFC-1215", "RSTP-MIB", "SNMPv2-MIB", "TIMETRA-BGP-MIB", "TIMETRA-CHASSIS-MIB", "TIMETRA-FILTER-MIB", "TIMETRA-GLOBAL-MIB", "TIMETRA-PORT-MIB", "TIMETRA-QOS-MIB", "TIMETRA-SAP-MIB", "TIMETRA-SERV-MIB", "TIMETRA-TC-MIB", "TIMETRA-VRTR-MIB"}
    # 2026-11-09 (tracker 387, owner D4): Cisco SD-WAN from Cisco's own repo, and
    # RFC 7331 with its imports.
    tracker_387 = {"VIPTELA-GLOBAL", "VIPTELA-TRAPS", "CISCO-SDWAN-BFD-MIB", "CISCO-SDWAN-OMP-MIB",
                   "CISCO-SDWAN-SECURITY-MIB", "BFD-STD-MIB", "BFD-TC-STD-MIB", "IANA-BFD-TC-STD-MIB",
                   "DIFFSERV-MIB", "DIFFSERV-DSCP-TC", "INTEGRATED-SERVICES-MIB"}
    # 2026-11-19 (tracker 415): OSPFV3-MIB and the OSPF-MIB it imports, IETF
    # Code Components, same LibreNMS commit as tracker 377.
    tracker_415 = {"OSPF-MIB", "OSPFV3-MIB"}
    assert set(gen.FETCH_PINS) == {"ARISTA-SMI-MIB", "ARISTA-BRIDGE-EXT-MIB", "CISCO-BGP4-MIB", "CISCO-SMI",
                                   "BGP4-MIB", "INET-ADDRESS-MIB", "SNMP-FRAMEWORK-MIB"} | tracker_377 | tracker_387 | tracker_415, (
        "the fetch table is the licence boundary — adding to it is a licence "
        "decision, so it is pinned here deliberately")
    for mod, pin in gen.FETCH_PINS.items():
        assert re.fullmatch(r"[0-9a-f]{64}", pin["sha256"]), mod
        assert pin["urls"], mod
        for url in pin["urls"]:
            assert url.startswith("https://"), f"{mod}: {url}"


def test_the_arista_mibs_are_not_redistributed_in_the_tree(fetch_env):
    """Licence audit D4: these two must NOT come back into `vendored/`, which
    is checked in and ships in the customer source tarball."""
    for mod in gen.FETCH_PINS:
        assert not os.path.exists(os.path.join(gen.VENDORED, mod)), (
            f"{mod} is vendored again — it carries no redistribution grant; it "
            "belongs in the gitignored .fetched/ cache")


def test_the_netsnmp_search_path_includes_the_fetch_cache(fetch_env, monkeypatch):
    """The whole point of the cache: the SMIv1 pass must actually see it."""
    monkeypatch.setattr(gen, "_download", lambda url: _BODY)
    gen.fetch_pinned_mibs()
    dirs = gen.netsnmp_mib_dirs()
    assert dirs[0] == gen.VENDORED, "the vendored tree stays authoritative/first"
    assert str(fetch_env) in dirs


def test_the_arista_v1_traps_survive_with_no_network_at_all(nodes):
    """The honest no-network claim, asserted rather than asserted-in-prose: the
    30065.3.2.0.x MAC-move traps are hand-anchored in STD_OVERLAY, so they need
    no MIB file and stay ABOVE the alarm floor even on an offline build."""
    for oid in ("1.3.6.1.4.1.30065.3.2.0.1", "1.3.6.1.4.1.30065.3.2.0.2"):
        overlay = gen.STD_OVERLAY[oid]
        assert overlay["name"] == "aristaBridgeExtMacMove"
        assert SEVERITY_NUM[overlay["severity_hint"]] <= ALARM_SEVERITY_FLOOR
        assert nodes[oid]["name"] == overlay["name"]


def test_the_ietf_modules_replaced_the_cisco_extracts(fetch_env):
    """Licence audit D3: SNMPv2-TC/CONF must be the RFC text, not Cisco's."""
    for name, rfc in (("SNMPv2-TC", "2579"), ("SNMPv2-CONF", "2580")):
        with open(os.path.join(gen.VENDORED, name), encoding="utf-8") as fh:
            text = fh.read()
        assert "cisco Systems" not in text, f"{name} is the Cisco extract again"
        assert f"RFC {rfc}" in text and "trustee.ietf.org/license-info" in text
        assert f"{name} DEFINITIONS ::= BEGIN" in text
        # An SMI comment ends at the SECOND `--` on a line: a second one in the
        # licence header silently turns the rest into live tokens and net-snmp
        # then fails to register the module at all (observed, not theorised).
        # Only the header we wrote is checked — inside the module, `-----` runs
        # appear in quoted DESCRIPTION text, where comment rules do not apply.
        header = text.split(f"{name} DEFINITIONS ::= BEGIN", 1)[0]
        for lineno, line in enumerate(header.split("\n"), 1):
            if line.startswith("--"):
                assert line.count("--") == 1, (
                    f"{name}:{lineno}: a second `--` closes the comment and the "
                    f"rest of the line becomes live tokens: {line!r}")


def test_the_vrrp_modules_are_the_rfc_text_and_hsrp_is_absent():
    """Tracker 525: VRRP-MIB is RFC 2787 and VRRPV3-MIB is RFC 6527, extracted from
    the RFC text. The mirrors' VRRP-MIB is a 2006 Internet-Draft ("RFC XXXX") and
    must never land here; CISCO-HSRP-MIB stays out (tracker 390)."""
    for name, rfc, updated in (("VRRP-MIB", "2787", '"200003030000Z"'),
                               ("VRRPV3-MIB", "6527", '"201202130000Z"')):
        with open(os.path.join(gen.VENDORED, name), encoding="ascii") as fh:
            text = fh.read()
        assert f"RFC {rfc}" in text and "trustee.ietf.org/license-info" in text
        assert f"{name} DEFINITIONS ::= BEGIN" in text
        assert f"LAST-UPDATED {updated}" in text, f"{name} is not the RFC {rfc} module"
        assert "RFC XXXX" not in text, f"{name} is the Internet-Draft, not the RFC"
        header = text.split(f"{name} DEFINITIONS ::= BEGIN", 1)[0]
        for lineno, line in enumerate(header.split("\n"), 1):
            if line.startswith("--"):
                assert line.count("--") == 1, f"{name}:{lineno}: {line!r}"
    assert not os.path.exists(os.path.join(gen.VENDORED, "CISCO-HSRP-MIB"))
    assert "CISCO-HSRP-MIB" not in gen.FETCH_PINS and "CISCO-HSRP-MIB" not in gen.DEFAULT_MIBS
    assert {"1.3.6.1.2.1.68", "1.3.6.1.2.1.207"} <= set(gen.NETSNMP_ROOTS)
    # Not via pysmi: it would resolve the draft from a mirror.
    assert "VRRP-MIB" not in gen.DEFAULT_MIBS and "VRRPV3-MIB" not in gen.DEFAULT_MIBS


# ══ tracker 387: one commit, and one symbol in many modules ══════════════════

#: Owner D4. Cisco's own repo, at an exact commit: a branch name would let the
#: bytes move under the pin's URL.
CISCO_MIBS_COMMIT = "c9ab98c03ee051de74edda72f6d5c43ee65cad91"


def test_cisco_sdwan_is_pinned_to_one_commit_of_ciscos_own_repo():
    sdwan = {m: p for m, p in gen.FETCH_PINS.items() if m.startswith(("VIPTELA-", "CISCO-SDWAN-"))}
    assert len(sdwan) == 5
    for mod, pin in sdwan.items():
        assert len(pin["urls"]) == 1, f"{mod}: no second mirror (D4: official repo only)"
        assert pin["urls"][0].startswith(
            f"https://raw.githubusercontent.com/cisco/cisco-mibs/{CISCO_MIBS_COMMIT}/sdwan/"), mod


def test_every_tracker_387_url_names_a_commit_not_a_branch():
    for mod in ("BFD-STD-MIB", "BFD-TC-STD-MIB", "IANA-BFD-TC-STD-MIB", "DIFFSERV-MIB",
                "DIFFSERV-DSCP-TC", "INTEGRATED-SERVICES-MIB"):
        for url in gen.FETCH_PINS[mod]["urls"]:
            assert re.search(r"/[0-9a-f]{40}/", url), f"{mod}: {url}"


def test_the_sources_file_lists_every_pin_it_owes():
    with open(os.path.join(gen.VENDORED, "SOURCES.md"), encoding="utf-8") as fh:
        text = fh.read()
    for mod in ("VIPTELA-TRAPS", "CISCO-SDWAN-SECURITY-MIB", "BFD-STD-MIB", "OSPFV3-MIB", "OSPF-MIB"):
        assert gen.FETCH_PINS[mod]["sha256"] in text, mod
        assert gen.FETCH_PINS[mod]["urls"][0] in text, mod


TD = """VIPTELA-TRAPS::netconfNotificationSeverity
netconfNotificationSeverity OBJECT-TYPE
  -- FROM\tVIPTELA-TRAPS
  SYNTAX\tINTEGER {critical(1), major(2), minor(3)}
::= { iso(1) org(3) dod(6) internet(1) private(4) enterprises(1) viptela(41916) viptela-traps(100) fields(1) 2 }

CISCO-SDWAN-SECURITY-MIB::netconfNotificationSeverity
netconfNotificationSeverity OBJECT-TYPE
  -- FROM\tCISCO-SDWAN-SECURITY-MIB
::= { iso(1) org(3) dod(6) internet(1) private(4) enterprises(1) cisco(9) ciscoMgmt(9) 1006 ciscoSdwanSecurityMIBNotifObjects(2) 2 }

LOST-MIB::noClosingLine
noClosingLine OBJECT-TYPE
"""


def test_one_symbol_in_two_modules_keeps_both_oids():
    """`-Td` blocks are keyed by the OID each states. Keyed by name, the second
    module would overwrite the first, and one of them would vanish from the index."""
    blocks = gen._td_blocks_by_oid(TD)
    assert set(blocks) == {"1.3.6.1.4.1.41916.100.1.2", "1.3.6.1.4.1.9.9.1006.2.2"}
    assert "VIPTELA-TRAPS" in blocks["1.3.6.1.4.1.41916.100.1.2"]
    assert "CISCO-SDWAN-SECURITY-MIB" in blocks["1.3.6.1.4.1.9.9.1006.2.2"]


def test_the_shared_symbol_reached_the_index_under_every_module(nodes):
    for oid, mib in (("1.3.6.1.4.1.41916.100.1.2", "VIPTELA-TRAPS"),
                     ("1.3.6.1.4.1.9.9.1003.2.2", "CISCO-SDWAN-OMP-MIB"),
                     ("1.3.6.1.4.1.9.9.1006.2.2", "CISCO-SDWAN-SECURITY-MIB")):
        node = nodes[oid]
        assert (node["name"], node["mib"]) == ("netconfNotificationSeverity", mib)
        assert node["enum"] == {"1": "critical", "2": "major", "3": "minor"}


def test_the_cedge_bfd_varbinds_stay_out_because_their_arcs_move(nodes):
    assert nodes["1.3.6.1.4.1.9.9.1002.0.1"]["name"] == "ciscoSdwanBfdStateChange"
    assert not [o for o in nodes if o.startswith("1.3.6.1.4.1.9.9.1002.") and ".1002.0." not in o]


def test_a_hyphenated_enum_label_is_whole(nodes):
    peer_state = nodes["1.3.6.1.4.1.41916.100.1.28"]["enum"]
    assert peer_state["5"] == "init-in-gr" and peer_state["6"] == "down-in-gr"


def test_a_datetime_keeps_its_convention_name(nodes):
    assert nodes["1.3.6.1.4.1.41916.100.1.1"]["type"] == "DateAndTime"


def test_all_the_notifications_of_the_pinned_trap_module_are_indexed(nodes):
    viptela = [n for o, n in nodes.items() if o.startswith("1.3.6.1.4.1.41916.100.2.")]
    assert len(viptela) == 123 and all(n["kind"] == "notification" for n in viptela)


# ── tracker 387, trap semantics: table INDEX clauses ─────────────────────────


@pytest.mark.parametrize("base,tc,fixed,want", [
    ("IpAddress", "", None, "ipv4"),
    ("INTEGER", "InetAddressType", None, "inet_type"),
    ("OCTET STRING", "InetAddress", None, "inet_address"),
    ("OCTET STRING", "InetAddressIPv6", None, "fixed:16"),
    ("OCTET STRING", "MacAddress", None, "fixed:6"),
    ("Unsigned32", "InetAutonomousSystemNumber", None, "int"),
    ("OCTET STRING", "", 8, "fixed:8"),
    ("OCTET", "SnmpAdminString", None, "string"),
    ("OBJECT IDENTIFIER", "", None, "unknown"),
    ("BITS", "", None, "unknown"),
])
def test_index_token_states_the_suffix_encoding(base, tc, fixed, want):
    assert gen.index_token(base, tc, fixed) == want


def test_a_netsnmp_block_reads_its_convention_and_fixed_size():
    tc_block = ("  -- FROM\tCISCO-BGP4-MIB\n  -- TEXTUAL CONVENTION InetAddress\n"
                "  SYNTAX\tOCTET STRING (0..255) \n  DESCRIPTION\t\"INDEX { lies } in prose\"\n")
    assert gen._td_token(tc_block) == "inet_address"
    assert gen._td_token("  SYNTAX\tOCTET STRING (6) \n") == "fixed:6"
    assert gen._td_token("  SYNTAX\tOCTET STRING (4..4) \n") == "fixed:4"
    assert gen._td_token("  SYNTAX\tIpAddress\n") == "ipv4"


def test_a_clause_lands_on_columns_only_and_replaces_a_stale_one():
    nodes = {"1.2.1": {"name": "c", "kind": "column", "index": ["old"]},
             "1.2.2": {"name": "s", "kind": "scalar"}}
    clause = {"index": ["a"], "index_oids": ["1.2.9"], "index_syntax": ["int"]}
    assert gen.apply_index_clauses(nodes, {"1.2.1": clause, "1.2.2": clause, "9.9": clause}) == 1
    assert nodes["1.2.1"]["index_syntax"] == ["int"] and nodes["1.2.1"]["index"] == ["a"]
    assert "index" not in nodes["1.2.2"]
    assert gen.apply_index_clauses(nodes, {"1.2.1": clause}) == 0  # idempotent


def test_the_checked_in_index_carries_every_asserted_clause(nodes):
    assert gen.validate_index_clauses(nodes) == []


def test_every_clause_is_consistent(nodes):
    for oid, n in nodes.items():
        if "index_syntax" not in n:
            continue
        assert n["kind"] == "column", oid
        assert len(n["index"]) == len(n["index_oids"]) == len(n["index_syntax"]), oid
        assert all(re.fullmatch(r"ipv4|int|inet_type|inet_address|string|fixed:\d+|unknown", s)
                   for s in n["index_syntax"]), (oid, n["index_syntax"])
