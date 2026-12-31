# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Significance PR 3 — the per-kind registry's CI totality gate (tracker 520).

The design's rule (owner decisions 2026-12-05): every kind the engine can receive has
a registry row and a fixture; an unmapped kind is Unknown; the registry digest is part
of the engine version (from PR 4 — exported only in PR 3).

"Every kind the engine can receive" is computed here from the lanes themselves, never
from a hand list, so a new kind on any lane fails this file until it has a row:
  * coverage.EMITTED_KINDS (producer pipeline + evidence bus);
  * the syslog / trap / port rule table (producers.RULES) and the `_clear` kind every
    row with `emit.clear_when` produces;
  * the cloud lane (cloud_producers.CLOUD_KINDS, the only kinds it accepts);
  * the controller lane: controller_events' entity table, the connectors' closed
    vocabulary (nms/generic.go genericKinds, which names every connector kind) and the
    wireless synthesis (nms/wireless_events.go), each with its `_clear`;
  * the A4 proactive checks (onset and `_clear`), the wireless onboarding episodes,
    the synthetic / app-edge normalizers and the app-identity enrichment kind.
"""
from __future__ import annotations

import os
import re
from collections.abc import Iterable

import pytest

import app_producers
import cloud_producers
import controller_events
import coverage
import engine
import lb_normalize
import proactive
import producers
import significance as S
import synthetic_normalize
import wireless_onboarding
from catalog import builtin_catalog
from signals import CLAUSE_ATTR_KEYS, EVIDENCE_BUS_KINDS

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.abspath(os.path.join(HERE, "..", ".."))
NMS = os.path.join(PROJECT, "src", "backend", "nms")

# Bump deliberately when a row changes (and say why in the PR): with CORR_SIGNIFICANCE on
# this digest is part of the engine version, so a row edit re-versions every open object.
# PR 4b moved it (f0da9b42… -> f1d9151b…): the D14 notes of cloud_bgp_session_up /
# cloud_vpn_tunnel_up now say the flag skips them, and probe_loss's D13 note names PR 4d.
# PR 4d moved it (f1d9151b… -> 75c14975…: probe_loss's D13 note) and tracker 532 moved it
# (rows security_alarm and security_login_failure added, controller_activity's evidence
# text); both together, train 2026-12-06c: 5d92fee7…. PR 5b moved it to 5838a873… (the
# ospf_adjacency_not_full note). PR 5b.1 moved it (5838a873… -> 6c8cb84b…): the same note
# now says 2-Way is bad where Full is required and the grace also reads sysUpTime.
# PR 5c moved it (6c8cb84b… -> 7bb10ae2…): the bgp_session_not_established row's
# prerequisite (bgpPeerAdminStatus is collected and gates the watch, D8) and note
# (promotable on the polled lane, no template, owner decision 4).
# FortiGate SD-WAN moved it (2026-12-31, cfd73383… -> f6f699c9…): rows tunnel_down,
# tunnel_closed, path_check_failed and path_check_degraded added, no other row changed.
# Polled tunnels moved it (2026-12-31, f6f699c9… -> bcd5730d…): controller_bfd_down and
# bfd_admin_down may also come from the metric lane, which reads the edge's own history.
REGISTRY_DIGEST_PIN = "bcd5730d894c39f1a58133c6eea323df4b271cc646e80b06d6ba5c2dcc38d517"


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _go_controller_vocabulary() -> frozenset[str]:
    """The kinds a connector may put on netops.controller_events. nms/generic.go's
    `genericKinds` is the closed vocabulary every connector shares (its comment: "the
    canonical kinds the engine's controller lane binds and the activity kinds"); its
    `kindX` identifiers are resolved from the connectors' const blocks. Wireless kinds
    come from the synthesis in nms/wireless_events.go."""
    generic = _read(os.path.join(NMS, "generic.go"))
    m = re.search(r"var genericKinds = map\[string\]bool\{(.*?)\n\}", generic, re.DOTALL)
    assert m, "nms/generic.go: genericKinds block not found — update this parser, do not skip"
    block = m.group(1)
    consts: dict[str, str] = {}
    for name in sorted(os.listdir(NMS)):
        if name.endswith(".go") and not name.endswith("_test.go"):
            for ident, val in re.findall(r"\b(kind[A-Z]\w*)\s*=\s*\"([a-z_]+)\"", _read(os.path.join(NMS, name))):
                consts[ident] = val
    kinds = set(re.findall(r'"([a-z][a-z0-9_]+)"\s*:\s*true', block))
    for ident in re.findall(r"\b(kind[A-Z]\w*)\s*:\s*true", block):
        assert ident in consts, f"nms/generic.go names {ident}, whose value this parser cannot find"
        kinds.add(consts[ident])
    wireless = _read(os.path.join(NMS, "wireless_events.go"))
    kinds |= set(re.findall(r'"(wireless_[a-z_]+)"', wireless)) - {"wireless_state"}
    # The parse must see the vocabulary, or the gate is vacuous.
    for anchor in ("controller_alarm", "login_activity", "bfd_admin_down", "link_state_change",
                   "wireless_ap_down"):
        assert anchor in kinds, f"Go controller vocabulary parse lost {anchor!r}"
    return frozenset(kinds)


def _with_clears(kinds: Iterable[str]) -> set[str]:
    out = set(kinds)
    out |= {k + "_clear" for k in kinds if not k.endswith("_clear")}
    return out


def receivable_kinds() -> dict[str, set[str]]:
    """kind → the lanes that can put it on the spine."""
    lanes: dict[str, set[str]] = {}

    def add(kinds: Iterable[str], lane: str) -> None:
        for k in kinds:
            lanes.setdefault(k, set()).add(lane)

    add(coverage.EMITTED_KINDS, "coverage.EMITTED_KINDS")
    add(EVIDENCE_BUS_KINDS, "evidence bus")
    add((r.kind for r in producers.RULES), "producers.RULES")
    add((r.kind + "_clear" for r in producers.RULES
         if r.emit is not None and getattr(r.emit, "clear_when", None) is not None), "producers.RULES clear_when")
    add(cloud_producers.CLOUD_KINDS, "cloud lane")
    controller = set(controller_events._ENTITY_BY_KIND) | _go_controller_vocabulary()
    controller |= set(controller_events._RETIRED_RECOVERY_KINDS.values())
    add(_with_clears(controller), "controller lane")
    add(_with_clears({c.kind for c in proactive.CHECKS}), "A4 proactive")
    add(wireless_onboarding.FAILURE_KIND_BY_PHASE.values(), "wireless onboarding")
    add(synthetic_normalize.SEMANTIC_KINDS, "synthetic")
    add(lb_normalize.LB_KINDS, "app edge")
    add({app_producers.APP_IDENTITY_KIND}, "app identity")
    add(set(producers.INTERFACE_METRIC_KINDS.values()), "metric lane")
    return lanes


RECEIVABLE = receivable_kinds()


def test_every_receivable_kind_has_a_row() -> None:
    """THE totality gate. A kind any lane can emit with no row reads Unknown at
    runtime; here it fails CI and says what to add."""
    missing = sorted(k for k in RECEIVABLE if not S.is_registered(k))
    assert not missing, (
        "kinds the engine can receive with no significance registry row:\n"
        + "\n".join(f"  {k}  (from: {', '.join(sorted(RECEIVABLE[k]))})" for k in missing)
        + "\nAdd a row to significance._ROWS for each: its class (fault / degradation / activity "
          "/ context / unknown), prerequisite, lifecycle, RCA role, the visibility flags, "
          "authority, severity source, scope, evidence, mapping confidence and fixture "
          "(recorded / synthetic with a path, or owed). A `<kind>_clear` needs only its base "
          "kind's row. Then update REGISTRY_DIGEST_PIN in this file.")


def test_no_row_for_a_kind_nothing_can_send() -> None:
    """The other direction: a row for a kind no lane can produce is dead weight that
    hides a typo. Rows are only for receivable kinds."""
    dead = sorted(k for k in S.REGISTRY if k not in RECEIVABLE)
    assert not dead, f"significance rows for kinds no lane emits: {dead}"


def test_lane_inventory_is_not_vacuous() -> None:
    assert len(RECEIVABLE) > 150, len(RECEIVABLE)
    assert len(S.REGISTRY) >= 130, len(S.REGISTRY)
    for lane_kind in ("cloud_bgp_session_down", "pcs_local_fault", "bgp_session_not_established",
                      "wireless_onboarding_key_failure", "app_identity", "controller_alarm_clear"):
        assert lane_kind in RECEIVABLE, lane_kind


@pytest.mark.parametrize("kind", sorted(S.REGISTRY))
def test_every_row_declares_its_fixture(kind: str) -> None:
    """Every row has a fixture: recorded / synthetic with a path that exists (a synthetic
    fixture must name the kind), or explicitly owed."""
    row = S.REGISTRY[kind]
    if row.fixture_status is S.FixtureStatus.OWED:
        assert row.fixture == ""
        return
    path = os.path.join(PROJECT, row.fixture)
    assert os.path.isfile(path), f"{kind}: fixture {row.fixture} does not exist"
    if row.fixture_status is S.FixtureStatus.SYNTHETIC:
        token = row.fixture_names or kind
        assert token in _read(path), f"{kind}: synthetic fixture {row.fixture} never names {token!r}"


def test_owed_fixtures_are_few_and_listed() -> None:
    """Owed is allowed (the design shows it) but never silent: this list is the debt."""
    owed = sorted(k for k, r in S.REGISTRY.items() if r.fixture_status is S.FixtureStatus.OWED)
    assert owed == [
        "cloud_resource_health", "controller_health_score", "controller_inventory_context",
        "controller_topology_context", "pcs_remote_fault", "wireless_onboarding_assoc_failure",
        "wireless_onboarding_key_failure", "wireless_radar_event",
    ], owed


def test_unmapped_kind_is_unknown_and_opens_only_at_crit() -> None:
    from signals import Severity
    r = S.read("some_kind_nobody_registered")
    assert not r.registered and r.cls is S.SemanticClass.UNKNOWN
    assert not S.opening_eligible(r, Severity.HIGH)
    assert S.opening_eligible(r, Severity.CRIT)


def test_a_clear_of_a_registered_kind_is_a_clear_and_never_correlates() -> None:
    clears = sorted(k for k in RECEIVABLE if k.endswith("_clear"))
    assert clears
    for k in clears:
        r = S.read(k)
        assert r.registered and r.cls is S.SemanticClass.CLEAR, k
        assert not r.correlation_eligible, k
    assert S.read("not_a_kind_clear").cls is S.SemanticClass.UNKNOWN


def test_variants_key_only_on_closed_clause_attrs() -> None:
    for row in S.REGISTRY.values():
        for v in row.variants:
            assert v.attr in CLAUSE_ATTR_KEYS, (row.kind, v.attr)


def test_admin_link_variant_reads_like_the_engine() -> None:
    """Row 2: an operator's shutdown is activity; the same kind without the cause is
    the fault (row 1). Read through the scorer's bounded clause_attr."""
    for kind in ("link_state_change", "if_state_anomaly"):
        assert S.read(kind, {"link_cause": "admin"}).cls is S.SemanticClass.ACTIVITY
        assert S.read(kind, {"link_cause": "fault"}).cls is S.SemanticClass.FAULT
        assert S.read(kind, {}).cls is S.SemanticClass.FAULT
        assert S.read(kind, {"link_cause": 7}).cls is S.SemanticClass.FAULT  # malformed → no variant
    ctl = S.read("device_resource_anomaly", {"node_role": "controller"})
    assert ctl.cls is S.SemanticClass.DEGRADATION and ctl.rca is S.RcaRole.SUPPORT
    assert S.read("device_resource_anomaly", {"node_role": "edge"}).rca is S.RcaRole.ANCHOR


# The design's representative table, as far as a kind exists for the row today:
# (row, kind, attrs) -> (class, visibility, problem, rca).
_C, _V, _P, _R = S.SemanticClass, S.Visibility, S.ProblemEligibility, S.RcaRole
DESIGN_ROWS = [
    (1, "link_state_change", {}, (_C.FAULT, _V.SHOWN, _P.ALWAYS, _R.ANCHOR)),
    (2, "link_state_change", {"link_cause": "admin"}, (_C.ACTIVITY, _V.COLLAPSED, _P.NEVER, _R.CONTEXT)),
    (3, "bfd_session_flap", {}, (_C.FAULT, _V.SHOWN, _P.ALWAYS, _R.ANCHOR)),
    (4, "bfd_admin_down", {}, (_C.ACTIVITY, _V.HIDDEN, _P.NEVER, _R.CONTEXT)),
    (5, "bgp_adjacency_change", {}, (_C.FAULT, _V.SHOWN, _P.ALWAYS, _R.ANCHOR)),
    (6, "bgp_session_not_established", {}, (_C.FAULT, _V.SHOWN, _P.CONDITIONAL, _R.NONE)),
    (7, "ospf_adjacency_change", {}, (_C.FAULT, _V.SHOWN, _P.ALWAYS, _R.ANCHOR)),
    (9, "ipsec_rekey", {}, (_C.ACTIVITY, _V.HIDDEN, _P.NEVER, _R.CONTEXT)),
    (10, "tloc_change", {}, (_C.ACTIVITY, _V.COLLAPSED, _P.NEVER, _R.CONTEXT)),
    (11, "controller_control_connection_loss", {}, (_C.FAULT, _V.SHOWN, _P.ALWAYS, _R.ANCHOR)),
    (13, "device_resource_anomaly", {"node_role": "controller"},
     (_C.DEGRADATION, _V.SHOWN, _P.CONDITIONAL, _R.SUPPORT)),
    (14, "device_resource_anomaly", {}, (_C.DEGRADATION, _V.SHOWN, _P.CONDITIONAL, _R.ANCHOR)),
    (14, "device_cpu_context", {}, (_C.CONTEXT, _V.COLLAPSED, _P.NEVER, _R.CONTEXT)),
    (15, "if_crc", {}, (_C.DEGRADATION, _V.SHOWN, _P.CONDITIONAL, _R.ANCHOR)),
    (15, "if_errors", {}, (_C.DEGRADATION, _V.SHOWN, _P.CONDITIONAL, _R.ANCHOR)),
    (16, "probe_loss", {}, (_C.FAULT, _V.SHOWN, _P.CONDITIONAL, _R.ANCHOR)),
    (17, "probe_rtt_anomaly", {}, (_C.DEGRADATION, _V.SHOWN, _P.CONDITIONAL, _R.ANCHOR)),
    (18, "wireless_onboarding_auth_failure", {}, (_C.DEGRADATION, _V.COLLAPSED, _P.NEVER, _R.SUPPORT)),
    (20, "cloud_bgp_session_down", {}, (_C.FAULT, _V.SHOWN, _P.CONDITIONAL, _R.ANCHOR)),
    (21, "device_restart", {}, (_C.FAULT, _V.SHOWN, _P.ALWAYS, _R.ANCHOR)),
    (23, "login_activity", {}, (_C.ACTIVITY, _V.HIDDEN, _P.NEVER, _R.CONTEXT)),
    (25, "device_config_change", {}, (_C.ACTIVITY, _V.COLLAPSED, _P.NEVER, _R.CONTEXT)),
    (27, "controller_alarm", {}, (_C.UNKNOWN, _V.SHOWN_AT_HIGH, _P.CONDITIONAL, _R.NONE)),
    (27, "device_alarm", {}, (_C.UNKNOWN, _V.SHOWN_AT_HIGH, _P.CONDITIONAL, _R.NONE)),
]


@pytest.mark.parametrize(("row", "kind", "attrs", "want"), DESIGN_ROWS)
def test_design_representative_rows(row: int, kind: str, attrs: dict, want: tuple) -> None:
    r = S.read(kind, attrs)
    assert (r.cls, r.visibility, r.problem, r.rca) == want, f"design row {row}: {kind} {attrs}"


def test_impact_bearing_kinds_are_the_designs() -> None:
    """Measured impact: probe loss, synthetic failure, LB 5xx (design). Every one is
    a fault or degradation, so the shadow can count it."""
    impact = {k for k, r in S.REGISTRY.items() if r.impact_bearing}
    assert {"probe_loss", "probe_rtt_anomaly", "lb_5xx", "cloud_lb_log", "synthetic_http_fail",
            "synthetic_icmp_loss"} <= impact
    assert impact <= {k for k, r in S.REGISTRY.items()
                      if r.cls in (S.SemanticClass.FAULT, S.SemanticClass.DEGRADATION)}


def test_a4_sustained_kinds_are_the_proactive_checks() -> None:
    sustained = {k for k, r in S.REGISTRY.items() if r.sustained_state}
    assert sustained == {c.kind for c in proactive.CHECKS}


def test_significance_pr1_activity_kinds_are_activity() -> None:
    for kind in ("login_activity", "ipsec_rekey", "tloc_change", "bfd_admin_down", "controller_activity"):
        row = S.REGISTRY[kind]
        assert row.cls is S.SemanticClass.ACTIVITY and row.problem is S.ProblemEligibility.NEVER
        assert kind in coverage.INTENTIONAL_BLIND_KINDS


def test_the_engines_context_kinds_are_context() -> None:
    """The engine's existing 'context opens nothing' kinds are context rows, so the
    shadow's opening rule generalizes the live rules instead of contradicting them."""
    for kind in engine.CONTEXT_ONLY_KINDS:
        assert S.REGISTRY[kind].cls is S.SemanticClass.CONTEXT, kind


def test_template_consumed_kinds_have_an_rca_role() -> None:
    """A kind an enabled template requires may not be RCA-ineligible, and an ANCHORED
    clause's kinds must be able to anchor or support (catalog ⟂ registry agree)."""
    for t in builtin_catalog().enabled_templates():
        for c in t.requires:
            for k in c.kinds():
                row = S.REGISTRY.get(k)
                if row is None:
                    assert k not in RECEIVABLE, f"{t.id}: {k} is receivable but unregistered"
                    continue
                if not c.optional:
                    assert row.rca is not S.RcaRole.NONE, (t.id, k)
                if getattr(c, "anchor", False):
                    assert row.rca in (S.RcaRole.ANCHOR, S.RcaRole.SUPPORT), (t.id, k)


def test_d13_congestion_template_is_anchored_with_the_flag_on() -> None:
    """Coverage audit D13, fixed in PR 4d (stage [6]): the congestion template needs
    if_util_high (no producer emitted it until 2026-12-24), so unanchored a probe_loss (beside any
    drop) ranks it. The flag-on catalog makes that clause its anchor
    (catalog.SIGNIFICANCE_ANCHORS); since engine 3.15.0 the flag-off catalog does too. The behaviour is pinned by
    test_significance_adversarial.py::test_10_d13_loss_and_drops_no_longer_read_as_congestion."""
    import catalog
    import test_catalog
    tid = "sig.ent.wan-edge.congestion"
    assert catalog.SIGNIFICANCE_ANCHORS == {tid: "if_util_high"}
    # Emitted since coverage Group A (derived_events.py). The clause is still the anchor.
    assert "if_util_high" in coverage.EMITTED_KINDS
    on = builtin_catalog(significance=True).get(tid)
    off = builtin_catalog(significance=False).get(tid)
    assert on is not None and off is not None
    assert [c.kind for c in on.requires if c.anchor] == ["if_util_high"]
    assert [c.kind for c in off.requires if c.anchor] == ["if_util_high"]
    assert tid not in test_catalog.ANCHOR_PENDING
    note = S.REGISTRY["probe_loss"].note
    assert "D13" in note and "fixed in PR 4d" in note and "anchor" in note


def test_d14_cloud_up_kinds_are_clears_and_skipped_with_the_flag_on() -> None:
    """Coverage audit D14: the two cloud recoveries are CLEAR rows under non-`_clear`
    names. PR 4b: with CORR_SIGNIFICANCE on, build_nodes skips them like any `_clear`;
    off, they are still live nodes (3.12.0 behaviour). The rename is tracker 528."""
    assert S.CLEAR_ROW_KINDS == frozenset({"cloud_bgp_session_up", "cloud_vpn_tunnel_up",
                                           "cloud_arp_unresolved_clear"})
    for kind in ("cloud_bgp_session_up", "cloud_vpn_tunnel_up"):
        assert S.REGISTRY[kind].cls is S.SemanticClass.CLEAR
        assert "D14" in S.REGISTRY[kind].note
        assert kind in cloud_producers.CLOUD_KINDS
        window = (_sig_for_d14(kind),)
        assert [n.kind for n in engine.build_nodes(window)] == [kind]
        assert engine.build_nodes(window, skip_clear_rows=True) == ()


def _sig_for_d14(kind: str):  # type: ignore[no-untyped-def]
    from datetime import datetime, timezone

    from signals import (
        EntityType,
        ModalityClass,
        Observer,
        ObserverType,
        Severity,
        Signal,
        Source,
    )
    return Signal(tenant_id="t1", ts=datetime(2026, 12, 6, tzinfo=timezone.utc), source=Source.CLOUD,
                  kind=kind, observer=Observer(observer_id="aws", observer_type=ObserverType.CLOUD_API),
                  modality_class=ModalityClass.CONTROL_PLANE, entity_type=EntityType.CLOUD_RESOURCE,
                  entity_id="vgw-1:peer-a", severity=Severity.INFO, native_id=f"d14|{kind}")


def test_digest_is_stable_and_pinned() -> None:
    assert S.registry_digest() == S.REGISTRY_DIGEST
    assert S.REGISTRY_DIGEST == REGISTRY_DIGEST_PIN, (
        "the significance registry changed: if deliberate, set REGISTRY_DIGEST_PIN to "
        f"{S.REGISTRY_DIGEST} and say in the PR which rows moved")


def test_digest_moves_on_any_field_edit() -> None:
    from dataclasses import replace
    rows = dict(S.REGISTRY)
    rows["probe_loss"] = replace(rows["probe_loss"], visibility=S.Visibility.COLLAPSED)
    assert S.registry_digest(rows) != S.REGISTRY_DIGEST


def test_digest_joins_the_engine_version_only_with_the_flag_on(monkeypatch: pytest.MonkeyPatch) -> None:
    """PR 4b (3.13.0, plan decision 2): the registry digest and the rules revision are
    in the config hash ONLY with CORR_SIGNIFICANCE on. Off, a registry edit moves no
    object (nothing reads it) and the hash is the 3.12.0 one."""
    off, on = engine.EngineConfig(significance=False), engine.EngineConfig(significance=True)
    assert engine.ENGINE_SEMVER == "3.23.0"
    assert off.config_hash() == "d92aacb66561"
    assert on.config_hash() != off.config_hash()
    off_before, on_before = off.config_hash(), on.config_hash()
    monkeypatch.setattr(engine, "SIGNIFICANCE_REGISTRY_DIGEST", "0" * 64)
    assert off.config_hash() == off_before
    assert on.config_hash() != on_before
    monkeypatch.setattr(engine, "SIGNIFICANCE_REGISTRY_DIGEST", S.REGISTRY_DIGEST)
    monkeypatch.setattr(engine, "SIGNIFICANCE_RULES_REV", S.SIGNIFICANCE_RULES_REV + 1)
    assert off.config_hash() == off_before
    assert on.config_hash() != on_before


def test_registry_rejects_malformed_rows() -> None:
    from dataclasses import replace
    good = S.REGISTRY["probe_loss"]
    with pytest.raises(S.RegistryError):
        S._validate([good, good])
    with pytest.raises(S.RegistryError):
        S._validate([replace(good, authority=("nowhere",))])
    with pytest.raises(S.RegistryError):
        S._validate([replace(good, fixture_status=S.FixtureStatus.OWED)])
    with pytest.raises(S.RegistryError):
        S._validate([replace(good, variants=(S.Variant(attr="free_text", values=frozenset({"x"}),
                                                       reason="r"),))])
    with pytest.raises(S.RegistryError):
        S._validate([replace(good, cls=S.SemanticClass.CLEAR)])
