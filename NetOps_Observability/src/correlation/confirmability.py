# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Signature confirmability audit (#98 Phase 3) — for every enabled signature,
compute the MAXIMUM verdict it can realistically reach with the producers that
exist today, and why.

The coverage gate (coverage.py) validates the first contract boundary — every
referenced kind has a producer or a classified gap. This module validates the
next one: *can the signature actually reach its intended verdict?* A template
can be fully "covered" and still be stuck at suspected forever because its only
corroborators share one modality class, or because the second modality grounds
on an entity the app object never joins (the passive-flow/interface problem).

"Demo-ready" has a precise meaning here: real collector-shaped input can travel
the actual pipeline and reach the expected verdict with correct evidence
independence. The audit does NOT weaken any verdict rule to look better —
it reports the gate the engine actually applies (verdicts.py: ≥2 independent
modality classes to confirm).

Run ``python3 confirmability.py`` to write build/reports/
signature_confirmability.{json,md} + producer_signature_reconciliation.md.

THE FIDELITY WEIGHTING RULE (A7 — flag ``CORR_FIDELITY_WEIGHTING``, default OFF)
================================================================================
This module answers "can this signature confirm, with the producers that exist?"
The parser programme adds the other half of the same question: **is the evidence
that would confirm it EVIDENCED?** Every signal now carries ``attrs.fidelity``
(W1b/A3; the evidence bus passes it through, T2b) — the telemetry-catalog ladder
for the rule that classified it. The catalog README states the product truth:
*validated fidelity is the product truth — not vendor documentation.* This is
that sentence, made mechanical:

  A signal whose fidelity is ``doc_claimed`` — the grammar exists because a
  VENDOR DOC says the line looks like that, and nobody has ever seen the device
  emit it — COUNTS TOWARD SUPPORT and NEVER TOWARD CONFIRMATION.

  * SUPPORT means everything it does today: it attaches to the object, it
    satisfies clauses, it drives coverage and confidence, it can make an object
    ``suspected``, and it is shown in the evidence log. Nothing is hidden and
    nothing is dropped — "prefer still analyzing over an unsupported cause"
    (INVARIANTS §10a) cuts the same way here: a weakly-evidenced rule must not
    silence the analysis, only the claim of proof.
  * CONFIRMATION means the independent cross-modality pair of `verdicts.assess`.
    That pair must consist of signals with fidelity ∈ {``code``,
    ``lab_validated``, ``live_validated``}. An object whose confirmation rests
    on ``doc_claimed`` evidence is capped at ``suspected``, with the verdict
    reason naming the gap: "evidence from unvalidated parser rules: <rule ids>".

  ``code`` COUNTS AS VALIDATED, and that is a deliberate, stated position: it is
  a hand-written, tested branch — including the catalog rows migrated from those
  branches — with a fixture behind it, so the grammar is evidenced by our own
  code rather than by a vendor's PDF. It is the honest floor, not a promotion:
  the catalog can later DEMOTE a row to ``doc_claimed`` to shadow it out of
  confirmation, and that demotion is a catalog edit, not a parser edit.
  ``shadow`` rows emit nothing at all, so they never reach a verdict.

  A signal that declares NO fidelity (a metric episode, a probe, a flow, a cloud
  API record — no parser ran) makes no claim and is unaffected. A signal that
  declares a value OUTSIDE the ladder fails closed to unvalidated.

WHERE IT LIVES. The vocabulary and the pure predicates are in ``signals.py``
(``fidelity_of`` / ``is_validated_fidelity`` / ``validated_signals`` /
``unvalidated_rule_ids`` / ``fidelity_min``) so the runtime and this audit read
ONE definition; the cap itself is applied in ``scoring.score_template``, beside
the #94 physical-layer cap, because that is where the object's verdict gate is
computed. Surfaces: ``verdict.fidelity_gap`` (the rule ids that held back the
confirmation) and ``verdict.fidelity_min`` in the hypotheses/verdict block, the
``corr_fidelity_capped_total`` counter, and the ``/healthz`` fidelity_weighting
block. Tests: ``test_fidelity_weighting_a7.py``.

OPERATIONAL NOTE. The two surfaces are PRESENT-ONLY, but they are part of the
hypotheses blob, so FLIPPING the flag on a running deployment re-versions every
open object exactly once (a new blob = a new material hash). That is the
intended, visible cost of turning a verdict rule on; it is not a mid-flight
toggle.

WHAT THE RULE DOES **NOT** TOUCH. The structural verdict gate (tracker 157) is
upstream of the verdict and is never relaxed by it: an ungrounded template stays
refused whatever its evidence's fidelity. And this audit's own math is unchanged
— fidelity is a property of a RULE, not of a KIND, so the confirmable_now
ratchet (confirmability_baseline.json) neither moves nor should.
"""
from __future__ import annotations

import json
from pathlib import Path

from catalog import Catalog, Template, builtin_catalog
from coverage import (
    COLLECTION_PENDING,
    EMITTED_KINDS,
    NORMALIZATION_PENDING,
    classify_kind,
)
from scoring import BACKGROUND_KINDS
from signals import EVIDENCE_CLASS_BY_KIND, EntityType, ModalityClass
from verdicts import SUPPORT_PLANE_MODALITIES

# ── kind → modality class of its PRODUCTION producer ─────────────────────────
# The audit's ground truth for evidence-independence math. Completeness is
# CI-enforced (test_confirmability: every emitted kind must be mapped) so a new
# producer kind cannot enter unclassified; correctness is by review against the
# emit site (each entry mirrors the ModalityClass its producer stamps).
KIND_MODALITY: dict[str, ModalityClass] = {
    # active-probe lane (prober STAMP/synthetics; synthetic_normalize.py)
    "probe_loss": ModalityClass.ACTIVE_PROBE,
    "probe_rtt_anomaly": ModalityClass.ACTIVE_PROBE,
    "probe_loss_clear": ModalityClass.ACTIVE_PROBE,
    "synthetic_http_fail": ModalityClass.ACTIVE_PROBE,
    "synthetic_http_5xx": ModalityClass.ACTIVE_PROBE,
    "synthetic_http_4xx": ModalityClass.ACTIVE_PROBE,
    "synthetic_http_latency_high": ModalityClass.ACTIVE_PROBE,
    "synthetic_tls_fail": ModalityClass.ACTIVE_PROBE,
    "synthetic_dns_fail": ModalityClass.ACTIVE_PROBE,
    "synthetic_tcp_connect_fail": ModalityClass.ACTIVE_PROBE,
    "synthetic_timeout": ModalityClass.ACTIVE_PROBE,
    "synthetic_icmp_loss": ModalityClass.ACTIVE_PROBE,
    "synthetic_tcp_probe_fail": ModalityClass.ACTIVE_PROBE,
    "synthetic_cert_expired": ModalityClass.ACTIVE_PROBE,
    "synthetic_cert_expiring": ModalityClass.ACTIVE_PROBE,
    # passive-flow lane
    "flow_volume_anomaly": ModalityClass.PASSIVE_FLOW,
    "cloud_flow_log": ModalityClass.PASSIVE_FLOW,
    # cloud-edge fault lane: LB 5xx, WAF block, DNS NXDOMAIN are PASSIVE_FLOW
    # cloud-API observations (mirrors cloud_producers.CLOUD_KINDS). Consumed by
    # the P2 path-causality attributor AND the dependency-graph attribution
    # signatures (sig.ent.app.edge-*); registered here so the audit's
    # independence math counts a cloud-edge fault as a real (passive_flow)
    # witness rather than an unclassified kind.
    "cloud_lb_log": ModalityClass.PASSIVE_FLOW,
    "cloud_waf_log": ModalityClass.PASSIVE_FLOW,
    "cloud_dns_log": ModalityClass.PASSIVE_FLOW,
    # W1 (3.15.0): provider records (cloud_producers.CLOUD_KINDS).
    "cloud_arp_unresolved": ModalityClass.CONTROL_PLANE,
    "cloud_bgp_session_down": ModalityClass.CONTROL_PLANE,
    "cloud_route_count_drop": ModalityClass.CONTROL_PLANE,
    "cloud_gateway_blackhole_drop": ModalityClass.DEVICE_TELEMETRY,
    "cloud_gateway_no_route_drop": ModalityClass.DEVICE_TELEMETRY,
    "cloud_nat_port_exhaustion": ModalityClass.DEVICE_TELEMETRY,
    "provider_event": ModalityClass.MANAGEMENT_PLANE,
    # control-plane lane (syslog/trap/route events)
    "bgp_adjacency_change": ModalityClass.CONTROL_PLANE,
    # tracker 184 — BGP session churn / prefix pressure, from the device's own
    # syslog: the same observer class as the adjacency change it corroborates.
    "bgp_route_churn": ModalityClass.CONTROL_PLANE,
    "ospf_adjacency_change": ModalityClass.CONTROL_PLANE,
    "isis_adjacency_change": ModalityClass.CONTROL_PLANE,
    "routing_adjacency_change": ModalityClass.CONTROL_PLANE,
    "link_state_change": ModalityClass.CONTROL_PLANE,
    "stp_topology_change": ModalityClass.CONTROL_PLANE,
    "mac_flap": ModalityClass.CONTROL_PLANE,
    "evpn_mac_move": ModalityClass.CONTROL_PLANE,
    "vtep_state_change": ModalityClass.CONTROL_PLANE,
    "fhrp_state_change": ModalityClass.CONTROL_PLANE,
    "device_restart": ModalityClass.CONTROL_PLANE,
    "device_alarm": ModalityClass.CONTROL_PLANE,
    # A9 follow-up — the device reporting its own reconfiguration (syslog
    # %SYS-5-CONFIG_I / Junos UI_COMMIT, or the CONFIG-MAN/CFGMGMT trap). Same
    # observer class as every other thing the box says about itself, so it
    # SUPPORTS a control-plane story and can never be its independent second
    # plane — which is the honest reading of "the config changed and then it
    # broke".
    "device_config_change": ModalityClass.CONTROL_PLANE,
    "lldp_neighbor_change": ModalityClass.CONTROL_PLANE,
    "cloud_change": ModalityClass.CONTROL_PLANE,
    "cloud_audit": ModalityClass.CONTROL_PLANE,
    # IPsec/IKE tunnel state from the enterprise VPN gateway — control plane, but
    # an observer independent of the cloud API (ipsec:<gw>), so it corroborates.
    "ipsec_tunnel_status": ModalityClass.CONTROL_PLANE,
    # The gateway's off-tunnel check to the peer's public address — an active
    # measurement of the underlay (rides the default route, not the tunnel).
    "ipsec_underlay_status": ModalityClass.ACTIVE_PROBE,
    # device-telemetry lane (metric episodes; cloud health)
    "if_metric_anomaly": ModalityClass.DEVICE_TELEMETRY,
    # 3.7.0 kind split: the interface fault/state episodes (same lane, same class).
    "if_errors": ModalityClass.DEVICE_TELEMETRY,
    "if_discards": ModalityClass.DEVICE_TELEMETRY,
    "if_crc": ModalityClass.DEVICE_TELEMETRY,
    "if_state_anomaly": ModalityClass.DEVICE_TELEMETRY,
    "bgp_state_anomaly": ModalityClass.DEVICE_TELEMETRY,
    # Polled IGP adjacency state (tracker 222). Same class as the BGP metric
    # episode and deliberately NOT control-plane: it is a device-telemetry
    # OBSERVATION of the adjacency, independent of the syslog line that reports
    # the same transition, so the two can co-confirm.
    "igp_state_anomaly": ModalityClass.DEVICE_TELEMETRY,
    "device_resource_anomaly": ModalityClass.DEVICE_TELEMETRY,
    # 3.8.0: busy-poll CPU context (resource_dwell); no template reads it.
    "device_cpu_context": ModalityClass.DEVICE_TELEMETRY,
    # Tracker 387: trap recoveries and the standard BFD session kind. A clear is
    # never a node (build_nodes), so it adds nothing to a template's reachability.
    "device_resource_anomaly_clear": ModalityClass.DEVICE_TELEMETRY,
    # Significance PR 5b: the promoted A4 OSPF check is the POLLED lane's
    # (proactive.ospf.nbr_state_not_full, device_telemetry) — D7: one lane owns the
    # kind; the syslog twin (control_plane) stays shadow.
    "ospf_adjacency_not_full": ModalityClass.DEVICE_TELEMETRY,
    "ospf_adjacency_not_full_clear": ModalityClass.DEVICE_TELEMETRY,
    # Significance PR 5c: the promoted A4 BGP check is the POLLED lane's
    # (proactive.bgp.not_established, device_telemetry) — D7; the syslog twin
    # (proactive.bgp.adjacency_down_persisting, control_plane) stays shadow.
    "bgp_session_not_established": ModalityClass.DEVICE_TELEMETRY,
    "bgp_session_not_established_clear": ModalityClass.DEVICE_TELEMETRY,
    "controller_bfd_down_clear": ModalityClass.MANAGEMENT_PLANE,
    "controller_control_connection_loss_clear": ModalityClass.MANAGEMENT_PLANE,
    "bfd_session_flap": ModalityClass.CONTROL_PLANE,
    "bfd_session_flap_clear": ModalityClass.CONTROL_PLANE,
    # a tunnel and a health check as the device itself tells them
    "tunnel_down": ModalityClass.CONTROL_PLANE,
    "tunnel_down_clear": ModalityClass.CONTROL_PLANE,
    "tunnel_closed": ModalityClass.CONTROL_PLANE,
    "path_check_failed": ModalityClass.CONTROL_PLANE,
    "path_check_failed_clear": ModalityClass.CONTROL_PLANE,
    "path_check_degraded": ModalityClass.CONTROL_PLANE,
    "path_check_degraded_clear": ModalityClass.CONTROL_PLANE,
    # Tracker 380: device-lane link/adjacency recoveries (never a node).
    "link_state_change_clear": ModalityClass.CONTROL_PLANE,
    "bgp_adjacency_change_clear": ModalityClass.CONTROL_PLANE,
    "ospf_adjacency_change_clear": ModalityClass.CONTROL_PLANE,
    "isis_adjacency_change_clear": ModalityClass.CONTROL_PLANE,
    "routing_adjacency_change_clear": ModalityClass.CONTROL_PLANE,
    "vtep_state_change_clear": ModalityClass.CONTROL_PLANE,
    # Provider-reported cloud resource health/utilization (CloudWatch / Azure
    # Monitor). DEVICE_TELEMETRY: an INDEPENDENT observer class from the active
    # probes, so provider health + a synthetic app check can co-confirm a cloud
    # app fault — the gap that made cloud verdicts un-confirmable.
    "cloud_resource_anomaly": ModalityClass.DEVICE_TELEMETRY,
    "cloud_health": ModalityClass.DEVICE_TELEMETRY,
    # app-edge lane (#98 P5 — LB/proxy/ingress reporting its own counters;
    # attrs.lane="app_gateway", independent of probes and flows in the gate)
    "lb_5xx": ModalityClass.DEVICE_TELEMETRY,
    "lb_target_unhealthy": ModalityClass.DEVICE_TELEMETRY,
    "app_error_rate_high": ModalityClass.DEVICE_TELEMETRY,
    "app_latency_high": ModalityClass.DEVICE_TELEMETRY,
    "lb_4xx_high": ModalityClass.DEVICE_TELEMETRY,
    # NMS controller lane (management plane — corroborating, never self-confirming)
    "controller_tunnel_state": ModalityClass.MANAGEMENT_PLANE,
    "controller_bfd_down": ModalityClass.MANAGEMENT_PLANE,
    "controller_control_connection_loss": ModalityClass.MANAGEMENT_PLANE,
    "controller_device_unreachable": ModalityClass.MANAGEMENT_PLANE,
    "controller_policy_change": ModalityClass.MANAGEMENT_PLANE,
    # Significance PR 1: typed controller activity (no template reads any of them).
    "login_activity": ModalityClass.MANAGEMENT_PLANE,
    "ipsec_rekey": ModalityClass.MANAGEMENT_PLANE,
    "tloc_change": ModalityClass.MANAGEMENT_PLANE,
    "controller_activity": ModalityClass.MANAGEMENT_PLANE,
    # BFD AdminDown: the BFD-STD trap and NX-OS rows stamp control_plane, like
    # bfd_session_flap; the vManage relay of the same kind arrives management_plane.
    "bfd_admin_down": ModalityClass.CONTROL_PLANE,
    # Wireless state-transition lane (#128 — nms/wireless_events.go stamps
    # management_plane via_controller).
    "wireless_ap_down": ModalityClass.MANAGEMENT_PLANE,
    "wireless_ap_join_flap": ModalityClass.MANAGEMENT_PLANE,
    "wireless_radio_down": ModalityClass.MANAGEMENT_PLANE,
    # Tracker 442: a wireless recovery is a clear (never a node), like the others.
    "wireless_ap_down_clear": ModalityClass.MANAGEMENT_PLANE,
    "wireless_radio_down_clear": ModalityClass.MANAGEMENT_PLANE,
    # clock-skew meta-finding (log-time standard S5/R5): the PLATFORM is the
    # witness (it compared origin vs receive clocks) — management-plane, and
    # never engine-buffered, so it cannot lend a confirming plane to a fault.
    "clock_skew": ModalityClass.MANAGEMENT_PLANE,
    # active-verification lane (RCA spec item 8 — the verify engine's bounded
    # read-only check battery; verification_producer.py). Its own modality so
    # a device answer can be the independence gate's second source.
    "active_verification_result": ModalityClass.ACTIVE_VERIFICATION,
    "active_verification_healthy": ModalityClass.ACTIVE_VERIFICATION,
    # port rules (parser_rules.py syslog.port.*): the switch's own syslog.
    "transceiver_unsupported": ModalityClass.DEVICE_TELEMETRY,
    "dom_rx_power_low": ModalityClass.DEVICE_TELEMETRY,
    "dom_temperature_high": ModalityClass.DEVICE_TELEMETRY,
    "dom_lane_bias_anomaly": ModalityClass.DEVICE_TELEMETRY,
    "prefec_ber_rising": ModalityClass.DEVICE_TELEMETRY,
    "fec_corrected_rate_high": ModalityClass.DEVICE_TELEMETRY,
    "pcs_local_fault": ModalityClass.DEVICE_TELEMETRY,
    "pcs_remote_fault": ModalityClass.DEVICE_TELEMETRY,
    "pcs_deskew_fault": ModalityClass.DEVICE_TELEMETRY,
    "hi_ber_indication": ModalityClass.DEVICE_TELEMETRY,
    "link_down_no_light": ModalityClass.DEVICE_TELEMETRY,
    "link_flap_on_insert": ModalityClass.DEVICE_TELEMETRY,
    # derived events keep the class of the record they were read from.
    "bgp_peer_flap": ModalityClass.CONTROL_PLANE,
    "tunnel_flap": ModalityClass.MANAGEMENT_PLANE,
    "if_util_high": ModalityClass.DEVICE_TELEMETRY,
    "dns_latency_high": ModalityClass.ACTIVE_PROBE,
    "dns_failure_rate": ModalityClass.ACTIVE_PROBE,
    "wireless_channel_util_high": ModalityClass.MANAGEMENT_PLANE,
    "wireless_channel_util_high_clear": ModalityClass.MANAGEMENT_PLANE,
}

# Evidence-class bus lanes (T2b) register DECLARATIVELY: their modality is the
# one their `EvidenceClassSpec` stamps, read from the same registry the intake
# adapter reads, so the audit's independence math and the runtime Signal can
# never disagree. No class is named here — adding or removing a class is a
# registry edit, and this loop is unchanged either way.
KIND_MODALITY.update(
    {kind: spec.modality for kind, spec in EVIDENCE_CLASS_BY_KIND.items()})

# Kinds whose PRODUCTION signals can ground on an application/service entity
# (app:/host: tokens) so they can co-locate on an app-impact object. The
# synthetic lane resolves app identity (synthetic_normalize.resolve_app).
# flow_volume_anomaly joined in #98 Phase 4: flow_app_attribution.py +
# main._flush_flow_aggregator emit an app-grounded anomaly WHEN a confirming
# attribution source names the app (explicit metadata / appid fusion /
# operator prefix map) — unattributed flows stay interface-grounded and do
# not count toward app confirmation.
APP_GROUNDABLE_KINDS: frozenset[str] = frozenset(
    k for k in KIND_MODALITY if k.startswith("synthetic_")
) | frozenset({
    "flow_volume_anomaly",
    # app-edge lane (#98 P5): lb_normalize grounds on the app/service entity
    # with app:<slug> tokens by construction.
    "lb_5xx", "lb_target_unhealthy", "app_error_rate_high", "app_latency_high",
    "lb_4xx_high",
    # cloud lane: cloud_health is emitted ON the app entity (cloud_signal:
    # entity_type=app), and the edge-device fault kinds (LB access 5xx / WAF
    # block / SG-NACL reject / DNS failure) reach the app through the Service
    # Dependency Map — cloud_dependency.py builds tier→app RouteRelations +
    # flow-observed PathObservations that main.path_graph_inventory() merges
    # into the grounding view, so the device fault and the app symptom share ONE
    # object (plus cloud_signal's own app entity_tokens when the ingest event
    # names the app). This supersedes the earlier cloud_waf_log exclusion (the
    # web ACL grounds on a CLOUD_RESOURCE): the dependency edge is what carries
    # it to the app now, grounding-gated exactly like flow_volume_anomaly above —
    # a device fault with no dependency edge to the app stays resource-grounded
    # and does not count toward app confirmation.
    "cloud_health", "cloud_lb_log", "cloud_waf_log", "cloud_dns_log",
    "cloud_flow_log",
})

# App-impact domains whose objects ground on app/service entities, so a second
# modality only helps them if its producer can reach that entity.
APP_DOMAINS: frozenset[str] = frozenset({"ent.app"})

# Structured, ticketed exceptions for the P0 gate: matchable p0 signatures that
# cannot reach confirmed today and are ALLOWED to ship in that state, each with
# an owner and a target resolution. Anything not listed fails CI.
DEMO_CONFIRMABILITY_EXCEPTIONS: dict[str, dict] = {
    # ── Owner 2026-12-24 (W1): a count does not identify the instance ────────
    "sig.ent.middle-mile.private-interconnect-missing-prefix": {
        "reason": "the only event collected is a lower route count, which does not say which "
                  "prefix is gone",
        "owner": "correlix",
        "date_added": "2026-12-24",
        "target_resolution": "read the received prefixes and compare them with the expected list "
                             "(route_prefix_missing)",
    },
    "sig.ent.cloud.lb-probe-source-blocked": {
        "reason": "the only event collected is a count of rejected flows, which does not say that "
                  "the health check was one of them",
        "owner": "correlix",
        "date_added": "2026-12-24",
        "target_resolution": "match the rejected flow's source with the provider's health-check "
                             "ranges (fw_probe_denied)",
    },
    # ── Owner review 2026-12-28 (3.22.0): background readings and other ports confirm nothing ────
    "sig.ent.middle-mile.dia-egress-latency": {
        "reason": "the second observation was how much traffic the site's own port carries, which says nothing about the provider's delay",
        "owner": "correlix",
        "date_added": "2026-12-28",
        "target_resolution": "a trace that places the delay after the site's port, or a second place that sees the same delay on the same provider path",
    },
    "sig.ent.fabric.isis-adjacency-flap": {
        "reason": "the event names the neighbor and not the port, the readings come from the same router, and its processor load is background",
        "owner": "correlix",
        "date_added": "2026-12-28",
        "target_resolution": "the state of the same adjacency read from the router at the other end",
    },
    "sig.ent.access.mac-flap": {
        "reason": "the log and the port counters come from one switch, and how much traffic a port carries is background",
        "owner": "correlix",
        "date_added": "2026-12-28",
        "target_resolution": "the same address move reported by a second switch, or loss measured by a check through this switch",
    },
    "sig.ent.access.dns-local-resolver-failure": {
        "reason": "every collected event is a check; the processor load of the resolver is background",
        "owner": "correlix",
        "date_added": "2026-12-28",
        "target_resolution": "failed or slow answers counted by the resolver itself, which nothing collects yet",
    },
    "sig.ent.wireless.capwap-instability": {
        "reason": "nothing says which switch port feeds the access point, so a port reading cannot be tied to it",
        "owner": "correlix",
        "date_added": "2026-12-28",
        "target_resolution": "the access point's switch port from the inventory, or loss measured by a check through that access point",
    },
    # ── Owner review 2026-12-27: failed checks of one place name no cause ────
    "sig.ent.access.checking-side": {
        "reason": "all its evidence comes from one checking point, which shows that the checks "
                  "share something that failed, not what it is or where",
        "owner": "correlix",
        "date_added": "2026-12-27",
        "target_resolution": "an event of the site's own gateway or first hop at the same time names "
                             "the cause, and a signature of that event leads instead",
    },
    # ── Owner D1 (2026-11-11): management_plane supports, never anchors ──────
    # Each of these reached confirmed on a controller relay + ONE measurement
    # plane. Under D1 the pair must be two measurement-plane witnesses, so their
    # best verdict drops to suspected (confirmable_now 32 → 29, owner decision
    # recorded in the baseline file). Lab fact behind the decision: every
    # confirmed object of the week before rested on a support plane.
    "sig.ent.wan-edge.sdwan-tunnel-controller-corroborated": {
        "reason": "owner D1: its only measurement plane is the optional probe/tunnel "
                  "clause (active_probe); the controller's tunnel/BFD report is "
                  "management_plane and may support but never anchor, so the "
                  "verdict caps at suspected",
        "owner": "correlix",
        "date_added": "2026-11-11",
        "target_resolution": "NMS-first T2 (docs/design/NMS_FIRST_PLAN_2026-10-24.md): "
                             "each edge's own BFD observation as its own witness, or a "
                             "second measurement plane (device telemetry on the tunnel's "
                             "underlay interface) in the template",
    },
    "sig.ent.wireless.ap-down-power": {
        "reason": "owner D1: the AP-down report is the WLC's (management_plane), so "
                  "the uplink port's link_state_change is the only anchor-eligible "
                  "plane — one measurement plane caps at suspected",
        "owner": "correlix",
        "date_added": "2026-11-11",
        "target_resolution": "wireless Phase 9 (on hold): a reach probe against the "
                             "AP management address, or PoE telemetry from the "
                             "uplink switch, as the second measurement plane",
    },
    "sig.ent.wireless.ap-software-fault": {
        "reason": "this family is diagnosed by the ABSENCE of the second "
                  "witness — the uplink port staying up is what separates an "
                  "AP-side fault from power/cable. Its only positive evidence "
                  "is therefore the controller (management plane), and the "
                  "suspected cap is the honest ceiling by construction",
        "owner": "correlix",
        "date_added": "2026-07-26",
        "target_resolution": "wireless Phase 9 (live validation): an active "
                             "reach probe against the AP mgmt address can be "
                             "the confirming second modality once a real AP "
                             "exists to validate the probe path against",
    },
    "sig.ent.wireless.wlc-failover": {
        "reason": "a controller failover's only witness today IS the management "
                  "plane (the WLC reporting its own member states), so the "
                  "verdict correctly caps at suspected — the report's B2 "
                  "finding: controller-alone-cannot-confirm is by design, and "
                  "for THIS fault family the second witness does not exist "
                  "until AP-uplink switch telemetry or an AP-join storm from "
                  "a second observer corroborates",
        "owner": "correlix",
        "date_added": "2026-07-26",
        "target_resolution": "wireless Phase 4+: corroborate via the AP-join "
                             "flap burst on device_telemetry (uplink switch "
                             "ports of re-joining APs) or a platform probe "
                             "against the failed member's mgmt address",
    },
    "sig.ent.cloud.region-degradation": {
        "reason": "became MATCHABLE via the #98 P5 lb_5xx lane, but its "
                  "required control_plane modality has no producer path among "
                  "its referenced kinds (cloud_gw_anomaly collection-pending; "
                  "cloud_health_event is a declared normalization gap — the "
                  "phenomenon flows as cloud_health) → verdict caps at suspected",
        "owner": "correlix",
        "date_added": "2026-07-09",
        "target_resolution": "resolve the cloud_health_event vocabulary mismatch "
                             "(NORMALIZATION_PENDING #81) or add a control-plane "
                             "witness kind to the template",
    },
    "sig.ent.wan-edge.sdwan-control-connection-loss": {
        "reason": "matchable since 2026-11-11 (its mandatory kind used to be the "
                  "producer-less sdwan_control_down). One edge losing its control "
                  "connections is ONE transition: the edge's own syslog/trap "
                  "(control_plane at runtime) and the controller's relay of it are "
                  "the same box, and this audit maps the kind to management_plane "
                  "only (one class per kind), so no independent second plane exists",
        "owner": "correlix",
        "date_added": "2026-11-11",
        "target_resolution": "an independent witness of the edge's transport "
                             "(a platform probe of the edge, or the underlay "
                             "interface episode) as an optional clause",
    },
    "sig.ent.wan-edge.sdwan-controller-unreachable": {
        "reason": "capped by design (allow_root_cause_confirmed=false): the "
                  "edges agreeing they lost the controller says the sessions "
                  "died, not that the controller itself failed rather than a "
                  "shared path to it — 'possibly because of this controller'. "
                  "No producer observes the controller itself from an "
                  "independent plane, and no contrast (the edges' surviving "
                  "controller sessions) reaches the bus",
        "owner": "correlix",
        "date_added": "2026-11-11",
        "target_resolution": "NMS-first T2 (per-edge witnesses relayed by the "
                             "controller) plus a direct reachability probe of "
                             "the controller",
    },
    # Coverage Group A (2026-12-24): these became matchable when their missing event
    # was derived from telemetry already collected. None can be confirmed yet, and
    # that is the honest ceiling: each rests on one kind of measurement.
    "sig.ent.wan-edge.routing-instability": {
        "reason": "the flap is read from the router's own session log (control_plane) and every other clause it names is uncollected, so nothing independent can agree",
        "owner": "correlix", "date_added": "2026-12-24",
        "target_resolution": "a path-change event from the path collector, or the polled BGP session state as an optional clause",
    },
    "sig.ent.internet.dns-impairment": {
        "reason": "the lookup time and the failed web check are the same prober's active measurement; nothing else it names is a second kind",
        "owner": "correlix", "date_added": "2026-12-24",
        "target_resolution": "resolver telemetry (query latency and failure rate reported by the resolver itself)",
    },
    "sig.ent.wan-edge.tunnel-mtu-blackhole": {
        "reason": "nothing measures yet whether the loss depends on packet size, and the tunnel flap is the controller's report (management_plane), which supports and never anchors (owner D1)",
        "owner": "correlix", "date_added": "2026-12-24",
        "target_resolution": "a size-dependent loss measurement across the tunnel (DF-bit probes), Group C",
    },
    "sig.ent.wan-edge.sdwan-tunnel-degraded": {
        "reason": "it requires a control_plane witness, and the tunnel flap arrives relayed by the controller (management_plane)",
        "owner": "correlix", "date_added": "2026-12-24",
        "target_resolution": "NMS-first T2: each edge's own BFD observation as its own witness",
    },
    "sig.ent.wireless.rf-co-channel-interference": {
        "reason": "airtime is the wireless controller's own reading (management_plane); a controller alone never confirms (owner D1)",
        "owner": "correlix", "date_added": "2026-12-24",
        "target_resolution": "client retry rate, or a neighbouring access point's scan of the same channel, as a second measurement",
    },
    # Owner 2026-11-25 (ENGINE_SEMVER 3.9.0).
    "sig.ent.wan-edge.sdwan-controller-resource-sustained": {
        "reason": "its anchor reads `node_role=controller`, which only the "
                  "controller connector states (management_plane): the "
                  "controller node's sustained CPU / memory is relayed by its "
                  "manager, a support plane that never anchors (owner D1), and "
                  "the optional edge control-loss clause is the same relay. The "
                  "suspected ceiling is honest until a measurement plane sees "
                  "the controller itself",
        "owner": "correlix",
        "date_added": "2026-11-25",
        "target_resolution": "tracker 492(c): the controller node's own trap / "
                             "syslog / SNMP CPU (device_telemetry) stating its "
                             "role from the registry, so a measurement plane "
                             "anchors the same clause",
    },
}


#: Counters and states read from one port, and every kind that can name the port it is about.
PORT_READINGS: frozenset[str] = frozenset(k for k in EMITTED_KINDS if k.startswith("if_"))
PORT_KINDS: frozenset[str] = PORT_READINGS | {
    k for k in EMITTED_KINDS if k.startswith(("dom_", "port_", "prefec_", "fec_", "optical_"))} | {
    "link_state_change", "stp_topology_change"}


def _kind_may_anchor(kind: str) -> bool:
    """The audit's view of verdicts.plane_may_anchor, per KIND: a measurement
    plane anchors; a support plane never does (no exception since 2026-12-02)."""
    m = KIND_MODALITY.get(kind)
    if m is None:
        return False
    return m not in SUPPORT_PLANE_MODALITIES


def _clause_kinds(t: Template, optional: bool) -> list[frozenset[str]]:
    return [c.kinds() for c in t.requires if c.optional is optional]


def audit_template(t: Template) -> dict:
    """One signature's confirmability row (see module docstring for semantics)."""
    required = _clause_kinds(t, optional=False)
    optional = _clause_kinds(t, optional=True)
    all_kinds: frozenset[str] = frozenset().union(*required, *optional) if (required or optional) else frozenset()
    available = all_kinds & EMITTED_KINDS
    missing = all_kinds - EMITTED_KINDS

    matchable = all(clause & EMITTED_KINDS for clause in required)
    # 3.7.0: a `context` clause's kinds support the rank but are never a verdict
    # witness (scoring.score_template), so they give no modality / plane here —
    # unless another, witness-bearing clause also names them.
    # 3.22.0: beside the required events, a background kind never is one either, and a port
    # reading only where a required event can name a port (scoring._on_the_same_port).
    optional_witness = frozenset().union(*(c.kinds() for c in t.requires if c.optional and not c.context)) \
        - BACKGROUND_KINDS
    if not any(c.kinds() & PORT_KINDS and c.entity_type in (None, EntityType.INTERFACE)
               for c in t.requires if not c.optional):
        optional_witness -= PORT_READINGS
    witness_kinds = frozenset().union(*required) | optional_witness
    available = available & witness_kinds
    # 3.15.0: a required event known only as a count never confirms (scoring._only_counted).
    only_counted = any(hit and hit <= set(t.indicative_kinds) for hit in (c & EMITTED_KINDS for c in required))
    modalities = {KIND_MODALITY[k] for k in available if k in KIND_MODALITY}

    # required_modalities is a verdict CAP in the engine (scoring.py →
    # verdicts.assess over ALL matched signals, optional clauses included):
    # a demanded modality with no producer path among the referenced kinds
    # means the signature can match but never confirm.
    req_modalities_ok = all(
        any(KIND_MODALITY.get(k) is m for k in available)
        for m in t.required_modalities
    )

    # Independence math mirrors verdicts.py conservatively: confirmation needs
    # ≥2 distinct modality classes. For app-domain signatures the 2nd modality
    # must additionally come from a kind that can ground on the app entity.
    app_domain = t.domain in APP_DOMAINS
    groundable_modalities = {
        KIND_MODALITY[k] for k in available
        if k in KIND_MODALITY and (not app_domain or k in APP_GROUNDABLE_KINDS)
    }
    effective_modalities = groundable_modalities if app_domain else modalities
    # Owner D1 (verdicts.plane_may_anchor): the confirming pair needs two
    # MEASUREMENT planes. A support plane (management_plane; security too,
    # though no security kind reaches the engine since 3.12.0) still counts
    # above, never toward the pair.
    anchor_modalities = {
        KIND_MODALITY[k] for k in available
        if k in KIND_MODALITY and _kind_may_anchor(k)
        and (not app_domain or k in APP_GROUNDABLE_KINDS)
    }

    if not matchable:
        max_verdict = "not_matchable"
        if any(k in NORMALIZATION_PENDING for k in missing):
            status = "normalization_pending"
        elif any(k in COLLECTION_PENDING for k in missing):
            status = "collection_pending"
        else:
            status = "not_matchable"
    elif not req_modalities_ok:
        # matches, but a demanded modality has no producer path → verdict capped.
        max_verdict, status = "suspected", "modality_mismatch"
    elif only_counted:
        max_verdict, status = "suspected", "count_only"
    elif len(effective_modalities) >= 2 and len(anchor_modalities) >= 2:
        max_verdict, status = "confirmed", "confirmable_now"
    elif len(effective_modalities) >= 2:
        # Two planes reach it, but one is a support plane (owner D1): the
        # agreement can support a suspicion, never anchor a confirmation.
        max_verdict, status = "suspected", "support_plane_only"
    elif len(modalities) >= 2 and app_domain:
        # a 2nd modality EXISTS but cannot reach the app entity — the honest
        # passive-flow/interface finding this audit exists to surface.
        max_verdict, status = "suspected", "entity_mismatch"
    else:
        max_verdict, status = "suspected", "suspected_only"

    return {
        "signature_id": t.id,
        "signature_name": t.title,
        "priority": t.demo_priority,
        "domain": t.domain,
        "required_kinds": sorted(frozenset().union(*required)) if required else [],
        "optional_kinds": sorted(frozenset().union(*optional)) if optional else [],
        "available_kinds": sorted(available),
        "missing_kinds": sorted(missing),
        "pending_collection_kinds": sorted(missing & frozenset(COLLECTION_PENDING)),
        "pending_normalization_kinds": sorted(missing & frozenset(NORMALIZATION_PENDING)),
        "producer_classes_available": sorted(m.value for m in modalities),
        "anchor_classes_available": sorted(m.value for m in anchor_modalities),
        "app_groundable_classes": sorted(m.value for m in groundable_modalities) if app_domain else None,
        "max_possible_verdict": max_verdict,
        "status": status,
        "demo_ready": status == "confirmable_now",
        # The template's OWN cap (allow_root_cause_confirmed=False), reported
        # beside the status and never folded into it. `status` and the ratchet
        # answer "can the producers that exist reach the gate?"; a deliberate cap
        # answers "should this family ever claim a cause?" (admin link change,
        # tracker 385; the physical-layer spdc families). Folding it in
        # would make every deliberate cap read as a producer regression.
        "confirm_capped": not t.allow_root_cause_confirmed,
    }


def audit(catalog: Catalog | None = None) -> list[dict]:
    cat = catalog or builtin_catalog()
    return [audit_template(t) for t in cat.enabled_templates()]


def reconciliation(catalog: Catalog | None = None) -> list[dict]:
    """Producer → kind → consumer table (report section A)."""
    cat = catalog or builtin_catalog()
    consumers: dict[str, list[str]] = {}
    for t in cat.enabled_templates():
        for c in t.requires:
            for k in c.kinds():
                consumers.setdefault(k, []).append(t.id)
    rows = []
    for kind in sorted(EMITTED_KINDS | frozenset(consumers)):
        rows.append({
            "kind": kind,
            "emitted": kind in EMITTED_KINDS,
            "modality": KIND_MODALITY[kind].value if kind in KIND_MODALITY else None,
            "app_groundable": kind in APP_GROUNDABLE_KINDS,
            "consuming_signatures": sorted(set(consumers.get(kind, []))),
            "class": classify_kind(kind, cat),
        })
    return rows


def _md_table(rows: list[dict], cols: list[str]) -> str:
    head = "| " + " | ".join(cols) + " |\n|" + "|".join("---" for _ in cols) + "|\n"
    body = ""
    for r in rows:
        body += "| " + " | ".join(
            ", ".join(v) if isinstance(v := r.get(c), list) else str(v)
            for c in cols
        ) + " |\n"
    return head + body


def write_reports(out_dir: str = "build/reports") -> list[str]:
    cat = builtin_catalog()
    rows, recon = audit(cat), reconciliation(cat)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written = []

    j = out / "signature_confirmability.json"
    j.write_text(json.dumps({"signatures": rows, "reconciliation": recon}, indent=1))
    written.append(str(j))

    by_status: dict[str, int] = {}
    for r in rows:
        by_status[r["status"]] = by_status.get(r["status"], 0) + 1
    md = out / "signature_confirmability.md"
    md.write_text(
        "# Signature confirmability\n\n"
        f"Status counts: `{json.dumps(by_status, sort_keys=True)}`\n\n"
        "## Signatures\n\n"
        + _md_table(rows, ["signature_id", "priority", "status", "max_possible_verdict",
                           "confirm_capped", "producer_classes_available", "pending_collection_kinds",
                           "pending_normalization_kinds"])
        + "\n## Producer ↔ signature reconciliation\n\n"
        + _md_table(recon, ["kind", "emitted", "modality", "app_groundable",
                            "class", "consuming_signatures"])
    )
    written.append(str(md))
    return written


if __name__ == "__main__":
    for path in write_reports():
        print(path)
