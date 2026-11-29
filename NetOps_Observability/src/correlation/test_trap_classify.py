# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Commit 3 — SNMP trap → control_plane normalization tests.

Proves the trap guardrail the architecture requires (Layer 1G + Layer 4D):

  * high-value, well-standardized traps (linkDown/Up, coldStart/warmStart, BGP
    transition) → ONE normalized control_plane signal bound to the same
    interface/peer entity model as metrics & syslog
  * an UNCLASSIFIED trap below the severity floor → None (kept searchable in
    OpenSearch, NEVER an RCA signal) — the anti-noise guardrail. Production defaults
    unknown OIDs to `notice` (snmptrap.go), which is below the floor.
  * an UNCLASSIFIED but MIB-flagged-SEVERE trap (warning+) → a generic `device_alarm`
    signal (#80 §4 generic-alarm keystone) — the safety net so no severe device
    alarm is a blind spot
  * handle_snmptrap counts received / normalized / dropped and never crashes
"""
import os
import re
import tempfile
import unittest
from datetime import datetime, timezone

import main
from producers import trap_control_signal
from signals import EntityType, ModalityClass, Source

NOW = datetime.now(timezone.utc)


def trap(**over):
    ev = {
        "_signal": "snmptrap",
        "timestamp": NOW.isoformat(),
        "device": "leaf1",
        "host": "172.40.40.21",
        "snmp_version": "2c",
        "authenticated": False,
        "trap_oid": "1.3.6.1.6.3.1.1.5.3",   # linkDown
        "trap_name": "linkDown",
        "severity": "warning",
        "varbinds": [
            {"oid": "1.3.6.1.2.1.2.2.1.1.7", "value": "7"},               # ifIndex
            {"oid": "1.3.6.1.2.1.31.1.1.1.1.7", "value": "Ethernet7"},    # ifName
        ],
    }
    ev.update(over)
    return ev


class TrapClassifyTest(unittest.TestCase):
    def test_linkdown_to_control_plane_interface(self):
        sig = trap_control_signal(trap(), "", NOW)
        self.assertIsNotNone(sig)
        self.assertEqual(sig.source, Source.TRAP)
        self.assertEqual(sig.modality_class, ModalityClass.CONTROL_PLANE)
        self.assertEqual(sig.kind, "link_state_change")
        self.assertEqual(sig.entity_type, EntityType.INTERFACE)
        # binds to the same identity the interface metrics use (device:ifName)
        self.assertEqual(sig.entity_id, "leaf1:Ethernet7")
        self.assertEqual(sig.attrs["state"], "down")

    def test_linkup_state(self):
        sig = trap_control_signal(
            trap(trap_oid="1.3.6.1.6.3.1.1.5.4", trap_name="linkUp"), "", NOW)
        self.assertEqual(sig.attrs["state"], "up")

    def test_interface_falls_back_to_ifindex(self):
        ev = trap(varbinds=[{"oid": "1.3.6.1.2.1.2.2.1.1.7", "value": "7"}])
        sig = trap_control_signal(ev, "", NOW)
        self.assertEqual(sig.entity_id, "leaf1:7")

    def test_coldstart_to_device_restart(self):
        sig = trap_control_signal(
            trap(trap_oid="1.3.6.1.6.3.1.1.5.1", trap_name="coldStart", varbinds=[]), "", NOW)
        self.assertEqual(sig.kind, "device_restart")
        self.assertEqual(sig.entity_type, EntityType.DEVICE)
        self.assertEqual(sig.entity_id, "leaf1")
        self.assertEqual(sig.attrs["restart"], "cold")

    def test_bgp_backward_transition_to_peer(self):
        ev = trap(trap_oid="1.3.6.1.2.1.15.7.2", trap_name="",
                  varbinds=[{"oid": "1.3.6.1.2.1.15.3.1.7.10.0.0.5", "value": "10.0.0.5"}])
        sig = trap_control_signal(ev, "", NOW)
        self.assertEqual(sig.kind, "bgp_adjacency_change")
        self.assertEqual(sig.entity_id, "leaf1:10.0.0.5")
        self.assertEqual(sig.attrs["state"], "down")

    def test_bgp_established_is_up(self):
        sig = trap_control_signal(
            trap(trap_oid="1.3.6.1.2.1.15.7.1", trap_name="", varbinds=[]), "", NOW)
        self.assertEqual(sig.attrs["state"], "up")

    def test_authenticated_flag_passthrough(self):
        sig = trap_control_signal(trap(authenticated=True), "", NOW)
        self.assertTrue(sig.attrs["authenticated"])

    def test_unknown_low_severity_trap_creates_no_signal(self):
        # an enterprise-specific / unclassified trap at notice (the production default
        # for an unknown OID) → searchable, no RCA signal (below the alarm floor).
        ev = trap(trap_oid="1.3.6.1.4.1.9.9.999.0.1", trap_name="enterpriseSpecific",
                  severity="notice", varbinds=[])
        self.assertIsNone(trap_control_signal(ev, "", NOW))

    def test_unknown_severe_trap_becomes_generic_device_alarm(self):
        # #80 §4 keystone: an unclassified trap the MIB flagged SEVERE (warning+) is
        # still real evidence → a generic device_alarm signal (device-scoped here, no
        # interface varbind), so a severe vendor alarm is never a blind spot.
        ev = trap(trap_oid="1.3.6.1.4.1.9.9.999.0.1", trap_name="enterpriseSpecific",
                  severity="critical", varbinds=[])
        sig = trap_control_signal(ev, "", NOW)
        self.assertIsNotNone(sig)
        self.assertEqual(sig.kind, "device_alarm")
        self.assertEqual(sig.modality_class, ModalityClass.CONTROL_PLANE)
        self.assertEqual(sig.entity_type, EntityType.DEVICE)
        self.assertEqual(sig.entity_id, "leaf1")
        self.assertEqual(sig.attrs["trap_oid"], "1.3.6.1.4.1.9.9.999.0.1")

    def test_vendor_bgp_trap_classifies_via_event_type(self):
        # Arista BGP trap: non-standard OID the standard checks miss, but the
        # NormalizedEvent envelope (#32) carries event_type → generic classify.
        ev = trap(
            trap_oid="1.3.6.1.4.1.30065.4.1.0.2", trap_name="aristaBgp4V2BackwardTransitionNotification",
            event_type="arista_bgp4_v2_backward_transition",
            varbinds=[{"oid": "1.3.6.1.4.1.30065.4.1.1.2.5", "name": "aristaBgp4V2PeerRemoteAddr", "value": "192.168.100.5"}],
        )
        sig = trap_control_signal(ev, "", NOW)
        self.assertIsNotNone(sig)
        self.assertEqual(sig.kind, "bgp_adjacency_change")
        self.assertEqual(sig.attrs["state"], "down")
        self.assertEqual(sig.entity_id, "leaf1:192.168.100.5")  # peer via resolved varbind name

    def test_missing_device_no_signal(self):
        self.assertIsNone(trap_control_signal(trap(device="", host=""), "", NOW))

    def test_raw_source_ip_is_not_a_phantom_device(self):
        # G2/C8: an unattributed trap must NOT fall back to the raw source IP — that
        # would form a phantom "172.40.40.21:Ethernet7" device that never correlates
        # with the real device. Unattributed → None (searchable, no RCA signal).
        self.assertIsNone(trap_control_signal(trap(device="", host="172.40.40.21"), "", NOW))


class HandleSnmptrapCountersTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.rows = []

        class FakeCH:
            async def insert(_self, table, rows, dedup_token=""):
                for r in rows:
                    self.rows.append({"_table": table, **r})

        # Snapshot the module globals this setUp forces (restored in
        # _restore_registry): a lane flag or a fake ClickHouse left behind
        # reconfigures every later test in the process.
        self._prev_lane = (main.ch, main.CORR_SIGNALS_ENABLED)
        main.ch = FakeCH()
        main.CORR_SIGNALS_ENABLED = True
        main.TRAPS_RECEIVED = main.TRAPS_NORMALIZED = main.TRAPS_DROPPED = main.TRAPS_UNATTRIBUTED = main.TRAPS_UNCLASSIFIED = main.TRAPS_WITHHELD = main.TRAPS_RECANON = 0
        # F-11: the snmptrap lane is registry-ANCHORED (like syslog/flows), so
        # these handler tests need the device→tenant registry to know leaf1 —
        # a KNOWN platform device (tenant "") that still processes as global.
        # The NAT-collapsed test's 192.0.2.120 stays a registry MISS on
        # purpose: it now drops via the identity_unattributable quarantine.
        self._tmp = tempfile.TemporaryDirectory()
        csv_path = os.path.join(self._tmp.name, "device_tenant.csv")
        with open(csv_path, "w", encoding="utf-8") as f:
            f.write("identity,tenant_id\nleaf1,\n")
        self._prev_registry = (main.TENANT_ENRICHMENT_FILE, main._tenant_map,
                               main._tenant_mtime)
        main.TENANT_ENRICHMENT_FILE = csv_path
        main._tenant_map = {}
        main._tenant_mtime = -1.0
        self.addCleanup(self._restore_registry)

    def _restore_registry(self):
        (main.TENANT_ENRICHMENT_FILE, main._tenant_map,
         main._tenant_mtime) = self._prev_registry
        main.ch, main.CORR_SIGNALS_ENABLED = self._prev_lane
        self._tmp.cleanup()

    async def test_classified_trap_creates_signal_and_counts(self):
        await main.handle_snmptrap(trap())
        await main.SIGNAL_BATCH.flush()  # drain the batched write path
        self.assertEqual(main.TRAPS_RECEIVED, 1)
        self.assertEqual(main.TRAPS_NORMALIZED, 1)
        self.assertEqual(main.TRAPS_DROPPED, 0)
        sigs = [r for r in self.rows if r["_table"] == "netops.corr_signals"]
        self.assertEqual(len(sigs), 1)
        self.assertEqual(sigs[0]["modality_class"], "control_plane")

    async def test_unknown_low_severity_trap_dropped_no_signal(self):
        await main.handle_snmptrap(
            trap(trap_oid="1.3.6.1.4.1.9.9.999.0.1", trap_name="enterpriseSpecific",
                 severity="notice", varbinds=[]))
        self.assertEqual(main.TRAPS_RECEIVED, 1)
        self.assertEqual(main.TRAPS_NORMALIZED, 0)
        # Unclassified is not a rejection: its own series, never traps_dropped
        # (CorrEventsDroppedRising reads *_dropped; 2026-11-29).
        self.assertEqual(main.TRAPS_UNCLASSIFIED, 1)
        self.assertEqual(main.TRAPS_DROPPED, 0)

    async def test_unattributed_trap_recovered_via_entity_resolver(self):
        # C8: G2a left device="" (e.g. discovery matched only mgmt IPs); the C7.1
        # EntityResolver knows INTERFACE IPs, so a trap from a device's interface IP
        # is recovered to the real device → a properly-bound RCA signal.
        from entity_resolver import EntityResolver
        resolver = EntityResolver.from_rows(
            devices=[], ifindex=[],
            interface_ips=[{"device": "leaf1", "ip": "10.0.12.1", "ifname": "Ethernet1"}])
        orig = main.cached_entity_resolver_all
        main.cached_entity_resolver_all = lambda: resolver
        try:
            await main.handle_snmptrap(trap(device="", host="10.0.12.1"))
        finally:
            main.cached_entity_resolver_all = orig
        await main.SIGNAL_BATCH.flush()  # drain the batched write path
        self.assertEqual(main.TRAPS_RECANON, 1)
        self.assertEqual(main.TRAPS_NORMALIZED, 1)
        sigs = [r for r in self.rows if r["_table"] == "netops.corr_signals"]
        self.assertEqual(len(sigs), 1)
        self.assertEqual(sigs[0]["entity_id"], "leaf1:Ethernet7")  # recovered → real device entity

    @staticmethod
    def _write_registry(body: str) -> None:
        with open(main.TENANT_ENRICHMENT_FILE, "w", encoding="utf-8") as f:
            f.write(body)
        main._tenant_map, main._tenant_mtime = {}, -1.0

    async def test_counter_split_each_no_signal_outcome_has_its_own_series(self):
        # 2026-11-29: traps_dropped ran at ~75% of traps_received on the lab and
        # CorrEventsDroppedRising ("events are being rejected") fired for good,
        # because every trap that made no signal was counted as dropped. Only a
        # REJECTION is dropped now; the no-signal outcomes are their own series.
        self._write_registry("identity,tenant_id\nleaf1,\n172.40.40.21,\n")
        declined_before = main.TRAPS_RECANON_DECLINED
        # A receiver that tried every rung and named nobody, from a registry-known
        # source → UNATTRIBUTED (searchable, no phantom device).
        await main.handle_snmptrap(trap(device="", attribution_basis="none"))
        # A known device, an OID no row classifies → UNCLASSIFIED.
        await main.handle_snmptrap(
            trap(trap_oid="1.3.6.1.4.1.9.9.999.0.1", trap_name="enterpriseSpecific",
                 severity="notice", varbinds=[]))
        # The receiver's class says the session never came up → WITHHELD.
        await main.handle_snmptrap(trap(
            trap_oid="1.3.6.1.2.1.15.0.2", trap_name="bgpBackwardTransition",
            event_type="bgp_backward_transition", varbinds=[],
            bgp={"peer_address": "192.0.2.9", "prev_state": "active", "state": "idle",
                 "transition_class": "never_established"}))
        self.assertEqual(
            (main.TRAPS_UNATTRIBUTED, main.TRAPS_UNCLASSIFIED, main.TRAPS_WITHHELD,
             main.TRAPS_DROPPED, main.TRAPS_NORMALIZED),
            (1, 1, 1, 0, 0))
        self.assertEqual(main.TRAPS_RECANON_DECLINED, declined_before + 1)
        ingest = main._health_payload()["ingest"]
        for key in ("traps_dropped", "traps_unattributed", "traps_unclassified", "traps_withheld"):
            self.assertIn(key, ingest)
        # CorrEventsDroppedRising selects counter=~".*_dropped": it must never
        # pick up a no-signal series.
        dropped = re.compile(r"^.*_dropped$")
        self.assertTrue(dropped.match("traps_dropped"))
        for key in ("traps_unattributed", "traps_unclassified", "traps_withheld"):
            self.assertIsNone(dropped.match(key), key)

    async def test_nat_collapsed_trap_dropped_no_phantom(self):
        # C8: a NAT-collapsed source (a shared gateway) resolves to no device → the
        # trap is DROPPED (searchable, no phantom-device RCA signal), not mis-attributed.
        from entity_resolver import EMPTY_RESOLVER
        orig = main.cached_entity_resolver_all
        main.cached_entity_resolver_all = lambda: EMPTY_RESOLVER
        try:
            await main.handle_snmptrap(trap(device="", host="192.0.2.120"))
        finally:
            main.cached_entity_resolver_all = orig
        # The registry has never heard of the shared source: the tenant claim is
        # REFUSED and the trap quarantined — a genuine rejection, so dropped.
        self.assertEqual(main.TRAPS_DROPPED, 1)
        self.assertEqual(main.TRAPS_UNATTRIBUTED, 0)
        self.assertEqual(main.TRAPS_NORMALIZED, 0)
        self.assertEqual(main.TRAPS_RECANON, 0)
        self.assertEqual(len([r for r in self.rows if r["_table"] == "netops.corr_signals"]), 0)
        self.assertEqual(self.rows, [])


if __name__ == "__main__":
    unittest.main()
