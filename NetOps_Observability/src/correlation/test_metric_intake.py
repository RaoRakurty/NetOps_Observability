# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Commit 2 — correlation metric-lane intake tests.

Proves the netops.metrics → device_telemetry contract the platform architecture
requires (Layer 1 A/D/F + Layer 4 A of the test program):

  * canonical MetricEvent identity resolution (interface / bgp / resource)
  * RCA signal carries the right observer/modality/collection provenance + identity
  * malformed events are DROPPED and counted, never turned into signals
  * timestamp skew/staleness is rejected (the onset budget must be trustworthy)

These run without a live ClickHouse: a fake CH captures inserted rows and the
episode detector is driven by a synthetic EpisodeEvent so the test asserts the
intake contract, not CUSUM tuning (covered by test_episodes/test_anomaly).
"""
import asyncio
import json
import unittest
from datetime import datetime, timedelta, timezone

import main
from counter_rate import CounterRates
from episodes import EpisodeEvent
from signals import EntityType


class FakeCH:
    """Captures rows handed to insert() so tests can assert the canonical row."""

    def __init__(self) -> None:
        self.rows: list[dict] = []

    async def insert(self, table: str, rows, dedup_token="") -> None:
        for r in rows:
            self.rows.append({"_table": table, **r})


def run(coro):
    return asyncio.run(coro)


def iface_event(**over):
    ev = {
        "observer_type": "device",
        "modality_class": "device_telemetry",
        "collection_path": "snmp_poll",
        "device": "leaf1",
        "vendor": "arista",
        "if_name": "Ethernet1",
        "index": "1",
        "signal_family": "interface",
        "metric": "device_if_in_errors",
        "value": 5,
        "unit": "errors",
        "ts": datetime.now(timezone.utc).isoformat(),
    }
    ev.update(over)
    return ev


class MetricIdentityTest(unittest.TestCase):
    def test_interface_identity(self):
        out = main.metric_identity(iface_event())
        self.assertIsNotNone(out)
        entity_id, etype, _kind, tokens = out
        self.assertEqual(entity_id, "leaf1:Ethernet1")
        self.assertEqual(etype, EntityType.INTERFACE)
        self.assertIn("leaf1", tokens)
        # tracker 168 (INTENTIONAL DELTA): the bare interface name is
        # device-LOCAL and is no longer a global grounding token — every
        # device with an "Ethernet1" used to become a rank-7 candidate of
        # every other. entity_id already carries the qualified identity.
        self.assertNotIn("Ethernet1", tokens)
        self.assertEqual(entity_id, "leaf1:Ethernet1")

    def test_interface_falls_back_to_index(self):
        out = main.metric_identity(iface_event(if_name="", index="7"))
        self.assertEqual(out[0], "leaf1:7")

    def test_bgp_identity_maps_to_peer(self):
        out = main.metric_identity(
            {"device": "leaf2", "signal_family": "bgp", "peer": "10.0.0.5",
             "metric": "device_bgp_peer_state", "value": 6}
        )
        self.assertEqual(out[0], "leaf2:10.0.0.5")
        self.assertEqual(out[1], EntityType.DEVICE)

    def test_igp_identity_maps_to_neighbour(self):
        """tracker 222: the `igp` family. Identity is (device, neighbour) — a
        third name-space, distinct from ifName and from a BGP peer address."""
        out = main.metric_identity(
            {"device": "spine1", "signal_family": "igp",
             "neighbor": "0000.0000.0001",
             "metric": "device_isis_adj_state", "value": 3})
        self.assertEqual(out[0], "spine1:0000.0000.0001")
        self.assertEqual(out[1], EntityType.DEVICE)
        self.assertEqual(out[2], "igp_state_anomaly")
        # The neighbour is NOT a grounding token (same reasoning as tracker 168
        # for the bare interface name): an IS-IS system-id is a fabric-internal
        # label no other lane can resolve to an entity.
        self.assertEqual(out[3], ("spine1",))

    def test_igp_identity_falls_back_to_index(self):
        """The SNMP OSPF lane carries the ospfNbrTable row index; the Go
        producer stamps it as `neighbor`, but `index` is the same value."""
        out = main.metric_identity(
            {"device": "core-1", "signal_family": "igp", "index": "10.0.0.9",
             "metric": "device_ospf_nbr_state", "value": 2})
        self.assertEqual(out[0], "core-1:10.0.0.9")

    def test_igp_without_a_neighbour_is_dropped_not_guessed(self):
        self.assertIsNone(main.metric_identity(
            {"device": "spine1", "signal_family": "igp",
             "metric": "device_isis_adj_state", "value": 3}))

    def test_resource_identity_is_device(self):
        out = main.metric_identity(
            {"device": "wan-r2", "signal_family": "device_resource",
             "metric": "device_cpu_percent", "value": 12}
        )
        self.assertEqual(out[0], "wan-r2")

    def test_missing_device_or_identity_returns_none(self):
        self.assertIsNone(main.metric_identity(iface_event(device="")))
        self.assertIsNone(main.metric_identity(iface_event(if_name="", index="")))
        self.assertIsNone(main.metric_identity(
            {"device": "x", "signal_family": "wat", "metric": "m", "value": 1}))


class HandleMetricTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.ch = FakeCH()
        # Snapshot every module global this setUp forces, and restore it in
        # tearDown: a lane flag or a fake ClickHouse left behind reconfigures
        # every later test in the process (see test_no_module_global_leakage).
        self._saved = (main.ch, main.CORR_SIGNALS_ENABLED)
        main.ch = self.ch
        main.CORR_SIGNALS_ENABLED = True
        # reset counters
        main.METRICS_RECEIVED = main.METRICS_ACCEPTED = main.METRICS_DROPPED = 0
        main.DEVICE_TELEMETRY_SIGNALS = 0
        # tracker 379: a fresh counter-rate table per test — cumulative series
        # are seeded per (tenant, entity, metric, source).
        main.COUNTER_RATES = CounterRates()
        # Force a deterministic episode onset regardless of CUSUM internals.
        self._orig_observe = main.DETECTOR.observe
        main.DETECTOR.observe = self._fake_observe

    def tearDown(self):
        main.DETECTOR.observe = self._orig_observe
        main.ch, main.CORR_SIGNALS_ENABLED = self._saved

    def _fake_observe(self, tenant, entity_id, metric, ts, value, clock_quality="unknown", *, source=None, bucket_s=None):
        return EpisodeEvent(
            phase="onset", key=(tenant, entity_id, metric), onset_ts=ts,
            onset_uncertainty_s=30.0, value=value, baseline=0.0,
            deviation=8.0, peak_deviation=8.0, integral=100.0,
        )

    async def test_valid_interface_event_creates_device_telemetry_signal(self):
        # tracker 379: device_if_in_errors is a CUMULATIVE counter — the first
        # sample seeds the series, the second is scored as a per-second rate.
        now = datetime.now(timezone.utc)
        await main.handle_metric(iface_event(value=5, ts=(now - timedelta(seconds=60)).isoformat()))
        await main.handle_metric(iface_event(value=125, ts=now.isoformat()))
        await main.SIGNAL_BATCH.flush()  # drain the batched write path
        self.assertEqual(main.METRICS_RECEIVED, 2)
        self.assertEqual(main.METRICS_ACCEPTED, 2)
        self.assertEqual(main.METRICS_DROPPED, 0)
        self.assertEqual(main.DEVICE_TELEMETRY_SIGNALS, 1)
        sig_rows = [r for r in self.ch.rows if r["_table"] == "netops.corr_signals"]
        self.assertEqual(len(sig_rows), 1)
        row = sig_rows[0]
        # Single canonical contract: provenance + identity all present & correct.
        self.assertEqual(row["observer_type"], "device")
        self.assertEqual(row["modality_class"], "device_telemetry")
        self.assertEqual(row["collection_path"], "snmp_poll")
        self.assertEqual(row["entity_type"], "interface")
        # P6-H (3.11.0): the canonical port key; the polled spelling is kept.
        self.assertEqual(row["entity_id"], "leaf1:et1")
        attrs = row["attrs"] if isinstance(row["attrs"], dict) else json.loads(row["attrs"])
        self.assertEqual(attrs["canon"]["raw"], "leaf1:Ethernet1")
        self.assertEqual(row["observer_id"], "leaf1")
        self.assertEqual(row["metric_name"], "device_if_in_errors")
        self.assertEqual(float(row["value"]), 2.0)   # (125 - 5) / 60 s

    async def test_bgp_event_carries_peer_identity(self):
        # Established (6): a peer never seen established is not scored (tracker
        # 495, test_bgp_never_established_metric_495.py); this test is identity.
        await main.handle_metric(
            {"device": "leaf2", "signal_family": "bgp", "peer": "10.0.0.5",
             "collection_path": "snmp_poll", "metric": "device_bgp_peer_state",
             "value": 6, "ts": datetime.now(timezone.utc).isoformat()})
        await main.SIGNAL_BATCH.flush()  # drain the batched write path
        sig = next(r for r in self.ch.rows if r["_table"] == "netops.corr_signals")
        self.assertEqual(sig["entity_id"], "leaf2:10.0.0.5")
        self.assertEqual(sig["modality_class"], "device_telemetry")

    async def test_missing_value_dropped_no_signal(self):
        await main.handle_metric(iface_event(value=None))
        self.assertEqual(main.METRICS_DROPPED, 1)
        self.assertEqual(main.DEVICE_TELEMETRY_SIGNALS, 0)
        self.assertEqual(self.ch.rows, [])

    async def test_bool_value_is_not_numeric(self):
        # bool is a subclass of int — must be rejected, not scored as 0/1.
        await main.handle_metric(iface_event(value=True))
        self.assertEqual(main.METRICS_DROPPED, 1)

    async def test_missing_identity_dropped(self):
        await main.handle_metric(iface_event(device=""))
        self.assertEqual(main.METRICS_DROPPED, 1)
        self.assertEqual(self.ch.rows, [])

    async def test_future_timestamp_rejected(self):
        future = (datetime.now(timezone.utc) + timedelta(seconds=600)).isoformat()
        await main.handle_metric(iface_event(ts=future))
        self.assertEqual(main.METRICS_DROPPED, 1)
        self.assertEqual(self.ch.rows, [])

    async def test_stale_timestamp_rejected(self):
        stale = (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat()
        await main.handle_metric(iface_event(ts=stale))
        self.assertEqual(main.METRICS_DROPPED, 1)


if __name__ == "__main__":
    unittest.main()
