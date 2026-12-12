# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Significance PR 5c-go (owner D8, 2026-12-06): BGP peer admin status, stage [1] input.

The collectors now send `device_bgp_peer_admin_status` (BGP4-MIB bgpPeerAdminStatus
stop(1)/start(2); gNMI maps OpenConfig `enabled` and SR Linux `admin-state` onto
the same values) on netops.metrics, with the same (device, peer) identity as
`device_bgp_peer_state`. 5c-go registered it; significance PR 5c gave it its
reader (the admin memory, `bgp_peer_admin.py`, pinned in
test_proactive_promotion_pr5c.py). What this file pins:

  * series admission knows its family, unit and semantics (bgp / state / state);
  * it is never scored — since PR 5c it is A4 CONTEXT (`producers.CONTEXT_METRICS`,
    routed AFTER the timestamp and tenant gates), no longer the `device_if_speed`
    early return (`producers.UNSCORED_METRICS`);
  * it feeds ONLY the admin memory: no CUSUM, no A4 watch of its own, no
    tracker-495 memory, no signal, no corr_signals row.
"""
from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

import main
from bgp_peer_admin import BgpPeerAdmin
from bgp_session_admission import BGP_STATE_METRICS, BgpSessionAdmission
from counter_rate import CUMULATIVE_METRICS, CounterRates
from episodes import SIGMA_FLOOR_ABS, SIGMA_FLOOR_EXEMPT, EpisodeEvent
from producers import CONTEXT_METRICS, UNSCORED_INTERFACE_METRICS, UNSCORED_METRICS
from series_admission import SERIES_SEMANTICS, STATE, unit_contradicts

ADMIN = "device_bgp_peer_admin_status"
STATE_METRIC = "device_bgp_peer_state"
DEVICE = "pe1"
PEER = "192.0.2.7"


def _bgp(metric: str, value: float, ts: datetime, *, device: str = DEVICE,
         path: str = "snmp_poll", tenant: str | None = None) -> dict:
    ev = {"observer_type": "device", "modality_class": "device_telemetry",
          "collection_path": path, "device": device, "peer": PEER,
          "signal_family": "bgp", "metric": metric, "value": value,
          "unit": "state", "vendor": "cisco", "ts": ts.isoformat()}
    if tenant is not None:
        ev["tenant_id"] = tenant
    return ev


# ── registration ──────────────────────────────────────────────────────────────

def test_series_admission_knows_it_as_a_bgp_state():
    sem = SERIES_SEMANTICS[ADMIN]
    assert (sem.family, sem.unit, sem.semantics) == ("bgp", "state", STATE)
    assert unit_contradicts(ADMIN, "state") is False
    assert unit_contradicts(ADMIN, "percent") is True


def test_it_is_collected_never_scored():
    """PR 5c: A4 context (read after the gates), not the early unscored return."""
    assert ADMIN in CONTEXT_METRICS and ADMIN not in UNSCORED_METRICS
    assert main.UNSCORED_INTERFACE_METRICS is UNSCORED_INTERFACE_METRICS is UNSCORED_METRICS


def test_it_is_neither_a_counter_nor_a_state_the_495_memory_reads():
    assert ADMIN not in CUMULATIVE_METRICS, "an enumerated status is never rate-converted"
    assert ADMIN not in BGP_STATE_METRICS, (
        "an admin sample is not FSM-state evidence: it must never mark a peer "
        "established or never-established")
    assert ADMIN in SIGMA_FLOOR_EXEMPT and ADMIN not in SIGMA_FLOOR_ABS


def test_its_identity_is_the_state_series_identity():
    now = datetime.now(timezone.utc)
    admin = main.metric_identity(_bgp(ADMIN, 1, now))
    state = main.metric_identity(_bgp(STATE_METRIC, 1, now))
    assert admin is not None, "an admin sample must not be dropped for want of identity"
    assert admin == state == (f"{DEVICE}:{PEER}", main.EntityType.DEVICE,
                              "bgp_state_anomaly", (DEVICE, PEER))


# ── the metric lane end to end ────────────────────────────────────────────────

class _FakeCH:
    def __init__(self) -> None:
        self.rows: list[dict] = []

    async def insert(self, table: str, rows, dedup_token="") -> None:
        for r in rows:
            self.rows.append({"_table": table, **r})


class MetricLaneTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.ch = _FakeCH()
        self.fed: list[tuple[str, str, float]] = []
        self.proactive: list[str] = []
        self._saved = (main.ch, main.CORR_SIGNALS_ENABLED, main.COUNTER_RATES,
                       main.BGP_SESSION_ADMISSION, main.DETECTOR.observe,
                       main.METRICS_NOT_SCORED, main.METRICS_DROPPED,
                       main.METRICS_ACCEPTED, main.PROACTIVE.observe_metric,
                       main.BGP_PEER_ADMIN)
        main.ch = self.ch
        main.CORR_SIGNALS_ENABLED = True
        main.COUNTER_RATES = CounterRates()
        main.BGP_SESSION_ADMISSION = BgpSessionAdmission()
        main.BGP_PEER_ADMIN = BgpPeerAdmin()
        main.DETECTOR.observe = self._fake_observe
        real_observe = main.PROACTIVE.observe_metric

        def _spy(*a, **kw):
            self.proactive.append(kw.get("metric", ""))
            return real_observe(*a, **kw)

        main.PROACTIVE.observe_metric = _spy

    def tearDown(self):
        (main.ch, main.CORR_SIGNALS_ENABLED, main.COUNTER_RATES,
         main.BGP_SESSION_ADMISSION, main.DETECTOR.observe,
         main.METRICS_NOT_SCORED, main.METRICS_DROPPED,
         main.METRICS_ACCEPTED, main.PROACTIVE.observe_metric,
         main.BGP_PEER_ADMIN) = self._saved

    def _fake_observe(self, tenant, entity_id, metric, ts, value, clock_quality="unknown", **_kw):
        self.fed.append((entity_id, metric, value))
        return EpisodeEvent(phase="onset", key=(tenant, entity_id, metric), onset_ts=ts,
                            onset_uncertainty_s=30.0, value=value, baseline=1.0,
                            deviation=9.0, peak_deviation=9.0, integral=50.0)

    async def test_admin_samples_are_counted_and_feed_only_the_admin_memory(self):
        before = (main.METRICS_NOT_SCORED, main.METRICS_DROPPED, main.METRICS_ACCEPTED)
        now = datetime.now(timezone.utc)
        # start, stop, start, from both producers (the SNMP poll and gNMI).
        for i, (v, path) in enumerate([(2, "snmp_poll"), (1, "snmp_poll"),
                                       (2, "gnmi_subscribe"), (1, "gnmi_subscribe")]):
            await main.handle_metric(_bgp(ADMIN, v, now - timedelta(seconds=60 * (4 - i)), path=path))
        await main.SIGNAL_BATCH.flush()
        assert main.METRICS_NOT_SCORED == before[0] + 4, "each sample is counted as not scored"
        assert main.METRICS_DROPPED == before[1], "an admin sample is never a DROP (no-identity, stale…)"
        assert main.METRICS_ACCEPTED == before[2] + 4, (
            "PR 5c: A4 context passes the timestamp and tenant gates before it is read")
        assert self.fed == [], "never fed to the episode detector (no CUSUM)"
        assert self.proactive == [], "never a watch of its own on the A4 plane"
        assert main.BGP_SESSION_ADMISSION.health()["peers"] == 0, "not FSM-state evidence"
        assert [r for r in self.ch.rows if r["_table"] == "netops.corr_signals"] == []
        # The only state it writes: the admin memory, latest by poll time (stop).
        (status, _ts) = main.BGP_PEER_ADMIN.status("global", f"{DEVICE}:{PEER}")
        assert status == 1.0 and len(main.BGP_PEER_ADMIN) == 1

    async def test_the_state_series_is_scored_exactly_as_before_beside_it(self):
        """Interleaved on the wire (admin first, the poll's walk order), the
        admin samples never enter the state series' CUSUM input."""
        now = datetime.now(timezone.utc)
        for i, v in enumerate([6, 6, 1]):
            ts = now - timedelta(seconds=60 * (3 - i))
            await main.handle_metric(_bgp(ADMIN, 2, ts))
            await main.handle_metric(_bgp(STATE_METRIC, v, ts))
        await main.SIGNAL_BATCH.flush()
        assert [(m, v) for _e, m, v in self.fed] == [(STATE_METRIC, 6), (STATE_METRIC, 6), (STATE_METRIC, 1)]
        assert self.proactive == [STATE_METRIC] * 3

    async def test_the_admin_memory_is_tenant_keyed(self):
        """§3a: the admin memory is keyed by the VERIFIED tenant. Two tenants, the
        same peer name: A stopped it, B did not — each reads only its own."""
        now = datetime.now(timezone.utc)
        await main.handle_metric(_bgp(ADMIN, 1, now, tenant="tenant-a"))
        await main.handle_metric(_bgp(ADMIN, 2, now, tenant="tenant-b"))
        ent = f"{DEVICE}:{PEER}"
        assert main.BGP_PEER_ADMIN.stopped("tenant-a", ent, now) is True
        assert main.BGP_PEER_ADMIN.stopped("tenant-b", ent, now) is False
        assert main.BGP_PEER_ADMIN.stopped("tenant-c", ent, now) is False
        assert main.BGP_SESSION_ADMISSION.health()["peers"] == 0
        assert self.fed == [] and self.proactive == []
