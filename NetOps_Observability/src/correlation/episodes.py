# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Episode detection — pipeline stage [2] of Correlation Engine v2 (#67).

Replaces "every z-crossing is a finding" with bounded **anomaly episodes**
(docs/design/correlation-engine.md §4.1):

  * onset: two-sided CUSUM over the signed z-deviation crosses H (default 4σ
    cumulative, slack K=0.5σ). The onset timestamp is the START of the
    accumulation run — not the crossing time, and never the alert firing time
    (those systematically lie about causal order).
  * onset uncertainty: ± one observed sampling interval, plus the source's
    clock-quality budget (owner: per-source timing budget — research C2: a
    60 s timing error collapses localization, so uncertainty is carried, not
    assumed away). One full interval, not half: the CUSUM run-start estimator
    can include up to one noise sample as a prefix (a noise sample that opened
    the accumulator run just before the real change), so ±interval/2 was
    empirically optimistic — the truth fell outside the band in testing.
  * clear: |z| back inside CLEAR_SIGMA for CLEAR_HOLD consecutive samples. Where only a
    rise is a fault (RISE_ONLY), a value below the baseline counts as back too.
  * baseline freeze: mean/σ stop updating while an episode is open, so the
    anomaly cannot normalize itself away.

Detection constants are part of the future engine config hash — deterministic
first, calibrated at P4 (replay-driven calibration), never silently tuned.
"""

from __future__ import annotations

import os
import sys
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from series_budget import derive_max_series

# --- Detection constants (config-hash members; P4 calibration re-fits them) ---
WINDOW_SIZE = 200          # rolling baseline samples
MIN_SAMPLES = 20           # no scoring before this many baseline samples
CUSUM_H = 4.0              # cumulative σ to open an episode
CUSUM_K = 0.5              # slack per sample (σ) — absorbs drift
CLEAR_SIGMA = 1.0          # |z| considered "back to normal"
CLEAR_HOLD = 3             # consecutive normal samples to close
DEFAULT_INTERVAL_S = 60.0  # assumed sampling interval until observed
# Bound on distinct (tenant, entity, metric) series held in memory (§9: all
# queues bounded); it exists so entity-id churn cannot become an OOM. Derived
# from the container memory budget (series_budget.py) — the old flat 200k
# default measured ~2.9 GiB at cap across this store + main.SERIES, so the
# 768 MiB container OOM'd long before the cap engaged and the bound never
# bounded. CORR_MAX_SERIES still overrides verbatim.
MAX_SERIES = derive_max_series()

# Owner: source-specific timing budget. Clock quality widens onset uncertainty
# beyond the sampling-interval term (seconds).
CLOCK_BUDGET_S = {
    "ptp": 0.0,
    "ntp": 0.1,
    "unknown": 2.0,
    "free_running": 10.0,
}

# O(1) rolling-stats drift guard (perf: mean()/std() used to walk the full
# 200-sample deque on EVERY call — ~6 full passes per metric sample across
# episodes + the legacy z-score, saturating a core near 2-5k samples/s). The
# baseline now carries shifted running sums (Σ(v−shift), Σ(v−shift)²) updated
# O(1) per push; floating-point drift from the incremental eviction subtraction
# is bounded by an EXACT O(window) recompute every this-many pushes (amortized
# ≪ 1 op/sample) plus a clamp-and-recompute whenever variance goes negative.
# Determinism is unchanged: the same ordered (ts, value) stream still yields
# the same events (the aggregates are a pure function of the pushed values).
STATS_RECOMPUTE_EVERY = 1024

# σ FLOOR (owner 2026-11-24, ENGINE_SEMVER 3.7.0). z = (value − mean) / σ had no
# floor, so a near-constant baseline (an idle port, a clean error counter) turned
# a trivial absolute change into an enormous z: on the lab 12.8 → 13.9 B/s scored
# z = 2,366 (crit), and a discard counter with σ ≈ 0.001/s reached z ≈ 1.6e9.
# Severity is meant to say "how bad", not "how surprising". For the metrics named
# here the detector divides by
#     σ_eff = max(σ, SIGMA_FLOOR_REL[metric] · |mean|, SIGMA_FLOOR_ABS[metric])
# and freezes σ_eff at onset, so open and clear judge on the same scale. Units are
# the detector's: counters are already per-second rates (counter_rate.py), so
# octets are B/s (12,500 B/s = 100 kbit/s). A metric with no entry keeps the
# legacy path byte for byte (state metrics, BGP FSM transitions, probe RTT, cloud
# metrics); SIGMA_FLOOR_EXEMPT names the RCA families that are deliberately
# unfloored, and test_sigma_floor_37.py fails if an RCA family is in neither.
# Kill switch: CORR_SIGMA_FLOOR=0 (default ON), the CORR_COUNTER_RATES precedent.
# Owner-tunable starting values; not in the engine hash (bump ENGINE_SEMVER).
SIGMA_FLOOR_ABS: dict[str, float] = {
    "device_if_in_octets": 12_500.0,
    "device_if_out_octets": 12_500.0,
    "flow_bytes_rate": 12_500.0,
    "device_if_in_errors": 0.1,
    "device_if_out_errors": 0.1,
    "device_if_in_discards": 0.1,
    "device_if_out_discards": 0.1,
    "device_if_fcs_errors": 0.1,
    "device_cpu_percent": 2.0,
    "device_mem_percent": 1.0,
    "device_temp_celsius": 1.0,
}
SIGMA_FLOOR_REL: dict[str, float] = {
    "device_if_in_octets": 0.10,
    "device_if_out_octets": 0.10,
    "flow_bytes_rate": 0.10,
    "device_if_in_errors": 0.10,
    "device_if_out_errors": 0.10,
    "device_if_in_discards": 0.10,
    "device_if_out_discards": 0.10,
    "device_if_fcs_errors": 0.10,
}
# RCA families (series_admission.SERIES_SEMANTICS) that keep the unfloored z:
# enumerated states (a change of state is the signal), a transition counter whose
# any increment matters, interface speed (never scored at all, 3.7.0), and the
# A4 context series (never scored, significance PR 5b.1 / 5c: producers.CONTEXT_METRICS).
SIGMA_FLOOR_EXEMPT = frozenset({
    "device_if_oper_status", "device_if_admin_status", "device_bgp_peer_state",
    "device_ospf_nbr_state", "device_isis_adj_state", "device_bgp_fsm_transitions",
    "device_if_speed", "device_bgp_peer_admin_status",
    "device_sysuptime", "device_ospf_nbr_adjacency_required",
})


#: Readings that can only be a fault when they RISE. Errors that stop, a processor that
#: calms down and a path that answers faster are no episode. When the better level stays for
#: MIN_SAMPLES the baseline starts again from it, so the next real rise is judged against what
#: is normal now. Before, the "episode" stayed open at the old level and hid that rise.
#: Traffic, states and anything not named here stay two-sided (traffic that stops may be the
#: fault).
RISE_ONLY = frozenset({
    "device_if_in_errors", "device_if_out_errors", "device_if_in_discards", "device_if_out_discards",
    "device_if_fcs_errors", "device_cpu_percent", "device_mem_percent", "device_temp_celsius",
})
PROBE_RTT = "probe_rtt_ms["  # one series for each check protocol


def rise_only(metric: str) -> bool:
    return metric in RISE_ONLY or metric.startswith(PROBE_RTT)


def sigma_floor(metric: str, mean: float) -> float | None:
    """The σ floor for `metric` at baseline `mean`, or None (no floor: legacy z)."""
    absolute = SIGMA_FLOOR_ABS.get(metric)
    if absolute is None:
        return None
    return max(absolute, SIGMA_FLOOR_REL.get(metric, 0.0) * abs(mean))


def sigma_floor_enabled() -> bool:
    """CORR_SIGMA_FLOOR, default ON; 0/false/no/off restores the unfloored z."""
    return os.environ.get("CORR_SIGMA_FLOOR", "1").strip().lower() not in ("0", "false", "no", "off")


# P6 PR-C2 series admission (signals.CORR_SERIES_ADMISSION; detector side). A
# collection path is wire text: bounded before it is kept per series, and at
# most this many distinct sources are recorded for one run/open period (the
# known paths are snmp_poll, gnmi_subscribe, via_controller, via_cloud_api).
MAX_SOURCE_LEN = 64
MAX_RUN_SOURCES = 8

# Tracker 522 (coverage audit D6): a MULTI-INDEX family is one metric name with
# several rows per device — per-core CPU (hrProcessorLoad, cpmCPUTotal, OpenConfig
# components CPU0..n), per-FRU / per-sensor temperature (jnxOperatingTemp,
# ciscoEnvMonTemperature, tmnxHwTemperature) and per-pool memory (jnxOperating-
# Buffer, the derived CISCO-MEMORY-POOL percentage). Keyed (tenant, device, metric)
# those rows INTERLEAVED in one CUSUM: a 4-core box at 90/10/10/10 % baselined on
# the mix (a huge σ that masks a real spike on one core), and a core that moved
# alone shifted the shared baseline under the others. The detector now keys such a
# series by its row as well. The ENTITY is unchanged (the device: per-core CPU is
# still the device's evidence, the node every lane grounds on); only the series
# state and the episode's native_id carry the row. `interface` / `bgp` / `igp`
# already fold their row into entity_id, and a `cloud_resource` sample's index IS
# its entity, so they stay single-index here.
MULTI_INDEX_FAMILIES = frozenset({"device_resource"})
# Row labels that mean "the whole device" — one series per device, so it keys
# exactly as before: an SNMP scalar GET (no row), and the SD-WAN systemStatus
# scalars the collector labels `system` (collectors/sdwan_system.go).
SCALAR_INDEXES = frozenset({"", "system"})
MAX_INDEX_LEN = 64
# The attrs key an indexed episode names its row under (producers.episode_signal).
# Read by no template, clause or verdict: context for the reader only.
SERIES_INDEX_ATTR = "series_index"


def series_index(signal_family: str, index: object) -> str:
    """The row a sample's series is keyed by, or "" for a single-index series.

    Non-empty only for a MULTI_INDEX_FAMILIES sample whose wire `index` names a
    row. Zero trust (§3): the index is device-supplied, so only its printable
    characters are kept and it is capped (it lands in series state and in the
    episode's native_id). "" keeps the (tenant, entity, metric) key byte for byte."""
    if signal_family not in MULTI_INDEX_FAMILIES or not isinstance(index, (str, int)) \
            or isinstance(index, bool):
        return ""
    idx = "".join(ch for ch in str(index) if ch.isprintable()).strip()[:MAX_INDEX_LEN]
    return "" if idx in SCALAR_INDEXES else idx


@dataclass(frozen=True)
class EpisodeEvent:
    """Emitted at onset and clear. The engine turns these into corr_signals
    rows; later stages attach them to objects."""

    phase: str                 # 'onset' | 'clear' | 'held' (still open, see `held`)
    key: tuple[str, str, str]  # (tenant_id, entity_id, metric)
    onset_ts: datetime
    onset_uncertainty_s: float
    value: float               # sample value at emission
    baseline: float            # frozen baseline mean at onset
    deviation: float           # signed z at emission
    peak_deviation: float      # max |z| so far / overall
    integral: float            # Σ|z|·dt (σ·seconds) — magnitude × duration
    clear_ts: datetime | None = None
    # P6 PR-C2: the collection paths whose ADMITTED samples fed this episode —
    # the CUSUM run that opened it (onset) or the run + open period (clear).
    # Empty unless series admission is on (the caller passed `source=`).
    sources: frozenset[str] = frozenset()
    # Tracker 522: the row of a multi-index series (`series_index`); "" for
    # every single-index series, whose event is unchanged.
    index: str = ""
    held_ts: datetime | None = None  # phase 'held': the sample that says so


@dataclass
class _SeriesState:
    values: deque[float] = field(default_factory=lambda: deque(maxlen=WINDOW_SIZE))
    # CUSUM accumulators (two-sided, in σ units). Each side tracks its OWN run
    # start: alternating noise ping-pongs between sides, and a shared run-start
    # would pin onset to stale noise instead of the real anomaly's first sample.
    s_pos: float = 0.0
    s_neg: float = 0.0
    run_start_pos: datetime | None = None
    run_start_neg: datetime | None = None
    run_interval_pos: float = DEFAULT_INTERVAL_S
    run_interval_neg: float = DEFAULT_INTERVAL_S
    # open-episode state
    open: bool = False
    onset_ts: datetime | None = None
    onset_uncertainty_s: float = 0.0
    frozen_mean: float = 0.0
    frozen_std: float = 0.0
    peak: float = 0.0
    integral: float = 0.0
    clear_run: int = 0
    better_run: int = 0      # samples in a row on the harmless side of a RISE_ONLY series
    # sampling-interval EWMA
    last_ts: datetime | None = None
    interval_s: float = DEFAULT_INTERVAL_S
    clock_quality: str = "unknown"
    # Shifted running aggregates over `values` (see STATS_RECOMPUTE_EVERY):
    # _sum/_sumsq accumulate (v − _shift) so a large baseline mean with a small
    # variance does not cancel catastrophically; the shift re-pivots to the
    # current mean at every exact recompute. Maintained ONLY through push() —
    # never append to `values` directly.
    _sum: float = 0.0
    _sumsq: float = 0.0
    _shift: float = 0.0
    _pushes: int = 0
    # P6 PR-C2 series admission — touched ONLY when the caller passes a source,
    # so with the flag off these keep their defaults and nothing moves. They
    # live here so the MAX_SERIES LRU bounds them with the series itself.
    adm_bucket: int = -1            # latest admitted sampling bucket index
    adm_source: str = ""            # the source that owns adm_bucket
    run_sources: tuple[str, ...] = ()  # sorted sources of the current run/open period

    def _recompute(self) -> None:
        """Exact O(window) rebuild of the aggregates — the float-drift guard."""
        n = len(self.values)
        self._shift = (sum(self.values) / n) if n else 0.0
        self._sum = sum(v - self._shift for v in self.values)
        self._sumsq = sum((v - self._shift) ** 2 for v in self.values)

    def push(self, v: float) -> None:
        """Append one baseline sample, updating the rolling aggregates O(1)."""
        if not self.values:
            # Pivot on the first sample: a 1e9-baseline series must not
            # accumulate (v − 0)² terms before the first periodic re-pivot.
            self._shift, self._sum, self._sumsq = v, 0.0, 0.0
        elif len(self.values) == self.values.maxlen:
            old = self.values[0] - self._shift
            self._sum -= old
            self._sumsq -= old * old
        self.values.append(v)
        d = v - self._shift
        self._sum += d
        self._sumsq += d * d
        self._pushes += 1
        if self._pushes % STATS_RECOMPUTE_EVERY == 0:
            self._recompute()

    def restart_from_newest(self, n: int) -> None:
        """Forget all but the newest `n` samples: the series lives on a new level."""
        while len(self.values) > n:
            self.values.popleft()
        self._recompute()
        self.s_neg, self.better_run, self.run_start_neg = 0.0, 0, None

    def mean(self) -> float:
        n = len(self.values)
        return (self._shift + self._sum / n) if n else 0.0

    def std(self) -> float:
        n = len(self.values)
        if n < 2:
            return 0.0
        var = (self._sumsq - self._sum * self._sum / n) / (n - 1)
        if var < 0.0:
            # Cancellation artifact — rebuild exactly, then re-derive.
            self._recompute()
            var = max(0.0, (self._sumsq - self._sum * self._sum / n) / (n - 1))
        return var ** 0.5


class EpisodeDetector:
    """Per-(tenant, entity, metric[, index]) CUSUM episode state machine.

    Deterministic: same ordered (ts, value) stream ⇒ same events. No wall-clock
    reads — event time only (replay contract).
    """

    def __init__(self, max_series: int | None = None, sigma_floor: bool | None = None) -> None:
        # σ floor (3.7.0): None reads CORR_SIGMA_FLOOR once, here (default ON).
        self.sigma_floor = sigma_floor_enabled() if sigma_floor is None else sigma_floor
        # Bounded, LRU by last observation. The key is
        # (tenant, entity, metric) and NOTHING evicted it: a tenant whose
        # entity_ids are ephemeral cloud resource ids (the realistic churn
        # shape) grows this map without limit until the container OOMs. At the
        # cap the least-recently-observed series is dropped — it loses its
        # baseline (it re-warms over MIN_SAMPLES), which is strictly better
        # than losing the process. An OPEN episode is never the LRU victim
        # unless every series is open.
        self._max_series = max_series if max_series is not None else MAX_SERIES
        # (tracker 522) A multi-index series adds its row:
        # (tenant, entity, metric, index).
        self._state: OrderedDict[tuple[str, ...], _SeriesState] = OrderedDict()
        self.evicted = 0
        # P6 PR-C2: samples refused because a DIFFERENT source already filled
        # that (series, bucket) — /healthz ingest.series_cross_source_dropped.
        self.cross_source_dropped = 0

    def _evict_if_needed(self) -> None:
        while len(self._state) > self._max_series:
            for key, st in self._state.items():
                if not st.open:
                    self._state.pop(key)
                    break
            else:
                self._state.popitem(last=False)   # all open: drop the oldest
            self.evicted += 1

    def observe(
        self,
        tenant_id: str,
        entity_id: str,
        metric: str,
        ts: datetime,
        value: float,
        clock_quality: str = "unknown",
        *,
        source: str | None = None,
        bucket_s: float = DEFAULT_INTERVAL_S,
        index: str = "",
    ) -> EpisodeEvent | None:
        """Feed one sample; returns an EpisodeEvent on onset/clear, else None.

        `source` (P6 PR-C2 series admission; None = off, the exact legacy
        path): the sample's collection path. ONE sample per (series, bucket of
        `bucket_s` seconds) is admitted across DIFFERENT sources — the first
        arrival owns the bucket and a later sample from another source for that
        bucket, or for any earlier one, is refused and counted
        (`cross_source_dropped`). A source's own samples are always admitted,
        so its jitter is never mistaken for a duplicate. A refused sample
        touches nothing but the LRU order: not the baseline, not the interval
        estimate, not the CUSUM.

        `index` (tracker 522): the row of a multi-index series
        (`series_index`), so the per-core / per-sensor / per-pool rows of one
        metric each keep their own baseline and CUSUM. "" = single-index: the
        (tenant, entity, metric) key, byte for byte."""
        key = (tenant_id, entity_id, metric)
        skey: tuple[str, ...] = (*key, index) if index else key
        st = self._state.get(skey)
        if st is None:
            st = _SeriesState()
            self._state[skey] = st
            self._evict_if_needed()
        else:
            self._state.move_to_end(skey)         # LRU touch
        src: str | None = None
        if source is not None:
            if not bucket_s > 0.0:
                raise ValueError(f"bucket_s must be positive, got {bucket_s!r}")
            src = sys.intern(str(source)[:MAX_SOURCE_LEN])
            bucket = int(ts.timestamp() // bucket_s)
            if st.adm_source and src != st.adm_source and bucket <= st.adm_bucket:
                self.cross_source_dropped += 1
                return None
            if bucket >= st.adm_bucket:
                st.adm_bucket = bucket
                st.adm_source = src
        st.clock_quality = clock_quality

        # Sampling-interval EWMA (event-time): the uncertainty budget's first term.
        if st.last_ts is not None:
            dt = (ts - st.last_ts).total_seconds()
            if 0 < dt < 24 * 3600:
                st.interval_s = 0.8 * st.interval_s + 0.2 * dt
        st.last_ts = ts

        # Baseline warm-up: collect only.
        if len(st.values) < MIN_SAMPLES:
            st.push(value)
            return None

        mean = st.frozen_mean if st.open else st.mean()
        std = st.frozen_std if st.open else st.std()
        std_eff: float | None = None
        if self.sigma_floor and not st.open:
            # 3.7.0: an open episode already judges on its frozen σ_eff.
            floor = sigma_floor(metric, mean)
            if floor is not None:
                std = std_eff = max(std, floor)
        if std <= 0.0:
            if not st.open:
                st.push(value)
            return None
        z = (value - mean) / std

        if st.open:
            return self._while_open(st, key, ts, value, z, src, index)
        return self._while_closed(st, key, ts, value, z, src, std_eff, index)

    @staticmethod
    def _note_source(st: _SeriesState, src: str | None) -> None:
        """Record `src` as having fed the current run / open period (bounded,
        sorted so the recorded set never depends on arrival order)."""
        if src is None or src in st.run_sources or len(st.run_sources) >= MAX_RUN_SOURCES:
            return
        st.run_sources = tuple(sorted((*st.run_sources, src)))

    # -- closed: accumulate CUSUM toward onset --------------------------------

    def _while_closed(
        self, st: _SeriesState, key: tuple[str, str, str],
        ts: datetime, value: float, z: float, src: str | None = None,
        std_eff: float | None = None, index: str = "",
    ) -> EpisodeEvent | None:
        pos_was = st.s_pos > 0.0
        neg_was = st.s_neg > 0.0
        st.s_pos = max(0.0, st.s_pos + z - CUSUM_K)
        st.s_neg = max(0.0, st.s_neg - z - CUSUM_K)
        better = rise_only(key[2])
        if better:
            st.better_run = st.better_run + 1 if st.s_neg > 0.0 else 0
            if st.s_neg >= CUSUM_H and st.better_run >= MIN_SAMPLES:
                st.restart_from_newest(MIN_SAMPLES - 1)
                st.s_pos = 0.0
        if src is not None:
            # The sources that fed THIS run: a sample that leaves both
            # accumulators at zero ends any run, so the set starts over.
            if st.s_pos > 0.0 or st.s_neg > 0.0:
                self._note_source(st, src)
            else:
                st.run_sources = ()

        if st.s_pos > 0.0 and not pos_was:
            st.run_start_pos = ts          # this sample started the upward run
            st.run_interval_pos = st.interval_s
        elif st.s_pos == 0.0:
            st.run_start_pos = None
        if st.s_neg > 0.0 and not neg_was:
            st.run_start_neg = ts
            st.run_interval_neg = st.interval_s
        elif st.s_neg == 0.0:
            st.run_start_neg = None

        if (st.s_pos if better else max(st.s_pos, st.s_neg)) >= CUSUM_H:
            # Onset = first sample of the CROSSING side's run.
            if better or st.s_pos >= st.s_neg:
                onset = st.run_start_pos or ts
                run_interval = st.run_interval_pos
            else:
                onset = st.run_start_neg or ts
                run_interval = st.run_interval_neg
            # Owner timing budget: ± one sampling interval (run-start estimator
            # ambiguity, see module docstring) + clock-quality term.
            clock = CLOCK_BUDGET_S.get(st.clock_quality, CLOCK_BUDGET_S["unknown"])
            uncertainty = run_interval + clock
            st.open = True
            st.onset_ts = onset
            st.onset_uncertainty_s = uncertainty
            st.frozen_mean = st.mean()
            # 3.7.0: freeze σ_eff when the floor applied, so the clear (|z| < 1)
            # is judged on the scale that opened the episode. None = legacy.
            st.frozen_std = st.std() if std_eff is None else std_eff
            st.peak = abs(z)
            st.integral = abs(z) * st.interval_s
            st.clear_run = 0
            st.s_pos = st.s_neg = 0.0
            st.better_run = 0
            st.run_start_pos = st.run_start_neg = None
            return EpisodeEvent(
                phase="onset", key=key, onset_ts=onset,
                onset_uncertainty_s=uncertainty, value=value,
                baseline=st.frozen_mean, deviation=z,
                peak_deviation=st.peak, integral=st.integral,
                sources=frozenset(st.run_sources), index=index,
            )

        st.push(value)  # below threshold: sample joins the baseline
        return None

    # -- open: track peak/integral, watch for clear ---------------------------

    def _while_open(
        self, st: _SeriesState, key: tuple[str, str, str],
        ts: datetime, value: float, z: float, src: str | None = None,
        index: str = "",
    ) -> EpisodeEvent | None:
        self._note_source(st, src)
        # Where only a rise is a fault, anything below the usual value is over, and adds
        # nothing to how bad the episode was. Before, a path that answered faster after one
        # slow answer kept its slowness open.
        size = max(z, 0.0) if rise_only(key[2]) else abs(z)
        st.peak = max(st.peak, size)
        st.integral += size * st.interval_s

        if size < CLEAR_SIGMA:
            st.clear_run += 1
        else:
            st.clear_run = 0

        if st.clear_run >= CLEAR_HOLD:
            # clear_ts = first sample of the hold run (the actual recovery point).
            clear_ts = ts - timedelta(seconds=st.interval_s * (CLEAR_HOLD - 1))
            ev = EpisodeEvent(
                phase="clear", key=key,
                onset_ts=st.onset_ts or ts,
                onset_uncertainty_s=st.onset_uncertainty_s,
                value=value, baseline=st.frozen_mean, deviation=z,
                peak_deviation=st.peak, integral=st.integral,
                clear_ts=clear_ts,
                sources=frozenset(st.run_sources), index=index,
            )
            # Reset for the next episode; recovered samples re-seed the baseline.
            st.open = False
            st.onset_ts = None
            st.peak = 0.0
            st.integral = 0.0
            st.clear_run = 0
            st.run_sources = ()
            st.push(value)
            return ev
        return None

    def saw(self, tenant_id: str, entity_id: str, metric: str, ts: datetime, index: str = "") -> bool:
        """Whether the newest sample of this series is of this very moment: a second copy."""
        key = (tenant_id, entity_id, metric)
        st = self._state.get((*key, index) if index else key)
        return st is not None and st.last_ts == ts

    def held(self, tenant_id: str, entity_id: str, metric: str, value: float,
             index: str = "") -> EpisodeEvent | None:
        """The open episode of a series whose newest sample, `value`, was still not normal.
        None when no episode is open or that sample was back inside CLEAR_SIGMA. Reads only."""
        key = (tenant_id, entity_id, metric)
        st = self._state.get((*key, index) if index else key)
        if st is None or not st.open or st.clear_run or st.last_ts is None or st.frozen_std <= 0.0:
            return None
        return EpisodeEvent(
            phase="held", key=key, onset_ts=st.onset_ts or st.last_ts,
            onset_uncertainty_s=st.onset_uncertainty_s, value=value, baseline=st.frozen_mean,
            deviation=(value - st.frozen_mean) / st.frozen_std, peak_deviation=st.peak,
            integral=st.integral, sources=frozenset(st.run_sources), index=index, held_ts=st.last_ts)

    def open_episodes(self) -> int:
        return sum(1 for st in self._state.values() if st.open)
