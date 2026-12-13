# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Proactive checks — the A4 heartbeat plane (Project 4 C, IRIS model §3.4).

NetClaw flags a handful of conditions *without being asked*: an OSPF adjacency
that is not FULL, an IS-IS adjacency that is not UP, a BGP peer parked in
IDLE/ACTIVE, CPU or memory pinned high, a config change in the window, a CVE
match, an SoT mismatch. `docs/design/PROACTIVE_CHECKS_AUDIT_2026-09-02.md` maps
that list onto what this engine already emits. Most of it was already covered;
what was NOT is the thing this module adds:

    THE ENGINE FLAGS TRANSITIONS. IT DID NOT FLAG A STATE THAT STAYS BAD.

Every existing control-plane kind is a *change*: `bgp_adjacency_change`,
`ospf_adjacency_change`, `isis_adjacency_change`. Every existing metric kind is
a *deviation*: `device_resource_anomaly` is a CUSUM episode against the box's
own baseline. Both are blind to the steady state an operator opens a case
about — a peer that has been ACTIVE for twenty minutes emits ONE adjacency line
and then nothing, and a device that has run at 97 % CPU all week has a baseline
of 97 % and therefore no deviation at all. A heartbeat check asks a different
question: *is it still bad, and has it been bad long enough to matter?*

WHAT THIS MODULE IS
-------------------
A small, PURE, deterministic dwell-timer plane. No IO, no ClickHouse, no
asyncio: `ProactiveMonitor` takes observations and returns events, and
`main.py` owns every side effect. Three inputs, one shape:

  * `observe_metric()`  — a canonical MetricEvent sample already admitted by
    `handle_metric` (BGP session state, CPU %, memory %).
  * `observe_signal()`  — a control-plane Signal already built by the syslog /
    trap producers (`*_adjacency_change`, carrying `attrs.state`).
  * `sweep()`           — the wall/stream clock advancing. REQUIRED: a syslog
    adjacency-down line is a single event, so nothing else would ever ask
    "is it still down?".

FLAP vs PERSISTENT — the whole point
------------------------------------
A watch opens when the state goes bad and CLOSES when it goes good. It fires
only when the bad state has been continuously held for `dwell_s`. A flap
(down → up inside the dwell) therefore fires NOTHING and is left to the
existing `*-adjacency-flap` signatures, which are the right explanation for
it. Persistence and flapping are different faults with different first steps,
and this module deliberately owns only the first.

SHADOW BY DEFAULT — the A8/A9b contract, restated
-------------------------------------------------
Every check is shadow unless it is LIVE (see "The live switch" below). A
shadow check is evaluated exactly like a live one, its firings are counted in
`SHADOW_HITS[check_id]` and named in the monitor's bounded `shadow_fired` log
(check, phase, tenant, entity, held seconds; drained and logged by main after
each sweep), and then it returns NOTHING. That is the same contract
`producers._run` gives a shadow parser rule (A8), and it is here for the same
reason A9b needed it: a new condition must earn its promotion by being
measured against real production traffic before it is allowed to produce
evidence — and a hit nobody can attribute to an entity is not evidence anyone
can adjudicate (significance PR 5 plan, C24).

It is also what keeps the V1 reference qualification honest. A check that
emits nothing cannot open an object, cannot join a window, cannot move
`FIXTURE_GOLDEN`, and cannot re-classify one line of the V1 noise pool — so
the golden/digest pins in `test_bounded_object_paging.py` and
`tests/test_storm_scenario_profile.py` are byte-identical with this module
present and absent. `test_proactive_checks_a4.py` asserts exactly that.

THE LIVE SWITCH (significance PR 5a, tracker 520, decision D1)
-------------------------------------------------------------
A check emits only when ALL THREE hold (`is_live`):

1. its id is in `PROMOTABLE`, a frozenset in this file that each per-check
   promotion PR extends by exactly one id — the code-review gate for "one at
   a time". Empty in 5a; since 5b it holds the OSPF polled check, since 5c
   the BGP polled check too.
2. its id is in `CORR_PROACTIVE_LIVE` (comma/space separated check ids,
   default empty). A closed vocabulary: an unknown id or one not yet in
   `PROMOTABLE` stays shadow, is logged as an error at start-up and is counted
   on the `corr_proactive_live_refused{reason}` gauge — never silently honoured.
3. `signals.significance_enabled()` (CORR_SIGNIFICANCE). Flag off, nothing is
   emitted whatever the env says: a high singleton would otherwise open an
   object through the legacy singleton rule with no significance state.

The gate is ONE place, `ProactiveMonitor._event`. The live set is NOT in the
engine config hash and moves no version: `run_window` and replay read archived
signals and never run this plane, so which checks are live is input
production, not engine function; every emitted signal names its own
`check_id`, `dwell_s`, `threshold` and `collection_path="proactive_check"`.

A live signal's `ts` is the FIRE time (the moment the dwell was satisfied) and
its onset rides in `attrs.dwell_onset` — the tracker-489 precedent. Stamped at
the onset, a signal fired after a 300 s dwell arrived with ~216 s of the
516.5 s horizon left. `native_id` stays (tenant, entity, check, phase, onset),
so a redelivered firing is still the same signal.

STANDING RE-ASSERT AND RESTART GRACE (significance PR 5b, owner D4 / D5)
--------------------------------------------------------------------------
* D4. On the POLLED lane a fired watch that is still bad re-emits a `standing`
  event every `CORR_PROACTIVE_REASSERT_S` (300 s), each one backed by a fresh
  bad sample taken after the previous emission, and stops at the clear. Without
  it a promoted check emitted ONE onset and then nothing: the signal aged out of
  the 516.5 s horizon and the object quiesced while the condition still held
  (plan C16). A standing event is the SAME kind on the same entity, so it lands
  on the same node and moves no `material_hash` leaf (instances collapse to
  kind + severity per node); its `native_id` carries its own fire time, so each
  repeat is a distinct signal and a redelivered one is the same signal. The
  ADJACENCY lane never re-asserts: it has no fresh sample to stand on, and
  silence is not evidence. A standing repeat of a shadow check is neither
  emitted nor counted as a hit (the onset was the hit).
* D5. A check with `restart_grace_s` > 0 fires only when it has been bad for
  its dwell AND at least that long has passed since the last `device_restart`
  the engine saw for the device (`ProactiveMonitor.note_restart`, fed from
  `main.buffer_signal`, keyed (tenant, tenant-canonical device), LRU-bounded).
  The grace gates the ONSET only; there is no engine-start grace. The OSPF
  polled check carries it since 5b (600 s), the BGP polled check since 5c.

THE BGP POLLED CHECK (significance PR 5c, owner decisions 4 / D5 / D8)
---------------------------------------------------------------------
`proactive.bgp.not_established` is promotable since 5c: the one place a
configured, enabled peer that has NEVER come up becomes a case (the trap,
syslog and controller lanes keep the owner rule "only an established session
going down is a session failure"). One case per peer, never one per flap: Idle,
Connect, Active, OpenSent and OpenConfirm are all below ESTABLISHED, so a peer
cycling Idle <-> Active holds ONE run — one onset, then the D4 re-asserts —
and only ESTABLISHED ends it. It carries the 600 s restart grace (D5) and the
admin gate (`ProactiveCheck.admin_gated`, D8): a peer the device reports
administratively stopped (bgpPeerAdminStatus stop(1), `bgp_peer_admin.py`) opens
no run. It gets NO signature (owner decision 4: a stuck peer is a Problem and a
configuration ticket, never an RCA document), so its objects headline
undetermined. Main stamps `attrs.never_established` (from the tracker-495
memory) on its onset and standing signals for the ticket wording.

UPTIME AND THE ADJACENCY ROLE (significance PR 5b.1, owner spec 2026-12-08)
---------------------------------------------------------------------------
The OSPF polled check fires only when the state is not Full AND has been below
Full for the dwell (300 s) AND the device has been up for the grace (600 s) —
the two timers run concurrently. Two context series, never scored, sharpen it:
* `device_sysuptime` → `observe_uptime`: a device up for less than the longest
  grace has just reloaded, so its boot instant is remembered as a restart
  (basis "uptime") beside the `device_restart` signal path (basis "signal"),
  which is untouched. A lost coldStart trap, or one sent before this process
  started, no longer leaves a reloading box without its grace.
* `device_ospf_nbr_adjacency_required` → `observe_role`: whether RFC 2328 §10.4
  requires a FULL adjacency with this neighbour (a p2p / p2mp link, this router
  or the neighbour is DR or BDR, or no DR elected — owner O2), decided by the
  SNMP collector. `ProactiveCheck.ok_unless_metric` makes the check's 2-Way
  `ok_values` bad exactly where the role is "required" (fresh within
  ROLE_TTL_S). "not required", no role and a stale role leave 2-Way healthy
  (owner O1); a run that fired on "required" is latched until Full or an
  explicit "not required". EXSTART and the other states ignore the role.

PROMOTION (per check, one at a time — see `PROMOTION` below)
------------------------------------------------------------
1. Run the check shadow on real traffic for at least 7 days; read
   `corr_proactive_shadow_hits_total{check_id}` and adjudicate every named hit
   in the "proactive shadow hit" log (precision >= 0.9).
2. Register the kind: `producers.EMITTED_KINDS`, `confirmability.KIND_MODALITY`,
   `layers.CAUSAL_LAYER`, `coverage.INTENTIONAL_BLIND` where no flag-off
   reader exists.
3. If the check gets a signature, it goes ONLY into the flag-on catalog
   (`catalog.apply_significance_catalog`), capped below CONFIRMED. Never into
   `catalog.BUILTIN_TEMPLATES`: that moves the flag-off catalog version
   `cat-27e5adfadf2b` and with it `FIXTURE_GOLDEN`, and flag off must stay
   byte-identical. No golden is re-frozen.
4. Add the id to `PROMOTABLE` and move `significance.SIGNIFICANCE_RULES_REV`
   (and `REGISTRY_DIGEST` when a row changes) — flag-on output only.
5. The operator lists the id in `CORR_PROACTIVE_LIVE` on a deployment with
   `CORR_SIGNIFICANCE` on; nothing goes live by default until the acceptance
   gates in the PR 5 plan pass.
"""

from __future__ import annotations

import math
import os
import re
from collections import OrderedDict, deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta

from signals import (
    EntityType,
    ModalityClass,
    Observer,
    ObserverType,
    Severity,
    Signal,
    Source,
    significance_enabled,
)

# ── the BGP4-MIB / OSPF-MIB / ISIS-MIB state contracts ───────────────────────
# The canonical numeric enums the whole stack agrees on. gnmic maps every
# vendor spelling onto them (deployment/docker/gnmic/gnmic-correlation.yaml
# `canon-bgp-enums` / `canon-isis-enums`) and telemetry-catalog/normalization.yaml
# declares them as the specs of record, so a threshold written here is the same
# threshold the SNMP lane, the gNMI lane and the alert templates use. Named
# constants rather than bare integers: `< 6` in isolation is unreadable and
# invites someone to "fix" it.
BGP_STATE_ESTABLISHED = 6      # bgpPeerState established(6); 1..5 are not
OSPF_NBR_STATE_FULL = 8        # ospfNbrState full(8); 1..7 are not
OSPF_NBR_STATE_TWO_WAY = 4     # ospfNbrState twoWay(4): stable between DROthers
ISIS_ADJ_STATE_UP = 3          # isisISAdjState up(3); 1/2/4 are not

#: Sustained-utilisation floors, percent. Deliberately ABOVE the value a busy
#: box touches at peak — a heartbeat check that fires on a control-plane spike
#: is noise, and noise is what got the config-change rule held at shadow. The
#: dwell does the rest of the discrimination.
CPU_HIGH_PCT = float(os.environ.get("CORR_PROACTIVE_CPU_PCT", "90"))
MEM_HIGH_PCT = float(os.environ.get("CORR_PROACTIVE_MEM_PCT", "90"))

#: Default dwell before a bad state is "persistent", seconds. Five minutes is
#: the operator's own threshold: it outlasts a reload, an IGP dead-timer
#: expiry + re-adjacency, and a BGP idle-hold retry, so what remains is a
#: session/adjacency that is not coming back on its own.
DEFAULT_DWELL_S = float(os.environ.get("CORR_PROACTIVE_DWELL_S", "300"))

#: Standing re-assert cadence on the polled lane, seconds (owner D4, 2026-12-06).
#: Below the 516.5 s horizon, so a still-bad condition always has a signal in
#: the window. 0 disables the re-assert (the 5a one-shot behaviour).
REASSERT_S = max(0.0, float(os.environ.get("CORR_PROACTIVE_REASSERT_S", "300")))

#: Restart grace for the checks that carry one, seconds (owner D5, 2026-12-06):
#: a device that reloaded is re-forming its adjacencies, not stuck.
DEFAULT_RESTART_GRACE_S = max(0.0, float(
    os.environ.get("CORR_PROACTIVE_RESTART_GRACE_S", "600")))

#: Bound on the (tenant, device) restart memory (§9). The device id comes off
#: the wire, so the store is LRU-capped and evictions are counted.
MAX_RESTARTS = max(1, int(os.environ.get("CORR_PROACTIVE_MAX_RESTARTS", "65536")))

#: Significance PR 5b.1, part A: SNMPv2-MIB sysUpTime as the restart grace's
#: second source. TimeTicks are hundredths of a second, an unsigned 32-bit
#: counter: a value outside [0, 2^32) is not a TimeTicks and is refused. The
#: counter wraps after ~497 days; a wrap reads as a reload and holds an onset
#: for at most one grace (owner O4: accepted, pinned by a test).
UPTIME_METRIC = "device_sysuptime"
UPTIME_TICKS_PER_S = 100.0
UPTIME_TICKS_LIMIT = 2 ** 32

#: Significance PR 5b.1, part B: whether an OSPF neighbour needs a FULL
#: adjacency (RFC 2328 §10.4), decided by the SNMP collector
#: (collectors/ospf_adjacency.go): 1 required, 2 not required, absent = unknown.
OSPF_ADJ_ROLE_METRIC = "device_ospf_nbr_adjacency_required"
OSPF_ADJ_REQUIRED = 1.0
OSPF_ADJ_NOT_REQUIRED = 2.0

#: A role older (or newer) than this on the poll clock, relative to the state
#: sample it qualifies, is STALE and reads as unknown. Fifteen polls at the 60 s
#: default: a role walk that fails for a few polls keeps the last answer.
ROLE_TTL_S = max(1.0, float(os.environ.get("CORR_PROACTIVE_ROLE_TTL_S", "900")))

#: Bound on the (tenant, metric, entity) role memory (§9): the neighbour id
#: comes off the wire. LRU-capped, evictions counted.
MAX_ROLES = max(1, int(os.environ.get("CORR_PROACTIVE_MAX_ROLES", "100000")))

#: How a 2-Way sample was judged against its role (the closed `outcome` label
#: of corr_proactive_adjacency_role_total). `latched`: the role went unknown or
#: stale during a run that had fired on "required", which therefore stands.
ROLE_OUTCOMES: tuple[str, ...] = ("required", "not_required", "unknown", "stale", "latched")

#: Where a remembered restart came from (the `basis` label of
#: corr_proactive_restarts_noted_total).
RESTART_BASES: tuple[str, ...] = ("signal", "uptime")

#: Bound on distinct watches held in memory (§9: all queues bounded). A watch
#: key contains a device id and a peer address, both of which come off the
#: wire, so this is an attacker-facing cardinality and needs a hard cap, not
#: just per-key expiry. LRU by last observation, exactly like `main.SERIES`.
MAX_WATCHES = max(1, int(os.environ.get("CORR_PROACTIVE_MAX_WATCHES", "100000")))

#: A watch whose entity has said nothing for this long is dropped on the next
#: sweep. A device that is decommissioned, re-addressed or simply stops being
#: polled must not hold an open watch forever — and must not fire one either,
#: because "we stopped hearing about it" is not evidence that it is still bad.
#: Deliberately larger than the dwell, so silence never PREVENTS a fire that
#: the dwell had already earned.
STALE_AFTER_S = float(os.environ.get("CORR_PROACTIVE_STALE_S", "3600"))


# ── the check table ──────────────────────────────────────────────────────────

#: How a check reads an observation. Three comparisons cover the whole
#: heartbeat list, and keeping them as a WORD rather than a callable field
#: means the check table stays printable, comparable and diffable — a callable
#: on a frozen dataclass breaks equality and turns the table into addresses.
#:   "below"        — bad while value < threshold   (BGP state < established)
#:   "at_or_above"  — bad while value >= threshold  (CPU/memory floors)
#:   "negative"     — bad while value < 0           (the encoded adjacency lane)
BadWhen = str


@dataclass(frozen=True)
class ProactiveCheck:
    """One heartbeat condition, as DATA.

    `kind` is the signal kind the check WOULD emit once live; while the check
    is shadow (not `is_live`) it is a declaration, not a producer output —
    which is why it is deliberately absent from `producers.EMITTED_KINDS`
    (nothing emits it, so the coverage gate must not be told that something
    does). Whether a check is live is NOT a field of the row: it is the
    three-way switch `is_live` (PROMOTABLE, CORR_PROACTIVE_LIVE,
    CORR_SIGNIFICANCE), so there is one gate and no second flag to drift.
    """

    check_id: str
    kind: str
    #: What the check watches: a canonical metric name, or the signal kind
    #: whose `attrs.state` it tracks.
    trigger: str
    #: "metric" | "adjacency" — which `observe_*` entry point feeds it.
    lane: str
    entity_type: EntityType
    modality: ModalityClass
    source: Source
    severity: Severity
    bad_when: BadWhen
    threshold: float = 0.0
    dwell_s: float = DEFAULT_DWELL_S
    #: The operator-facing sentence, in the catalog's own voice. Carried on
    #: the check (not only on the template) so a firing is readable before any
    #: signature exists to render it.
    operator_phrase: str = ""
    #: Owner D5 (significance PR 5b): seconds that must have passed since the
    #: last `device_restart` seen for the device before the check may fire.
    #: 0 = no grace. Set only where a reload explains the bad state.
    restart_grace_s: float = 0.0
    #: Values that are NEVER bad whatever `bad_when` says — they neither open
    #: nor hold a run. OSPF 2-Way is the case (C21): `< FULL` is permanently
    #: true between two DROthers, and RFC 2328 §10.4 makes that the steady state.
    ok_values: tuple[float, ...] = ()
    #: Significance PR 5b.1: the context metric that can REVOKE `ok_values` for
    #: one entity. While the monitor holds a fresh "required" (1) for the
    #: watch's (tenant, entity), a value in `ok_values` is bad; "not required"
    #: (2), no role or a stale one leave it ok (owner O1) — except that a run
    #: which fired on "required" is latched until Full or an explicit "not
    #: required". "" = `ok_values` are unconditional.
    ok_unless_metric: str = ""
    #: Significance PR 5c (owner D8): the check honours the device's own
    #: administrative statement for the entity. While the caller reports the
    #: entity administratively stopped (`observe_metric(admin_stopped=True)`,
    #: main reads `bgp_peer_admin.BgpPeerAdmin`), a sample is NEVER bad: an
    #: operator-stopped peer opens no run, holds none, and a fired run clears.
    #: No admin statement = the check reads as before (fail-open).
    admin_gated: bool = False

    def __post_init__(self) -> None:
        if self.bad_when not in ("below", "at_or_above", "negative"):
            raise ValueError(f"{self.check_id}: unknown bad_when {self.bad_when!r}")
        if self.restart_grace_s < 0:
            raise ValueError(f"{self.check_id}: negative restart_grace_s")
        if self.ok_unless_metric and (not self.ok_values or self.lane != "metric"):
            raise ValueError(f"{self.check_id}: ok_unless_metric needs ok_values on the metric lane")
        if self.admin_gated and self.lane != "metric":
            raise ValueError(f"{self.check_id}: admin_gated is a polled-lane property")

    def bad(self, value: float) -> bool:
        """Is this observation the condition the check watches for? Total by
        construction — every `bad_when` is validated at construction, so there
        is no silent 'no branch matched, assume healthy' path."""
        if value in self.ok_values:
            return False
        if self.bad_when == "below":
            return value < self.threshold
        if self.bad_when == "at_or_above":
            return value >= self.threshold
        return value < 0.0


#: The heartbeat list, in the order the audit doc states it.
#:
#: OSPF and IS-IS carry TWO lanes each, on purpose (tracker 222).
#:
#:  * the ADJACENCY-CHANGE SIGNAL (`lane="adjacency"`), which works on
#:    syslog-only and trap-only estates and needs no polled series at all; and
#:  * the POLLED SERIES (`lane="metric"`, `device_ospf_nbr_state` /
#:    `device_isis_adj_state`), admitted onto the correlation bus as the `igp`
#:    family by tracker 222 — `rcaMetricFamilies` in
#:    src/backend/collectors/metric_events.go and its pinned mirror, the gnmic
#:    shaper's `corr-rca-shape` allowlist, changed together.
#:
#: The metric lane closes the signal lane's one weakness: it answers "is it
#: STILL bad?" from the current sample instead of depending on receiving the
#: recovery line. It is gated on PRESENCE by construction — `observe_metric` is
#: only ever called with a sample that arrived, so on an estate that polls
#: neither series the metric checks simply never open a watch, and on an estate
#: that polls them the signal lane keeps working unchanged.
#:
#: They emit the same `kind` on different entities (`device` vs
#: `device:neighbour`), so promoting both without a dedup rule would count one
#: stuck adjacency twice. Decision D7 (significance PR 5b): the POLLED lane owns
#: the kind and is the only one promotable; the adjacency twins stay shadow.
CHECKS: tuple[ProactiveCheck, ...] = (
    ProactiveCheck(
        check_id="proactive.bgp.not_established",
        kind="bgp_session_not_established",
        trigger="device_bgp_peer_state",
        lane="metric",
        entity_type=EntityType.DEVICE,
        modality=ModalityClass.DEVICE_TELEMETRY,
        source=Source.METRIC,
        severity=Severity.HIGH,
        bad_when="below",
        threshold=float(BGP_STATE_ESTABLISHED),
        # D5 (significance PR 5c): a reload drops every session; give it time to
        # come back before a peer still below ESTABLISHED is "stuck".
        restart_grace_s=DEFAULT_RESTART_GRACE_S,
        # D8 (PR 5c-go + 5c): a peer the device reports administratively stopped
        # (bgpPeerAdminStatus stop(1)) is an operator's choice, never stuck.
        admin_gated=True,
        operator_phrase=(
            "This BGP peer has stayed below ESTABLISHED for the whole window — "
            "it is not flapping, it is not coming up. Check whether the peer is "
            "reachable at all (IDLE/CONNECT) or being refused (ACTIVE): a stuck "
            "session is a configuration, policy or underlay problem, not a "
            "transient one."),
    ),
    ProactiveCheck(
        check_id="proactive.bgp.adjacency_down_persisting",
        kind="bgp_session_not_established",
        trigger="bgp_adjacency_change",
        lane="adjacency",
        entity_type=EntityType.DEVICE,
        modality=ModalityClass.CONTROL_PLANE,
        source=Source.SYSLOG,
        severity=Severity.HIGH,
        bad_when="negative",
        operator_phrase=(
            "This BGP peer went down and has not come back — the session has "
            "been down for the whole window with no re-establish. Treat it as a "
            "standing outage of that peering, not a flap."),
    ),
    ProactiveCheck(
        check_id="proactive.ospf.adjacency_not_full",
        kind="ospf_adjacency_not_full",
        trigger="ospf_adjacency_change",
        lane="adjacency",
        entity_type=EntityType.DEVICE,
        modality=ModalityClass.CONTROL_PLANE,
        source=Source.SYSLOG,
        severity=Severity.HIGH,
        bad_when="negative",
        operator_phrase=(
            "This OSPF adjacency has stayed out of FULL for the whole window — "
            "it dropped and did not re-form. An adjacency stuck short of FULL is "
            "usually MTU, area/auth mismatch or a one-way link, not a bounce; "
            "check ip mtu and the area/authentication config on both ends."),
    ),
    ProactiveCheck(
        check_id="proactive.isis.adjacency_not_up",
        kind="isis_adjacency_not_up",
        trigger="isis_adjacency_change",
        lane="adjacency",
        entity_type=EntityType.DEVICE,
        modality=ModalityClass.CONTROL_PLANE,
        source=Source.SYSLOG,
        severity=Severity.HIGH,
        bad_when="negative",
        operator_phrase=(
            "This IS-IS adjacency has stayed out of UP for the whole window — it "
            "dropped and did not re-form. On a fabric that is a lost path, not a "
            "flap: check the level (L1/L2), the MTU and the area on both ends "
            "before looking further."),
    ),
    ProactiveCheck(
        check_id="proactive.ospf.nbr_state_not_full",
        kind="ospf_adjacency_not_full",
        trigger="device_ospf_nbr_state",
        lane="metric",
        entity_type=EntityType.DEVICE,
        modality=ModalityClass.DEVICE_TELEMETRY,
        source=Source.METRIC,
        severity=Severity.HIGH,
        bad_when="below",
        threshold=float(OSPF_NBR_STATE_FULL),
        # C21: 2-Way is the DROther steady state, never "stuck" (RFC 2328 §10.4)
        # — unless the collector says this neighbour needs Full (PR 5b.1: a p2p
        # link, this router or the neighbour is DR/BDR, or no DR elected, O2).
        ok_values=(float(OSPF_NBR_STATE_TWO_WAY),),
        ok_unless_metric=OSPF_ADJ_ROLE_METRIC,
        # D5: a reload drops every adjacency; give it time to re-form.
        restart_grace_s=DEFAULT_RESTART_GRACE_S,
        operator_phrase=(
            "This OSPF neighbour has POLLED below FULL for the whole window — "
            "the current state says so, not a log line we may have missed. An "
            "adjacency stuck short of FULL is usually MTU, area/auth mismatch "
            "or a one-way link; check ip mtu and the area/authentication "
            "config on both ends."),
    ),
    ProactiveCheck(
        check_id="proactive.isis.adj_state_not_up",
        kind="isis_adjacency_not_up",
        trigger="device_isis_adj_state",
        lane="metric",
        entity_type=EntityType.DEVICE,
        modality=ModalityClass.DEVICE_TELEMETRY,
        source=Source.METRIC,
        severity=Severity.HIGH,
        bad_when="below",
        threshold=float(ISIS_ADJ_STATE_UP),
        operator_phrase=(
            "This IS-IS adjacency has POLLED below UP for the whole window — "
            "the current state says so, not a log line we may have missed. On "
            "a fabric that is a lost path, not a flap: check the level "
            "(L1/L2), the MTU and the area on both ends before looking "
            "further."),
    ),
    ProactiveCheck(
        check_id="proactive.device.cpu_sustained_high",
        kind="device_resource_saturation",
        trigger="device_cpu_percent",
        lane="metric",
        entity_type=EntityType.DEVICE,
        modality=ModalityClass.DEVICE_TELEMETRY,
        source=Source.METRIC,
        severity=Severity.WARN,
        bad_when="at_or_above",
        threshold=CPU_HIGH_PCT,
        operator_phrase=(
            "This device has held CPU above the saturation floor for the whole "
            "window. Sustained is the point: a box that is always this busy has "
            "no deviation to detect, and control-plane work (adjacency "
            "keepalives, SNMP, the CLI you are about to open) is already "
            "competing for it."),
    ),
    ProactiveCheck(
        check_id="proactive.device.mem_sustained_high",
        kind="device_resource_saturation",
        trigger="device_mem_percent",
        lane="metric",
        entity_type=EntityType.DEVICE,
        modality=ModalityClass.DEVICE_TELEMETRY,
        source=Source.METRIC,
        severity=Severity.WARN,
        bad_when="at_or_above",
        threshold=MEM_HIGH_PCT,
        operator_phrase=(
            "This device has held memory above the saturation floor for the "
            "whole window. Check what is growing (route/MAC tables, a leaking "
            "process) before it starts refusing allocations — a box that runs "
            "out of memory drops adjacencies rather than reporting the cause."),
    ),
)

#: Adjacency `attrs.state` is a WORD, not a number — the producers normalize
#: every vendor spelling onto {down, up, unknown} (parser_rules.py, the
#: `state` scan/case blocks). Encode it so one dwell-timer serves both lanes:
#: bad states are negative, good states positive, `unknown` is NEITHER and is
#: dropped by the caller rather than guessed at.
ADJ_STATE_VALUE: Mapping[str, float] = {"down": -1.0, "up": 1.0}

CHECKS_BY_TRIGGER: Mapping[str, tuple[ProactiveCheck, ...]] = {
    trig: tuple(c for c in CHECKS if c.trigger == trig)
    for trig in {c.trigger for c in CHECKS}
}
CHECK_BY_ID: Mapping[str, ProactiveCheck] = {c.check_id: c for c in CHECKS}

#: Every kind a check of this table can emit (live or not). Only the kinds of
#: PROMOTABLE checks are registered in `producers.EMITTED_KINDS` (see
#: `PROMOTABLE_KINDS`); the rest are declarations — see ProactiveCheck.
SHADOW_KINDS: frozenset[str] = frozenset(c.kind for c in CHECKS)

#: A8-shaped counters. Pre-seeded at zero for EVERY check so the /metrics
#: series exists before the first firing (a label set that appears only on
#: failure is a label set nobody has a dashboard for) and a check that goes
#: live keeps its shadow history beside its live one. Bounded by construction:
#: the key space is the fixed check table.
SHADOW_HITS: dict[str, int] = {c.check_id: 0 for c in CHECKS}
LIVE_HITS: dict[str, int] = {c.check_id: 0 for c in CHECKS}
#: Live `standing` re-asserts (D4), per check. Separate from LIVE_HITS so the
#: onset/clear series stays comparable with the shadow one.
REASSERTS: dict[str, int] = {c.check_id: 0 for c in CHECKS}


# ── the live switch (significance PR 5a, tracker 520, decision D1) ───────────

#: Condition 1 of 3: the check ids a per-check promotion PR has made eligible
#: to go live. The code-review gate for "one at a time": 5b, 5c and 5d each
#: add exactly one id (OSPF polled, BGP polled, CPU) with that check's kind
#: registration, flag-on template and `SIGNIFICANCE_RULES_REV` move. Empty in
#: 5a; 5b (rules rev 4) promotes the OSPF polled check — the lane that owns
#: `ospf_adjacency_not_full` (D7), with 2-Way never bad and a restart grace.
#: 5c (rules rev 5) promotes the BGP polled check — the lane that owns
#: `bgp_session_not_established` (D7; the syslog twin stays shadow), with a
#: restart grace and the admin-status gate, and NO template (owner decision 4).
PROMOTABLE: frozenset[str] = frozenset({
    "proactive.bgp.not_established",
    "proactive.ospf.nbr_state_not_full",
})

#: The kinds a promotable check emits — exactly the A4 kinds registered with
#: the producer contract (`producers.EMITTED_KINDS`, `confirmability`,
#: `layers`, `coverage`). Their `_clear` twins are registered too.
PROMOTABLE_KINDS: frozenset[str] = frozenset(CHECK_BY_ID[c].kind for c in PROMOTABLE)

#: The metrics a check with a restart grace watches. `main.handle_metric`
#: resolves the tenant-canonical device (the key `note_restart` is fed with)
#: only for these, so the grace costs nothing on any other sample.
GRACE_TRIGGERS: frozenset[str] = frozenset(
    c.trigger for c in CHECKS if c.lane == "metric" and c.restart_grace_s > 0)

#: The longest restart grace any check carries (PR 5b.1): a sysUpTime below it
#: is a reload worth remembering; at or above it nothing is noted, because no
#: check's grace could still be running.
MAX_RESTART_GRACE_S: float = max((c.restart_grace_s for c in CHECKS), default=0.0)

#: The context metrics a check's `ok_unless_metric` names (PR 5b.1).
ROLE_METRICS: frozenset[str] = frozenset(c.ok_unless_metric for c in CHECKS if c.ok_unless_metric)

#: Condition 2 of 3: the operator's request, by check id.
LIVE_ENV = "CORR_PROACTIVE_LIVE"

#: Closed refusal vocabulary (the `reason` label of
#: `corr_proactive_live_refused`). `significance_off` is a requested,
#: promotable id held back because condition 3 is false.
REFUSED_UNKNOWN = "unknown"
REFUSED_NOT_PROMOTABLE = "not_promotable"
REFUSED_SIGNIFICANCE_OFF = "significance_off"
REFUSAL_REASONS: tuple[str, ...] = (
    REFUSED_UNKNOWN, REFUSED_NOT_PROMOTABLE, REFUSED_SIGNIFICANCE_OFF)

#: Bounds on what the env can make this module hold or print (§9): distinct
#: tokens read, and the printable length of one refused token.
_LIVE_MAX_TOKENS = 64
_TOKEN_PRINT_MAX = 96

_UNSAFE_LOG_CHARS = re.compile(r"[^A-Za-z0-9._:/\[\]@|+-]")


def log_safe(value: str, limit: int = 160) -> str:
    """A value off the wire or out of the env, made safe for one key=value log
    field: every character outside a conservative identifier set (spaces,
    control characters, quotes, '=') becomes '_', and the result is truncated.
    Device ids, IPv4/IPv6 peers, `device:peer` and `device[row]` survive."""
    return _UNSAFE_LOG_CHARS.sub("_", str(value))[:max(1, int(limit))]


@dataclass(frozen=True)
class LiveRequest:
    """`CORR_PROACTIVE_LIVE`, parsed. `requested` holds known check ids only
    (in table order); `unknown` the other tokens, made printable and bounded;
    `overflow` the tokens past `_LIVE_MAX_TOKENS`, counted as unknown."""

    requested: tuple[str, ...] = ()
    unknown: tuple[str, ...] = ()
    overflow: int = 0


def parse_live_request(raw: str) -> LiveRequest:
    """Split on commas and whitespace, de-duplicate, and sort the tokens into
    known check ids and refusals. Never raises: a malformed env is refused
    token by token, and nothing it names goes live."""
    seen: list[str] = []
    overflow = 0
    for tok in re.split(r"[,\s]+", str(raw or "")):
        tok = tok.strip()
        if not tok or tok in seen:
            continue
        if len(seen) >= _LIVE_MAX_TOKENS:
            overflow += 1
            continue
        seen.append(tok)
    known = frozenset(t for t in seen if t in CHECK_BY_ID)
    return LiveRequest(
        requested=tuple(c.check_id for c in CHECKS if c.check_id in known),
        unknown=tuple(log_safe(t, _TOKEN_PRINT_MAX) for t in seen if t not in known),
        overflow=overflow,
    )


_LIVE_REQUEST: LiveRequest = parse_live_request(os.environ.get(LIVE_ENV, ""))


def live_request() -> LiveRequest:
    """The parsed `CORR_PROACTIVE_LIVE` in force."""
    return _LIVE_REQUEST


def set_live_request(raw: str | Iterable[str]) -> LiveRequest:
    """Test hook: replace the request in-process (production reads the env at
    import, like every other engine flag). Returns the parsed request."""
    global _LIVE_REQUEST
    text = raw if isinstance(raw, str) else ",".join(raw)
    _LIVE_REQUEST = parse_live_request(text)
    return _LIVE_REQUEST


def is_live(check_id: str) -> bool:
    """THE switch: promotable in code AND requested AND CORR_SIGNIFICANCE on."""
    return (check_id in PROMOTABLE
            and check_id in _LIVE_REQUEST.requested
            and significance_enabled())


def live_checks() -> tuple[str, ...]:
    """The live check ids, in table order (a subset of PROMOTABLE)."""
    return tuple(c.check_id for c in CHECKS if is_live(c.check_id))


def live_refusals() -> tuple[tuple[str, str], ...]:
    """Every requested token that is NOT live, with its closed-vocabulary
    reason: (token, reason). Unknown tokens are printable and bounded."""
    out: list[tuple[str, str]] = [(t, REFUSED_UNKNOWN) for t in _LIVE_REQUEST.unknown]
    sig_on = significance_enabled()
    for cid in _LIVE_REQUEST.requested:
        if cid not in PROMOTABLE:
            out.append((cid, REFUSED_NOT_PROMOTABLE))
        elif not sig_on:
            out.append((cid, REFUSED_SIGNIFICANCE_OFF))
    return tuple(out)


def live_refusal_counts() -> dict[str, int]:
    """Refused tokens per reason, every reason present (the gauge's series
    exist at zero). Overflow tokens count as unknown."""
    counts = {r: 0 for r in REFUSAL_REASONS}
    for _tok, reason in live_refusals():
        counts[reason] += 1
    counts[REFUSED_UNKNOWN] += _LIVE_REQUEST.overflow
    return counts


def live_status() -> dict:
    """The switch, for /healthz and the start-up line."""
    return {
        "env": LIVE_ENV,
        "promotable": sorted(PROMOTABLE),
        "requested": list(_LIVE_REQUEST.requested),
        "live": list(live_checks()),
        "refused": [{"check_id": t, "reason": r} for t, r in live_refusals()],
        "refused_counts": live_refusal_counts(),
        "overflow": _LIVE_REQUEST.overflow,
        "significance_enabled": significance_enabled(),
    }


# ── events ───────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class ProactiveEvent:
    """A check firing. `phase` mirrors `EpisodeEvent`: 'onset' when the dwell
    is first satisfied, 'clear' when the state returns to good after a fire, and
    (significance PR 5b, D4) 'standing' when a fired polled watch is still bad
    `REASSERT_S` after its previous emission."""

    phase: str                 # 'onset' | 'standing' | 'clear'
    check_id: str
    kind: str
    tenant_id: str
    entity_id: str
    entity_tokens: tuple[str, ...]
    #: When the bad state STARTED — not when the dwell expired, and never the
    #: firing time. Same rule as `EpisodeEvent.onset_ts`: an alert time is a
    #: systematic lie about causal order, and RCA is built on that order.
    onset_ts: datetime
    #: How long the state had been continuously bad at firing time.
    held_s: float
    value: float
    observer_id: str
    metric_name: str
    peer: str = ""
    clear_ts: datetime | None = None
    #: When the check FIRED: the sample (metric lane) or sweep (adjacency lane)
    #: at which the dwell was satisfied, or the clear's own time. The signal is
    #: stamped here (decision D3); the onset stays the causal claim and rides
    #: in `attrs.dwell_onset`. None only for an event built by hand, which
    #: falls back to the onset stamp.
    fired_ts: datetime | None = None

    def native_id(self) -> str:
        """Content-bearing and idempotent under redelivery (tracker 198): the
        identity is the (check, entity, onset), so a re-observed firing of the
        same held state is the same event, not a second one. A `standing`
        repeat also names its own fire time (D4): each repeat is a distinct
        signal, and a redelivered one is the same signal."""
        onset_ms = int(self.onset_ts.timestamp() * 1000)
        base = (f"{self.tenant_id}|{self.entity_id}|{self.check_id}|"
                f"{self.phase}|{onset_ms}")
        if self.phase == "standing":
            fired = self.fired_ts or self.onset_ts
            return f"{base}|{int(fired.timestamp() * 1000)}"
        return base


#: Bound on the named shadow firings held between two drains (C24). The engine
#: loop drains after every sweep (30 s); a burst larger than this keeps the
#: newest and counts the rest (`ProactiveMonitor.shadow_fired_dropped`).
SHADOW_FIRED_MAX = 64


@dataclass(frozen=True)
class ShadowHit:
    """One shadow firing, NAMED — what a promotion decision is adjudicated on.
    Values are already `log_safe`; nothing beyond the device / entity id."""

    check_id: str
    phase: str
    tenant_id: str
    entity_id: str
    held_s: float


# ── the dwell-timer plane ────────────────────────────────────────────────────

@dataclass
class _Watch:
    """Per (tenant, entity, check) state. NO HISTORY: a dwell timer needs the
    start of the current bad run and whether it has already fired — keeping
    samples would make an unbounded store out of a bounded one. Everything
    else here is the last observation, carried so a firing can describe itself
    without a second lookup."""

    since: datetime | None = None   # start of the current continuous bad run
    fired: bool = False             # onset already emitted for this run
    last_ts: datetime | None = None  # last observation (staleness + clear ts)
    last_value: float = 0.0
    observer_id: str = ""
    tokens: tuple[str, ...] = ()
    peer: str = ""
    #: The entity the firing REPORTS. Distinct from the watch key, which is
    #: (device|peer) for the adjacency lane so one peer coming up cannot clear
    #: another's outage. Held on the watch because `sweep()` fires from the key
    #: alone and would otherwise report the composite as the entity id.
    entity_id: str = ""
    #: When a SWEEP first saw this run open — the anti-skew gate. See
    #: `ProactiveMonitor.sweep`.
    armed_at: datetime | None = None
    #: Accepted-observation counter, and the value the last sweep read. Their
    #: difference is "has anything happened since I last looked" — the ONLY
    #: honest way to measure silence, because `last_ts` is the DEVICE's clock
    #: and a box an hour behind would look permanently silent under it.
    obs: int = 0
    obs_at_sweep: int = -1
    #: Sweep-clock time since which this watch has been silent.
    idle_since: datetime | None = None
    #: D4: the DEVICE-clock time of the last emission for this run (the onset,
    #: then each standing repeat). A repeat needs a bad sample at least
    #: REASSERT_S after it — so every repeat stands on a fresh sample.
    last_emit: datetime | None = None
    #: D5: the tenant-canonical device the restart grace is looked up under.
    device: str = ""
    #: PR 5b.1: an `ok_values` sample of this run was judged bad because its
    #: role said "required". A FIRED run so marked is latched: a role that goes
    #: unknown or stale does not clear it (only Full or "not required" does).
    role_required: bool = False


class ProactiveMonitor:
    """Bounded, deterministic dwell timers over the checks in `CHECKS`.

    Pure in the sense that matters: given the same ordered observations it
    yields the same events. It holds state (that is the whole job) but performs
    no IO and reads no clock of its own — every method takes the timestamp from
    the caller, so replay and tests drive it with stream time, not wall time.
    """

    def __init__(self, *, max_watches: int = MAX_WATCHES,
                 stale_after_s: float = STALE_AFTER_S,
                 max_restarts: int = MAX_RESTARTS,
                 max_roles: int = MAX_ROLES,
                 role_ttl_s: float = ROLE_TTL_S) -> None:
        self._watches: OrderedDict[tuple[str, str, str], _Watch] = OrderedDict()
        self._max = max(1, int(max_watches))
        self._stale = timedelta(seconds=max(1.0, float(stale_after_s)))
        self.evicted = 0
        #: D5: the last `device_restart` seen per (tenant, tenant-canonical
        #: device). Per monitor, LRU-bounded, evictions counted (§9, §3a).
        self._restarts: OrderedDict[tuple[str, str], datetime] = OrderedDict()
        self._max_restarts = max(1, int(max_restarts))
        self.restarts_evicted = 0
        #: Onset evaluations a restart grace held back (counted per hold).
        self.grace_held = 0
        #: PR 5b.1: restarts recorded, by where they came from (a
        #: `device_restart` signal, or a sysUpTime below the grace), and
        #: sysUpTime samples refused as not a TimeTicks.
        self.restarts_noted: dict[str, int] = {b: 0 for b in RESTART_BASES}
        self.uptime_rejected = 0
        #: PR 5b.1: the latest role per (tenant, role metric, entity) with its
        #: poll time. Per monitor, LRU-bounded, evictions counted (§9, §3a).
        self._roles: OrderedDict[tuple[str, str, str], tuple[float, datetime]] = OrderedDict()
        self._max_roles = max(1, int(max_roles))
        self._role_ttl = timedelta(seconds=max(1.0, float(role_ttl_s)))
        self.roles_evicted = 0
        self.roles_rejected = 0
        #: How each `ok_values` sample was judged against its role.
        self.role_outcomes: dict[str, int] = {o: 0 for o in ROLE_OUTCOMES}
        #: PR 5c (D8): samples of an `admin_gated` check read as healthy because
        #: the caller reported the entity administratively stopped.
        self.admin_held = 0
        #: C24: named shadow firings since the last drain, bounded. Per monitor
        #: (not module state), so two monitors never see each other's hits.
        self.shadow_fired: deque[ShadowHit] = deque(maxlen=SHADOW_FIRED_MAX)
        self.shadow_fired_dropped = 0

    # -- introspection ------------------------------------------------------
    def __len__(self) -> int:
        return len(self._watches)

    def open_watches(self) -> int:
        """Watches currently holding a bad state (a gauge worth graphing: it
        is the size of the 'something is still wrong' set)."""
        return sum(1 for w in self._watches.values() if w.since is not None)

    def reset(self) -> None:
        """Test hook + the restart contract: dwell state is in-memory and
        deliberately not persisted. A restart does not fabricate a dwell it
        did not observe; it starts timing again from the next observation."""
        self._watches.clear()
        self.evicted = 0
        self.shadow_fired.clear()
        self.shadow_fired_dropped = 0
        self._restarts.clear()
        self.restarts_evicted = 0
        self.grace_held = 0
        self.restarts_noted = {b: 0 for b in RESTART_BASES}
        self.uptime_rejected = 0
        self._roles.clear()
        self.roles_evicted = 0
        self.roles_rejected = 0
        self.role_outcomes = {o: 0 for o in ROLE_OUTCOMES}
        self.admin_held = 0

    # -- restart memory (owner D5, significance PR 5b) ------------------------
    def note_restart(self, *, tenant: str, device: str, ts: datetime,
                     basis: str = "signal") -> None:
        """Remember a `device_restart` for (tenant, device). `device` is the
        tenant-canonical id (main resolves it through the tenant's own
        resolver, the same call the resource dwell uses). Keeps the LATEST
        restart, so a redelivered or out-of-order older one changes nothing.
        `basis` (PR 5b.1): "signal" (the trap / syslog / controller
        `device_restart`) or "uptime" (`observe_uptime`)."""
        if not device or ts.tzinfo is None:
            return
        if basis in self.restarts_noted:
            self.restarts_noted[basis] += 1
        key = (tenant, device)
        prev = self._restarts.get(key)
        if prev is not None:
            self._restarts.move_to_end(key)
            if ts <= prev:
                return
        self._restarts[key] = ts
        while len(self._restarts) > self._max_restarts:
            self._restarts.popitem(last=False)
            self.restarts_evicted += 1

    def last_restart(self, tenant: str, device: str) -> datetime | None:
        """The latest restart remembered for (tenant, device), or None."""
        return self._restarts.get((tenant, device))

    def restarts_held(self) -> int:
        """Distinct (tenant, device) restarts held (a gauge)."""
        return len(self._restarts)

    # -- context inputs (significance PR 5b.1) --------------------------------
    def observe_uptime(self, *, tenant: str, device: str, ticks: object,
                       ts: datetime) -> bool:
        """A `device_sysuptime` sample (SNMPv2-MIB sysUpTime, TimeTicks) for
        (tenant, tenant-canonical device) — the key `note_restart` and the
        polled watch's grace lookup share. A device up for less than the longest
        restart grace has just reloaded: its boot instant (`ts` − uptime) is
        remembered as a restart, so the grace holds even when the coldStart /
        warmStart trap never arrived (lost, filtered, or sent before the engine
        started). The trap path is untouched; the latest instant wins.

        Returns True when a restart was noted. A value that is not a TimeTicks
        (bool, non-numeric, not finite, outside [0, 2^32)) or a naive / missing
        key is refused and counted, never guessed at. Owner O3: an SNMP agent
        restart resets sysUpTime too and holds an onset for at most one grace."""
        if (isinstance(ticks, bool) or not isinstance(ticks, (int, float))
                or not math.isfinite(ticks) or ticks < 0 or ticks >= UPTIME_TICKS_LIMIT
                or not device or ts.tzinfo is None):
            self.uptime_rejected += 1
            return False
        uptime_s = float(ticks) / UPTIME_TICKS_PER_S
        if MAX_RESTART_GRACE_S <= 0 or uptime_s >= MAX_RESTART_GRACE_S:
            return False
        self.note_restart(tenant=tenant, device=device,
                          ts=ts - timedelta(seconds=uptime_s), basis="uptime")
        return True

    def observe_role(self, *, tenant: str, entity_id: str, metric: str,
                     value: object, ts: datetime) -> bool:
        """A role sample (`device_ospf_nbr_adjacency_required`: 1 required,
        2 not required) for the watch entity it qualifies — the SAME
        (tenant, entity) the state sample's watch is keyed by, because main
        routes both through the same identity and canonicalisation. Keeps the
        latest by poll time (an older sample changes nothing). Anything but
        exactly 1 or 2, a metric no check names, or a naive time is refused and
        counted. Returns True when stored."""
        if (metric not in ROLE_METRICS or isinstance(value, bool)
                or not isinstance(value, (int, float))
                or value not in (OSPF_ADJ_REQUIRED, OSPF_ADJ_NOT_REQUIRED)
                or not entity_id or ts.tzinfo is None):
            self.roles_rejected += 1
            return False
        key = (tenant, metric, entity_id)
        prev = self._roles.get(key)
        if prev is not None:
            self._roles.move_to_end(key)
            if ts < prev[1]:
                return False
        self._roles[key] = (float(value), ts)
        while len(self._roles) > self._max_roles:
            self._roles.popitem(last=False)
            self.roles_evicted += 1
        return True

    def roles_held(self) -> int:
        """Distinct (tenant, metric, entity) roles held (a gauge)."""
        return len(self._roles)

    def role_of(self, tenant: str, metric: str, entity_id: str) -> tuple[float, datetime] | None:
        """The latest role held for (tenant, metric, entity), or None."""
        return self._roles.get((tenant, metric, entity_id))

    def _role_outcome(self, check: ProactiveCheck, tenant: str, entity_id: str,
                      ts: datetime) -> str:
        r = self._roles.get((tenant, check.ok_unless_metric, entity_id))
        if r is None:
            return "unknown"
        value, rts = r
        if abs(ts - rts) > self._role_ttl:
            return "stale"
        return "required" if value == OSPF_ADJ_REQUIRED else "not_required"

    def _bad(self, check: ProactiveCheck, tenant: str, entity_id: str,
             value: float, ts: datetime, w: _Watch, admin_stopped: bool = False) -> bool:
        """`check.bad(value)`, with `ok_unless_metric` applied (PR 5b.1): an
        `ok_values` sample is bad only where its role says "required"; "not
        required" and an unknown / stale role keep it ok (owner O1), except a
        FIRED run already marked "required", which stays bad (latched) until
        Full or an explicit "not required". States outside `ok_values` ignore
        the role entirely (EXSTART is stuck whatever the segment).

        PR 5c (D8): an `admin_gated` check's sample is never bad while the
        caller reports the entity administratively stopped — first, before any
        other reading: an operator's stop is not a stuck session."""
        if admin_stopped and check.admin_gated:
            self.admin_held += 1
            return False
        if not check.ok_unless_metric or value not in check.ok_values:
            return check.bad(value)
        outcome = self._role_outcome(check, tenant, entity_id, ts)
        if outcome == "required":
            w.role_required = True
            bad = True
        elif outcome == "not_required":
            bad = False
        elif w.fired and w.role_required:
            outcome, bad = "latched", True
        else:
            bad = False
        self.role_outcomes[outcome] += 1
        return bad

    def _in_grace(self, check: ProactiveCheck, tenant: str, w: _Watch,
                  *at: datetime) -> bool:
        """True while a restart grace holds the check's onset back: a restart
        was seen for the watch's device less than `restart_grace_s` before ANY
        of the instants given (the sweep passes its own clock and the device's
        last sample, so neither clock alone can end the grace early)."""
        if check.restart_grace_s <= 0 or not w.device:
            return False
        r = self._restarts.get((tenant, w.device))
        if r is None:
            return False
        held = any((t - r).total_seconds() < check.restart_grace_s for t in at)
        if held:
            self.grace_held += 1
        return held

    def drain_shadow_fired(self) -> tuple[ShadowHit, ...]:
        """Hand over (and forget) the named shadow firings since the last
        drain, oldest first. main logs each one after the sweep."""
        out = tuple(self.shadow_fired)
        self.shadow_fired.clear()
        return out

    # -- observation --------------------------------------------------------
    def observe_metric(
        self, *, tenant: str, entity_id: str, metric: str, value: float,
        ts: datetime, observer_id: str, tokens: tuple[str, ...] = (),
        peer: str = "", index: str = "", device: str = "",
        admin_stopped: bool = False,
    ) -> tuple[ProactiveEvent, ...]:
        """A canonical metric sample. Returns the events the caller may act on
        — EMPTY for every shadow check, whose firing is counted and dropped.

        `admin_stopped` (PR 5c, D8): the device reports this entity
        administratively stopped (main: `bgp_peer_admin.BgpPeerAdmin.stopped`,
        fresh, same tenant and entity). An `admin_gated` check reads the sample
        as healthy; every other check ignores it. False = no statement (fail-open).

        `index` (tracker 522): the row of a multi-index series
        (`episodes.series_index`: a core, sensor or pool). Each row keeps its
        own watch — interleaved, one core's good sample reset another core's
        dwell on the same poll — while the event still reports the device,
        exactly as an adjacency's watch is per peer. "" = unchanged.

        `device` (D5): the tenant-canonical device a restart grace is looked
        up under — `note_restart`'s key. "" falls back to `observer_id`."""
        checks = CHECKS_BY_TRIGGER.get(metric)
        if not checks:
            return ()
        dev = device or observer_id
        if index:
            return self._advance(checks, tenant, f"{entity_id}[{index}]", value, ts,
                                 observer_id, tokens, peer, metric,
                                 report_entity=entity_id, device=dev,
                                 admin_stopped=admin_stopped)
        return self._advance(checks, tenant, entity_id, value, ts,
                             observer_id, tokens, peer, metric, device=dev,
                             admin_stopped=admin_stopped)

    def observe_signal(
        self, *, tenant: str, entity_id: str, kind: str, state: str,
        ts: datetime, observer_id: str, tokens: tuple[str, ...] = (),
        peer: str = "",
    ) -> tuple[ProactiveEvent, ...]:
        """A control-plane adjacency Signal. `state` is the producer's own
        normalized word; anything outside {down, up} is DROPPED — 'unknown'
        means the grammar could not read the state, and a dwell timer must
        never treat "we could not tell" as "it is fine" (which would clear a
        real outage) or as "it is broken" (which would invent one)."""
        checks = CHECKS_BY_TRIGGER.get(kind)
        if not checks:
            return ()
        value = ADJ_STATE_VALUE.get(state.strip().lower())
        if value is None:
            return ()
        # An adjacency is per (device, peer): one peer dropping must not clear
        # the watch on another. The peer is already a grounding token on the
        # signal, so it is identity here too.
        key_entity = f"{entity_id}|{peer}" if peer else entity_id
        return self._advance(checks, tenant, key_entity, value, ts,
                             observer_id, tokens, peer, kind,
                             report_entity=entity_id, device=entity_id)

    def sweep(self, now: datetime) -> tuple[ProactiveEvent, ...]:
        """Advance every open watch to `now` and fire the ones whose dwell has
        expired without another observation.

        This is not an optimisation — it is the only reason the syslog-driven
        checks work at all. A device logs "adjacency down" ONCE; without a
        sweep nothing would ever ask whether it is still down, and the check
        would silently only ever fire for the polled lanes.

        O(watches) per call, on the engine loop's cadence, not the ingest hot
        path — bounded by `CORR_PROACTIVE_MAX_WATCHES` and by the staleness
        expiry that runs in the same pass, which is what keeps the set the
        size of the estate rather than the size of its history.

        THE ANTI-SKEW GATE — the reason this method reads two clocks. `now` is
        the sweep's; `since` and `last_ts` are the DEVICE's (a syslog/trap
        timestamp). Both of the naive readings are wrong on a box with a bad
        NTP config:

          * a device an hour BEHIND opens a run stamped an hour ago, so a naive
            `now - since` would fire on the first sweep and invent a
            five-minute outage out of a clock error;
          * the same device would also look permanently SILENT under a naive
            `now - last_ts`, so its watch would be expired as stale before it
            could ever fire.

        So neither duration is measured on the device's clock. A firing must
        have survived the dwell from `armed_at` (the first sweep that saw the
        run open), and silence is measured by whether the observation COUNTER
        moved between sweeps, not by comparing timestamps from two clocks. The
        reported `held_s` is that conservative, actually-observed span; the
        reported onset stays the device's own claim, which is what an operator
        needs to line this up against the rest of the timeline. The polled lane
        needs none of this: `_advance` ignores out-of-order samples, so a
        backwards clock jump cannot inflate a dwell there.

        A watch that expires while `fired` is set emits no `clear` — the state
        is unknown, not resolved, and manufacturing a recovery for a device
        that went silent would be exactly the lie this gate exists to prevent.
        A later transition simply opens a new watch.

        A restart grace (D5) holds a sweep fire too, judged on BOTH clocks; the
        sweep never re-asserts (D4 is the polled lane's, on a fresh sample).
        """
        out: list[ProactiveEvent] = []
        stale: list[tuple[str, str, str]] = []
        for key, w in self._watches.items():
            if w.obs != w.obs_at_sweep:       # activity since the last sweep
                w.obs_at_sweep = w.obs
                w.idle_since = now
            elif w.idle_since is not None and (now - w.idle_since) > self._stale:
                stale.append(key)
                continue
            if w.since is None or w.fired:
                continue
            if w.armed_at is None:
                w.armed_at = now      # first sighting — the dwell starts here
                continue
            check = CHECK_BY_ID[key[2]]
            held = min((now - w.since).total_seconds(),
                       (now - w.armed_at).total_seconds())
            if held < check.dwell_s:
                continue
            if w.last_ts is not None and self._in_grace(check, key[0], w, now, w.last_ts):
                continue
            w.fired = True
            # Device clock, like a polled fire: a standing repeat must then
            # stand on a sample at least REASSERT_S after the last one seen.
            w.last_emit = w.last_ts
            ev = self._event("onset", check, key, w, held, now)
            if ev is not None:
                out.append(ev)
        for key in stale:
            self._watches.pop(key, None)
        return tuple(out)

    # -- internals ----------------------------------------------------------
    def _advance(
        self, checks: Iterable[ProactiveCheck], tenant: str, entity_id: str,
        value: float, ts: datetime, observer_id: str,
        tokens: tuple[str, ...], peer: str, metric: str,
        report_entity: str | None = None, device: str = "",
        admin_stopped: bool = False,
    ) -> tuple[ProactiveEvent, ...]:
        out: list[ProactiveEvent] = []
        for check in checks:
            key = (tenant, entity_id, check.check_id)
            w = self._watches.get(key)
            if w is None:
                w = _Watch()
                self._watches[key] = w
                while len(self._watches) > self._max:
                    self._watches.popitem(last=False)
                    self.evicted += 1
            else:
                self._watches.move_to_end(key)
            # Out-of-order sample: the dwell is a wall of STREAM time, and
            # rewinding it would let a late sample shorten or reopen a run
            # that already closed. Ignore it — visible as a no-op, never as a
            # silent state change.
            if w.last_ts is not None and ts < w.last_ts:
                continue
            w.last_ts = ts
            w.obs += 1
            w.last_value = value
            w.observer_id = observer_id or w.observer_id
            w.tokens = tokens or w.tokens
            w.peer = peer or w.peer
            w.entity_id = report_entity or entity_id
            w.device = device or w.device
            if not self._bad(check, tenant, entity_id, value, ts, w, admin_stopped):
                if w.fired:
                    ev = self._event("clear", check, key, w, 0.0, ts,
                                     report_entity=report_entity)
                    if ev is not None:
                        out.append(ev)
                w.since = None
                w.fired = False
                w.armed_at = None
                w.last_emit = None
                w.role_required = False
                continue
            if w.since is None:
                w.since = ts
                w.armed_at = None
            if w.fired:
                # D4: the polled lane re-asserts a condition that still holds,
                # on THIS fresh sample, once REASSERT_S has passed since the
                # last emission. The adjacency lane never does.
                if (check.lane == "metric" and REASSERT_S > 0
                        and w.last_emit is not None
                        and (ts - w.last_emit).total_seconds() >= REASSERT_S):
                    w.last_emit = ts
                    ev = self._event("standing", check, key, w,
                                     (ts - w.since).total_seconds(), ts,
                                     report_entity=report_entity)
                    if ev is not None:
                        out.append(ev)
                continue
            held = (ts - w.since).total_seconds()
            if held < check.dwell_s:
                continue
            if self._in_grace(check, tenant, w, ts):
                continue
            w.fired = True
            w.last_emit = ts
            ev = self._event("onset", check, key, w, held, ts,
                             report_entity=report_entity)
            if ev is not None:
                out.append(ev)
        return tuple(out)

    def _event(self, phase: str, check: ProactiveCheck,
               key: tuple[str, str, str], w: _Watch, held: float,
               now: datetime, report_entity: str | None = None,
               ) -> ProactiveEvent | None:
        """Build the event — then apply the SHADOW GATE.

        A8, restated for this plane: a check that is not `is_live` (code
        PROMOTABLE AND env CORR_PROACTIVE_LIVE AND CORR_SIGNIFICANCE) is
        counted here, named in the bounded `shadow_fired` log, and returns
        None, so a caller cannot accidentally emit one. The gate is in the
        constructor rather than at the call sites on purpose — there is
        exactly one place to audit, and adding a new call site cannot open a
        hole in it.
        """
        tenant, _entity_key, check_id = key
        entity = report_entity or w.entity_id or _entity_key
        if not is_live(check_id):
            if phase == "standing":
                # A repeat of a firing already counted and named at its onset:
                # emitted only when live, never a second shadow hit.
                return None
            SHADOW_HITS[check_id] = SHADOW_HITS.get(check_id, 0) + 1
            if len(self.shadow_fired) >= SHADOW_FIRED_MAX:
                self.shadow_fired_dropped += 1     # deque drops the oldest
            self.shadow_fired.append(ShadowHit(
                check_id=check_id, phase=phase, tenant_id=log_safe(tenant),
                entity_id=log_safe(entity), held_s=round(held, 3)))
            return None
        if phase == "standing":
            REASSERTS[check_id] = REASSERTS.get(check_id, 0) + 1
        else:
            LIVE_HITS[check_id] = LIVE_HITS.get(check_id, 0) + 1
        onset = w.since if w.since is not None else now
        return ProactiveEvent(
            phase=phase,
            check_id=check_id,
            kind=check.kind,
            tenant_id=tenant,
            entity_id=entity,
            entity_tokens=w.tokens,
            onset_ts=onset,
            held_s=round(held, 3),
            value=w.last_value,
            observer_id=w.observer_id,
            metric_name=check.trigger,
            peer=w.peer,
            clear_ts=now if phase == "clear" else None,
            fired_ts=now,
        )


def proactive_signal(ev: ProactiveEvent,
                     extra_attrs: Mapping[str, object] | None = None) -> Signal:
    """ProactiveEvent → canonical Signal row.

    `extra_attrs` (PR 5c): annotations the caller knows and this pure module
    does not — main stamps `never_established` on the BGP polled check's open
    signals from the tracker-495 memory. Never a clause key, never identity:
    `native_id` and `signal_id` do not read attrs, and a key here cannot
    overwrite one the check itself writes.

    Only ever reached for a LIVE check (`is_live`) — the monitor returns no
    event for a shadow one — but it ships now, and is tested now against a
    deliberately-promoted check, so that promotion is the switch the module
    docstring describes rather than "flip the switch, then write the emission
    path under time pressure".

    Three properties it must have:
      * IDENTITY is content-bearing and idempotent under redelivery — the
        native_id is (tenant, entity, check, phase, onset), so re-observing the
        same held state is the same signal.
      * TIME is the fire time (decision D3, significance PR 5a): `ts` is when
        the dwell was satisfied (a clear: when it cleared), and the onset is
        named in `attrs.dwell_onset` (the tracker-489 precedent). Stamped at the
        onset, a signal that waited out a 300 s dwell had already spent most of
        the 516.5 s horizon before it arrived.
      * GROUNDING is the DEVICE (and the peer, when there is one). Never the
        metric name, never the check id: a token that is not one entity welds
        unrelated incidents into one object (#99 R2).
    """
    check = CHECK_BY_ID[ev.check_id]
    attrs = {
        "check_id": ev.check_id,
        "phase": ev.phase,
        "held_s": ev.held_s,
        "dwell_s": check.dwell_s,
        "dwell_onset": ev.onset_ts.isoformat(),
        "bad_when": check.bad_when,
        "threshold": check.threshold,
        "operator_phrase": check.operator_phrase,
    }
    if ev.peer:
        attrs["peer"] = ev.peer
    if ev.clear_ts is not None:
        attrs["clear_ts"] = ev.clear_ts.isoformat()
    for k, v in (extra_attrs or {}).items():
        attrs.setdefault(k, v)
    if ev.phase in ("onset", "standing"):
        ts = ev.fired_ts or ev.onset_ts
    else:
        ts = ev.clear_ts or ev.fired_ts or ev.onset_ts
    return Signal(
        tenant_id=ev.tenant_id,
        ts=ts,
        source=check.source,
        kind=f"{check.kind}_clear" if ev.phase == "clear" else check.kind,
        observer=Observer(
            observer_id=ev.observer_id,
            observer_type=ObserverType.DEVICE,
            collection_path="proactive_check",
            clock_quality="unknown",
        ),
        modality_class=check.modality,
        entity_type=check.entity_type,
        entity_id=ev.entity_id,
        severity=check.severity,
        native_id=ev.native_id(),
        entity_tokens=ev.entity_tokens,
        metric_name=ev.metric_name,
        value=ev.value,
        attrs=attrs,
    )


def proactive_stats() -> dict:
    """Counters + the check table, for /metrics and /healthz.

    Shaped like `producers.parser_stats()`: metadata (what each check IS) next
    to the counters, so the shadow rate can be read against the check that
    produced it without a second lookup.
    """
    return {
        "checks": len(CHECKS),
        "checks_meta": [
            {"check_id": c.check_id, "kind": c.kind, "lane": c.lane,
             "trigger": c.trigger, "dwell_s": c.dwell_s,
             "shadow": not is_live(c.check_id)}
            for c in CHECKS
        ],
        "shadow_hits": dict(SHADOW_HITS),
        "live_hits": dict(LIVE_HITS),
        "reasserts": dict(REASSERTS),
        "live_switch": live_status(),
    }


def reset_counters() -> None:
    """Test hook — the counters are module-level by design (same as
    `producers.SHADOW_HITS`), so a suite that asserts on them must be able to
    zero them."""
    for k in SHADOW_HITS:
        SHADOW_HITS[k] = 0
    for k in LIVE_HITS:
        LIVE_HITS[k] = 0
    for k in REASSERTS:
        REASSERTS[k] = 0


# ── the signatures, authored and NOT installed ───────────────────────────────
# Template dicts in exactly the `catalog.BUILTIN_TEMPLATES` shape. They are
# authored here, schema-validated by `test_proactive_checks_a4.py` (built into
# a real `Catalog` alongside the built-ins), and NEVER installed into the
# built-in list: that moves the flag-off catalog version (`cat-27e5adfadf2b`),
# which `Snapshot.content_hash()` pins, which moves `FIXTURE_GOLDEN` — and flag
# off must stay byte-identical. Step 3 of PROMOTION moves the one template
# belonging to the check being promoted into the FLAG-ON catalog only
# (`catalog.apply_significance_catalog`), capped below CONFIRMED; no golden is
# re-frozen. Some checks get none: the BGP template stays out by owner decision
# 4 (a stuck peer is a configuration ticket, not an RCA headline) — the BGP
# polled check is PROMOTABLE since PR 5c and `sig.ent.wan-edge.bgp-session-stuck`
# below is deliberately still NOT installed in either catalog.
#
# Promoted so far: `sig.ent.access.ospf-adjacency-stuck` (significance PR 5b)
# MOVED to `catalog.SIGNIFICANCE_TEMPLATES` — it lives there now, capped below
# CONFIRMED, and is no longer listed here.
#
# Wording follows the catalog's own voice: `operator_phrase` states what the
# engine believes and why, `first_steps` are what a network engineer does next,
# and neither claims more certainty than single-plane evidence supports.
PROACTIVE_TEMPLATES: tuple[dict, ...] = (
    {
        "id": "sig.ent.wan-edge.bgp-session-stuck",
        "title": "BGP session stuck below ESTABLISHED",
        "domain": "ent.wan-edge",
        "requires": [
            {"kind": "bgp_session_not_established", "entity_type": "device"},
            # Corroboration, never required: the peering interface, the box's
            # own pressure, or reachability loss to what the peer carried.
            {"kind": "link_state_change|device_resource_saturation|probe_loss",
             "optional": True},
            # "What changed?" — a config or policy push on the same device in
            # the window. Single-plane by construction (the box talking about
            # itself), so it raises coverage and never supplies the second
            # modality a confirmation needs.
            {"kind": "device_config_change", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            # A session that is stuck AND flapping is a flap — the flap
            # signature explains the churn, and this one would double-count it.
            {"absent": {"kind": "bgp_adjacency_change"}, "within_s": 300,
             "else_prefer": "sig.ent.wan-edge.bgp-peer-flap"},
        ],
        "direction_expect": "control-plane -> route -> service",
        "operator_phrase": (
            "This BGP peer has stayed below ESTABLISHED for the whole window — "
            "it is not flapping, it is not coming up. IDLE/CONNECT points at "
            "reachability to the peer address; ACTIVE points at the peer "
            "refusing or never answering the open."),
        "verdict": {
            "owner": "netops", "layer": "L3 (routing)",
            "first_steps": [
                "Read the session state and the last error on the peer (IDLE/CONNECT = we cannot reach it; ACTIVE = it is not answering our OPEN)",
                "Verify the peering address is reachable and the update-source/TTL/MD5 still match on both sides",
                "Check for a policy or ACL change on either end inside the window, then escalate to the peer owner if the local side is clean",
            ],
        },
    },
    {
        "id": "sig.ent.fabric.isis-adjacency-stuck",
        "title": "IS-IS adjacency stuck out of UP (fabric IGP)",
        "domain": "ent.fabric",
        "requires": [
            {"kind": "isis_adjacency_not_up", "entity_type": "device"},
            {"kind": "if_errors|if_discards|if_crc|if_state_anomaly|device_resource_saturation|lldp_neighbor_change|link_state_change",
             "optional": True},
            {"kind": "device_config_change", "optional": True},
        ],
        "required_modalities": ["control_plane"],
        "discriminators": [
            {"absent": {"kind": "link_state_change"}, "within_s": 300,
             "else_prefer": "sig.ent.access.local-link-fault"},
        ],
        "direction_expect": "control-plane -> route -> service",
        "operator_phrase": (
            "This IS-IS adjacency dropped and has not re-formed for the whole "
            "window. On a fabric that is a lost path, not a flap — the spine "
            "keeps forwarding, so the loss shows up as reduced capacity rather "
            "than an outage."),
        "verdict": {
            "owner": "netops", "layer": "L2/L3 (IS-IS fabric IGP)",
            "first_steps": [
                "Identify the neighbor system-id and the level (L1/L2) that did not come back",
                "Compare MTU, level, area and authentication on both interfaces — an IS-IS adjacency that stays in INIT is almost always one of those",
                "Confirm the remaining fabric paths still carry the load before scheduling the fix",
            ],
        },
    },
    {
        "id": "sig.ent.device.resource-saturation",
        "title": "Device resource saturation (sustained CPU/memory)",
        "domain": "ent.access",
        "requires": [
            {"kind": "device_resource_saturation", "entity_type": "device"},
            # What saturation DOES: it starves the control plane. Any of these
            # on the same device turns a standing property into a story.
            {"kind": "bgp_adjacency_change|ospf_adjacency_change|isis_adjacency_change|probe_loss",
             "optional": True},
            {"kind": "device_config_change", "optional": True},
            # A reload inside the window RE-READS the whole finding: a box that
            # is busy because it just came up is converging, not short of
            # capacity. `device_restart` is INTENTIONAL_BLIND (coverage.py) —
            # emitted, searchable, required by no signature — so naming it as
            # an OPTIONAL clause is the first reasoning use it has had, and the
            # honest one: it changes what the operator should conclude without
            # pretending to be a competing root cause of its own.
            {"kind": "device_restart", "optional": True},
        ],
        "required_modalities": ["device_telemetry"],
        # No discriminator. The look-alike ("it just reloaded") has no competing
        # template to prefer, and pointing `else_prefer` at an unrelated
        # signature to satisfy the schema would be worse than saying nothing —
        # it would make the engine argue for a cause nobody proposed.
        "direction_expect": "device -> control-plane -> service",
        "operator_phrase": (
            "This device has held CPU or memory above the saturation floor for "
            "the whole window. Sustained is the point — a box that is always "
            "this busy shows no deviation to detect, while adjacency "
            "keepalives, SNMP and your own CLI session compete for what is "
            "left."),
        "verdict": {
            "owner": "netops", "layer": "device (platform)",
            "first_steps": [
                "Check first whether the device reloaded inside the window — a box that just came up is converging, not short of capacity",
                "Identify the top process/queue on the box and whether it is control-plane punt, a scan, or a leaking process",
                "Check whether adjacencies or probes on this device degraded inside the same window — saturation is only a cause once something else moved",
                "If it is punt-driven, find the traffic being punted (CoPP counters, ACL logging) rather than raising the threshold",
            ],
        },
    },
)

#: The promotion condition for each check. Read with PROMOTION in the module
#: docstring: every promotion is its own PR that adds ONE id to `PROMOTABLE`,
#: puts any template into the flag-on catalog only, and moves
#: `SIGNIFICANCE_RULES_REV`. Order (significance PR 5 plan §4): the OSPF polled
#: check (5b), then the BGP polled check (5c, after a week of 5a's shadow
#: soak), then CPU (5d, after the busy-poll recast and the severity tiers).
#: The adjacency-lane twins, the IS-IS polled check and memory stay shadow.
PROMOTION: Mapping[str, str] = {
    "proactive.bgp.not_established":
        "Polled lane, numeric contract (bgpPeerState), no noise-pool overlap. "
        "Starved until significance PR 5a: the tracker-495 admission returned "
        "before A4 for a never-established peer, which is exactly the peer "
        "this check exists for. PROMOTABLE since significance PR 5c, as the ONE "
        "lane that owns bgp_session_not_established (D7; the syslog twin stays "
        "shadow): a 600 s restart grace (D5) and the admin gate — a peer the "
        "device reports administratively stopped opens nothing (D8, "
        "bgpPeerAdminStatus since 5c-go). No template (owner decision 4): a "
        "Problem headlined undetermined, a configuration ticket in PR 6. Live by "
        "default only after the PR 5 plan's acceptance gates (shadow hits = the "
        "known stuck peers, lab injection, 7 days live).",
    "proactive.bgp.adjacency_down_persisting":
        "Syslog-driven, so it depends on the sweep AND on receiving the "
        "recovery line. Promote only after the metric check above is live and "
        "the two have been compared on the same estate — if they disagree, the "
        "recovery line is being lost and the check would fabricate outages. "
        "NOTE: it emits the SAME kind as the metric check but on a different "
        "entity (device vs device:peer), so promoting both without a dedup rule "
        "double-counts one stuck peer as two pieces of evidence — decide which "
        "lane owns the kind before either goes live on a gNMI/SNMP estate.",
    "proactive.ospf.adjacency_not_full":
        "Same dependency as the BGP adjacency check: it needs the sweep AND the "
        "recovery line. Superseded as the PREFERRED route by "
        "proactive.ospf.nbr_state_not_full below, now that the metric path "
        "exists (tracker 222); keep it as the lane that still works on a "
        "syslog-only estate.",
    "proactive.ospf.nbr_state_not_full":
        "The metric path the audit doc named as preferred, unblocked by tracker "
        "222 (`igp` is now an RCA family in BOTH producers). Polled, numeric "
        "contract (ospfNbrState), and it does not depend on receiving the "
        "recovery line. PROMOTABLE since significance PR 5b, as the ONE lane "
        "that owns the kind (D7): it emits the same kind as "
        "proactive.ospf.adjacency_not_full on a different entity "
        "(device:neighbour vs device), so the syslog twin stays shadow rather "
        "than count one stuck adjacency twice. 2-Way is a stable state between "
        "DROthers and counts as bad only where the collector says Full is "
        "required (ok_values + ok_unless_metric, C21 / PR 5b.1); a device "
        "restart — a device_restart signal or a sysUpTime below the grace — "
        "holds the onset for 600 s (D5). Live by default only after the PR 5 "
        "plan's acceptance gates (lab fault injection, 7 days live).",
    "proactive.isis.adjacency_not_up":
        "As above, the syslog lane. On a fabric the stakes are "
        "different from the access edge: a lost adjacency is reduced "
        "capacity rather than an outage, so this check must be promoted "
        "with a severity that does not page for a spine link the fabric "
        "already routed around.",
    "proactive.isis.adj_state_not_up":
        "The IS-IS metric path (device_isis_adj_state, gNMI-owned), unblocked by "
        "tracker 222. Same dedup precondition as the OSPF pair, and the same "
        "fabric severity caveat: on a spine the fabric already routed around, a "
        "lost adjacency is reduced capacity, not an outage.",
    "proactive.device.cpu_sustained_high":
        "Needs a per-platform floor before promotion: 90 % is normal for some "
        "control-plane-heavy platforms and alarming for others, and one global "
        "constant would make this the noisiest check in the set. Every lab "
        "shadow hit so far was a busy-poll vedge-cloud, so 5d first needs the "
        "busy-poll recast to read this kind and the owner's severity tiers.",
    "proactive.device.mem_sustained_high":
        "As above; memory is the more portable of the two, because a device at "
        "90 % memory is close to refusing allocations on every platform.",
}
