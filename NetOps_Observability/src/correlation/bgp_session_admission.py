# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Metric-lane BGP admission: a peer that has never been established is not a flap.

Tracker 495 (found 2026-11-25). Owner rule (tracker 387, 2026-11-10): only an
ESTABLISHED session going down is a BGP session failure. The trap lane
(`producers.trap_control_signal`) and the controller lane
(`controller_events.bgp_not_a_session_failure`) already withhold a
never-established "down". The metric lane did not: cEdge-81's neighbour
192.168.200.34 has never come up (`device_bgp_peer_state` max 3 = active over
the whole retention), but its FSM-state series moves idle(1) <-> active(3), the
CUSUM detector read every move as a change, and the `bgp_state_anomaly`
episodes sat in 62 objects in 7 lab days, 34 topped by `bgp-peer-flap`.

Stage [1] (admission, before the episode detector): a BGP peer's samples are
scored only once its state series has shown ESTABLISHED in this process. The
state is the canonical BGP4-MIB numeric for every vendor: SNMP bgpPeerState and
cbgpPeer2State are already 1..6, and gNMI's session-state is mapped to the same
numerics for Arista, Nokia, Juniper and OpenConfig (gnmic.yaml: established -> 6).

- A state sample is remembered; ESTABLISHED (6) marks the peer established.
- While the peer has state evidence and has never been established, every BGP
  sample of that peer (state and counters) is NOT scored, and is counted.
- No state evidence for the peer (a source that sends counters only) leaves the
  reading as it was: fail-open, the same as "unknown" on the trap lane.
- Once established, the peer stays admitted: the drop from 6 IS the session
  failure the rule counts, and the CUSUM baseline starts at the established level.

The memory is keyed (tenant, entity_id) (§3a: two tenants' same-named peers never
share it) and bounded (LRU). A process start forgets it, which is safe: the
episode detector's baselines are forgotten with it.

ONE RULE FOR EVERY LANE (tracker 495, trap remainder, 2026-11-29). A BGP trap
often carries no prior state: BGP4-MIB `bgpBackwardTransition` carries none at
all, and CISCO-BGP4-MIB `cbgpFsmStateChange` may carry only the new state. With
no receiver class either, the trap lane's transition class is "unknown" and the
rule's "down" stands (fail-open) — 86 such downs in 7 lab days on cEdge-81's
never-established neighbour. The trap lane now asks this same memory: a down
whose class is unknown, for a peer this memory has STATE EVIDENCE for and has
never seen established, is withheld exactly as a "never_established" trap is
(`never_established`). A trap that reports the session UP (any family:
bgpEstablishedNotification, cbgp fsm_to=established) marks the peer established
(`observe_established`), so the metric lane admits it too. Unknown peer = no
evidence = the trap's down stands, as before; the memory never makes "unknown"
fail closed.

THE CONTROLLER LANE, AND A RESTART (tracker 544, 2026-12-29). A controller reports
only the NEW state, and the connector's peer history is lost with the api process:
after every api restart the first report of cEdge-81's never-established neighbour
was "unknown" and opened a false BGP case. The controller lane now asks this memory
the same question as the trap lane.

This memory is process-local too, and "never seen established since I started" is
not "never established": a session that drops while the engine restarts is first
seen down. The device knows better. BGP4-MIB bgpPeerFsmEstablishedTransitions counts
how often the session EVER came up, and outlives a restart of ours. A count above
zero therefore answers `never_established` with False: the down stands, a real fault
at startup is not withheld. A count of zero agrees with the state evidence. The count
changes only that answer; which samples are scored (`admit`) is as it was.
"""
from __future__ import annotations

import os
from collections import OrderedDict

# The canonical FSM-state metric of the bgp signal family (collectors/metric_events.go).
BGP_STATE_METRICS: frozenset[str] = frozenset({"device_bgp_peer_state"})
# How often the session ever reached ESTABLISHED, by the device's own count
# (bgpPeerFsmEstablishedTransitions; the raw count, before counter_rate).
BGP_TIMES_UP_METRICS: frozenset[str] = frozenset({"device_bgp_fsm_transitions"})
# BGP4-MIB bgpPeerState established(6) — RFC 4273.
ESTABLISHED: float = 6.0

DEFAULT_MAX_PEERS = 65536


def _max_peers_from_env() -> int:
    raw = os.environ.get("CORR_BGP_SESSION_MEMORY_MAX", "")
    if not raw:
        return DEFAULT_MAX_PEERS
    try:
        n = int(raw)
    except ValueError:
        return DEFAULT_MAX_PEERS
    return n if n > 0 else DEFAULT_MAX_PEERS


class BgpSessionAdmission:
    """Remembers, per (tenant, peer entity), whether the session was ever established."""

    def __init__(self, max_peers: int | None = None) -> None:
        self._max = max_peers if max_peers is not None else _max_peers_from_env()
        # (tenant, entity_id) -> established seen
        self._peers: OrderedDict[tuple[str, str], bool] = OrderedDict()
        # Peers whose device counts at least one time up (bounded like _peers).
        self._times_up: OrderedDict[tuple[str, str], None] = OrderedDict()
        self.not_established = 0  # samples not scored
        self.evicted = 0

    def admit(self, tenant: str, entity_id: str, metric: str, value: float) -> bool:
        """True when this BGP sample may be scored."""
        key = (tenant, entity_id)
        if metric in BGP_TIMES_UP_METRICS and value > 0:
            self._times_up[key] = None
            self._times_up.move_to_end(key)
            while len(self._times_up) > self._max:
                self._times_up.popitem(last=False)
        if metric in BGP_STATE_METRICS:
            seen = self._peers.get(key, False) or value == ESTABLISHED
            self._peers[key] = seen
            self._peers.move_to_end(key)
            self._evict_if_needed()
        else:
            known = self._peers.get(key)
            if known is None:
                return True  # no state evidence for this peer: the reading stands
            self._peers.move_to_end(key)
            seen = known
        if not seen:
            self.not_established += 1
        return seen

    def observe_established(self, tenant: str, entity_id: str) -> None:
        """Another lane (a trap reporting the session UP) evidenced ESTABLISHED."""
        key = (tenant, entity_id)
        self._peers[key] = True
        self._peers.move_to_end(key)
        self._evict_if_needed()

    def never_established(self, tenant: str, entity_id: str) -> bool:
        """True only when this peer HAS state evidence, was never seen established, and
        its device does not count a time up. No evidence (unknown peer) -> False: the
        caller's reading stands. Read-only (does not count, does not refresh recency:
        a trap is not state evidence)."""
        key = (tenant, entity_id)
        return self._peers.get(key) is False and key not in self._times_up

    def _evict_if_needed(self) -> None:
        while len(self._peers) > self._max:
            self._peers.popitem(last=False)
            self.evicted += 1

    def health(self) -> dict[str, int]:
        return {"not_established": self.not_established, "peers": len(self._peers),
                "evicted": self.evicted}
