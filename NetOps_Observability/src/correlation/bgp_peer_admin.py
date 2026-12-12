# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""Stage [1], metric lane: an operator-stopped BGP peer is not a stuck session
(significance PR 5c, owner D8 2026-12-06).

The A4 BGP polled check (`proactive.bgp.not_established`) watches a peer whose
`device_bgp_peer_state` stays below ESTABLISHED. The registry row's prerequisite
is "configured AND NOT SHUT": a peer an operator stopped (`neighbor x shutdown`,
Junos `deactivate`, SR Linux `admin-state disable`) sits in Idle forever, and that
is a change someone made, not a session failure. PR 5c-go put the device's own
statement of that intent on the bus: BGP4-MIB `bgpPeerAdminStatus` stop(1) /
start(2) (and CISCO-BGP4-MIB `cbgpPeer2AdminStatus`), with gNMI mapping OpenConfig
neighbor `enabled` and SR Linux `admin-state` onto the same values, under the same
(device, peer) identity as the state series and polled before it.

This module is the engine half, modelled on `if_admin_cause.py` (the polled
ifAdminStatus memory, tracker 388): per (tenant, peer entity) it remembers the
last polled admin status, and `stopped()` answers "did the device say this peer is
administratively stopped?" for the state sample that follows. The A4 plane then
reads that state sample as healthy: an admin-stopped peer opens no watch, holds no
run, and a run that had fired clears (the configured-and-enabled condition ended).

Fail-open by construction — the check fires exactly as it did before 5c unless the
device SAID stop:

- no admin series for the peer (an older collector, a vendor or path that does not
  report it) → not stopped;
- an unreadable value (not exactly 1 or 2, a bool, non-finite) is not remembered,
  and forgets what was (the device no longer states the intent) → not stopped;
- a remembered status older (or newer) than `ttl_s` on the POLL clock relative to
  the state sample it qualifies is STALE → not stopped (an admin walk that stopped
  answering cannot silence a peer forever);
- start(2) → not stopped.

Bounded (LRU, evictions counted) and tenant-keyed (§3a): one tenant's admin
statement never answers for another tenant's same-named peer. Main routes the
admin sample AFTER the metric lane's timestamp gate, tenant verification and
canonicalisation, so the key is the very (tenant, entity) the state watch uses.
It reads no clock of its own and performs no IO.
"""
from __future__ import annotations

import math
import os
from collections import OrderedDict
from datetime import datetime, timedelta

ADMIN_METRIC = "device_bgp_peer_admin_status"
#: BGP4-MIB bgpPeerAdminStatus (RFC 4273): stop(1), start(2).
ADMIN_STOP = 1.0
ADMIN_START = 2.0

DEFAULT_MAX_PEERS = 65_536
DEFAULT_TTL_S = 900.0

#: How a state-sample lookup was answered (the closed `outcome` label of
#: corr_bgp_peer_admin_reads_total).
READ_OUTCOMES: tuple[str, ...] = ("stopped", "started", "unknown", "stale")


def _env_int(name: str, default: int) -> int:
    try:
        n = int(os.environ.get(name, "") or default)
    except ValueError:
        return default
    return n if n > 0 else default


def _env_float(name: str, default: float) -> float:
    try:
        v = float(os.environ.get(name, "") or default)
    except ValueError:
        return default
    return v if math.isfinite(v) and v > 0 else default


class BgpPeerAdmin:
    """Last polled bgpPeerAdminStatus per (tenant, peer entity)."""

    def __init__(self, max_peers: int | None = None, ttl_s: float | None = None) -> None:
        self._admin: OrderedDict[tuple[str, str], tuple[float, datetime]] = OrderedDict()
        self._max = max(1, int(max_peers if max_peers is not None
                               else _env_int("CORR_BGP_ADMIN_MEMORY_MAX", DEFAULT_MAX_PEERS)))
        self._ttl = timedelta(seconds=float(ttl_s if ttl_s is not None
                                            else _env_float("CORR_BGP_ADMIN_TTL_S", DEFAULT_TTL_S)))
        self.rejected = 0   # admin samples that were not a stop/start value
        self.evicted = 0
        self.reads: dict[str, int] = {o: 0 for o in READ_OUTCOMES}

    def __len__(self) -> int:
        return len(self._admin)

    def observe(self, tenant: str, entity_id: str, value: object, ts: datetime) -> bool:
        """Record an admin-status sample. Returns True when stored. An older sample
        than the one held changes nothing; an unreadable one forgets the peer."""
        key = (tenant, entity_id)
        if (isinstance(value, bool) or not isinstance(value, (int, float))
                or value not in (ADMIN_STOP, ADMIN_START)
                or not entity_id or ts.tzinfo is None):
            self.rejected += 1
            self._admin.pop(key, None)   # unreadable intent is not remembered
            return False
        prev = self._admin.get(key)
        if prev is not None:
            self._admin.move_to_end(key)
            if ts < prev[1]:
                return False
        self._admin[key] = (float(value), ts)
        while len(self._admin) > self._max:
            self._admin.popitem(last=False)
            self.evicted += 1
        return True

    def status(self, tenant: str, entity_id: str) -> tuple[float, datetime] | None:
        """The latest (status, poll ts) held for (tenant, entity), or None."""
        return self._admin.get((tenant, entity_id))

    def stopped(self, tenant: str, entity_id: str, ts: datetime) -> bool:
        """True only when the device's latest admin statement for this peer, fresh
        within the TTL of `ts`, is stop(1). Everything else reads False (fail-open).
        Counted per outcome."""
        held = self._admin.get((tenant, entity_id))
        if held is None:
            outcome = "unknown"
        elif abs(ts - held[1]) > self._ttl:
            outcome = "stale"
        elif held[0] == ADMIN_STOP:
            outcome = "stopped"
        else:
            outcome = "started"
        self.reads[outcome] += 1
        return outcome == "stopped"

    def counts(self) -> dict[str, int]:
        return {"tracked": len(self._admin), "rejected": self.rejected,
                "evicted": self.evicted, **{f"read_{k}": v for k, v in self.reads.items()}}
