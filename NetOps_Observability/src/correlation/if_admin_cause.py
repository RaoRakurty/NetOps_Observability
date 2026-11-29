# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""Stage [1], metric lane: a polled shutdown states its cause (tracker 388).

Tracker 385 taught stages [5]/[6] that a link change whose every opening-severity
signal carries ``link_cause=admin`` is an operator change, not a fault. The event
lanes state that cause (trap ifAdminStatus, vendor syslog, the vManage relay); the
METRIC lane did not. Every source polls the RFC 2863 pair — SNMP ``ifOperStatus`` /
``ifAdminStatus`` (IF-MIB, every vendor: Cisco, Juniper, Nokia SR OS, Arista,
SONiC) and gNMI ``oper-status``/``admin-status`` canonicalised to the same numbers
(deployment/docker/gnmic/gnmic.yaml ``canon-status-enums``) — and both state
series become ``if_state_anomaly`` episodes. With no cause on them a ``shutdown``
opened an object and scored as a fault (fail-closed), on the very vendors whose
syslog cannot say why (tracker 388 (b) Nokia SR OS, (d) Arista EOS).

The rule is RFC 2863's own and the trap lane's arm 1 (``events.yaml
trap_link_cause``): **ifAdminStatus = down(2) → admin.** Per interface entity this
module remembers the last polled admin status and stamps ``link_cause=admin`` on
the state samples it governs:

- an ``ifAdminStatus`` sample of down(2) — the admin series' own episode;
- an ``ifOperStatus`` sample that is not up(1) while the last admin status is
  down(2) — the port is down BECAUSE it was disabled.

Nothing else is stamped: admin up(1) with oper down is a fault-shaped change and
stays without a cause (fail-closed, as before), and an unknown admin status is
not guessed. Ordering: the SNMP generic profile walks ifAdminStatus BEFORE
ifOperStatus (collectors/profiles.go) and the bus key is the tenant, so within a
poll the admin sample is seen first; when it is not (an out-of-order source), the
oper sample simply carries no cause — today's behaviour, never a wrong one.

Bounded (LRU, evictions counted) and tenant-keyed: one tenant's port state never
answers for another's. Kill switch ``CORR_IF_ADMIN_CAUSE=0`` (default ON).
"""
from __future__ import annotations

import math
import os
from collections import OrderedDict

ADMIN_METRIC = "device_if_admin_status"
OPER_METRIC = "device_if_oper_status"
IF_UP = 1
IF_DOWN = 2
MAX_INTERFACES_DEFAULT = 200_000


def if_admin_cause_enabled() -> bool:
    """CORR_IF_ADMIN_CAUSE, default ON; 0/false/no/off disables the stamp."""
    return os.environ.get("CORR_IF_ADMIN_CAUSE", "1").strip().lower() not in ("0", "false", "no", "off")


def _status(value: float) -> int | None:
    """An IF-MIB status enum from a sample value; None for anything else."""
    if not math.isfinite(value):
        return None
    iv = int(value)
    return iv if iv == value and 1 <= iv <= 7 else None


class InterfaceAdminCause:
    """Last polled ifAdminStatus per (tenant, interface entity) → ``link_cause``."""

    def __init__(self, max_interfaces: int = MAX_INTERFACES_DEFAULT) -> None:
        self._admin: OrderedDict[tuple[str, str], int] = OrderedDict()
        self._max = max(1, int(max_interfaces))
        self.stamped_admin = 0   # admin-status samples stamped link_cause=admin
        self.stamped_oper = 0    # oper-status samples stamped link_cause=admin
        self.evicted = 0

    def __len__(self) -> int:
        return len(self._admin)

    def observe(self, tenant: str, entity_id: str, metric: str, value: float) -> str:
        """Record an admin-status sample; return the cause to stamp on this
        sample's episode: ``"admin"`` or ``""`` (no cause stated)."""
        status = _status(value)
        key = (tenant, entity_id)
        if metric == ADMIN_METRIC:
            if status is None:
                self._admin.pop(key, None)   # unreadable state is not remembered
                return ""
            self._admin[key] = status
            self._admin.move_to_end(key)
            while len(self._admin) > self._max:
                self._admin.popitem(last=False)
                self.evicted += 1
            if status == IF_DOWN:
                self.stamped_admin += 1
                return "admin"
            return ""
        if metric == OPER_METRIC:
            admin = self._admin.get(key)
            if admin == IF_DOWN and status is not None and status != IF_UP:
                self.stamped_oper += 1
                return "admin"
        return ""

    def counts(self) -> dict[str, int]:
        return {"tracked": len(self._admin), "stamped_admin": self.stamped_admin,
                "stamped_oper": self.stamped_oper, "evicted": self.evicted}
