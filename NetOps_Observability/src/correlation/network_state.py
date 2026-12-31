# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""How the network stands now, as the backend last read it (dependency_facts.json, written by
src/backend/internal/depfacts; design: docs/design/shared-dependency-2026-12-29.md).

An event says that something changed. A fault that lasts sends no further event, so events
alone cannot tell "it is over" from "nothing new happened". These rows can.

§3a: every question names a tenant and is answered from that tenant's rows only.
"""
from __future__ import annotations

import json
import logging
import os
import re
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime
from pathlib import Path

from canon import IFACE_ABSTAIN, canon_iface_key, tenant_key
from dependencies import Spelling, Table, failed_objects, load_table, told_to_work
from entity_resolver import EntityResolver

log = logging.getLogger("correlation.network_state")

FACTS_FILE = Path(os.environ.get("DEPENDENCY_FACTS_FILE", "/data/enrichment/dependency_facts.json"))
MAX_FACTS_BYTES = 64 * 1024 * 1024
#: A reading older than this describes a network that may have changed since.
MAX_FACTS_AGE_S = 900.0
#: What is left of a state without the claim that something worked. A refusal claims it too: it
#: takes an answer to be refused.
_LOOPBACK = re.compile(r"lo(opback)?[-_. ]?\d*(\.\d+)?$", re.IGNORECASE)
_WEAKER = {"up": "listed", "refused": "down"}


def only_watched(rows: Iterable[Mapping]) -> list[dict]:
    """The same rows, without the claim that anything worked at the moment that is asked about."""
    return [{**r, "state": _WEAKER.get(str(r.get("state")), r.get("state"))} if "state" in r else dict(r) for r in rows]


def known_at(rows: Iterable[Mapping], moment: float) -> list[Mapping]:
    """The rows for a loss at this moment. One that has a time of its own, and is older or has no
    time that can be read, claims nothing that worked."""
    return [only_watched((r,))[0] if "at" in r and not _since(r["at"], moment) else r for r in rows]


def _since(at: object, moment: float) -> bool:
    try:
        return datetime.fromisoformat(str(at).replace("Z", "+00:00")).timestamp() >= moment
    except ValueError:
        return False


class NetworkState:
    def __init__(self, path: Path = FACTS_FILE, *, table: Table | None = None) -> None:
        self.path = path
        self._table = table
        self._mtime = -1.0
        self._as_of = 0.0
        self._facts: dict[str, list[dict]] = {}
        self.errors = 0

    def refresh(self) -> tuple[str, ...]:
        """Read the file when it changed. Returns the tenants it holds rows for, () when
        there is nothing new. A file that cannot be read keeps the previous rows."""
        try:
            st = self.path.stat()
            if st.st_mtime == self._mtime:
                return ()
            if st.st_size > MAX_FACTS_BYTES:
                raise ValueError(f"{st.st_size} bytes")
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            as_of = datetime.fromisoformat(raw["as_of"]).timestamp()
            grouped: dict[str, list[dict]] = {}
            for row in raw["facts"]:
                if isinstance(row, dict) and isinstance(row.get("tenant_id"), str) and row["tenant_id"]:
                    grouped.setdefault(tenant_key(row["tenant_id"]), []).append(row)
        except FileNotFoundError:
            return ()
        except (OSError, ValueError, KeyError, TypeError) as exc:
            self.errors += 1
            log.warning("the state of the network is unreadable (%s); keeping the previous one", exc)
            return ()
        self._mtime, self._facts, self._as_of = st.st_mtime, grouped, as_of
        return tuple(sorted(grouped))

    @property
    def table(self) -> Table:
        if self._table is None:
            self._table = load_table()
        return self._table

    def fresh(self, now: float) -> bool:
        return now - self._as_of <= MAX_FACTS_AGE_S

    def rows(self, tenant: str, newest_event: float = 0.0) -> Sequence[Mapping]:
        """The tenant's rows. What was read as working before the newest event is only known to
        be watched: the event may be about to say otherwise. A row with a time of its own is
        judged by that."""
        rows = self._facts.get(tenant_key(tenant), [])
        if self._as_of < newest_event:
            return only_watched(rows)
        return known_at(rows, newest_event)

    def rows_about(self, tenant: str, records: Iterable[Mapping[str, object]], newest: float,
                   spelling: Mapping[str, Spelling], resolver: EntityResolver | None = None) -> Sequence[Mapping]:
        """The rows that may speak about these events. A reading that is far older says nothing. One
        that calls a lost object working is older than the loss, or later than its return: it says
        what is watched, and not what worked at the time. With a ``resolver``, also whose the
        addresses are that the events name: that is inventory, and no reading of a state."""
        whose = [] if resolver is None else self._addresses(records, resolver)
        if newest - self._as_of > MAX_FACTS_AGE_S:
            return whose
        rows = self.rows(tenant, newest)
        if not failed_objects(self.table, records, spelling=spelling).isdisjoint(told_to_work(self.table, rows, spelling)):
            rows = only_watched(rows)
        return [*rows, *whose]

    @staticmethod
    def _addresses(records: Iterable[Mapping[str, object]], resolver: EntityResolver) -> list[Mapping]:
        """Whose each address is that the events name. A loopback is reached over any port, so it
        names its device and no port."""
        named = {v for r in records if isinstance(a := r.get("attrs"), Mapping) for v in a.values() if isinstance(v, str)}
        out: list[Mapping] = []
        for ip in sorted(named & resolver.ip_to_device.keys()):
            port = (resolver.iface_for_ip(ip) or "").partition(":")[2]
            row: dict = {"fact": "address", "address": ip, "device": resolver.ip_to_device[ip]}
            if port and not _LOOPBACK.match(port):
                row |= {"port": port, "called": {ip: f"{ip} ({port} on {row['device']})"}}
            out.append(row)
        return out

    def spelling(self, tenant: str, resolver: EntityResolver) -> dict[str, Spelling]:
        also = {r["also"]: r["device"] for r in self._facts.get(tenant_key(tenant), ())
                if isinstance(r.get("also"), str) and isinstance(r.get("device"), str)}

        def device(name: str) -> str:
            return also.get(name) or resolver.resolve_device(name)[0] or name

        def port(name: str) -> str:
            key = canon_iface_key(name)
            if key == IFACE_ABSTAIN:
                return ""
            # Some messages write a port with "_" where the device's tables have "/".
            return key if "/" in key else key.replace("_", "/")

        return {"device": device, "port": port}

    def still_down(self, tenant: str, records: Iterable[Mapping[str, object]], now: float,
                   resolver: EntityResolver) -> tuple[str, ...]:
        """The objects these events lost that the network still reports as down. () when none
        is, and also when the last reading is too old to say: then nobody knows."""
        rows = self._facts.get(tenant_key(tenant))
        if not rows or not self.fresh(now):
            return ()
        spelling = self.spelling(tenant, resolver)
        lost = failed_objects(self.table, records, spelling=spelling)
        return tuple(sorted(lost & failed_objects(self.table, (), facts=rows, spelling=spelling))) if lost else ()
