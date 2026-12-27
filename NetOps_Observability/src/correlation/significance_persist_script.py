# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""A scripted persist sequence through a recording stub ClickHouse (significance
PR 4c, plan §5.4): every stage [8] write path the fold touches — a new object, a
material re-version, a heartbeat touch, a quiesce close and a cap force-close —
recorded as (table, dedup token, row) under a fixed clock and fixed signal times,
so the sequence is a deterministic function of the engine code.

`test_significance_fold.py` pins the flag-off digest against the value this script
produced on the PRE-change tree (the 3.13.0 / PR 4b engine). Regenerate it only on
the pre-change tree:

    python3 significance_persist_script.py --tenants t1      # and t1,t2

ONE SEQUENCE PER PROCESS. The engine keeps per-tenant state across cycles that no
test resets (the carried-forward edge cache, the cohort bookkeeping, the write-amp
timer), so a second run of the same tenants in one interpreter writes a different
sequence. The test therefore runs this file in a fresh interpreter (`run_isolated`),
which is also exactly how the pre-change digest was produced.

`run_sequence` takes the engine module as an argument instead of importing it at
the top, so a generator can hand it the pre-change `main` loaded from another path.
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import json
import subprocess  # nosec B404
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from signals import (
    EntityType,
    ModalityClass,
    Observer,
    ObserverType,
    Severity,
    Signal,
    Source,
)

T0 = datetime(2026, 11, 30, 12, 0, 0, tzinfo=timezone.utc)


class RecordingCH:
    """Records every insert as (table, dedup token, row)."""

    def __init__(self) -> None:
        self.writes: list[tuple[str, str, dict]] = []

    async def insert(self, table: str, rows: list, dedup_token: str = "") -> None:
        for r in rows:
            self.writes.append((table, dedup_token, dict(r)))


def _sig(tenant: str, kind: str, entity_id: str, offset_s: float,
         severity: Severity = Severity.CRIT) -> Signal:
    return Signal(
        tenant_id=tenant, ts=T0 + timedelta(seconds=offset_s), source=Source.METRIC,
        kind=kind, observer=Observer(observer_id="dev1", observer_type=ObserverType.DEVICE),
        modality_class=ModalityClass.DEVICE_TELEMETRY, entity_type=EntityType.DEVICE,
        entity_id=entity_id, severity=severity,
        native_id=f"p4c|{tenant}|{kind}|{entity_id}|{offset_s}|{severity.value}",
        attrs={"onset_uncertainty_s": 5.0},
    )


def run_sequence(main: Any, *, tenants: tuple[str, ...] = ("t1",)) -> RecordingCH:
    """Drive `main` (the correlation service module) through the scripted sequence
    for each tenant, under a fixed clock. Restores every global it patches."""
    class _Clock(datetime):
        current: datetime = T0

        @classmethod
        def now(cls, tz: Any = None) -> datetime:  # type: ignore[override]
            return cls.current if tz is not None else cls.current.replace(tzinfo=None)

    stub = RecordingCH()
    patched = {
        "ch": stub, "OPEN_OBJECTS": {}, "datetime": _Clock,
        "CORR_VERSION_HEARTBEAT_S": 900.0, "CORR_HEARTBEAT_TOUCH_ONLY": True,
        "CORR_VERSION_KEEPALIVE_S": 21600.0, "CORR_OPEN_OBJECTS_MAX": 0,
    }
    saved = {k: getattr(main, k) for k in patched}
    for k, v in patched.items():
        setattr(main, k, v)

    def clear() -> None:
        main.WINDOW_BUFFER.clear()
        main._BUFFERED_IDS.clear()
        main._ARCHIVE_SLICE_HASH.clear()

    def cycle(at_s: float, sigs: list[Signal]) -> None:
        _Clock.current = T0 + timedelta(seconds=at_s)
        for s in sigs:
            main.buffer_signal(s)
        asyncio.run(main.engine_cycle())

    clear()
    try:
        for t in tenants:
            # 1. a new object (warn evidence, grounded on one device)
            cycle(0, [_sig(t, "link_state_change", "core-1", -60, Severity.WARN),
                      _sig(t, "device_resource_anomaly", "core-1", -58, Severity.WARN)])
            # 2. a material re-version (warn -> crit)
            cycle(30, [_sig(t, "link_state_change", "core-1", 20, Severity.CRIT)])
            # 3. a heartbeat touch: same material, the heartbeat elapsed (the
            #    test_heartbeat_touch_p3 device — the window horizon is shorter
            #    than the heartbeat, so the elapsed time is set on the registration)
            for reg in main.OPEN_OBJECTS.values():
                reg["last_persist"] = T0 - timedelta(seconds=1000)
            cycle(40, [_sig(t, "link_state_change", "core-1", 35, Severity.CRIT)])
            # 4. a second object on another device
            cycle(50, [_sig(t, "link_state_change", "edge-9", 45),
                       _sig(t, "device_resource_anomaly", "edge-9", 46)])
        # 5. the cap force-closes the least recently seen object of each tenant
        main.CORR_OPEN_OBJECTS_MAX = len(tenants)
        cycle(60, [])
        main.CORR_OPEN_OBJECTS_MAX = 0
        # 6. quiesce: the window drains and the clock passes CORR_QUIESCE_S
        clear()
        cycle(60 + main.CORR_QUIESCE_S + 60, [])
    finally:
        for k, v in saved.items():
            setattr(main, k, v)
        clear()
    return stub


def sequence_digest(stub: RecordingCH) -> str:
    """sha256 over the ordered (table, token, row) writes of the Decision plane and
    the Evidence plane alike."""
    h = hashlib.sha256()
    for table, token, row in stub.writes:
        h.update(json.dumps([table, token, row], sort_keys=True, default=str).encode())
        h.update(b"\n")
    return h.hexdigest()


def run_isolated(*, tenants: tuple[str, ...] = ("t1",), significance: bool = False,
                 timeout_s: float = 300.0, old_text: bool = False) -> dict:
    """Run the sequence in a FRESH interpreter (see the module docstring) and return
    {"digest", "writes": [[table, token, row], ...]}. The child's own engine state is
    the only state it sees; its logs go to its stderr, the result is its last stdout
    line."""
    here = Path(__file__).resolve().parent
    argv = [sys.executable, str(here / "significance_persist_script.py"),
            "--tenants", ",".join(tenants), "--json"]
    if significance:
        argv.append("--significance")
    if old_text:
        argv.append("--old-text")
    # This same file in a fresh interpreter, a fixed argv, no shell.
    proc = subprocess.run(argv, cwd=here, capture_output=True, text=True,  # nosec B603
                          timeout=timeout_s, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"persist sequence failed ({proc.returncode}): {proc.stderr[-2000:]}")
    out: dict = json.loads(proc.stdout.strip().splitlines()[-1])
    return out


def _cli() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--tenants", default="t1")
    ap.add_argument("--significance", action="store_true",
                    help="the rules of a running engine; without it, the rules from before them")
    ap.add_argument("--old-text", action="store_true",
                    help="use the signature text from before 2026-12-24 (old_wording.py)")
    ap.add_argument("--json", action="store_true", help="print the writes as one JSON line")
    args = ap.parse_args()
    import signals
    from old_wording import old_wording
    signals.set_significance(args.significance)  # before `main`, which builds its catalogue at import
    with old_wording() if args.old_text else contextlib.nullcontext():
        import main  # builds its catalogue at import
    stub = run_sequence(main, tenants=tuple(t for t in args.tenants.split(",") if t))
    digest = sequence_digest(stub)
    if args.json:
        print(json.dumps({"digest": digest, "writes": [list(w) for w in stub.writes]},
                         sort_keys=True, default=str))
    else:
        print(len(stub.writes), digest)


if __name__ == "__main__":
    _cli()
