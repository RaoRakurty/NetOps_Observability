# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Significance PR 4b — the adversarial windows and the flag-off identity baseline.

Two jobs, kept in one module on purpose:

1. `adversarial_windows()` reads `fixtures/significance/NN-name.json` (a subdirectory:
   `test_fixtures.fixture_files()` globs the top level only and requires
   `expect.top`) into labelled signal windows. The fixtures hold windows only;
   what each window must do is asserted in `test_significance_adversarial.py`.

2. The flag-off identity proof (plan §5). `baseline_records()` runs every window
   of the corpus — `test_significance_shadow._corpus()` (every catalog fixture,
   as written and raised to high), the golden-wire fixtures and the adversarial
   windows — through `run_window` with the DEFAULT config and catalog, and
   records per snapshot: correlation id, content hash, material hash and a
   sha256 of the `to_object_row(1)` JSON.

   `python significance_offparity.py <out.json>` writes those records. The
   committed `fixtures/significance/offparity_baseline.json` was written by THIS
   module run against the PRE-change engine (main d40e9ae51, ENGINE_SEMVER
   3.12.0; the correlation tree is unchanged at the PR base 072f0f9f6), so the
   test compares the new engine, with the flag off and the semver patched back
   to "3.12.0", against bytes the new code never produced.

   This module therefore imports nothing PR 4b added: it must run unchanged on
   the pre-change tree.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path

from catalog import builtin_catalog
from engine import run_window
from signals import (
    EntityType,
    ModalityClass,
    Observer,
    ObserverType,
    Severity,
    Signal,
    Source,
)

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "significance"
BASELINE_FILE = FIXTURE_DIR / "offparity_baseline.json"
T0 = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
TENANT = "t1"


def signal_from_spec(spec: dict, n: int = 0, *, t_offset: float = 0.0,
                     tenant: str = TENANT) -> Signal:
    """One fixture signal. Defaults: a high trap on device edge-1, observed
    directly by itself — the shape of test_significance_shadow.sig()."""
    entity = spec.get("entity", "edge-1")
    t = float(spec.get("t", 0.0)) + t_offset
    kind = spec["kind"]
    return Signal(
        tenant_id=spec.get("tenant", tenant), ts=T0 + timedelta(seconds=t),
        source=Source(spec.get("source", "trap")), kind=kind,
        observer=Observer(observer_id=spec.get("observer", entity.split(":", 1)[0]),
                          observer_type=ObserverType(spec.get("observer_type", "device")),
                          collection_path=spec.get("path", "direct")),
        modality_class=ModalityClass(spec.get("modality", "control_plane")),
        entity_type=EntityType(spec.get("entity_type", "device")), entity_id=entity,
        severity=Severity(spec.get("sev", "high")),
        native_id=f"sigfx|{kind}|{entity}|{t}|{n}",
        entity_tokens=tuple(spec.get("tokens", ())),
        attrs=dict(spec.get("attrs", {})))


def expand(specs: list[dict], *, t_offset: float = 0.0, tenant: str = TENANT) -> list[Signal]:
    """A window's signal list, with `repeat: {count, every_s}` expanded."""
    out: list[Signal] = []
    for spec in specs:
        rep = spec.get("repeat")
        count = int(rep["count"]) if rep else 1
        every = float(rep["every_s"]) if rep else 0.0
        for i in range(count):
            one = dict(spec, t=float(spec.get("t", 0.0)) + i * every)
            out.append(signal_from_spec(one, len(out), t_offset=t_offset, tenant=tenant))
    return out


def load_fixture(name: str) -> dict:
    return json.loads((FIXTURE_DIR / f"{name}.json").read_text())


def fixture_names() -> list[str]:
    return sorted(p.stem for p in FIXTURE_DIR.glob("[0-9][0-9]-*.json"))


def adversarial_windows() -> Iterator[tuple[str, list[Signal]]]:
    """(label, window) for every window of every adversarial fixture. Fixture 20's
    nine hours are represented by its first cycle and its fault window: the full
    sliding run is in the test."""
    for name in fixture_names():
        fx = load_fixture(name)
        for variant in sorted(fx.get("windows", {})):
            yield f"{name}/{variant}", expand(fx["windows"][variant])
        if "cycle" in fx:
            yield f"{name}/cycle", expand(fx["cycle"])
            yield f"{name}/fault", expand([*fx["cycle"], dict(fx["fault"], t=30.0)])


def golden_wire_windows() -> Iterator[tuple[str, list[Signal]]]:
    """The golden-wire fixtures' normalized signals (production normalizers). A
    fixture's `env` is applied for the call and restored after."""
    from golden_wire import GOLDEN_DIR, replay_fixture_through_engine

    class _Env:
        def __init__(self) -> None:
            self.saved: dict[str, str | None] = {}

        def setenv(self, k: str, v: str) -> None:
            self.saved.setdefault(k, os.environ.get(k))
            os.environ[k] = v

        def restore(self) -> None:
            for k, v in self.saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    for path in sorted(GOLDEN_DIR.glob("*.json")):
        env = _Env()
        try:
            signals, _snaps, _ranking = replay_fixture_through_engine(path.name, env)
        finally:
            env.restore()
        yield f"golden_wire/{path.stem}", list(signals)


def shadow_corpus_windows() -> Iterator[tuple[str, list[Signal]]]:
    from test_significance_shadow import _corpus
    for i, window in enumerate(_corpus()):
        yield f"catalog_fixtures/{i:04d}", window


def corpus() -> Iterator[tuple[str, list[Signal]]]:
    yield from shadow_corpus_windows()
    yield from golden_wire_windows()
    yield from adversarial_windows()


def records(window: list[Signal]) -> list[list[str]]:
    """[correlation_id, content_hash, material_hash, row sha256] per snapshot, with
    the default config and catalog (the flag-off engine)."""
    out = []
    for snap in run_window(tuple(window), builtin_catalog(), ()):
        row = json.dumps(snap.to_object_row(1), sort_keys=True, separators=(",", ":"),
                         default=str)
        out.append([snap.correlation_id, snap.content_hash(), snap.material_hash(),
                    hashlib.sha256(row.encode()).hexdigest()])
    return out


def baseline_records() -> dict[str, list[list[str]]]:
    return {label: records(window) for label, window in corpus()}


if __name__ == "__main__":  # pragma: no cover - the baseline writer
    import engine
    data = {
        "about": ("flag-off identity baseline for significance PR 4b; written by "
                  "significance_offparity.py on the PRE-change engine"),
        "engine_semver": engine.ENGINE_SEMVER,
        "config_hash": engine.EngineConfig().config_hash(),
        "catalog_version": builtin_catalog().version_hash(),
        "records": baseline_records(),
    }
    Path(sys.argv[1]).write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")
    n = sum(len(v) for v in data["records"].values())
    print(f"{len(data['records'])} windows, {n} snapshots -> {sys.argv[1]}")
