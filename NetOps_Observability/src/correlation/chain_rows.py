# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""The rows one engine run stores, as the API reads them back, for the tests that
follow an incident from its events to the report and the ticket.

`python3 chain_rows.py <out.json>` writes every stored signature scenario of
`fixtures/`; `test_rca_chain.py` keeps `testdata/rca_chain.golden.json` of the
backend equal to what the engine produces. Test support: no service imports it.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from catalog import builtin_catalog
from engine import run_window


def _iso(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms % 1000:03d}Z"


def _read_back(row: dict) -> dict:
    """The event as the case query of `correlations.go` returns it: the time as text and
    these fields lifted out of `attrs`."""
    attrs = json.loads(row["attrs"])
    lifted = {k: attrs.get(k, "") for k in ("phase", "clear_ts", "probe_scope", "probe_authority", "classification_source")}
    return {**row, **lifted, "ts": _iso(row["ts"])}


def case_rows(snap, signals) -> dict:
    """One case: its object row, its edges and every event of its window."""
    obj = snap.to_object_row(1)
    return {
        "object": {**obj, "window_start": _iso(obj["window_start"]), "window_end": _iso(obj["window_end"])},
        "edges": [{k: r[k] for k in ("from_node", "to_node", "grounding_kind", "grounding_ref", "weight",
                                     "direction_conf", "direction_basis")} for r in snap.to_edge_rows(1)],
        "signals": [_read_back(s.to_ch_row()) for s in sorted(signals, key=lambda s: (s.ts, s.signal_id))],
    }


def run_rows(signals, paths=None, catalog=None) -> list[dict]:
    kw = {} if paths is None else {"paths": paths}
    snaps = run_window(signals, catalog or builtin_catalog(), (), **kw)
    return [case_rows(s, signals) for s in sorted(snaps, key=lambda s: s.correlation_id)]


def main(out: str) -> None:
    from test_fixtures import signal_from_fixture
    doc = {}
    for p in sorted((Path(__file__).parent / "fixtures").glob("*.json")):
        fx = json.loads(p.read_text())
        if "signals" in fx:
            doc[p.stem] = run_rows([signal_from_fixture(x, i) for i, x in enumerate(fx["signals"])])
    Path(out).write_text(json.dumps(doc, indent=1, sort_keys=True))


if __name__ == "__main__":
    main(sys.argv[1])
