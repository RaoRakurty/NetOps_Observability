# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Watchdog: "OpenSearch REJECTED n documents" must mean logs were lost.

2026-12-13: the phone alarm fired every 20 minutes with "REJECTED 10 documents —
permanent loss" on a healthy cluster. The counter it reads (doc_status.4xx) also
counts OpenSearch's index manager deleting bookkeeping entries that are not
there. A rise now needs a second signal, a log writer reporting documents it had
to drop, and alarms on its own only when that second signal cannot be read.

These run the SHIPPED block, extracted from the script, with its helpers stubbed.
"""

from __future__ import annotations

import re
import subprocess
import time
import urllib.parse
from pathlib import Path

import pytest

WATCHDOG = Path(__file__).resolve().parents[1] / "scripts" / "stack-watchdog.sh"
OK = '{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1,"%s"]}]}}'
EMPTY = '{"status":"success","data":{"resultType":"vector","result":[]}}'


def _block() -> str:
    src = WATCHDOG.read_text(encoding="utf-8")
    start = src.index('  REJ_STATE="${WATCHDOG_REJECTS:-')
    return src[start:src.index("  # Cluster status. This only became", start)]


def _run(tmp_path: Path, counter: str, metric: str | None) -> tuple[str, str, str]:
    """One watchdog run. `metric` None = VictoriaMetrics does not answer.
    Returns (problems, blind checks, state file)."""
    state = tmp_path / "rejects"
    (tmp_path / "metric").write_text(metric or "", encoding="utf-8")
    script = f"""set -uo pipefail
SCRIPT_DIR='{tmp_path}'; PROJECT=netops; OS_MON_PW=x; WATCHDOG_REJECTS='{state}'
problems=(); os_blind=""
logerr() {{ echo "LOGERR $*" >&2; }}
os_fetch() {{ printf '%s' '{counter and '{"doc_status":{"2xx":5,"4xx":' + counter + '}}'}'; }}
dkr() {{
  case "$1" in
    ps) echo cid-victoria ;;
    exec) {'cat ' + repr(str(tmp_path / 'metric')) if metric is not None else 'return 1'} ;;
  esac
}}
{_block()}
printf '%s\\n' "${{problems[*]:-}}"; printf '%s\\n' "$os_blind"
"""
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30, check=False)
    assert r.returncode == 0 and not r.stderr, r.stderr
    problems, blind = r.stdout.split("\n")[:2]
    return problems, blind, state.read_text(encoding="utf-8") if state.exists() else ""


def test_opensearch_housekeeping_is_not_an_alarm(tmp_path: Path) -> None:
    (tmp_path / "rejects").write_text("177\n", encoding="utf-8")  # written by the old version
    for counter in ("187", "187", "197"):
        problems, blind, _ = _run(tmp_path, counter, OK % "0")
        assert problems == "" and blind == ""


def test_lost_documents_are_an_alarm(tmp_path: Path) -> None:
    _run(tmp_path, "177", OK % "0")
    problems, _, _ = _run(tmp_path, "1304", OK % "1127")
    assert "OpenSearch REJECTED 1127 documents" in problems and "permanent loss" in problems


def test_a_drop_reported_a_minute_later_still_alarms(tmp_path: Path) -> None:
    """The two counters are read at different moments."""
    _run(tmp_path, "177", OK % "0")
    assert _run(tmp_path, "180", OK % "0")[0] == ""
    assert "REJECTED 3 documents" in _run(tmp_path, "180", OK % "3")[0]


def test_an_old_rise_is_not_blamed_for_a_later_drop(tmp_path: Path) -> None:
    (tmp_path / "rejects").write_text(f"187 10 {int(time.time()) - 900}\n", encoding="utf-8")
    assert _run(tmp_path, "187", OK % "3")[0] == ""


@pytest.mark.parametrize("metric", [None, EMPTY, "wget: server returned error"])
def test_a_rise_that_cannot_be_checked_alarms(tmp_path: Path, metric: str | None) -> None:
    _run(tmp_path, "177", OK % "0")
    problems, _, _ = _run(tmp_path, "187", metric)
    assert "REJECTED 10 documents" in problems and "could not check" in problems


def test_an_opensearch_restart_and_a_damaged_state_file_are_quiet(tmp_path: Path) -> None:
    (tmp_path / "rejects").write_text("177 0 0\n", encoding="utf-8")
    assert _run(tmp_path, "4", OK % "0")[0] == ""
    (tmp_path / "rejects").write_text("garbage $(id) x\n", encoding="utf-8")
    problems, _, state = _run(tmp_path, "9", OK % "0")
    assert problems == "" and state.startswith("9 0 ")


def test_an_unreadable_counter_is_reported_as_blind(tmp_path: Path) -> None:
    assert _run(tmp_path, "", OK % "0")[1].strip() == "doc-rejects"


def test_the_encoded_query_is_the_readable_one() -> None:
    m = re.search(r"^  # (sum\(increase_pure.*)\n  rej_drop_q='([^']+)'", _block(), re.M)
    assert m, "the query must keep its readable copy directly above it"
    assert urllib.parse.unquote(m.group(2)) == m.group(1)
