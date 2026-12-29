# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""A failing engine test leaves a record that lets someone repeat it (conftest.py)."""
from __future__ import annotations

import json
import os
import subprocess  # nosec B404 - runs this interpreter on a file the test wrote
import sys
from pathlib import Path

HERE = Path(__file__).parent


def _run(tmp_path, body: str, **env: str) -> tuple[int, list[dict]]:
    case = tmp_path / "test_case.py"
    case.write_text(body)
    done = subprocess.run(  # nosec B603
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "conftest", "--rootdir", str(tmp_path), str(case)],
        cwd=HERE, env={**os.environ, "PYTHONPATH": str(HERE) + os.pathsep + os.environ.get("PYTHONPATH", ""), "TEST_FAILURE_LOG": str(tmp_path / "log"), **env},
        capture_output=True, text=True, timeout=120, check=False)
    log = tmp_path / "log" / "failures.jsonl"
    return done.returncode, [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []


def test_a_failure_is_recorded_with_what_repeats_it(tmp_path):
    code, records = _run(tmp_path, "def test_a(): pass\ndef test_b():\n    print('seen')\n    assert 1 == 2\n", PYTHONHASHSEED="77")
    assert code == 1 and len(records) == 1
    r = records[0]
    assert r["test"].endswith("::test_b") and r["outcome"] == "failed" and r["hash_seed"] == "77" and not r["retry"]
    assert r["python"] == sys.version.split()[0] and "assert 1 == 2" in r["output"] and "seen" in r["captured"]
    assert [x.split("::")[1] for x in r["ran_before"]] == ["test_a"]


def test_a_retry_records_its_pass_too(tmp_path):
    code, records = _run(tmp_path, "def test_a(): pass\n", TEST_FAILURE_RETRY="1")
    assert code == 0 and [(r["outcome"], r["retry"]) for r in records] == [("passed", True)]


def test_nothing_is_written_when_all_pass(tmp_path):
    assert _run(tmp_path, "def test_a(): pass\n") == (0, [])


def test_required_database_tests_never_skip(tmp_path):
    env = {k: v for k, v in os.environ.items() if k != "CH_TEST_URL"} | {"CH_TEST_REQUIRED": "1"}
    done = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "test_clickhouse_integration.py"],  # nosec B603
                          cwd=HERE, env=env, capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode != 0 and "must run here, not skip" in done.stdout
