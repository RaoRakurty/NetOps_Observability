# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""The router's flow decode and trap-community delete, run as `vector test`.

deployment/docker/vector-router/tests/flows-decode.yaml pins what the shipped
flows_decoded lane makes of a goflow2 record (exporter application id and name
decoded from hex, a hostile identity dropped, the protocol name map) and that a
v1/v2c community still on the bus is deleted at the head of the trap lane. The
cases used to live in the pipeline debugger's suite; the debugger was removed
(2026-12-09) and they moved here unchanged, because they never tested it.

The suite declares no transforms: it runs against the REAL router config, so a
broken shipped config cannot go green over a fixture copy of the VRL.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vector_harness import VectorTestRun, run_vector_test  # tracker 350

ROOT = Path(__file__).resolve().parent.parent
ROUTER_DIR = ROOT / "deployment" / "docker" / "vector-router"
ROUTER = ROUTER_DIR / "vector.yaml"
SUITE = ROUTER_DIR / "tests" / "flows-decode.yaml"
FIXTURES = ROOT / "deployment" / "docker" / "vector" / "tests" / "fixtures"
VECTOR_IMAGE = "timberio/vector:0.40.0-alpine"   # in sync with docker-compose.yml
ENV_STUBS = ["CLICKHOUSE_USER=x", "CLICKHOUSE_PASSWORD=x"]


def _docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True,
                              timeout=60, check=False).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


needs_docker = pytest.mark.skipif(not _docker_available(), reason="docker not available")


def _cases() -> list[dict]:
    return yaml.safe_load(SUITE.read_text(encoding="utf-8"))["tests"]


# ── config pins (run everywhere) ─────────────────────────────────────────────

def test_suite_declares_no_transforms_of_its_own():
    """A suite that re-declared the VRL would go green over a broken shipped config."""
    doc = yaml.safe_load(SUITE.read_text(encoding="utf-8"))
    assert set(doc) == {"tests"}, f"flows-decode.yaml must hold tests only, got {sorted(doc)}"


def test_suite_targets_only_components_the_router_ships():
    transforms = yaml.safe_load(ROUTER.read_text(encoding="utf-8"))["transforms"]
    cases = _cases()
    assert len(cases) >= 13, "cases went missing from the moved suite"
    for case in cases:
        for inp in case["inputs"]:
            assert inp["insert_at"] in transforms, (case["name"], inp["insert_at"])
        for out in case["outputs"]:
            assert out["extract_from"] in transforms, (case["name"], out["extract_from"])


def test_suite_keeps_dollar_signs_out():
    assert "$" not in SUITE.read_text(encoding="utf-8"), (
        "Vector interpolates environment variables in the raw config text, comments included")


# ── `vector test` over the shipped config ────────────────────────────────────

def _run_suite() -> VectorTestRun:
    cmd = ["docker", "run", "--rm", "--entrypoint", "vector"]
    for kv in ENV_STUBS:
        cmd += ["-e", kv]
    for src, dst in [
        (ROUTER, "/etc/vector/vector.yaml"),
        (ROUTER_DIR / "processors-default.yaml", "/etc/vector/processors/processors.yaml"),
        (ROUTER_DIR / "tests", "/etc/vector/tests"),
        (FIXTURES, "/etc/vector/enrichment"),
    ]:
        cmd += ["-v", f"{src}:{dst}:ro"]
    cmd += [VECTOR_IMAGE, "test", "/etc/vector/vector.yaml",
            "/etc/vector/processors/processors.yaml", "/etc/vector/tests/flows-decode.yaml"]
    return run_vector_test(cmd, label="router flows-decode", timeout=900)


@needs_docker
def test_flows_decode_suite_passes_on_the_shipped_config():
    run = _run_suite()
    assert run.final.returncode == 0, f"vector test failed:\n{run.report()}"
    assert run.output.count("... passed") == len(_cases()), run.output
