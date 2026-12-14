# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Sensitive data is hidden by the pipeline itself, not only by the preview.

`src/backend/processors/testdata/sensitive_corpus.json` holds the cases. The Go
suite (edgecorpus_test.go) checks the preview against them and renders every
case's rules into `sensitive_corpus.vector.yaml`, with each case as its own
tenant. This suite runs that config in the Vector image the product ships and
reads what comes out of the stage the storage sinks read.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "src" / "backend" / "processors" / "testdata"
COMPOSE = ROOT / "deployment" / "docker" / "docker-compose.yml"
LANE_INPUT = {
    "applogs": "applogs_tagged", "syslog": "syslog_tagged",
    "snmptrap": "snmptrap_tagged", "cloudlogs": "cloudlogs_tagged",
    "security": "security_identity", "flows": "flows_decoded",
}


def _image() -> str:
    m = re.search(r"image:\s*(timberio/vector:\S+)", COMPOSE.read_text(encoding="utf-8"))
    assert m, "the shipped Vector image moved; update this suite"
    return m.group(1)


def _docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True,
                              timeout=60, check=False).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


needs_docker = pytest.mark.skipif(not _docker_available(), reason="docker not available")


def corpus() -> list[dict]:
    cases = json.loads((DATA / "sensitive_corpus.json").read_text(encoding="utf-8"))
    for c in cases:
        c["event"].setdefault("tenant_id", c["id"].lower())
    return cases


def get_path(event, path: str):
    cur = event
    for seg in path.split("."):
        if not isinstance(cur, dict) or seg not in cur:
            return None, False
        cur = cur[seg]
    return cur, True


def problems(case: dict, stored: dict | None) -> list[str]:
    want = case["expect"]
    if (stored is None) != bool(want.get("dropped")):
        return [f"dropped = {stored is None}, want {bool(want.get('dropped'))}"]
    if stored is None:
        return []
    bad = []
    text = json.dumps(stored, ensure_ascii=False)
    bad += [f"{g!r} is still readable" for g in want.get("gone", [])
            if json.dumps(g, ensure_ascii=False)[1:-1] in text]
    bad += [f"{k!r} was lost" for k in want.get("keep", [])
            if json.dumps(k, ensure_ascii=False)[1:-1] not in text]
    for path, value in (want.get("fields") or {}).items():
        got, _ = get_path(stored, path)
        if got != value:
            bad.append(f"{path} = {got!r}, want {value!r}")
    bad += [f"{p} still exists" for p in want.get("absent", []) if get_path(stored, p)[1]]
    if want.get("unchanged") and stored != case["event"]:
        bad.append(f"the event changed: {text}")
    return bad


@pytest.fixture(scope="session")
def stored(tmp_path_factory) -> dict[str, dict]:
    """Every case through one real router, keyed by case id."""
    work = tmp_path_factory.mktemp("edge")
    work.chmod(0o755)
    cases = corpus()
    with (work / "in.ndjson").open("w", encoding="utf-8") as fh:
        for c in cases:
            fh.write(json.dumps({"cx_case": c["id"], "cx_lane": c["lane"],
                                 "doc": c["event"]}, ensure_ascii=False) + "\n")
        # A key cut short, under case D7's rule. Joined here, not kept in the corpus:
        # two key headers in one file read as one real key to a secret scanner.
        fh.write(json.dumps({"cx_case": "D7-cut", "cx_lane": "syslog", "doc": {
            "tenant_id": "d7", "message": "-----BEGIN ENCRYPTED " + "PRIVATE KEY-----\nMIIBTESTONLY"}}) + "\n")
    base = {
        "sources": {"feed": {"type": "stdin", "decoding": {"codec": "json"}}},
        "transforms": {
            "lanes": {"type": "route", "inputs": ["feed"],
                      "route": {lane: f'.cx_lane == "{lane}"' for lane in LANE_INPUT}},
        },
        "sinks": {"out": {"type": "console", "inputs": [f"{lane}_rules" for lane in LANE_INPUT],
                          "encoding": {"codec": "json"}}},
    }
    for lane, name in LANE_INPUT.items():
        # %cx carries the case id beside the event, never in it: a whole-event
        # sweep would otherwise be handed our bookkeeping as customer data.
        base["transforms"][name] = {
            "type": "remap", "inputs": [f"lanes.{lane}"],
            "source": "id = .cx_case\n. = object!(.doc)\n.cx_case_id = id\n",
        }
    (work / "base.json").write_text(json.dumps(base), encoding="utf-8")
    with (work / "in.ndjson").open("rb") as feed:
        run = subprocess.run(
            ["docker", "run", "--rm", "-i", "--network", "none", "--log-driver", "none", "--entrypoint", "vector",
             "-v", f"{work}/base.json:/cfg/base.json:ro",
             "-v", f"{DATA}/sensitive_corpus.vector.yaml:/cfg/rules.yaml:ro",
             _image(), "--quiet", "--config", "/cfg/base.json", "--config", "/cfg/rules.yaml"],
            stdin=feed, capture_output=True, timeout=180, check=False)
    err = run.stderr.decode(errors="replace")
    assert run.returncode == 0, f"Vector refused the generated rules:\n{err[-4000:]}"
    out = {}
    for line in run.stdout.decode("utf-8").splitlines():
        doc = json.loads(line)
        out[doc.pop("cx_case_id")] = doc
    if os.environ.get("EDGE_CORPUS_DUMP"):
        Path(os.environ["EDGE_CORPUS_DUMP"]).write_text(
            json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
    return out


@needs_docker
@pytest.mark.parametrize("case", corpus(), ids=lambda c: c["id"])
def test_pipeline_hides_what_the_rule_promises(case, stored):
    doc = stored.get(case["id"])
    if doc is not None:
        doc = {k: v for k, v in doc.items() if k != "cx_applied"}
    assert not problems(case, doc), case["title"]


@needs_docker
def test_pipeline_hides_a_key_cut_short(stored):
    assert stored["D7-cut"]["message"] == "[PRIVATE_KEY]"


def test_published_results_match_the_cases():
    """The documentation page shows a real run of exactly these cases and rules."""
    run = subprocess.run([sys.executable, str(ROOT / "scripts" / "sensitive-data-report.py"), "--check"],
                         capture_output=True, text=True, timeout=60, check=False)
    assert run.returncode == 0, run.stderr + (
        "\nRe-publish: EDGE_CORPUS_DUMP=<file> python3 -m pytest -q tests/test_sensitive_data_edge.py"
        " && python3 scripts/sensitive-data-report.py <file>")
