# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""CI installs publish HTTPS on 127.0.0.1 (tracker 545): the hosted runner's own
proxy takes 127.0.0.2:443 whenever nginx lets the port go for a moment."""
from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT.parent / ".github" / "workflows"
TLS = ROOT / "deployment" / "docker" / "compose.tls.yml"
STEP = "scripts/ci/https_on_loopback.py"

spec = importlib.util.spec_from_file_location("https_on_loopback", ROOT / STEP)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def test_only_the_https_publish_moves(tmp_path: Path) -> None:
    f = tmp_path / "compose.tls.yml"
    f.write_text(TLS.read_text())
    assert mod.main([str(f)]) == 0
    before, after = TLS.read_text().splitlines(), f.read_text().splitlines()
    changed = [(a, b) for a, b in zip(before, after, strict=True) if a != b]
    assert changed == [('      - "443:8443"', '      - "127.0.0.1:443:8443"')]


def test_a_file_it_does_not_recognise_fails_the_job(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = tmp_path / "compose.tls.yml"
    f.write_text("services: {}\n")
    assert mod.main([str(f)]) == 1
    assert "::error::" in capsys.readouterr().err
    assert f.read_text() == "services: {}\n"
    assert mod.main([str(tmp_path / "missing.yml")]) == 1


def test_every_tls_install_job_does_it_first() -> None:
    seen = 0
    for wf in sorted(WORKFLOWS.glob("*.yml")):
        for job in re.split(r"(?m)^  (?=[A-Za-z0-9_-]+:\s*$)", wf.read_text()):
            code = "\n".join(ln for ln in job.splitlines() if not ln.lstrip().startswith("#"))
            install = re.search(r"python3 scripts/install\.py --tls=yes", code)
            if not install:
                continue
            seen += 1
            step = code.find(f"run: python3 NetOps_Observability/{STEP}")
            copy = code.find("rsync -a")
            limit = min(install.start(), copy) if copy != -1 else install.start()
            assert 0 <= step < limit, f"{wf.name}: a TLS install runs without {STEP} before it"
    assert seen >= 4, f"only {seen} TLS install jobs found — the pattern no longer matches"
