# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""The PDF service starts its browser with itself, never inside a reader's request.

Started on demand, a reader who closes the page during the start leaves the service refusing
every document ("pinning proxy already started") until its 20 s start limit has passed, while
its health check says "up". Every place that starts the service must therefore set the flag.
"""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PLACES = ["deployment/docker/docker-compose.yml", "deployment/docker/compose.tls.yml",
          "deployment/helm/correlix/templates/observability.yaml"]


def commands(text: str) -> list[str]:
    """Each argument list of the PDF service, on one line."""
    flat = re.sub(r"\n\s+- (?=--|gotenberg\n)", " ", text)
    return [line for line in flat.splitlines() if "gotenberg" in line and "--chromium-disable-javascript" in line]


@pytest.mark.parametrize("place", PLACES)
def test_the_browser_starts_with_the_service(place: str) -> None:
    found = commands((ROOT / place).read_text(encoding="utf-8"))
    assert len(found) == 1, f"{place}: {len(found)} commands of the PDF service"
    for flag in ("--chromium-auto-start=true", "--chromium-disable-javascript=true", "--api-timeout=30s"):
        assert flag in found[0], f"{place}: {flag} is missing"


def test_no_other_file_starts_the_service() -> None:
    others = [p for p in (ROOT / "deployment").rglob("*.y*ml") if "--chromium-disable-javascript" in p.read_text(encoding="utf-8")]
    assert sorted(str(p.relative_to(ROOT)) for p in others) == sorted(PLACES)
