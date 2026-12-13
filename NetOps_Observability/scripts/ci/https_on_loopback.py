#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""CI only: publish the checkout's HTTPS ingress on 127.0.0.1 instead of every address.

GitHub's hosted runners run their own `outbound-proxy`, which listens on
127.0.0.2:443 once that port is free. install.py recreates nginx several times;
in the seconds between two nginx containers the proxy took the port, and nginx
could not bind 0.0.0.0:443 again (tracker 545: runs 49120396729 and 49138440267
name it, five red installs in all on 2026-12-13). The proxy belongs to the
runner, so it stays. 127.0.0.1:443 and 127.0.0.2:443 do not clash.

The shipped file keeps publishing on every address;
tests/test_install_tls_ingress.py pins that.
"""
from __future__ import annotations

import sys
from pathlib import Path

SHIPPED = '      - "443:8443"\n'
CI = '      - "127.0.0.1:443:8443"\n'
DEFAULT = Path(__file__).resolve().parents[2] / "deployment" / "docker" / "compose.tls.yml"


def rewrite(text: str) -> str:
    """The overlay with its one HTTPS publish moved to loopback."""
    found = text.count(SHIPPED)
    if found != 1:
        raise ValueError(f"expected exactly one {SHIPPED.strip()!r} line, found {found}")
    return text.replace(SHIPPED, CI)


def main(argv: list[str]) -> int:
    path = Path(argv[0]) if argv else DEFAULT
    try:
        path.write_text(rewrite(path.read_text(encoding="utf-8")), encoding="utf-8")
    except (OSError, ValueError) as e:
        print(f"::error::{path}: {e}", file=sys.stderr)
        return 1
    print(f"{path}: HTTPS is published on 127.0.0.1:443 for this run")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
