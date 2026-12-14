# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""The device terminal must tell the API how the browser reached Correlix.

The API keeps a typed device login for the session only when the browser came over
HTTPS. Behind nginx it can know that from X-Forwarded-Proto alone.
"""
import pathlib
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
CONFIGS = (
    "deployment/docker/nginx/default.conf",
    "deployment/docker/nginx/default-mtls.conf",
    "deployment/helm/correlix/files/nginx/default.conf",
)


@pytest.mark.parametrize("rel", CONFIGS)
def test_every_terminal_location_forwards_the_scheme(rel):
    text = (ROOT / rel).read_text(encoding="utf-8")
    blocks = re.findall(r"location ~ \^/api/devices/\[\^/\]\+/ssh[^\n]*\{\n(.*?)\n    \}", text, re.S)
    assert len(blocks) == 2, "the WebSocket and the streaming fallback"
    for block in blocks:
        assert re.search(r"proxy_set_header\s+X-Forwarded-Proto\s+\$fwd_proto;", block)
