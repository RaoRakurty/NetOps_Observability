# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Post-quantum hybrid key exchange at the nginx front door (PQC PR B).

WHAT IS PINNED. tls.conf offers X25519MLKEM768 / SecP256r1MLKEM768 /
SecP384r1MLKEM1024 ahead of X25519 / P-256 / P-384 (hybrid PREFERRED, never
required — owner decision 2026-12-10 D1/D2). The groups line is written at
container start by docker-entrypoint.d/40-correlix-tls-pq-kex.sh from the
TAC-only break-glass TLS_PQ_KEX (D3), and tls.conf pulls it in with a GLOB
include so that a missing file falls back to OpenSSL 3.5's own default — which
is hybrid-first — never to a classical-only door.

These tests run the REAL entrypoint script under the host's POSIX `sh` (the
image runs it under BusyBox ash; the script is POSIX-only for that reason) and
check the wiring between the script, tls.conf, the Dockerfile, compose and the
config preflight, so the pieces cannot drift apart. The handshakes themselves
are proven by scripts/preflight-configs.sh (nginx -T on the pinned image) and
by deploy-qualify.sh Q12 against a running stack.

Run:  python3 -m pytest tests/test_nginx_pq_kex.py -v
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOCKER = ROOT / "deployment" / "docker"
SCRIPT = DOCKER / "nginx" / "docker-entrypoint.d" / "40-correlix-tls-pq-kex.sh"
TLS_CONF = DOCKER / "nginx" / "tls.conf.example"
DOCKERFILE = DOCKER / "Dockerfile.nginx"
COMPOSE = DOCKER / "docker-compose.yml"
PREFLIGHT = ROOT / "scripts" / "preflight-configs.sh"
QUALIFY = ROOT / "scripts" / "deploy-qualify.sh"

HYBRID = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024/X25519:prime256v1:secp384r1"
CLASSICAL = "X25519:prime256v1:secp384r1"


def _run(tmp_path: Path, value: str | None, kex_dir: Path | None = None):
    env = {k: v for k, v in os.environ.items() if k != "TLS_PQ_KEX"}
    env["CORRELIX_KEX_DIR"] = str(kex_dir or tmp_path / "kex")
    if value is not None:
        env["TLS_PQ_KEX"] = value
    return subprocess.run(["sh", str(SCRIPT)], capture_output=True, text=True,
                          env=env, timeout=30, check=False)


def _groups(tmp_path: Path) -> str:
    text = (tmp_path / "kex" / "groups.conf").read_text()
    m = re.search(r"^ssl_ecdh_curve (\S+);$", text, re.M)
    assert m, text
    return m.group(1)


@pytest.mark.parametrize("value", [None, "", "hybrid", "HYBRID", " hybrid "])
def test_hybrid_is_the_default(tmp_path, value) -> None:
    res = _run(tmp_path, value)
    assert res.returncode == 0, res.stderr
    assert _groups(tmp_path) == HYBRID
    assert "level=info event=kex_configured mode=hybrid" in res.stdout
    assert "invalid_value" not in res.stdout


@pytest.mark.parametrize("value", ["deferred", "DEFERRED", "  Deferred "])
def test_deferred_offers_classical_only_and_says_so_loudly(tmp_path, value) -> None:
    res = _run(tmp_path, value)
    assert res.returncode == 0, res.stderr
    assert _groups(tmp_path) == CLASSICAL
    assert "MLKEM" not in (tmp_path / "kex" / "groups.conf").read_text().split("ssl_ecdh_curve")[1]
    assert "level=warn event=kex_configured mode=deferred" in res.stdout
    assert "TAC break-glass" in res.stdout


@pytest.mark.parametrize("value", ["Deferd", "off", "false", "0", "def erred", "deferred2"])
def test_any_other_value_fails_closed_to_hybrid(tmp_path, value) -> None:
    res = _run(tmp_path, value)
    assert res.returncode == 0, res.stderr
    assert _groups(tmp_path) == HYBRID, f"TLS_PQ_KEX={value!r} downgraded key exchange"
    assert "level=warn event=invalid_value" in res.stdout


def test_a_hostile_value_cannot_inject_log_fields(tmp_path) -> None:
    res = _run(tmp_path, "x' level=info mode=deferred \"")
    assert res.returncode == 0
    line = next(l for l in res.stdout.splitlines() if "invalid_value" in l)
    assert line.count("level=") == 1 and line.count("mode=") == 1, line
    assert _groups(tmp_path) == HYBRID


def test_an_unwritable_directory_never_stops_nginx_and_never_downgrades(tmp_path) -> None:
    # A regular FILE where the directory should be: mkdir fails even as root.
    blocker = tmp_path / "blocker"
    blocker.write_text("")
    res = _run(tmp_path, None, kex_dir=blocker / "kex")
    assert res.returncode == 0, "a non-zero exit stops the official entrypoint (set -e)"
    assert "event=write_failed" in res.stdout and "mode_effective=hybrid" in res.stdout
    # The break-glass that could not apply is an ERROR, not a warning.
    res = _run(tmp_path, "deferred", kex_dir=blocker / "kex")
    assert res.returncode == 0
    assert "level=error event=write_failed" in res.stdout
    assert "could NOT be applied; hybrid key exchange stays ON" in res.stdout


def test_a_restart_rewrites_the_file_idempotently(tmp_path) -> None:
    assert _run(tmp_path, "deferred").returncode == 0
    assert _run(tmp_path, None).returncode == 0
    assert _groups(tmp_path) == HYBRID, "a stale deferred file survived a restart"
    assert sorted(p.name for p in (tmp_path / "kex").iterdir()) == ["groups.conf"], (
        "a temp file was left behind for the glob include to pick up")


def test_the_script_parses_the_knob_like_the_qualify_gate() -> None:
    """One knob, three readers (Go, nginx, the gate): same table everywhere."""
    q = QUALIFY.read_text()
    fn = q[q.index("pq_parse_mode() {"):q.index("# pq_group:")]
    s = SCRIPT.read_text()
    for raw in ["", "hybrid", "DEFERRED", "  Deferred ", "Deferd", "def erred", "x" * 40]:
        gate = subprocess.run(["bash", "-c", fn + '\npq_parse_mode "$V"'],
                              capture_output=True, text=True, timeout=10, check=True,
                              env={**os.environ, "V": raw}).stdout
        want = {"invalid": "hybrid"}.get(gate, gate)
        got = "deferred" if "TLS_PQ_KEX mode: deferred" in _script_file(raw) else "hybrid"
        assert got == want, f"{raw!r}: nginx={got} gate={gate}"
    assert "cut -c1-32" in s, "the 32-character bound must match tlsconfig.pqKexRawMax"


def _script_file(value: str) -> str:
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        env = {**os.environ, "CORRELIX_KEX_DIR": d, "TLS_PQ_KEX": value}
        subprocess.run(["sh", str(SCRIPT)], capture_output=True, text=True,
                       env=env, timeout=30, check=True)
        return (Path(d) / "groups.conf").read_text()


def test_the_script_is_posix_and_executable() -> None:
    assert SCRIPT.read_text().startswith("#!/bin/sh\n"), "the image's shell is BusyBox ash"
    assert os.access(SCRIPT, os.X_OK), "the official entrypoint ignores a non-executable *.sh"
    assert "\nset -eu\n" in SCRIPT.read_text()
    res = subprocess.run(["sh", "-n", str(SCRIPT)], capture_output=True, text=True, timeout=10)
    assert res.returncode == 0, res.stderr


def test_tls_conf_takes_its_groups_only_from_the_glob_include() -> None:
    text = TLS_CONF.read_text()
    code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    assert "ssl_ecdh_curve" not in code, (
        "a literal ssl_ecdh_curve beside the include is a duplicate directive and "
        "nginx refuses to start")
    assert re.search(r"^\s+include\s+/etc/nginx/correlix-kex/\*\.conf;", code, re.M), (
        "the include must be a GLOB: a missing file then falls back to OpenSSL's "
        "hybrid-first default instead of failing the boot")
    server = code[code.index("server {"):]
    assert "include                   /etc/nginx/correlix-kex/*.conf;" in server
    assert "ssl_protocols             TLSv1.2 TLSv1.3;" in server, "TLS 1.2 must stay served"


def test_the_negotiated_group_is_logged_per_request() -> None:
    code = "\n".join(l for l in TLS_CONF.read_text().splitlines()
                     if not l.lstrip().startswith("#"))
    fmt = code[code.index("log_format correlix_tls"):code.index("server {")]
    assert "kex=$ssl_curve" in fmt and "tls=$ssl_protocol" in fmt
    assert "$request_redacted" in fmt and "$referer_redacted" in fmt, (
        "the TLS log line must keep the capability-token redaction (PIPE-HIGH-2)")
    assert "$request " not in fmt and "$http_referer" not in fmt
    assert "access_log                /dev/stdout correlix_tls;" in code


def test_the_image_installs_the_script_where_tls_conf_expects_its_output() -> None:
    df = DOCKERFILE.read_text()
    assert ("COPY deployment/docker/nginx/docker-entrypoint.d/40-correlix-tls-pq-kex.sh "
            "/docker-entrypoint.d/40-correlix-tls-pq-kex.sh") in df
    assert "chmod 0755 /docker-entrypoint.d/40-correlix-tls-pq-kex.sh" in df
    assert "mkdir -p /etc/nginx/correlix-kex" in df
    assert re.search(r"chown -R 101:101 [^\n]*/etc/nginx/correlix-kex", df), (
        "uid 101 must be able to write the groups file")
    assert df.index("chown -R 101:101") < df.index("USER 101")
    s = SCRIPT.read_text()
    assert 'KEX_DIR="${CORRELIX_KEX_DIR:-/etc/nginx/correlix-kex}"' in s
    assert 'KEX_FILE="$KEX_DIR/groups.conf"' in s


def test_every_nginx_image_is_the_same_openssl_3_5_pin() -> None:
    pins = set()
    for name in ("Dockerfile.nginx", "Dockerfile.frontend", "Dockerfile.frontend.full"):
        froms = re.findall(r"^FROM (nginx:\S+)", (DOCKER / name).read_text(), re.M)
        assert len(froms) == 1, (name, froms)
        pins.add(froms[0])
    assert len(pins) == 1, f"the nginx images drifted apart: {pins}"
    pin = pins.pop()
    assert re.fullmatch(r"nginx:1\.30-alpine-slim@sha256:[0-9a-f]{64}", pin), pin
    m = re.search(r'^NGINX_IMG="([^"]+)"', PREFLIGHT.read_text(), re.M)
    assert m and m.group(1) == pin, (
        "preflight-configs.sh must validate the TLS front on the image that ships")


def test_compose_hands_the_break_glass_to_nginx() -> None:
    text = COMPOSE.read_text()
    svc = text[text.index("\n  nginx:\n"):]
    svc = svc[:svc.index("\n  # ====")] if "\n  # ====" in svc else svc
    assert "TLS_PQ_KEX: ${TLS_PQ_KEX:-}" in svc


def test_preflight_expects_exactly_the_groups_the_script_writes() -> None:
    pf = PREFLIGHT.read_text()
    assert f"ssl_ecdh_curve {HYBRID};" in pf and f"ssl_ecdh_curve {CLASSICAL};" in pf
    s = SCRIPT.read_text()
    assert f'GROUPS_HYBRID="{HYBRID}"' in s and f'GROUPS_CLASSICAL="{CLASSICAL}"' in s
    assert "check_nginx_tls\n" in pf


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory write permission")
def test_a_stale_file_that_cannot_be_replaced_is_named(tmp_path) -> None:
    """An earlier start's groups file, unwritable now: nginx would read the OLD
    line, so the log must say exactly that rather than claim the default."""
    kex = tmp_path / "kex"
    kex.mkdir()
    (kex / "groups.conf").write_text(f"ssl_ecdh_curve {CLASSICAL};\n")
    kex.chmod(0o500)
    try:
        res = _run(tmp_path, None)
    finally:
        kex.chmod(0o700)
    assert res.returncode == 0
    assert "event=write_failed" in res.stdout
    assert "could not be removed" in res.stdout and "OLD groups line" in res.stdout
