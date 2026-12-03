# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""install.py --https-proxy / --no-proxy / --egress-ca-file (Outbound network).

A fresh install behind a customer's HTTPS proxy and/or TLS-inspecting gateway
must reach its outbound features from minute one. These flags seed the
installation layer of the api's shared egress layer (internal/egress):

  * --https-proxy is validated at the boundary (http/https, host, port) and
    REFUSES credentials — .env is plain text; the settings page seals them;
  * --no-proxy entries are host names, .domains, IPs or CIDRs;
  * --egress-ca-file is a PEM bundle of CA certificates: no private key, at
    most 64 KiB, each certificate a CA inside its validity window (checked
    with openssl when present); it is copied atomically under data/api/egress
    and named by OUTBOUND_HTTPS_CA_FILE as the api sees it;
  * the .env line surgery is idempotent and keeps operator edits;
  * a bad value fails before any install step runs;
  * docker-compose.yml hands the three variables to the api.

No docker. Run:  python3 -m pytest tests/test_install_egress.py -v
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

import install                        # noqa: E402

HAVE_OPENSSL = shutil.which("openssl") is not None


def _openssl(*args: str, cwd: Path) -> None:
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True, timeout=60)


def _make_ca(tmp: Path, name: str, *, days: int = 365, ca: bool = True) -> Path:
    """A throwaway self-signed certificate (CA or not), PEM; the key stays
    in its own file."""
    ext = "basicConstraints=critical,CA:TRUE" if ca else "basicConstraints=critical,CA:FALSE"
    _openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
             "-keyout", f"{name}.key", "-out", f"{name}.pem", "-days", str(days),
             "-subj", f"/CN={name}/O=Versa Networks Inc", "-addext", ext, cwd=tmp)
    return tmp / f"{name}.pem"


# ── --https-proxy ────────────────────────────────────────────────────────────

@pytest.mark.parametrize("raw,want", [
    ("http://proxy.example.com:3128", "http://proxy.example.com:3128"),
    ("proxy.example.com:3128", "http://proxy.example.com:3128"),
    ("https://proxy.example.com:8443/", "https://proxy.example.com:8443"),
    ("http://10.0.0.5:8080", "http://10.0.0.5:8080"),
])
def test_https_proxy_accepts_and_normalizes(raw, want):
    assert install.validate_https_proxy(raw) == want


@pytest.mark.parametrize("bad,why", [
    ("", "needs a value"),
    ("http://user:pw@proxy:3128", "must not carry a user name or password"),
    ("socks5://proxy:1080", "http://host:port"),
    ("http://proxy:3128/path", "http://host:port"),
    ("http://proxy:99999", "proxy"),
    ("http://proxy:3128?x=1", "http://host:port"),
    ("http://pro xy:3128", "space"),
    ("http://proxy:3128#frag", "'#'"),
    ("http://$HOST:3128", "'$'"),
])
def test_https_proxy_refusals(bad, why):
    with pytest.raises(ValueError) as e:
        install.validate_https_proxy(bad)
    assert why in str(e.value)


def test_https_proxy_refusal_never_echoes_the_password():
    with pytest.raises(ValueError) as e:
        install.validate_https_proxy("http://svc:hunter2-secret@proxy:3128")
    assert "hunter2-secret" not in str(e.value)


# ── --no-proxy ───────────────────────────────────────────────────────────────

def test_no_proxy_accepts_the_usual_forms():
    got = install.validate_no_proxy(".corp.example, vmanage.corp.example,10.0.0.0/8 192.0.2.7,special.example:8443,*")
    assert got == ".corp.example,vmanage.corp.example,10.0.0.0/8,192.0.2.7,special.example:8443,*"


@pytest.mark.parametrize("bad", ["", ",", "bad host!", "10.0.0.0/99", "a" * 254])
def test_no_proxy_refusals(bad):
    with pytest.raises(ValueError):
        install.validate_no_proxy(bad)


# ── --egress-ca-file ─────────────────────────────────────────────────────────

def test_ca_file_refuses_private_key_oversize_garbage_and_missing(tmp_path):
    key = tmp_path / "k.pem"
    dash = "-" * 5  # assembled at run time: no key-shaped literal in the history (gitleaks)
    key.write_text(f"{dash}BEGIN PRIVATE KEY{dash}\nAAAA\n{dash}END PRIVATE KEY{dash}\n")
    with pytest.raises(ValueError, match="PRIVATE KEY"):
        install.validate_egress_ca_file(key)
    big = tmp_path / "big.pem"
    big.write_text("x" * (install.EGRESS_CA_MAX_BYTES + 1))
    with pytest.raises(ValueError, match="64 KiB"):
        install.validate_egress_ca_file(big)
    junk = tmp_path / "junk.pem"
    junk.write_text("not a certificate at all\n")
    with pytest.raises(ValueError, match="no PEM certificate"):
        install.validate_egress_ca_file(junk)
    der = tmp_path / "der.cer"
    der.write_bytes(b"\x30\x82\x01\xff\xfe\x00binary")
    with pytest.raises(ValueError, match="not PEM text"):
        install.validate_egress_ca_file(der)
    pub = tmp_path / "pub.pem"
    pub.write_text("-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYI\n-----END PUBLIC KEY-----\n")
    with pytest.raises(ValueError, match="only CERTIFICATE blocks"):
        install.validate_egress_ca_file(pub)
    with pytest.raises(ValueError, match="cannot be read"):
        install.validate_egress_ca_file(tmp_path / "missing.pem")


@pytest.mark.skipif(not HAVE_OPENSSL, reason="openssl not installed")
def test_ca_file_accepts_a_ca_bundle_and_drops_comments(tmp_path):
    root = _make_ca(tmp_path, "Versa Root CA")
    inter = _make_ca(tmp_path, "Versa Intermediate CA")
    bundle = tmp_path / "bundle.pem"
    bundle.write_text("subject=CN = Versa Root CA\n" + root.read_text() + "\n# comment\n" + inter.read_text())
    pem = install.validate_egress_ca_file(bundle)
    assert pem.count(b"-----BEGIN CERTIFICATE-----") == 2
    assert b"subject=" not in pem and b"# comment" not in pem


@pytest.mark.skipif(not HAVE_OPENSSL, reason="openssl not installed")
def test_ca_file_refuses_a_server_certificate(tmp_path):
    leaf = _make_ca(tmp_path, "www.example.com", ca=False)
    with pytest.raises(ValueError, match="not a certificate authority"):
        install.validate_egress_ca_file(leaf)


@pytest.mark.skipif(not HAVE_OPENSSL, reason="openssl not installed")
def test_ca_file_refuses_an_expired_ca(tmp_path, monkeypatch):
    ca = _make_ca(tmp_path, "Old Root", days=1)
    real_run = subprocess.run

    def run_with_checkend_far_future(cmd, *a, **kw):
        # -checkend N: "expires within N seconds" — ask about two days ahead so a
        # 1-day certificate reads as expired without waiting for it.
        if cmd and str(cmd[0]).endswith("openssl") and "-checkend" in cmd:
            cmd = [c if c != "0" else str(2 * 86400) for c in cmd]
        return real_run(cmd, *a, **kw)

    monkeypatch.setattr(install.subprocess, "run", run_with_checkend_far_future)
    with pytest.raises(ValueError, match="expired"):
        install.validate_egress_ca_file(ca)


@pytest.mark.skipif(not HAVE_OPENSSL, reason="openssl not installed")
def test_install_egress_ca_is_atomic_idempotent_and_readable(tmp_path):
    ca = _make_ca(tmp_path, "Versa Root CA")
    pem = install.validate_egress_ca_file(ca)
    got = install.install_egress_ca(tmp_path, pem)
    dest = tmp_path / install.EGRESS_CA_DEST
    assert got == install.EGRESS_CA_CONTAINER_PATH == "/data/egress/inspection-ca.pem"
    assert dest.read_bytes() == pem
    assert dest.stat().st_mode & 0o777 == 0o644
    mtime = dest.stat().st_mtime_ns
    install.install_egress_ca(tmp_path, pem)
    assert dest.stat().st_mtime_ns == mtime            # identical content: untouched
    assert not list(dest.parent.glob("*.tmp-*"))       # no temp left behind
    assert "PRIVATE KEY" not in dest.read_text()


# ── .env line surgery ────────────────────────────────────────────────────────

def test_egress_env_lands_idempotently_and_keeps_operator_edits(tmp_path):
    env_path = tmp_path / ".env"
    env_path.write_text("# operator file\nBASE_PORT=9001\nCUSTOM_THING=keep-me\n")
    install.enable_egress_env(env_path, proxy="http://proxy.example.com:3128",
                              no_proxy=".corp.example,10.0.0.0/8", ca_path=install.EGRESS_CA_CONTAINER_PATH)
    env = install._parse_env(env_path)
    assert env["EGRESS_HTTPS_PROXY"] == "http://proxy.example.com:3128"
    assert env["EGRESS_NO_PROXY"] == ".corp.example,10.0.0.0/8"
    assert env["OUTBOUND_HTTPS_CA_FILE"] == "/data/egress/inspection-ca.pem"
    assert env["CUSTOM_THING"] == "keep-me" and env["BASE_PORT"] == "9001"
    first = env_path.read_text()
    install.enable_egress_env(env_path, proxy="http://proxy.example.com:3128",
                              no_proxy=".corp.example,10.0.0.0/8", ca_path=install.EGRESS_CA_CONTAINER_PATH)
    assert env_path.read_text() == first
    install.enable_egress_env(env_path, proxy="http://other.example.com:8080", no_proxy=None, ca_path=None)
    text = env_path.read_text()
    assert text.count("EGRESS_HTTPS_PROXY=") == 1
    assert install._parse_env(env_path)["EGRESS_HTTPS_PROXY"] == "http://other.example.com:8080"


def test_egress_env_nothing_given_writes_nothing(tmp_path):
    env_path = tmp_path / ".env"
    env_path.write_text("BASE_PORT=8000\n")
    install.enable_egress_env(env_path, proxy=None, no_proxy=None, ca_path=None)
    assert env_path.read_text() == "BASE_PORT=8000\n"


# ── CLI boundary + compose contract ──────────────────────────────────────────

@pytest.mark.parametrize("args", [
    ["--https-proxy", "http://u:p@proxy:3128"],
    ["--no-proxy", "bad host!"],
    ["--egress-ca-file", "/nonexistent/ca.pem"],
])
def test_bad_egress_flags_fail_before_any_step(args):
    r = subprocess.run([sys.executable, str(SCRIPTS / "install.py"), "--no-start", *args],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 1
    assert args[0] in r.stderr
    assert "===" not in r.stdout        # failed at the boundary, no step ran


def test_cli_help_advertises_the_egress_flags():
    r = subprocess.run([sys.executable, str(SCRIPTS / "install.py"), "--help"],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0
    for flag in ("--https-proxy", "--no-proxy", "--egress-ca-file"):
        assert flag in r.stdout


def test_compose_hands_the_installation_layer_to_the_api():
    compose = (ROOT / "deployment" / "docker" / "docker-compose.yml").read_text()
    api = compose[compose.index("\n  api:\n"):compose.index("\n  prober:\n")]
    for var in ("EGRESS_HTTPS_PROXY", "EGRESS_NO_PROXY", "OUTBOUND_HTTPS_CA_FILE"):
        assert f"{var}: ${{{var}:-}}" in api, f"the api service does not receive {var}"


def test_ca_file_refuses_when_openssl_cannot_run(tmp_path, monkeypatch):
    """§16.1: an openssl that is present but cannot run is an error, never a
    silently skipped check."""
    pem = tmp_path / "ca.pem"
    pem.write_text("-----BEGIN CERTIFICATE-----\nMIIBAA==\n-----END CERTIFICATE-----\n")
    monkeypatch.setattr(install.shutil, "which", lambda _name: "/usr/bin/openssl")

    def broken(*_a, **_kw):
        raise OSError("exec format error")

    monkeypatch.setattr(install.subprocess, "run", broken)
    with pytest.raises(ValueError, match="could not check"):
        install.validate_egress_ca_file(pem)
