# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""The host-side backup applier the Data Protection page depends on (owner
decision D4, 2026-12-09).

The api stores the daily-backup intent but cannot write the host crontab, so
something on the host must apply it. These tests pin:

  * scripts/backup-applier-tick.sh — applies once per intent change, stamps the
    heartbeat the api reads (ok | failed), never echoes the destination, and
    steps aside while the watchdog holds the applier role (one applier per
    host: two would install the nightly backup twice);
  * scripts/stack-watchdog.sh — stamps the same heartbeat, and steps aside
    while the tick holds the role;
  * install.py --backup-applier — an idempotent, marker-tagged crontab line,
    added and removed without touching any other line;
  * install-correlix.sh uninstall — removes that line.
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
TICK = ROOT / "scripts" / "backup-applier-tick.sh"
INSTALL_PY = ROOT / "scripts" / "install.py"
INSTALL_SH = ROOT / "scripts" / "install-correlix.sh"
WATCHDOG = ROOT / "scripts" / "stack-watchdog.sh"


def _write_exec(path: Path, body: str) -> None:
    path.write_text(body)
    path.chmod(0o755)


def _layout(tmp_path: Path, *, intent: str | None = '{"schedule_enabled": true}',
            applier_exit: int = 0):
    data = tmp_path / "data" / "api"
    data.mkdir(parents=True)
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    calls = tmp_path / "applier.calls"
    # The fake applier echoes a credentialed destination, exactly the shape the
    # real one's "applied BACKUP_REMOTE=…" line has. It must never be logged.
    _write_exec(scripts / "apply-backup-config.sh",
                f'#!/bin/sh\necho run >> "{calls}"\n'
                'echo "apply-backup-config: applied BACKUP_REMOTE=rsync://user:s3cret@nas/backups"\n'
                + ('echo "apply-backup-config: ERROR: crontab update failed" >&2\n' if applier_exit else "")
                + f"exit {applier_exit}\n")
    if intent is not None:
        (data / "system_backup.json").write_text(intent)
    env = os.environ.copy()
    env.update({
        "BACKUP_INTENT_FILE": str(data / "system_backup.json"),
        "BACKUP_APPLY_SCRIPT": str(scripts / "apply-backup-config.sh"),
        "BACKUP_APPLY_STAMP": str(tmp_path / ".backup-config.applied"),
    })
    return SimpleNamespace(data=data, calls=calls, env=env,
                           heartbeat=data / "backup-applier.heartbeat.json",
                           stamp=tmp_path / ".backup-config.applied")


def _tick(lay):
    return subprocess.run(["bash", str(TICK)], env=lay.env, capture_output=True,
                          text=True, timeout=60)


def _hb(lay) -> dict:
    return json.loads(lay.heartbeat.read_text())


def _calls(lay) -> int:
    return lay.calls.read_text().count("run") if lay.calls.exists() else 0


def test_tick_applies_once_per_change_and_stamps_the_heartbeat(tmp_path):
    lay = _layout(tmp_path)
    r = _tick(lay)
    assert r.returncode == 0, r.stderr
    assert _calls(lay) == 1
    assert lay.stamp.exists(), "a successful apply must stamp"
    hb = _hb(lay)
    assert hb["state"] == "ok" and hb["source"] == "backup-applier-tick"
    assert time.time() - time.mktime(time.strptime(hb["at"], "%Y-%m-%dT%H:%M:%SZ")) < 3600 * 24
    assert oct(lay.heartbeat.stat().st_mode & 0o777) == "0o644", "the api container must be able to read it"
    assert "s3cret" not in r.stdout + r.stderr, "the applier's output names the destination — never echo it"

    r2 = _tick(lay)
    assert r2.returncode == 0, r2.stderr
    assert _calls(lay) == 1, "an unchanged intent must not re-apply (stamp discipline)"
    assert r2.stdout == "" and r2.stderr == "", "a quiet steady state logs nothing"
    assert _hb(lay)["state"] == "ok", "the heartbeat is refreshed every run"


def test_tick_failure_is_loud_and_keeps_the_stamp(tmp_path):
    lay = _layout(tmp_path, applier_exit=1)
    r = _tick(lay)
    assert r.returncode == 1
    assert "could NOT be applied" in r.stderr and "crontab update failed" in r.stderr
    assert "s3cret" not in r.stdout + r.stderr
    assert not lay.stamp.exists(), "a failed apply must be retried next minute"
    assert _hb(lay)["state"] == "failed"


def test_tick_with_no_intent_is_alive_and_applies_nothing(tmp_path):
    lay = _layout(tmp_path, intent=None)
    r = _tick(lay)
    assert r.returncode == 0, r.stderr
    assert _calls(lay) == 0
    assert _hb(lay)["state"] == "ok"


def test_tick_missing_applier_is_a_failure(tmp_path):
    lay = _layout(tmp_path)
    (Path(lay.env["BACKUP_APPLY_SCRIPT"])).unlink()
    r = _tick(lay)
    assert r.returncode == 1 and "missing or not executable" in r.stderr
    assert _hb(lay)["state"] == "failed"


def test_tick_steps_aside_while_the_watchdog_holds_the_role(tmp_path):
    lay = _layout(tmp_path)
    lay.heartbeat.write_text('{"at":"2026-12-09T00:00:00Z","state":"ok","source":"stack-watchdog"}\n')
    r = _tick(lay)
    assert r.returncode == 0, r.stderr
    assert _calls(lay) == 0, "two appliers would install the nightly backup twice"
    assert _hb(lay)["source"] == "stack-watchdog", "stepping aside leaves the leader's heartbeat alone"

    old = time.time() - 600
    os.utime(lay.heartbeat, (old, old))   # the watchdog stopped stamping
    r = _tick(lay)
    assert r.returncode == 0, r.stderr
    assert _calls(lay) == 1 and _hb(lay)["source"] == "backup-applier-tick", "a stale leader is taken over"


def test_tick_is_shellcheck_clean():
    assert subprocess.run(["bash", "-n", str(TICK)]).returncode == 0
    if shutil.which("shellcheck") is None:
        pytest.skip("shellcheck not installed")
    r = subprocess.run(["shellcheck", str(TICK)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout


# ── the watchdog's half ─────────────────────────────────────────────────────

def _watchdog_apply_only(tmp_path: Path, lay) -> subprocess.CompletedProcess:
    """Run ONLY the watchdog's backup-applier functions (sourced out of the
    real script), so the test exercises its code without a docker stack."""
    src = WATCHDOG.read_text()
    start = src.index('BACKUP_INTENT="${BACKUP_INTENT_FILE:-')
    end = src.index("\napply_backup_intent\n", start)
    harness = tmp_path / "wd-apply.sh"
    harness.write_text(
        "set -uo pipefail\nSCRIPT_DIR=/nonexistent\nproblems=()\n"
        "log() { printf '%s\\n' \"$*\"; }\nlogerr() { printf '%s\\n' \"$*\" >&2; }\n"
        + src[start:end] + "\napply_backup_intent\n"
        "for p in \"${problems[@]+\"${problems[@]}\"}\"; do echo \"PROBLEM: $p\"; done\n")
    return subprocess.run(["bash", str(harness)], env=lay.env, capture_output=True,
                          text=True, timeout=60)


def test_watchdog_stamps_the_heartbeat(tmp_path):
    lay = _layout(tmp_path)
    r = _watchdog_apply_only(tmp_path, lay)
    assert r.returncode == 0, r.stderr
    assert _calls(lay) == 1
    hb = _hb(lay)
    assert hb["state"] == "ok" and hb["source"] == "stack-watchdog"
    assert "PROBLEM" not in r.stdout


def test_watchdog_heartbeat_says_failed_when_the_apply_fails(tmp_path):
    lay = _layout(tmp_path, applier_exit=1)
    r = _watchdog_apply_only(tmp_path, lay)
    assert "backup-config apply FAILED" in r.stdout
    assert _hb(lay)["state"] == "failed"


def test_watchdog_steps_aside_while_the_tick_holds_the_role(tmp_path):
    lay = _layout(tmp_path)
    lay.heartbeat.write_text('{"at":"2026-12-09T00:00:00Z","state":"ok","source":"backup-applier-tick"}\n')
    r = _watchdog_apply_only(tmp_path, lay)
    assert r.returncode == 0, r.stderr
    assert _calls(lay) == 0
    assert _hb(lay)["source"] == "backup-applier-tick"


# ── install.py --backup-applier ─────────────────────────────────────────────

@pytest.fixture(scope="module")
def install():
    spec = importlib.util.spec_from_file_location("install_for_backup_applier", INSTALL_PY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeCrontab:
    """A crontab double: `crontab -l` / `crontab -`, with an optional failure."""

    def __init__(self, table: str | None = None, fail_write: bool = False):
        self.table, self.fail_write, self.writes = table, fail_write, 0

    def __call__(self, argv, **kw):
        if argv == ["crontab", "-l"]:
            if self.table is None:
                return SimpleNamespace(returncode=1, stdout="", stderr="no crontab for rao\n")
            return SimpleNamespace(returncode=0, stdout=self.table, stderr="")
        if argv == ["crontab", "-"]:
            self.writes += 1
            if self.fail_write:
                return SimpleNamespace(returncode=1, stdout="", stderr="permission denied")
            self.table = kw["input"]
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        raise AssertionError(f"unexpected command {argv}")


def _which(_):
    return "/usr/bin/crontab"


def test_install_adds_one_tagged_line_and_keeps_the_rest(install, tmp_path):
    cron = FakeCrontab("7 5 * * * /bin/bash /x/rotate.sh # correlix-tls-rotate (managed by install-correlix.sh)\n")
    assert install.set_backup_applier_cron(tmp_path, True, runner=cron, which=_which)
    lines = cron.table.splitlines()
    assert lines[0].endswith("# correlix-tls-rotate (managed by install-correlix.sh)"), "other lines survive"
    assert len(lines) == 2 and lines[1].startswith("* * * * * /bin/bash ")
    assert str(tmp_path / "scripts" / "backup-applier-tick.sh") in lines[1]
    assert lines[1].endswith(install.BACKUP_APPLIER_CRON_MARK)

    writes = cron.writes
    assert install.set_backup_applier_cron(tmp_path, True, runner=cron, which=_which)
    assert cron.writes == writes, "idempotent: an installed line is not rewritten"
    assert cron.table.count(install.BACKUP_APPLIER_CRON_MARK) == 1

    assert install.set_backup_applier_cron(tmp_path, False, runner=cron, which=_which)
    assert install.BACKUP_APPLIER_CRON_MARK not in cron.table
    assert "correlix-tls-rotate" in cron.table


def test_install_into_an_empty_crontab_and_remove_from_none(install, tmp_path):
    cron = FakeCrontab(None)
    assert install.set_backup_applier_cron(tmp_path, False, runner=cron, which=_which)
    assert cron.writes == 0, "removing from no crontab changes nothing"
    assert install.set_backup_applier_cron(tmp_path, True, runner=cron, which=_which)
    assert cron.table.count(install.BACKUP_APPLIER_CRON_MARK) == 1


def test_install_failures_are_reported_not_claimed(install, tmp_path, capsys):
    assert not install.set_backup_applier_cron(tmp_path, True, runner=FakeCrontab("", fail_write=True), which=_which)
    out = capsys.readouterr()
    assert "NOT installed" in out.out + out.err, "a refused write must be named, never claimed"
    assert not install.set_backup_applier_cron(tmp_path, True, runner=FakeCrontab(""), which=lambda _: None)
    weird = tmp_path / "50%"
    weird.mkdir()
    cron = FakeCrontab("")
    assert not install.set_backup_applier_cron(weird, True, runner=cron, which=_which)
    assert cron.writes == 0, "a path cron cannot carry is refused before the crontab is touched"


def test_backup_applier_choice(install, monkeypatch):
    assert install.resolve_backup_applier_choice(SimpleNamespace(backup_applier="yes")) is True
    assert install.resolve_backup_applier_choice(SimpleNamespace(backup_applier="no")) is False
    monkeypatch.setattr(install.sys.stdin, "isatty", lambda: False, raising=False)
    assert install.resolve_backup_applier_choice(SimpleNamespace(backup_applier=None)) is None, \
        "unattended without the flag leaves the crontab alone"


def test_the_flag_is_wired_and_uninstall_removes_the_line(install):
    src = INSTALL_PY.read_text()
    assert '"--backup-applier"' in src
    assert src.count("apply_backup_applier_choice(root, backup_applier)") == 2, \
        "applied on both the started and the --no-start path"
    sh = INSTALL_SH.read_text()
    assert f'BACKUP_APPLIER_CRON_MARK="{install.BACKUP_APPLIER_CRON_MARK}"' in sh, \
        "the uninstall must look for exactly the marker install.py writes"
    body = sh[sh.index("cmd_uninstall() {"):]
    body = body[:body.index("\n}\n")]
    assert "remove_backup_applier_cron" in body
