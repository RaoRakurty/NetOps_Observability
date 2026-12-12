# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Watchdog per-problem-class state machine + packaged-layout contract
(H16/H17/M25/M27, 2026-08-15).

The defect chain these pin:

  * H16(a) — the old watchdog kept ONE up/down flag. Any standing advisory
    problem (config drift, a stale backup, one misdetected probe) parked the
    flag at "down", and a service dying LATER arrived into "already down": no
    transition, no push, ever. Now state is a SET of active problem classes —
    a NEW critical key pushes regardless of what was already standing.
  * H16(b)/(c) + M27 — the packaged watchdog runs from /etc/correlix, where
    the repo-relative defaults (CH_ENV_FILE, the #150 backup-intent trio)
    resolve into /etc/... and silently miss, and the hard-coded
    https://clickhouse:8443 probe URL made every plaintext install report a
    permanent CLICKHOUSE_TLS_FAILURE. install-watchdog.sh now writes the real
    bundle paths into the env it generates, and the probe URL is detected
    from the stack .env's COMPOSE_FILE.
  * H17 — the OpenSearch probes were plain http://localhost:9200 and every
    consumer guarded its result with [ -n ], so a TLS install (https + auth)
    silently disabled ingest-stall/doc-reject/cluster-status/backup-freshness.
    Blindness is now the NAMED problem OPENSEARCH_UNVERIFIABLE.
  * M25 — overlapping cron runs on a wedged dockerd now yield on a flock.

Everything here runs the FULL script (no function extraction) from a COPIED
/etc/correlix-style layout, against the env file install-watchdog.sh itself
generates, with docker and curl faked on PATH.
"""

import fcntl
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
WATCHDOG = SCRIPTS / "stack-watchdog.sh"
INSTALLER = SCRIPTS / "install-watchdog.sh"

STACK_ENV_PLAIN = (
    "CLICKHOUSE_USER=netops\n"
    "CLICKHOUSE_PASSWORD=fake-ch-pw\n"
    "COMPOSE_PROFILES=embedded-bus,prober\n"
)
STACK_ENV_TLS = STACK_ENV_PLAIN + (
    "COMPOSE_FILE=docker-compose.yml:compose.tls.yml\n"
    "OS_API_PASSWORD=fake-os-api-pw\n"
    "OS_AGGREGATOR_PASSWORD=fake-os-mon-pw\n"
)

FAKE_DOCKER = r'''#!/bin/sh
# Scripted healthy stack. Env knobs break specific pieces:
#   FAKE_DOWN_SVC   this compose service has no container (critical problem)
#   FAKE_SNAP_OLD   newest OpenSearch snapshot is ~111h old (advisory problem)
#   FAKE_OS_EMPTY   every OpenSearch fetch returns nothing (H17 blindness)
#   OS_CFG_LOG      append each curl --config stdin here (probe forensics)
#   FAKE_PROJECT_ROWS  rows "name policy status service" the project-wide
#                   stranded-service inspect returns (unset = no containers)
#   FAKE_INSPECT_STDERR / FAKE_INSPECT_RC  stderr + exit of that inspect
#   DOCKER_LOG      append every docker invocation here (detect-only proof)
[ -n "${DOCKER_LOG:-}" ] && printf '%s\n' "$*" >> "$DOCKER_LOG"
case "$1" in
  ps)
    svc=$(printf '%s\n' "$@" | sed -n 's/.*service=//p' | head -1)
    if [ -z "$svc" ]; then
      # project-wide `ps -aq` (the stranded-service check)
      [ -n "${FAKE_PROJECT_ROWS:-}" ] && echo "pid-a pid-b"
      exit 0
    fi
    if [ -n "${FAKE_DOWN_SVC:-}" ] && [ "$svc" = "$FAKE_DOWN_SVC" ]; then exit 0; fi
    echo "cid-$svc"
    ;;
  inspect)
    fmt="$3"
    case "$2" in -f) fmt="$3";; *) fmt="$2";; esac
    case "$fmt" in
      *RestartPolicy*)
        [ -n "${FAKE_PROJECT_ROWS:-}" ] && printf '%b\n' "$FAKE_PROJECT_ROWS"
        [ -n "${FAKE_INSPECT_STDERR:-}" ] && printf '%s\n' "$FAKE_INSPECT_STDERR" >&2
        exit "${FAKE_INSPECT_RC:-0}" ;;
    esac
    case "$fmt" in
      *StartedAt*)     echo "${FAKE_API_STARTED:-}" ;;
      *RestartCount*)  echo "0 false 0" ;;
      *State.Status*)  echo "running" ;;
      *State.Health*)  echo "healthy" ;;
      *Mounts*)        echo "" ;;
      *.Id*)           echo "fullid" ;;
      *)               echo "" ;;
    esac
    ;;
  exec)
    shift
    [ "$1" = "-i" ] && shift
    shift   # container id
    case "$*" in
      *"/proc/net/snmp"*)
        printf 'Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors\n'
        printf 'Udp: 100 0 0 50 0 0\n' ;;
      *ALERTS*) echo '{}' ;;
      # A healthy mTLS caller presents a freshly re-minted SVID (84h left).
      *wget*netops_tls_client_cert_expiry_seconds*)
                echo '{"status":"success","data":{"result":[{"value":[1723710000,"302400"]}]}}' ;;
      *wget*)   echo '{"status":"success","data":{"result":[{"value":[1723710000,"5"]}]}}' ;;
      *--config*)
        cfg=$(cat)
        [ -n "${OS_CFG_LOG:-}" ] && printf '%s\n----\n' "$cfg" >> "$OS_CFG_LOG"
        case "$cfg" in
          *corr_signals*) printf '10\nHTTP:200' ;;
          *)
            [ -n "${FAKE_OS_EMPTY:-}" ] && exit 0
            case "$cfg" in
              *_count*)          echo '{"count":42}' ;;
              *nodes/stats*)     echo '{"indices":{"indexing":{"doc_status":{"4xx":0}}}}' ;;
              *_cluster/health*) echo '{"status":"green"}' ;;
              *_cat/snapshots*)
                if [ -n "${FAKE_SNAP_OLD:-}" ]; then ep=$(( $(date +%s) - 400000 )); else ep=$(date +%s); fi
                printf '[{"id":"s1","status":"SUCCESS","end_epoch":"%s"}]' "$ep" ;;
            esac ;;
        esac ;;
      *ping*)   echo "Ok." ;;
      *"test -f"*) exit 1 ;;
      *) exit 1 ;;
    esac
    ;;
esac
exit 0
'''

FAKE_CURL = r'''#!/bin/sh
# Models the two HOST-side probes the watchdog makes through nginx :8000.
#   FAKE_API_DOWN   /admin/version refuses the connection (api process dead)
#   FAKE_API_5XX    nginx answers 502 (api container up, not serving)
#   FAKE_API_EMPTY  a 200 with an EMPTY body (not a serving api either)
printf 'CURL %s\n' "$*" >> "$CURL_LOG"
case "$*" in
  *correlix-test-topic*)
    # The ntfy publish — matched FIRST: its body can quote any probe URL.
    # FAKE_NTFY_429 answers 429 and writes the response
    # headers (with FAKE_NTFY_RETRY_AFTER) to the -D file, as curl would.
    if [ -n "${FAKE_NTFY_429:-}" ]; then
      hf=""; prev=""
      for a in "$@"; do [ "$prev" = "-D" ] && hf="$a"; prev="$a"; done
      [ -n "$hf" ] && printf 'HTTP/1.1 429 Too Many Requests\r\nRetry-After: %s\r\n\r\n' \
        "${FAKE_NTFY_RETRY_AFTER:-0}" > "$hf"
      printf '429'
      exit 0
    fi
    printf '200' ;;
  */admin/version*)
    if [ -n "${FAKE_API_DOWN:-}" ]; then
      echo "curl: (7) Failed to connect to localhost port 8000: Connection refused" >&2
      printf '\nHTTP:000'
      exit 7
    fi
    if [ -n "${FAKE_API_5XX:-}" ]; then
      printf '<html>502 Bad Gateway</html>\nHTTP:502'
      exit 0
    fi
    if [ -n "${FAKE_API_EMPTY:-}" ]; then
      printf '\nHTTP:200'
      exit 0
    fi
    printf '{"version":"0.1.0-scaffold","sha":"cafebabe","identified":true}\nHTTP:200'
    ;;
  *http_code*) printf '200' ;;
esac
exit 0
'''


def _write_exec(path: Path, content: str) -> None:
    path.write_text(content)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _sandboxed_copy(src: Path, dest: Path, bindir: Path) -> None:
    """Copy the watchdog with the fake-tool bindir prepended to its OWN
    explicit-PATH export (the sanctioned test seam — see test_backup_ship)."""
    content = src.read_text()
    assert 'export PATH="' in content, f"{src.name} lost its explicit PATH export"
    dest.write_text(content.replace('export PATH="', f'export PATH="{bindir}:', 1))
    dest.chmod(0o755)


def _installed_layout(tmp_path: Path, stack_env: str = STACK_ENV_PLAIN,
                      intent: str | None = None):
    """Build a bundle tree + the /etc/correlix-style install from it, using the
    env file install-watchdog.sh ITSELF generates (--print-only), so the test
    breaks if the installer stops writing the paths the packaged layout needs."""
    bundle = tmp_path / "opt" / "correlix"
    (bundle / "scripts").mkdir(parents=True)
    (bundle / "deployment" / "docker").mkdir(parents=True)
    (bundle / "data" / "api").mkdir(parents=True)
    (bundle / "deployment" / "docker" / ".env").write_text(stack_env)
    shutil.copy(WATCHDOG, bundle / "scripts" / "stack-watchdog.sh")
    (bundle / "scripts" / "stack-watchdog.sh").chmod(0o755)
    applier_calls = tmp_path / "applier.calls"
    _write_exec(bundle / "scripts" / "apply-backup-config.sh",
                f'#!/bin/sh\necho run >> "{applier_calls}"\n'
                'echo "apply-backup-config: done."\nexit 0\n')
    if intent is not None:
        (bundle / "data" / "api" / "system_backup.json").write_text(intent)

    r = subprocess.run(
        ["bash", str(INSTALLER), "--print-only",
         "--app-url", "http://localhost:8000/",
         "--topic", "correlix-test-topic",
         "--script", str(bundle / "scripts" / "stack-watchdog.sh")],
        capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    m = re.search(r"== /etc/correlix/stack-watchdog\.env [^=]*==\n(.*?)\n\n== ",
                  r.stdout, re.S)
    assert m, f"installer --print-only did not emit the env file:\n{r.stdout}"
    env_text = m.group(1)

    etc = tmp_path / "etc" / "correlix"
    etc.mkdir(parents=True)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _write_exec(bindir / "docker", FAKE_DOCKER)
    _write_exec(bindir / "curl", FAKE_CURL)
    _sandboxed_copy(WATCHDOG, etc / "stack-watchdog.sh", bindir)
    # The generated stamp path is /etc/correlix (root-owned on a real host);
    # this test's only rewrite is pointing THAT at its own etc dir.
    env_text = env_text.replace("/etc/correlix/.backup-config.applied",
                                str(etc / ".backup-config.applied"))
    (etc / "stack-watchdog.env").write_text(env_text)
    return bundle, etc, bindir, env_text, applier_calls


def _run(tmp_path: Path, etc: Path, run_name: str, **knobs):
    curl_log = tmp_path / f"curl.{run_name}.log"
    env = os.environ.copy()
    env.update({
        "WATCHDOG_ENV": str(etc / "stack-watchdog.env"),
        "CURL_LOG": str(curl_log),
        # keep the real host's disk usage out of the verdict
        "DISK_WARN_PCT": "101",
    })
    env.update({k: str(v) for k, v in knobs.items()})
    r = subprocess.run(["bash", str(etc / "stack-watchdog.sh")],
                       env=env, capture_output=True, text=True, timeout=300)
    pushes = curl_log.read_text() if curl_log.exists() else ""
    return r, pushes


# ---------------------------------------------------------------------------
# H16(b) — the installer writes the packaged-layout paths
# ---------------------------------------------------------------------------

def test_h16b_installer_env_carries_bundle_paths(tmp_path):
    bundle, etc, bindir, env_text, _ = _installed_layout(tmp_path)
    assert f"CH_ENV_FILE='{bundle}/deployment/docker/.env'" in env_text, env_text
    assert f"BACKUP_INTENT_FILE='{bundle}/data/api/system_backup.json'" in env_text
    assert f"BACKUP_APPLY_SCRIPT='{bundle}/scripts/apply-backup-config.sh'" in env_text
    assert "BACKUP_APPLY_STAMP=" in env_text
    assert "COMPOSE_PROJECT='netops'" in env_text


# ---------------------------------------------------------------------------
# H16 — full-script runs from the packaged layout
# ---------------------------------------------------------------------------

def test_h16_healthy_stack_from_etc_layout_reports_zero_problems(tmp_path):
    """The shipped-layout regression: with the installer-generated env, a
    healthy fake stack must produce NO problems — no phantom
    CLICKHOUSE_TLS_FAILURE from the old hard-coded https URL, no 'freshness
    UNCHECKED' from a /etc-relative CH_ENV_FILE."""
    _, etc, _, _, _ = _installed_layout(tmp_path)
    r, pushes = _run(tmp_path, etc, "healthy")
    assert r.returncode == 0, (
        f"healthy stack must exit 0; stderr:\n{r.stderr}\nstdout:\n{r.stdout}")
    assert "DOWN ->" not in r.stderr, r.stderr
    assert "NetOps stack DOWN" not in pushes
    state = (etc / ".stack-watchdog.state").read_text()
    assert state.strip() == "", f"healthy run must persist an empty problem set: {state!r}"


def test_h16_standing_advisory_does_not_mask_new_critical(tmp_path):
    """THE H16 regression. Old behavior: run 2's advisory parks the single flag
    at 'down'; run 3's dead service is then 'already down' — no push, ever."""
    _, etc, _, _, _ = _installed_layout(tmp_path)

    r1, p1 = _run(tmp_path, etc, "r1")
    assert r1.returncode == 0, r1.stderr

    # Run 2: a STANDING advisory problem appears (stale OpenSearch backup).
    r2, p2 = _run(tmp_path, etc, "r2", FAKE_SNAP_OLD=1)
    assert r2.returncode == 1, r2.stderr
    assert "backup STALE" in r2.stderr
    assert "NetOps advisory" in p2, f"a NEW advisory must push once: {p2}"
    assert "NetOps stack DOWN" not in p2, "an advisory is not an outage"

    # Run 3: the advisory still stands AND a service dies. The outage push
    # MUST fire despite the pre-existing problem.
    r3, p3 = _run(tmp_path, etc, "r3", FAKE_SNAP_OLD=1, FAKE_DOWN_SVC="api")
    assert r3.returncode == 1
    assert "NetOps stack DOWN" in p3, (
        "a NEW critical (api down) arriving on top of a standing advisory "
        f"must push — the exact defect H16 fixes. pushes:\n{p3}\nstderr:\n{r3.stderr}")
    assert "api: not running" in p3

    # Run 4: nothing new — sustained problems never re-push.
    r4, p4 = _run(tmp_path, etc, "r4", FAKE_SNAP_OLD=1, FAKE_DOWN_SVC="api")
    assert r4.returncode == 1
    assert "NetOps stack DOWN" not in p4, f"no transition, no push: {p4}"
    assert "NetOps advisory" not in p4

    # Run 5: everything heals — one recovery push.
    r5, p5 = _run(tmp_path, etc, "r5")
    assert r5.returncode == 0, r5.stderr
    assert "RECOVERED" in p5, f"full recovery must push once: {p5}"


def test_h16_critical_clear_with_standing_advisory_pushes_all_clear(tmp_path):
    _, etc, _, _, _ = _installed_layout(tmp_path)
    _run(tmp_path, etc, "seed", FAKE_SNAP_OLD=1, FAKE_DOWN_SVC="api")
    r, p = _run(tmp_path, etc, "heal-critical", FAKE_SNAP_OLD=1)
    assert r.returncode == 1, "the advisory still stands"
    assert "criticals CLEARED" in p, (
        f"criticals clearing while advisories remain must be announced: {p}")


# ---------------------------------------------------------------------------
# 2026-09-03 — EVERY emitted line carries a timestamp
#
# The watchdog's output is appended by cron into one ever-growing file
# (`data/stack-watchdog.log`; /var/log/correlix-watchdog.log for packaged
# installs). It reached 13 MB WITHOUT A SINGLE TIME on any line, so during the
# 2026-09-03 drill the one artefact designed to survive the stack dying could
# say WHAT happened and never WHEN — the timeline had to be rebuilt from
# container logs. §16.2: a cron log that cannot be correlated is not evidence.
#
# The DOWN summary is multi-line (one line per problem), so "the first line is
# stamped" is not the contract: EVERY line is.
# ---------------------------------------------------------------------------

# 2026-09-03T04:53:11+0530 — ISO-8601 local time WITH offset, so lines stay
# ordered and comparable across a DST change and against `docker logs -t`.
TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{4} ")


def _unstamped(stream: str) -> list[str]:
    return [l for l in stream.splitlines() if l.strip() and not TS_RE.match(l)]


def test_every_diagnostic_line_is_timestamped_on_a_healthy_run(tmp_path):
    _, etc, _, _, _ = _installed_layout(tmp_path)
    r, _ = _run(tmp_path, etc, "ts-healthy")
    assert r.returncode == 0, r.stderr
    bad = _unstamped(r.stderr) + _unstamped(r.stdout)
    assert not bad, (
        "these lines would land in the cron log with no time on them "
        f"(use log()/logerr(), never a bare echo): {bad}"
    )


def test_every_line_of_the_multiline_down_summary_is_timestamped(tmp_path):
    """`watchdog: DOWN -> $msg` holds one line per problem — stamp them all."""
    _, etc, _, _, _ = _installed_layout(tmp_path)
    r, _ = _run(tmp_path, etc, "ts-down", FAKE_DOWN_SVC="api", FAKE_SNAP_OLD=1)
    assert r.returncode == 1, r.stderr
    assert "DOWN ->" in r.stderr, r.stderr
    # Two problems, so the summary itself spans at least two lines.
    summary = [l for l in r.stderr.splitlines() if "DOWN ->" in l or "backup STALE" in l]
    assert len(summary) >= 2, f"expected a multi-line summary, got: {summary}"
    bad = _unstamped(r.stderr) + _unstamped(r.stdout)
    assert not bad, (
        "a continuation line of the DOWN summary is unstamped — this is the "
        f"exact shape that made the old log ungreppable: {bad}"
    )


def test_no_bare_echo_writes_a_diagnostic_line(tmp_path):
    """Static guard: a new `echo ... >&2` would silently reintroduce the defect.

    Data-carrying printf (function return values captured by `$( )`, state
    files) is deliberately untouched — only stdout/stderr DIAGNOSTICS are
    required to go through log()/logerr().
    """
    offenders = []
    for n, line in enumerate(WATCHDOG.read_text().splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if re.match(r"^(\|\|\s+)?echo .+ >&2$", stripped):
            offenders.append(f"{n}: {stripped}")
    assert not offenders, (
        "these emit an unstamped diagnostic line; route them through "
        f"logerr(): {offenders}"
    )


def test_log_helpers_are_defined_before_the_first_use(tmp_path):
    """`set -uo pipefail` does not catch a call to an undefined function early."""
    lines = WATCHDOG.read_text().splitlines()
    define = next(i for i, l in enumerate(lines) if l.startswith("_log_stamped() {"))
    call_re = re.compile(r'(?<![-\w])log(err)?\s+"')
    uses = [
        i
        for i, l in enumerate(lines)
        if call_re.search(l) and not l.strip().startswith("#")
    ]
    assert uses, "no log()/logerr() call sites found — did the helpers get renamed?"
    assert define < min(uses), (
        f"log()/logerr() are called at line {min(uses) + 1} but _log_stamped is "
        f"defined at {define + 1}"
    )


# ---------------------------------------------------------------------------
# H17 — OpenSearch blindness is named, and TLS probes carry CA + credentials
# ---------------------------------------------------------------------------

def test_h17_unparsable_opensearch_reply_is_named_not_silent(tmp_path):
    _, etc, _, _, _ = _installed_layout(tmp_path, stack_env=STACK_ENV_TLS)
    r, _ = _run(tmp_path, etc, "os-blind", FAKE_OS_EMPTY=1)
    assert r.returncode == 1, (
        f"a blind search tier must fail the run, not pass silently: {r.stderr}")
    assert "OPENSEARCH_UNVERIFIABLE" in r.stderr, (
        "no parsable OpenSearch reply must be a NAMED problem "
        f"(the pre-fix [ -n ] guards silenced it): {r.stderr}")
    for probe in ("ingest-stall", "doc-rejects", "cluster-status", "backup-freshness"):
        assert probe in r.stderr, f"blindness must name the blinded probe {probe}: {r.stderr}"


def test_h17_tls_install_probes_with_https_auth_and_cacert(tmp_path):
    _, etc, _, _, _ = _installed_layout(tmp_path, stack_env=STACK_ENV_TLS)
    cfg_log = tmp_path / "os-cfg.log"
    r, _ = _run(tmp_path, etc, "tls-probe", OS_CFG_LOG=cfg_log)
    assert r.returncode == 0, r.stderr
    cfg = cfg_log.read_text()
    assert 'url = "https://opensearch:9200' in cfg, (
        "OS probes must go https to the SAN name on TLS installs:\n" + cfg)
    assert 'url = "https://localhost:9200' not in cfg, (
        "the OpenSearch wire cert carries DNS:opensearch + a SPIFFE URI and NO "
        "localhost, so a localhost probe fails hostname verification (curl 60, "
        f"http 000) and blinds the whole search tier:\n{cfg}")
    assert 'user = "svc_api:fake-os-api-pw"' in cfg, "count/health/snapshots ride svc_api"
    assert 'user = "svc_aggregator:fake-os-mon-pw"' in cfg, "nodes/stats rides svc_aggregator"
    assert "cacert" in cfg, "TLS probes must VERIFY the CA, never ride -k"
    # H16(c): the ClickHouse URL is detected from COMPOSE_FILE, not assumed.
    assert 'url = "https://clickhouse:8443/' in cfg, f"TLS variant must probe CH on 8443:\n{cfg}"


def test_h16c_plaintext_install_probes_clickhouse_on_8123(tmp_path):
    _, etc, _, _, _ = _installed_layout(tmp_path, stack_env=STACK_ENV_PLAIN)
    cfg_log = tmp_path / "ch-cfg.log"
    r, _ = _run(tmp_path, etc, "plain-probe", OS_CFG_LOG=cfg_log)
    assert r.returncode == 0, r.stderr
    cfg = cfg_log.read_text()
    assert 'url = "http://clickhouse:8123/' in cfg, (
        "plaintext installs must probe CH over http:8123 — the old https:8443 "
        f"default was a permanent false CLICKHOUSE_TLS_FAILURE:\n{cfg}")
    assert "CLICKHOUSE_TLS_FAILURE" not in r.stderr


def test_os_probe_url_host_is_never_localhost_on_tls_and_never_insecure():
    """Static guard for the 2026-09-03 blindness: the watchdog probed
    https://localhost:9200 from inside the opensearch container, but the issued
    cert's SANs are `DNS:opensearch` + the SPIFFE URI ONLY. curl exited 60 with
    http 000 on every run, so ingest-stall / doc-rejects / cluster-status /
    backup-freshness were permanently BLIND on exactly the TLS installs that
    carry customer data — reported as the useless guess "TLS/auth mismatch?".

    Pinned here rather than in a run-test because the tempting "fix" (-k) makes
    the symptom disappear while converting a real MITM or a misissued cert into
    a silent pass — the §16.1 defect class this repo exists to kill.
    """
    text = WATCHDOG.read_text()

    tls_urls = re.findall(r'OS_PROBE_URL="(https://[^"]+)"', text)
    assert tls_urls, "the TLS OpenSearch probe URL assignment disappeared"
    for url in tls_urls:
        host = url.split("://", 1)[1].split(":")[0].split("/")[0]
        assert host == "opensearch", (
            f"OS_PROBE_URL {url!r} uses host {host!r}; the OpenSearch cert's "
            "SAN set is DNS:opensearch + a SPIFFE URI, so any other name fails "
            "hostname verification (curl 60 / http 000)")

    # The plaintext default must survive: the probe must not become TLS-only.
    assert 'OS_PROBE_URL="http://' in text, \
        "plaintext installs still need a plain http OpenSearch probe"

    # No insecure escape hatch anywhere in the watchdog, in ANY of its three
    # spellings: the `-k`/`--insecure` flags and the `insecure` curl --config
    # directive (the probes are built as config files, so the directive is the
    # form that would actually be reached for).
    for ln in text.splitlines():
        if ln.strip().startswith("#"):
            continue
        assert "insecure" not in ln, (
            "-k/--insecure/`insecure` must never appear in a probe — it turns a "
            "real MITM or a misissued cert into a silent pass (§16.1): "
            f"{ln.strip()}")
        assert not re.search(r'curl\b[^|;#]*(^|\s)-[A-Za-z]*k(\s|$)', ln), \
            f"curl -k must never appear in a probe: {ln.strip()}"


def test_os_blind_run_names_the_evidenced_cause_not_a_guess():
    """A BLIND run must self-test and report WHICH failure it is, from curl's
    own exit code + http status — not the old "(TLS/auth mismatch? probe
    fault?)" guess. All four branches must exist and be evidence-keyed."""
    text = WATCHDOG.read_text()
    assert "os_probe_diag" in text, "the blind-run self-test is gone"
    code = "\n".join(ln for ln in text.splitlines()
                     if not ln.strip().startswith("#"))
    assert "TLS/auth mismatch?" not in code, \
        "the guess must stay replaced by a measured cause"
    for token in ("TLS_HOSTNAME", "TLS_CA", "AUTH", "UNREACHABLE", "UNCLASSIFIED"):
        assert f'os_diag_class="{token}"' in text, \
            f"os_probe_diag lost its {token} branch"
    # The $? trap: the exit code must be captured on its own line, never read
    # after an `if ! out=$(...)` (where it is the *if*'s status, always 0).
    assert re.search(r'^\s*os_diag_rc=\$\?', text, re.M), \
        "curl's exit code must be captured explicitly on its own line"
    assert not re.search(r'if\s*!\s*out=\$\(.*\)\s*;?\s*then', text)
    # problem_key hashes the first 160 chars with digits stripped. The self-test
    # CLASS and the raw codes may ride the problem text (a change of cause SHOULD
    # mint a new class); the run-varying curl message must NOT, or every minute
    # of a standing outage would re-push. Same discipline as API_UNRESPONSIVE.
    blind = next(ln for ln in text.splitlines()
                 if "OPENSEARCH_UNVERIFIABLE (self-test:" in ln)
    assert "os_diag_detail" not in blind, \
        "run-varying self-test detail must go to the log, not the problem text"
    assert "os_diag_class" in blind and "os_diag_rc" in blind
    head = blind.split("no parsable reply", 1)[0]
    assert "os_diag_class" in head, \
        "the cause class must land inside problem_key's 160-char window"


# ---------------------------------------------------------------------------
# M25 — overlap guard
# ---------------------------------------------------------------------------

def test_m25_flock_makes_overlapping_run_yield(tmp_path):
    _, etc, _, _, _ = _installed_layout(tmp_path)
    lock_path = etc / ".stack-watchdog.state.lock"
    lock_path.touch()
    with open(lock_path, "w") as holder:
        fcntl.flock(holder, fcntl.LOCK_EX)
        r, pushes = _run(tmp_path, etc, "overlap")
        assert r.returncode == 0, r.stderr
        assert "skipping this minute" in r.stderr, (
            f"an overlapping run must yield LOUDLY, not stack up: {r.stderr}")
        assert pushes == "", "a yielded run must not probe or push"
        assert not (etc / ".stack-watchdog.state").exists(), \
            "a yielded run must not touch the state machine"


def test_m25_docker_calls_are_bounded():
    text = WATCHDOG.read_text()
    assert re.search(r'dkr\(\)\s*\{ timeout "\$\{WATCHDOG_DOCKER_TIMEOUT:-20\}" docker "\$@"; \}', text), \
        "M25: the dkr wrapper must bound docker calls with timeout"
    # No stray unbounded docker INVOCATIONS (command position: line start,
    # $( capture, or a pipe) outside the wrapper definitions and the
    # already-bounded `timeout N docker exec` call sites. Problem-message
    # strings that merely mention docker are not invocations.
    bare = [
        ln for ln in text.splitlines()
        if re.search(r"(^\s*|\$\(\s*|\|\s*|!\s*)docker\s+(ps|inspect|logs|exec|builder)", ln)
        and "timeout" not in ln and "dkr" not in ln and not ln.strip().startswith("#")
    ]
    assert bare == [], f"unbounded docker calls remain: {bare}"


# ---------------------------------------------------------------------------
# M27 — the installer-written intent paths actually close the #150 loop
# ---------------------------------------------------------------------------

def test_m27_packaged_intent_is_applied_via_installer_paths(tmp_path):
    _, etc, _, _, applier_calls = _installed_layout(
        tmp_path, intent='{"schedule_enabled": true}')
    r1, _ = _run(tmp_path, etc, "intent1")
    assert r1.returncode == 0, r1.stderr
    assert applier_calls.exists() and applier_calls.read_text().count("run") == 1, (
        "the packaged intent must reach the applier through the "
        "installer-written BACKUP_* paths (pre-fix: defaults under /etc "
        "meant it was silently never applied)")
    assert (etc / ".backup-config.applied").exists(), "a successful apply must stamp"
    r2, _ = _run(tmp_path, etc, "intent2")
    assert r2.returncode == 0, r2.stderr
    assert applier_calls.read_text().count("run") == 1, \
        "unchanged intent must not re-apply (stamp discipline)"


# ---------------------------------------------------------------------------
# Tracker 194 — api liveness through nginx, with a cold-boot grace
#
# The blind spot this pins: APP_URL (:8000/) is proxied to the FRONTEND, so the
# SPA answers 200 with the api dead; nginx declares no /healthz location, so
# that path falls through to the SPA too; the api container declares no
# healthcheck, so the container loop reads "running"; and the one api-touching
# check (build_drift_check) emits BUILD UNVERIFIABLE, which problem_is_critical
# does not match — advisory only. A two-minute api outage on 2026-08-31 was
# therefore invisible: no urgent page, and the dead-man's switch kept pinging
# "healthy" throughout.
# ---------------------------------------------------------------------------

HC_URL = "https://hc.example.test/ping-token"


def _with_hc(etc):
    """Give the layout a healthchecks.io dead-man URL so the ping/withhold
    behaviour is observable in the curl log."""
    envf = etc / "stack-watchdog.env"
    envf.write_text(envf.read_text() + f"\nHC_PING_URL='{HC_URL}'\n")


def _api_state(etc):
    return etc / ".stack-watchdog.api"


def _seed_api_state(etc, first_fail_ago_s: int, escalated: int) -> None:
    import time
    _api_state(etc).write_text(f"{int(time.time()) - first_fail_ago_s} {escalated}\n")


def test_t194_healthy_api_is_probed_and_pings_the_dead_man(tmp_path):
    """The probe runs in the normal flow, hits /admin/version through :8000,
    and a healthy api leaves the dead-man's ping intact."""
    _, etc, _, _, _ = _installed_layout(tmp_path)
    _with_hc(etc)
    r, curl_log = _run(tmp_path, etc, "api-ok")
    assert r.returncode == 0, f"{r.stderr}\n{r.stdout}"
    assert "/admin/version" in curl_log, (
        f"the api liveness probe must actually run every cron minute:\n{curl_log}")
    assert HC_URL in curl_log, "a healthy stack must still ping the dead-man's switch"
    assert not _api_state(etc).exists(), \
        "a passing probe must leave no api-failure state behind"


def test_t194_first_failing_minutes_are_graced_but_withhold_the_heartbeat(tmp_path):
    """Cold boot: ~2.5 min of fault-in must NOT page (every redeploy would),
    but the dead-man's switch must stop reading 'healthy' immediately — that is
    the whole point of a dead-man's switch."""
    _, etc, _, _, _ = _installed_layout(tmp_path)
    _with_hc(etc)
    r, curl_log = _run(tmp_path, etc, "api-grace", FAKE_API_DOWN=1)
    assert r.returncode == 0, f"a graced cold boot is not yet an outage:\n{r.stderr}"
    assert "cold-boot grace" in r.stderr, r.stderr
    assert "NetOps stack DOWN" not in curl_log, "no page inside the grace window"
    assert "NetOps advisory" not in curl_log, \
        "the grace must add NO push noise — every deploy would fire one"
    assert HC_URL not in curl_log, (
        "REQUIREMENT 3: a non-serving api must STOP the healthy dead-man ping, "
        f"grace or not:\n{curl_log}")
    assert _api_state(etc).exists(), "the first failure must anchor the grace clock"
    assert _api_state(etc).read_text().split()[1] == "0", "not escalated yet"


def test_t194_sustained_api_outage_escalates_to_a_critical_page(tmp_path):
    """Past the grace the failure is CRITICAL: it rides the existing up<->down
    transition machine (urgent push + /fail), and a sustained outage pushes
    exactly ONCE."""
    _, etc, _, _, _ = _installed_layout(tmp_path)
    _with_hc(etc)
    _seed_api_state(etc, first_fail_ago_s=200, escalated=0)

    r, curl_log = _run(tmp_path, etc, "api-crit", FAKE_API_DOWN=1)
    assert r.returncode == 1, f"an api outage must fail the run:\n{r.stderr}"
    assert "API_UNRESPONSIVE" in r.stderr, r.stderr
    assert "NetOps stack DOWN" in curl_log, (
        "an api outage must page URGENTLY like any other critical — the "
        f"pre-fix BUILD UNVERIFIABLE string was advisory only:\n{curl_log}")
    assert f"{HC_URL}/fail" in curl_log, "a down api must hit the dead-man /fail leg"
    assert f"{HC_URL} -o" not in curl_log, \
        "the healthy ping must not also be sent while the api is down"
    assert _api_state(etc).read_text().split()[1] == "1", "escalation must be recorded"

    # Sustained: no transition, no second page.
    r2, curl2 = _run(tmp_path, etc, "api-crit-2", FAKE_API_DOWN=1)
    assert r2.returncode == 1
    assert "NetOps stack DOWN" not in curl2, (
        "a sustained outage must not re-push every minute — the problem key "
        f"must be stable across runs (no digits in its first 160 chars):\n{curl2}")

    # Recovery: one all-clear, and the api state is cleared.
    r3, curl3 = _run(tmp_path, etc, "api-recover")
    assert r3.returncode == 0, r3.stderr
    assert "RECOVERED" in curl3, f"recovery must be announced once:\n{curl3}"
    assert "api liveness RESTORED" in r3.stderr, r3.stderr
    assert not _api_state(etc).exists()


def test_t194_escalation_is_sticky_across_a_container_restart(tmp_path):
    """A crash-looping api must not win a fresh 150 s grace every restart —
    once escalated the verdict holds until a probe actually SUCCEEDS."""
    import datetime
    _, etc, _, _, _ = _installed_layout(tmp_path)
    _seed_api_state(etc, first_fail_ago_s=200, escalated=1)
    just_now = datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.000000000Z")
    r, _ = _run(tmp_path, etc, "api-sticky", FAKE_API_DOWN=1,
                FAKE_API_STARTED=just_now)
    assert r.returncode == 1, r.stderr
    assert "API_UNRESPONSIVE" in r.stderr, (
        "a restart mid-outage must not re-open the grace once escalated: "
        f"{r.stderr}")


def test_t194_a_restart_mid_outage_re_opens_the_boot_budget_once(tmp_path):
    """The grace anchor is the LATER of first-failure and container start, so a
    container that has only just started is still inside its cold-boot budget
    even though the failure itself is older."""
    import datetime
    _, etc, _, _, _ = _installed_layout(tmp_path)
    _seed_api_state(etc, first_fail_ago_s=300, escalated=0)
    just_now = datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.000000000Z")
    r, curl_log = _run(tmp_path, etc, "api-restart-grace", FAKE_API_DOWN=1,
                       FAKE_API_STARTED=just_now)
    assert r.returncode == 0, f"a just-restarted api is still booting:\n{r.stderr}"
    assert "cold-boot grace" in r.stderr, r.stderr
    assert "NetOps stack DOWN" not in curl_log


def test_t194_hard_ceiling_beats_a_restart_loop(tmp_path):
    """The grace can never suppress forever: past API_BOOT_GRACE_MAX_SEC the
    failure escalates however recently the container started."""
    import datetime
    _, etc, _, _, _ = _installed_layout(tmp_path)
    _seed_api_state(etc, first_fail_ago_s=700, escalated=0)
    just_now = datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.000000000Z")
    r, _ = _run(tmp_path, etc, "api-ceiling", FAKE_API_DOWN=1,
                FAKE_API_STARTED=just_now)
    assert r.returncode == 1, r.stderr
    assert "API_UNRESPONSIVE" in r.stderr, r.stderr


def test_t194_a_502_and_an_empty_200_both_count_as_not_serving(tmp_path):
    """nginx answering 502, and a 200 with an empty body, are both 'the api is
    not serving' — the probe requires 200 AND a body."""
    for knob, name in (({"FAKE_API_5XX": 1}, "502"), ({"FAKE_API_EMPTY": 1}, "empty")):
        sub = tmp_path / name
        sub.mkdir()
        _, etc, _, _, _ = _installed_layout(sub)
        _seed_api_state(etc, first_fail_ago_s=200, escalated=0)
        r, curl_log = _run(sub, etc, f"api-{name}", **knob)
        assert r.returncode == 1, f"{name}: {r.stderr}"
        assert "API_UNRESPONSIVE" in r.stderr, f"{name}: {r.stderr}"
        assert "NetOps stack DOWN" in curl_log, f"{name}: {curl_log}"


def test_t194_test_mode_exercises_the_api_probe(tmp_path):
    """--test must exercise the probe it arms, not only the push channels."""
    _, etc, bindir, _, _ = _installed_layout(tmp_path)
    env = os.environ.copy()
    env.update({"WATCHDOG_ENV": str(etc / "stack-watchdog.env"),
                "CURL_LOG": str(tmp_path / "curl.test.log")})
    ok = subprocess.run(["bash", str(etc / "stack-watchdog.sh"), "--test"],
                        env=env, capture_output=True, text=True, timeout=120)
    assert ok.returncode == 0, f"{ok.stdout}\n{ok.stderr}"
    assert "api liveness probe OK" in ok.stdout, ok.stdout
    assert "/admin/version" in ok.stdout, ok.stdout

    env["FAKE_API_DOWN"] = "1"
    env["CURL_LOG"] = str(tmp_path / "curl.test2.log")
    bad = subprocess.run(["bash", str(etc / "stack-watchdog.sh"), "--test"],
                         env=env, capture_output=True, text=True, timeout=120)
    assert bad.returncode == 1, (
        "--test must FAIL loudly when the probe it arms cannot reach the api "
        f"(§16.1): rc={bad.returncode}\n{bad.stdout}\n{bad.stderr}")
    assert "api liveness probe FAILED" in bad.stderr, bad.stderr
    assert "CRITICAL" in bad.stderr, "say what a sustained failure would do"


def test_t194_api_liveness_is_wired_into_the_main_flow_and_classified():
    """Contract pins, so the probe cannot be quietly downgraded again."""
    text = WATCHDOG.read_text()
    assert re.search(r"^check_api_liveness$", text, re.M), \
        "check_api_liveness is defined but never called"
    assert 'API_PROBE_URL="${API_PROBE_URL:-${APP_URL%/}/admin/version}"' in text, \
        "the api probe must target /admin/version — the one route only the api answers"
    assert 'API_STATE="${WATCHDOG_API_STATE:-$SCRIPT_DIR/.stack-watchdog.api}"' in text, \
        "the grace state must ride the same overridable state-file mechanism"
    crit = re.search(r"problem_is_critical\(\) \{(.*?)\n\}", text, re.S)
    assert crit and "API_UNRESPONSIVE" in crit.group(1), (
        "API_UNRESPONSIVE must be CRITICAL — an advisory api outage is exactly "
        "the tracker-194 defect")
    # The pre-existing advisory stays advisory (requirement 5: no new noise).
    assert "BUILD UNVERIFIABLE" in text and "BUILD UNVERIFIABLE" not in crit.group(1)


# ---------------------------------------------------------------------------
# hygiene floor
# ---------------------------------------------------------------------------

def test_watchdog_parses():
    r = subprocess.run(["bash", "-n", str(WATCHDOG)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="shellcheck not installed")
def test_watchdog_shellcheck_clean():
    r = subprocess.run(["shellcheck", "-x", str(WATCHDOG)], capture_output=True, text=True)
    assert r.returncode == 0, f"shellcheck stack-watchdog.sh:\n{r.stdout}{r.stderr}"


# ---------------------------------------------------------------------------
# 2026-11-23 — STRANDED_SERVICE: a container whose restart policy says it
# should run, but which is not running, whether or not the fixed list names it.
#
# After the 2026-11-23 reboot, vmauth (profile-optional, so not in
# EXPECTED_SERVICES) stayed Exited: an earlier `docker compose kill -s HUP`
# had set Docker's manual-stop flag, and Docker skips such an unless-stopped
# container at boot. Every metrics query returned 502 for 1h15m while this
# watchdog stayed green.
# ---------------------------------------------------------------------------

_INIT_EXITED = "/netops-opensearch-init-1 no exited opensearch-init"
_API_RUNNING = "/netops-api-1 unless-stopped running api"
_VMAUTH_EXITED = "/netops-vmauth-1 unless-stopped exited vmauth"


def _rows(*rows: str) -> str:
    # The fake docker expands \n with printf %b.
    return "\\n".join(rows)


def _stranded_line(text: str) -> str:
    return next((l for l in text.splitlines() if "STRANDED_" in l), "")


def test_stranded_unless_stopped_service_outside_the_list_pages(tmp_path):
    _, etc, _, _, _ = _installed_layout(tmp_path)
    rows = _rows(_API_RUNNING, _VMAUTH_EXITED, _INIT_EXITED)
    r, pushes = _run(tmp_path, etc, "stranded", FAKE_PROJECT_ROWS=rows)
    assert r.returncode == 1, r.stderr
    line = _stranded_line(r.stderr)
    assert "STRANDED_SERVICE: netops-vmauth-1 (exited)" in line, r.stderr
    assert "docker start" in line and "survives reboots" in line, line
    assert "opensearch-init" not in line, "a restart=no one-shot is never stranded"
    assert "netops-api-1" not in line, "a running container is not stranded"
    assert "NetOps stack DOWN" in pushes and "netops-vmauth-1" in pushes, (
        f"a stranded service is an outage-class page: {pushes}")

    # Sustained: no re-push. Healed: one recovery push.
    _, p2 = _run(tmp_path, etc, "stranded-2", FAKE_PROJECT_ROWS=rows)
    assert "NetOps stack DOWN" not in p2
    healed = _rows(_API_RUNNING, _VMAUTH_EXITED.replace("exited", "running"), _INIT_EXITED)
    r3, p3 = _run(tmp_path, etc, "stranded-healed", FAKE_PROJECT_ROWS=healed)
    assert r3.returncode == 0, r3.stderr
    assert "RECOVERED" in p3


def test_exited_one_shot_and_all_running_are_healthy(tmp_path):
    _, etc, _, _, _ = _installed_layout(tmp_path)
    rows = _rows(_API_RUNNING, _INIT_EXITED, "/netops-vmauth-1 always running vmauth")
    r, pushes = _run(tmp_path, etc, "one-shot", FAKE_PROJECT_ROWS=rows)
    assert r.returncode == 0, f"{r.stderr}\n{pushes}"
    assert "STRANDED" not in r.stderr


def test_dead_and_created_always_containers_are_stranded(tmp_path):
    _, etc, _, _, _ = _installed_layout(tmp_path)
    # Neither is in the packaged install's fixed list (install-watchdog.sh).
    rows = _rows("/netops-cadvisor-1 always dead cadvisor",
                 "/netops-vmauth-1 unless-stopped created vmauth")
    r, _ = _run(tmp_path, etc, "dead-created", FAKE_PROJECT_ROWS=rows)
    line = _stranded_line(r.stderr)
    assert "netops-cadvisor-1 (dead)" in line and "netops-vmauth-1 (created)" in line, r.stderr


def test_a_service_the_fixed_list_already_reports_is_not_repeated(tmp_path):
    _, etc, _, _, _ = _installed_layout(tmp_path)
    r, _ = _run(tmp_path, etc, "no-dup",
                FAKE_PROJECT_ROWS="/netops-api-1 unless-stopped exited api")
    assert "STRANDED_SERVICE" not in r.stderr, r.stderr


def test_docker_inspect_failure_is_loud_never_healthy(tmp_path):
    _, etc, _, _, _ = _installed_layout(tmp_path)
    r, pushes = _run(tmp_path, etc, "inspect-fail", FAKE_PROJECT_ROWS=_API_RUNNING,
                     FAKE_INSPECT_STDERR="Cannot connect to the Docker daemon",
                     FAKE_INSPECT_RC="1")
    assert r.returncode == 1, r.stderr
    line = _stranded_line(r.stderr)
    assert "STRANDED_CHECK_FAILED" in line and "Cannot connect" in line, r.stderr
    assert "NetOps stack DOWN" in pushes


def test_a_container_removed_mid_check_is_not_a_failure(tmp_path):
    # A deploy recreating a container between `ps -a` and `inspect`.
    _, etc, _, _, _ = _installed_layout(tmp_path)
    r, _ = _run(tmp_path, etc, "race", FAKE_PROJECT_ROWS=_API_RUNNING,
                FAKE_INSPECT_STDERR="Error: No such object: pid-b",
                FAKE_INSPECT_RC="1")
    assert r.returncode == 0, r.stderr
    assert "STRANDED" not in r.stderr


def test_stranded_check_can_be_disabled(tmp_path):
    _, etc, _, _, _ = _installed_layout(tmp_path)
    r, _ = _run(tmp_path, etc, "disabled", FAKE_PROJECT_ROWS=_VMAUTH_EXITED,
                STRANDED_CHECK="0")
    assert r.returncode == 0, r.stderr
    assert "STRANDED" not in r.stderr


def test_stranded_check_never_starts_a_container():
    s = WATCHDOG.read_text()
    block = s[s.index("check_stranded_services() {"):
              s.index('if [ "${STRANDED_CHECK:-1}" = "1" ]')]
    assert not re.search(r"\bdkr(_slow)?\s+(start|restart|compose)\b", block), (
        "detect only: an operator's deliberate stop must never be overridden")


# ---------------------------------------------------------------------------
# D4 (owner 2026-12-12): reminders while a page-class problem stands, with
# ntfy back-off. D3: the watchdog is detect-only. `--test` is never run here
# (it pages the owner's phone); every push lands in the fake curl's log.
# ---------------------------------------------------------------------------

STILL_DOWN = "NetOps STILL DOWN"


def _remind_state(etc) -> Path:
    found = sorted(etc.glob("*.remind"))
    assert found, f"no reminder state written under {etc}: {list(etc.iterdir())}"
    return found[0]


def _read_remind(etc) -> dict:
    return {k: int(v) for k, v in (
        ln.split() for ln in _remind_state(etc).read_text().splitlines() if ln.strip())}


def _write_remind(etc, **vals) -> None:
    cur = _read_remind(etc)
    cur.update(vals)
    _remind_state(etc).write_text("".join(f"{k} {v}\n" for k, v in cur.items()))


def _page_class_outage(tmp_path):
    """A standing API_UNRESPONSIVE (page-class: the stack itself is down, so
    only this layer can remind) — first run pages it."""
    _, etc, _, _, _ = _installed_layout(tmp_path)
    _seed_api_state(etc, first_fail_ago_s=200, escalated=1)
    r, curl_log = _run(tmp_path, etc, "page-1", FAKE_API_DOWN=1)
    assert r.returncode == 1, r.stderr
    assert "NetOps stack DOWN" in curl_log
    return etc


def test_d4_standing_page_is_reminded_every_interval_and_only_then(tmp_path):
    import time
    etc = _page_class_outage(tmp_path)
    st = _read_remind(etc)
    assert st["page_since"] > 0 and st["last_page_ok"] > 0, st

    # A minute later: still standing, no transition, no reminder yet.
    r, curl_log = _run(tmp_path, etc, "page-2", FAKE_API_DOWN=1)
    assert "NetOps stack DOWN" not in curl_log and STILL_DOWN not in curl_log

    # 31 minutes after the page: exactly one reminder, at high priority,
    # naming how long it has stood and what.
    _write_remind(etc, last_page_ok=int(time.time()) - 31 * 60,
                  page_since=int(time.time()) - 31 * 60)
    r, curl_log = _run(tmp_path, etc, "page-3", FAKE_API_DOWN=1)
    assert r.returncode == 1
    assert STILL_DOWN in curl_log, f"no reminder after 31 min:\n{curl_log}\n{r.stderr}"
    assert "Priority: high" in curl_log
    assert "API_UNRESPONSIVE" in curl_log and "(31m)" in curl_log
    assert "reminder sent" in r.stderr

    # The very next run: the reminder clock restarted — silence.
    r, curl_log = _run(tmp_path, etc, "page-4", FAKE_API_DOWN=1)
    assert STILL_DOWN not in curl_log

    # Recovery clears the standing marker (one RECOVERED, as before).
    r, curl_log = _run(tmp_path, etc, "page-recover")
    assert r.returncode == 0, r.stderr
    assert "RECOVERED" in curl_log
    assert _read_remind(etc)["page_since"] == 0


def test_d4_reminder_backs_off_on_429_and_honours_retry_after(tmp_path):
    import time
    etc = _page_class_outage(tmp_path)
    _write_remind(etc, last_page_ok=int(time.time()) - 31 * 60)

    # The reminder meets a 429 with Retry-After 900 s: back off for 900 s
    # (longer than the 300 s base step).
    r, curl_log = _run(tmp_path, etc, "rl-1", FAKE_API_DOWN=1,
                       FAKE_NTFY_429=1, FAKE_NTFY_RETRY_AFTER=900)
    assert STILL_DOWN in curl_log, "the reminder was attempted"
    assert "HTTP 429" in r.stderr and "Retry-After 900s" in r.stderr, r.stderr
    st = _read_remind(etc)
    now = int(time.time())
    assert 880 <= st["backoff_until"] - now <= 905, st
    assert st["backoff_step"] == 300
    assert now - st["last_page_ok"] >= 31 * 60 - 5, "a refused reminder is not a delivered one"

    # Inside the back-off: NOT attempted at all (never provoke the 429 again).
    r, curl_log = _run(tmp_path, etc, "rl-2", FAKE_API_DOWN=1, FAKE_NTFY_429=1)
    assert STILL_DOWN not in curl_log
    assert "reminder DEFERRED" in r.stderr

    # Back-off over, still rate-limited, no Retry-After: the step doubles.
    _write_remind(etc, backoff_until=int(time.time()) - 1)
    r, curl_log = _run(tmp_path, etc, "rl-3", FAKE_API_DOWN=1, FAKE_NTFY_429=1)
    assert STILL_DOWN in curl_log
    st = _read_remind(etc)
    assert st["backoff_step"] == 600, st
    assert 590 <= st["backoff_until"] - int(time.time()) <= 605, st

    # Server recovered: the overdue reminder goes out and the back-off resets.
    _write_remind(etc, backoff_until=int(time.time()) - 1)
    r, curl_log = _run(tmp_path, etc, "rl-4", FAKE_API_DOWN=1)
    assert STILL_DOWN in curl_log
    st = _read_remind(etc)
    assert st["backoff_step"] == 0 and st["backoff_until"] == 0, st
    assert int(time.time()) - st["last_page_ok"] < 60


def test_d4_backoff_is_capped(tmp_path):
    import time
    etc = _page_class_outage(tmp_path)
    _write_remind(etc, last_page_ok=int(time.time()) - 31 * 60,
                  backoff_step=6000, backoff_until=0)
    r, _ = _run(tmp_path, etc, "cap", FAKE_API_DOWN=1, FAKE_NTFY_429=1)
    assert _read_remind(etc)["backoff_step"] == 7200


def test_d4_non_page_critical_is_not_reminded(tmp_path):
    """A dead tier-2 service pages once on its transition, and is not reminded."""
    import time
    _, etc, _, _, _ = _installed_layout(tmp_path)
    r, curl_log = _run(tmp_path, etc, "t2-1", FAKE_DOWN_SVC="syslog-ng")
    assert r.returncode == 1 and "NetOps stack DOWN" in curl_log
    _write_remind(etc, last_page_ok=int(time.time()) - 3 * 3600)
    r, curl_log = _run(tmp_path, etc, "t2-2", FAKE_DOWN_SVC="syslog-ng")
    assert STILL_DOWN not in curl_log
    assert _read_remind(etc)["page_since"] == 0


def test_d4_reminders_can_be_disabled(tmp_path):
    import time
    etc = _page_class_outage(tmp_path)
    _write_remind(etc, last_page_ok=int(time.time()) - 31 * 60)
    r, curl_log = _run(tmp_path, etc, "off", FAKE_API_DOWN=1,
                       WATCHDOG_REMIND_INTERVAL_S=0)
    assert STILL_DOWN not in curl_log


def test_d4_page_class_covers_the_page_conditions():
    s = WATCHDOG.read_text()
    block = s[s.index("problem_is_page_class() {"):]
    block = block[:block.index("\n}\n")]
    for needle in ("ENGINE_NOT_CONSUMING", "log ingest stalled", "CLICKHOUSE_UNREACHABLE",
                   "ALERT_DELIVERY_BROKEN", "PLATFORM_ALERTS_UNROUTED",
                   "API_UNRESPONSIVE", '"dashboard "'):
        assert needle in block, f"page-class lost {needle}"
    assert "not running" not in block, "a dead tier-2 service must not be reminded"


_MUTATING_DOCKER = re.compile(
    r"\b(dkr|dkr_slow|docker)\s+(start|restart|stop|kill|rm|up|down|pause|"
    r"unpause|update|run|create|compose)\b")


def test_d3_watchdog_never_starts_restarts_or_stops_anything_statically():
    """D3 (owner 2026-12-12): the watchdog stays DETECT-ONLY. No executable line
    may invoke a docker verb that changes a container's state. Comments and the
    operator-facing 'Fix: docker start <name>' advice strings are not calls."""
    offenders = []
    for n, raw in enumerate(WATCHDOG.read_text().splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # Drop double-quoted literals that contain no (unescaped) command
        # substitution: they are messages, not calls.
        code = re.sub(r'"(?:[^"\\]|\\.)*"',
                      lambda m: m.group(0) if "$(" in m.group(0).replace("\\$(", "")
                      else '""', line)
        if _MUTATING_DOCKER.search(code):
            offenders.append(f"{n}: {raw.strip()}")
    assert not offenders, "watchdog must stay detect-only:\n" + "\n".join(offenders)


def test_d3_watchdog_issues_only_read_only_docker_calls_during_an_outage(tmp_path):
    """Runtime proof: a stack with a dead service, a dead api and a stranded
    container — every docker call the watchdog makes is a read."""
    _, etc, _, _, _ = _installed_layout(tmp_path)
    _seed_api_state(etc, first_fail_ago_s=200, escalated=1)
    dlog = tmp_path / "docker.log"
    r, _ = _run(tmp_path, etc, "d3", FAKE_API_DOWN=1, FAKE_DOWN_SVC="correlation",
                FAKE_PROJECT_ROWS=_VMAUTH_EXITED, DOCKER_LOG=str(dlog))
    assert r.returncode == 1
    verbs = {ln.split()[0] for ln in dlog.read_text().splitlines() if ln.strip()}
    assert verbs, "the fake docker was never called"
    assert verbs <= {"ps", "inspect", "exec", "logs", "info", "version", "stats"}, (
        f"the watchdog issued a non-read docker verb: {sorted(verbs)}")
