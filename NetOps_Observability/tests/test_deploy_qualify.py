# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Static guards for scripts/deploy-qualify.sh — the post-deploy gate.

WHY THIS EXISTS. On 2026-09-03 the gate appeared to HANG a real deploy at
"running B2 (kafka-init topics)"; it was killed after ~15 minutes. Three
separate defects combined, and each one is pinned below because each is the
kind that comes back:

  1. **The bound did not bind.** `timeout N cmd` sends SIGTERM only. The
     `docker compose` CLI traps SIGTERM to run its own graceful shutdown, so a
     600s "timeout" never fired. `timeout -k` escalates to SIGKILL.
  2. **`docker compose run` leaks.** It creates a SECOND, differently-named
     container (`<project>-<service>-run-<hash>`) which KEEPS RUNNING when the
     CLI is killed. One was found alive on the box afterwards.
  3. **The check was the run.** kafka-init starts a JVM twice per topic over 20
     topics (~5s each on this stack = 200s+ minimum) to discover that every
     topic already existed. The gate now READS the topic list first and re-runs
     the one-shot only when something is missing.

Plus the anti-drift guard that makes (3) safe: the script keeps its own copy of
the canonical topic list, and a topic added to compose but missed here would
make B2 report a green "all topics present" while a lane is unbootstrapped.

These are STATIC checks over the committed files — no docker, no running stack
— in the spirit of tests/test_watchdog_transitions.py.

Run:  python3 -m pytest tests/test_deploy_qualify.py -v
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "deploy-qualify.sh"
COMPOSE = ROOT / "deployment" / "docker" / "docker-compose.yml"
COMPOSE_TLS = ROOT / "deployment" / "docker" / "compose.tls.yml"

TOPIC_RE = re.compile(r"\bnetops\.[A-Za-z0-9_.]+")


def _compose_yaml(text: str) -> dict:
    """Compose merge tags (!override, !reset) are not plain YAML."""

    class _Loader(yaml.SafeLoader):
        pass

    def _passthrough(loader, node):
        if isinstance(node, yaml.SequenceNode):
            return loader.construct_sequence(node)
        if isinstance(node, yaml.MappingNode):
            return loader.construct_mapping(node)
        return loader.construct_scalar(node)

    _Loader.add_constructor("!override", _passthrough)
    _Loader.add_constructor("!reset", _passthrough)
    return yaml.load(text, Loader=_Loader)


def _script() -> str:
    return SCRIPT.read_text(encoding="utf-8")


def _script_topics() -> set[str]:
    m = re.search(r"^CANONICAL_TOPICS=\(\n(.*?)^\)$", _script(), re.S | re.M)
    assert m, "CANONICAL_TOPICS array not found in deploy-qualify.sh"
    return set(TOPIC_RE.findall(m.group(1)))


def _entrypoint_topics(path: Path) -> set[str]:
    svc = _compose_yaml(path.read_text(encoding="utf-8"))["services"]["kafka-init"]
    ep = svc.get("entrypoint")
    assert ep, f"{path.name}: kafka-init has no entrypoint"
    body = " ".join(str(x) for x in ep) if isinstance(ep, list) else str(ep)
    # The `for t in <topics>; do` list is the authority.
    m = re.search(r"for\s+t\s+in\s+(.*?);\s*do", body, re.S)
    assert m, f"{path.name}: could not find kafka-init's topic loop"
    return set(TOPIC_RE.findall(m.group(1)))


def test_script_topic_list_matches_compose() -> None:
    """The gate's copy of the canonical topics must equal kafka-init's.

    A topic in compose but missing here => B2 reports "all topics present"
    while that lane was never created, and producers to it fail loud at
    runtime instead (broker auto-create is OFF by design).
    """
    script = _script_topics()
    base = _entrypoint_topics(COMPOSE)
    assert script == base, (
        "deploy-qualify.sh CANONICAL_TOPICS has drifted from kafka-init's "
        f"entrypoint list.\n  only in script: {sorted(script - base)}\n"
        f"  only in compose: {sorted(base - script)}")


def test_tls_override_restates_the_same_topics() -> None:
    """compose.tls.yml REPLACES the entrypoint, so it restates the list."""
    base, tls = _entrypoint_topics(COMPOSE), _entrypoint_topics(COMPOSE_TLS)
    assert base == tls, (
        "the TLS kafka-init entrypoint creates a different topic set than the "
        f"base one.\n  only in base: {sorted(base - tls)}\n"
        f"  only in tls: {sorted(tls - base)}")


def test_timeout_escalates_to_sigkill() -> None:
    """Defect 1: a bound that only SIGTERMs is advisory, not binding."""
    m = re.search(r"^\s*bound\(\)\s*\{\s*timeout([^;}]*)", _script(), re.M)
    assert m, "bound() no longer wraps `timeout` — re-check how calls are bounded"
    assert "-k" in m.group(1), (
        "bound() calls `timeout` without -k. The docker compose CLI traps "
        "SIGTERM, so the bound will not fire — this is exactly the 2026-09-03 "
        f"hang. Got: timeout{m.group(1)!r}")


def test_oneshots_do_not_use_compose_run() -> None:
    """Defect 2: `compose run` orphans a container when the CLI is killed."""
    code = re.sub(r"^\s*#.*$", "", _script(), flags=re.M)   # strip comments
    # Only real INVOCATIONS count. Diagnostic strings legitimately mention the
    # banned construct (the orphan sweep names what it is cleaning up), so skip
    # lines that merely print text.
    offenders = []
    for ln in code.splitlines():
        stripped = ln.strip()
        if re.match(r"(warn|say|record|printf|echo)\b", stripped):
            continue
        # A plain `docker run --rm` (Q12's throwaway TLS client) is not a
        # compose one-shot; it is named and force-removed when its bound fires
        # (test_q12_a_killed_probe_container_is_removed_by_name).
        if (re.search(r"\brun\s+--rm\b", stripped)
                and not re.search(r"\bdocker\s+run\s+--rm\s+--name\b", stripped)) or re.search(
                r"(^|[|&;(]|\$\()\s*(docker\s+compose|dc)\b[^\"']*\brun\b", stripped):
            offenders.append(stripped)
    assert not offenders, (
        "a one-shot is invoked with `docker compose run`, which creates a "
        "second container that survives the CLI being killed (orphan found on "
        f"the box 2026-09-03). Use `up -d --no-deps --force-recreate` + "
        f"`docker wait`. Offending line(s): {offenders}")


def test_b2_verifies_the_topic_list_not_just_the_exit_code() -> None:
    """Defect 3's safety net: the verdict must come from observed state."""
    code = _script()
    assert "kafka_missing_topics" in code, (
        "B2 no longer reads the topic list — 'the bootstrap exited 0' is the "
        "same unfounded confidence as 'docker compose up exited 0', which is "
        "the premise this whole gate exists to reject.")
    assert "--list" in code, "no kafka-topics --list call remains in the script"


def test_a_global_deadline_exists_and_is_enforced() -> None:
    """The whole script must be bounded, not merely each call inside it."""
    code = _script()
    for token in ("GLOBAL_DEADLINE", "remaining()", "clamp()", "have_time()"):
        assert token in code, f"global-deadline machinery missing: {token}"
    assert "deadline_skip" in code, (
        "running out of time must record a REQUIRED skip (exit 2), never fall "
        "through as a pass")


def test_orphan_sweep_is_loud() -> None:
    """A silent cleanup would erase the evidence that a run was killed."""
    m = re.search(r"kafka_sweep_orphans\(\)\s*\{(.*?)\n\}", _script(), re.S)
    assert m, "kafka_sweep_orphans() not found"
    assert "warn " in m.group(1), (
        "the orphan sweep removes containers without saying so — §16.1: a "
        "degraded/abnormal condition must be reported, not tidied away")


def test_b1_is_check_first_like_b2() -> None:
    """B1 must not re-apply an idempotent matrix just to discover it is applied.

    Lowering the phase bound to 240s exposed this: apply-acls.sh issues 13
    `kafka-acls.sh --add` calls plus two read-backs, each a JVM start against
    the mTLS listener (~5-6s measured), so an unconditional re-apply blew the
    bound and reported FAIL on a stack whose matrix was already correct and
    verified. Same lesson as B2: read the state, and treat applying as the
    REMEDY rather than as the check.
    """
    code = _script()
    assert "kafka_acl_applied" in code, (
        "B1 no longer reads the ACL store before re-applying the matrix")
    # It must judge by the applier's own criteria, not a weaker proxy.
    m = re.search(r"kafka_acl_applied\(\)\s*\{(.*?)\n\}", code, re.S)
    assert m, "kafka_acl_applied() body not found"
    body = m.group(1)
    assert "KAFKA_ACL_FLOOR" in body and "vector-router" in body, (
        "the 'already applied?' read must assert BOTH the entry-count floor and "
        "the load-bearing vector-router grant — a high count with no router "
        "grant is a PARTIAL matrix, which is an auth-dead bus (2026-08-16).")


def test_each_bootstrap_bound_is_clamped_to_the_global_budget() -> None:
    """A phase may be given less time than it asks for; never more."""
    code = _script()
    for want in ('clamp "$ACL_TIMEOUT"', 'clamp "$BOOTSTRAP_TIMEOUT"',
                 'clamp "$DOCKER_TIMEOUT"'):
        assert want in code, (
            f"a bound is used unclamped ({want} missing) — the sum of the "
            "phases could then outrun the global deadline")


# ---------------------------------------------------------------------------
# Q6's bootstrap-aware window floor (fresh-install acceptance, DEFECT-10).
#
# Q6 greps a fixed wall-clock window for bootstrap-class Kafka errors. An
# installer CANNOT apply the SEC-007 ACL matrix before the broker it runs
# inside exists, so TLS phases A and B necessarily run against an empty ACL
# store and the consumers necessarily log GroupAuthorizationFailed /
# TopicAuthorizationFailedError until the matrix lands — then join their groups
# and stay quiet. On 10.70.245.123 the gate therefore reported NOT QUALIFIED
# about a stack that was working, and PASSED on a re-run once the window had
# rolled past. The floor fixes that WITHOUT weakening the steady-state check.
# ---------------------------------------------------------------------------

def _q6_block() -> str:
    src = _script()
    start = src.index("# --- Q6: no bootstrap-class Kafka errors")
    end = src.index("# --- Q7:", start)
    return src[start:end]


def test_q6_window_is_floored_at_the_acl_application_not_replaced_by_it() -> None:
    """Steady state must be untouched: the floor may only ever RAISE the start
    of the window, never lower it, or a long-idle appliance would be graded on
    hours of logs instead of twenty minutes."""
    block = _q6_block()
    assert "acl_applied_epoch" in block, "Q6 does not consult the ACL marker"
    # The comparison that makes it a max(): the floor is used only when it is
    # later than the ordinary window start.
    assert re.search(r'\[ "\$q6_floor" -gt \$\(\( q6_now - q6_window_s \)\)',
                     block), (
        "the floor must be applied only when it is NEWER than (now - window); "
        "anything else changes steady-state behaviour")


def test_q6_never_passes_on_an_empty_window() -> None:
    """A floor set to 'five seconds ago' would make Q6 a rubber stamp. It has
    to wait until it has a real slice of post-matrix logs to judge."""
    block = _q6_block()
    assert "Q6_MIN_OBSERVE" in block and "sleep" in block, (
        "Q6 must wait for at least Q6_MIN_OBSERVE seconds of post-matrix logs "
        "before a PASS can mean anything")
    assert 'clamp "$q6_wait"' in block, (
        "that wait must be clamped to the global deadline like every other "
        "bound in this script")


def test_a_clamped_wait_downgrades_the_verdict_instead_of_passing() -> None:
    """The wait for post-matrix logs is clamped to the global budget, so it can
    end early — and a `--since` timestamp in the future returns no lines at
    all, which would read as a clean PASS on a window nobody looked at. That is
    the rubber stamp this whole gate exists to refuse: it becomes a required
    SKIP (exit 2, INCOMPLETE), exactly as the exit-code table promises."""
    block = _q6_block()
    assert "Q6_SHORT" in block
    assert re.search(r'if \[ -n "\$Q6_SHORT" \]; then\n\s*record SKIP REQUIRED "Q6', block), (
        "a too-short post-matrix window must record SKIP REQUIRED, not PASS")
    # The clock is re-read AFTER the sleep, or the shortfall is invisible.
    sleep_at = block.index('sleep "$q6_wait_bound"')
    assert block.index('q6_observed=$(( q6_now - q6_floor ))') > sleep_at


def test_q6_reports_the_floor_and_what_it_excluded() -> None:
    """A window that silently narrows itself is a gate nobody can audit."""
    block = _q6_block()
    assert "Q6_FLOOR_NOTE" in block
    assert "pre-matrix line(s) in the wider" in block, (
        "Q6 must say HOW MANY lines the floor excluded, not merely that a "
        "floor was applied")
    assert "not install bootstrap noise" in block, (
        "a FAIL under a raised floor must state that the hits are post-matrix")


def test_q6_degrades_to_the_old_behaviour_when_the_marker_is_absent() -> None:
    """No marker (an upgrade, an externally managed broker, a deleted file) =
    exactly the check that shipped before. Absence must never be an error."""
    block = _q6_block()
    assert 'Q6_SINCE="$LOG_WINDOW"' in block, (
        "the default must remain the plain fixed window")
    assert 'elif [ -n "$q6_acl_at" ]' in block, (
        "the floor branch must be conditional on the marker existing")


def test_the_marker_is_stamped_by_b1_when_it_applies_the_matrix() -> None:
    """deploy-qualify.sh can be the thing that applies the matrix (B1 on a
    stack whose install did not). It then owns the same fact install.py owns
    and must record it, or its own Q6 will grade its own bootstrap."""
    src = _script()
    b1 = src[src.index("# ---- B1: the Kafka ACL matrix"):
             src.index("# ---- B2: canonical topic pre-creation")]
    assert "stamp_acl_marker" in b1
    assert b1.index("stamp_acl_marker") < b1.index(
        'record PASS REQUIRED "B1 kafka ACL matrix" \\\n        "applied and verified'), \
        "stamp before the PASS is recorded, so a stamp failure is visible"


def test_the_marker_path_matches_the_one_install_py_writes() -> None:
    """Two scripts, one file. A rename in either is a silent regression to the
    failing-by-construction behaviour."""
    installer = (ROOT / "scripts" / "install.py").read_text(encoding="utf-8")
    m = re.search(r'^KAFKA_ACL_MARKER = "([^"]+)"$', installer, re.MULTILINE)
    assert m, "install.py no longer defines KAFKA_ACL_MARKER"
    name = m.group(1)
    assert f'ACL_MARKER_FILE="${{DQ_ACL_MARKER:-$REPO_ROOT/data/{name}}}"' in _script(), (
        f"deploy-qualify.sh must read the same file install.py writes ({name})")


def test_q6_knobs_are_documented_in_usage() -> None:
    """§16: a knob that only exists in the source is a knob nobody can use."""
    usage = _script()[:_script().index("# --------", _script().index("EOF\n}"))]
    for knob in ("DQ_ACL_MARKER", "DQ_ACL_SETTLE", "DQ_Q6_MIN_OBSERVE"):
        assert knob in usage, f"{knob} is not documented in --help"


# ---------------------------------------------------------------------------
# H-3.8-14 — B3 recorded NO verdict on success
#
# `run_oneshot` records a ledger row on FAILURE only, and B3 had no follow-up
# `record`. A SUCCESSFUL opensearch-init bootstrap therefore produced nothing:
# a passing B3 was indistinguishable from a B3 that never ran, and the summary
# counted it among the steps with "no failures". This script exists precisely
# because `docker compose up` exiting 0 is not evidence of anything; a step
# that proves nothing on success is the same defect one level up.
# ---------------------------------------------------------------------------

def _b3_block() -> str:
    src = _script()
    start = src.index("# ---- B3: OpenSearch ISM retention + snapshot policy")
    end = src.index("# ---- B4:", start)
    return src[start:end]


ISM_LOG_OK = """\
ism: waiting for OpenSearch at http://opensearch:9200 ...
ism: security-auditlog replica template installed.
ism: installing retention policy (delete after 14d) ...
ism: policy written.
ism: retention policy applied — netops-* indices delete after 14d.
ism: quarantine retention applied — netops-quarantine-* deletes after 30d.
ism: snapshot repository ready.
ism: snapshot policy netops-daily installed (schedule '30 1 * * *' UTC, keep 14, enabled=true).
ism: coverage check —
  ism: 9/9 netops indices managed
"""

ISM_LOG_HALF = """\
ism: waiting for OpenSearch at http://opensearch:9200 ...
ism: installing retention policy (delete after 14d) ...
ism: WARNING policy PUT did not take:
"""

ISM_LOG_WARN = ISM_LOG_OK + "ism: ERROR snapshot repository NOT registered: {}\n"


def _run_b3(oneshot_rc: int, ism_log: str) -> list[str]:
    """Execute the REAL B3 block with its collaborators stubbed.

    `record`, `run_oneshot`, `dkr`, `have_time` and `oneline` are replaced so
    the block runs offline; everything the block itself does — including which
    verdicts it records — is the shipped code.
    """
    import os
    import subprocess
    stub = (
        "set -euo pipefail\n"
        'OPENSEARCH_CID="cid-opensearch"\n'
        'PROJECT="netops"\n'
        'ONESHOT_CID=""\n'
        'have_time() { return 0; }\n'
        'deadline_skip() { printf "SKIP\\tREQUIRED\\t%s\\n" "$1"; }\n'
        'record() { printf "%s\\t%s\\t%s\\t%s\\n" "$1" "$2" "$3" "$4"; }\n'
        'oneline() { printf "%s" "$1" | tr "\\n" " " | cut -c1-"${2:-220}"; }\n'
        'run_oneshot() { ONESHOT_CID="cid-oneshot"; return "$ONESHOT_RC"; }\n'
        'dkr() { if [ "$1" = "logs" ]; then printf "%s" "$ISM_LOG"; return 0; fi; return 0; }\n'
    )
    r = subprocess.run(["bash", "-c", stub + _b3_block()],
                       capture_output=True, text=True, timeout=30, check=False,
                       env={**os.environ, "ONESHOT_RC": str(oneshot_rc),
                            "ISM_LOG": ism_log})
    assert r.returncode == 0, f"B3 block aborted: {r.stderr}"
    return [ln for ln in (r.stdout + r.stderr).splitlines() if "\t" in ln]


def test_b3_records_a_verdict_when_the_bootstrap_succeeds() -> None:
    """The regression. A successful ISM bootstrap must leave a PASS row."""
    rows = _run_b3(0, ISM_LOG_OK)
    assert rows, (
        "a SUCCESSFUL opensearch-init bootstrap recorded no verdict at all — "
        "a passing B3 is indistinguishable from one that never ran")
    verdict, cls, label, detail = rows[0].split("\t", 3)
    assert verdict == "PASS" and cls == "REQUIRED", rows
    assert label.startswith("B3"), rows
    assert "retention" in detail and "exit code" in detail, (
        "the verdict must say what it verified, and that it was not the exit "
        f"code: {detail}")


def test_b3_fails_when_the_bootstrap_exits_zero_halfway_through() -> None:
    """Exit 0 is not the verdict: apply-ism.sh stopping after the first PUT
    leaves indices with no retention policy, which is the disk-fill path."""
    rows = _run_b3(0, ISM_LOG_HALF)
    assert rows, "no verdict recorded"
    verdict, cls, _label, detail = rows[0].split("\t", 3)
    assert verdict == "FAIL" and cls == "REQUIRED", rows
    assert "quarantine retention applied" in detail and "coverage check" in detail, (
        f"the FAIL must name the steps that never reported: {detail}")


def test_b3_fails_when_the_log_cannot_be_read() -> None:
    """§16.1: an unreadable check is not a passed check."""
    rows = _run_b3(0, "")
    verdict, cls, _label, detail = rows[0].split("\t", 3)
    assert verdict == "FAIL" and cls == "REQUIRED", rows
    assert "could not be read" in detail, detail


def test_b3_downgrades_to_advisory_when_apply_ism_reported_a_problem() -> None:
    """Every step completed, but the bootstrap named a problem of its own (no
    snapshot repository). Retention IS applied, so this is not a required
    failure — but it must not vanish into a bare PASS either."""
    rows = _run_b3(0, ISM_LOG_WARN)
    verdict, cls, _label, detail = rows[0].split("\t", 3)
    assert verdict == "ADVISORY" and cls == "ADVISORY", rows
    assert "snapshot repository NOT registered" in detail, detail


def test_b3_leaves_the_failure_verdict_to_run_oneshot() -> None:
    """When the one-shot itself fails, run_oneshot has already recorded the
    FAIL; B3 must not double-report."""
    assert _run_b3(1, "") == [], (
        "B3 recorded a second row for a failure run_oneshot already recorded")


def test_b3_reads_the_one_shot_container_it_actually_started() -> None:
    """The verdict has to come from THIS run's output. run_oneshot publishes
    the container id for exactly that reason."""
    src = _script()
    assert "ONESHOT_CID" in src
    m = re.search(r"run_oneshot\(\)\s*\{(.*?)\n\}", src, re.S)
    assert m and 'ONESHOT_CID="$cid"' in m.group(1), (
        "run_oneshot no longer publishes the container id it started")
    assert 'ONESHOT_CID=""' in m.group(1), (
        "it must be cleared on entry, or a later step could judge an earlier "
        "one-shot's log")


# --- behavioural: run the real helpers out of the real script ---------------

def _source_helpers(extra: str = "") -> str:
    """Run a snippet with deploy-qualify.sh's Q6 helpers in scope.

    The helpers are extracted from the shipped file rather than restated, so a
    change to them is a change to what is tested.
    """
    src = _script()
    start = src.index("stamp_acl_marker() {")
    end = src.index("# Is the ACL matrix already applied?")
    return "set -euo pipefail\n" + src[start:end] + "\n" + extra


def _run_bash(body: str, env: dict | None = None) -> str:
    import os
    import subprocess
    res = subprocess.run(["bash", "-c", body], capture_output=True, text=True,
                         env={**os.environ, **(env or {})}, timeout=30,
                         check=False)
    assert res.returncode == 0, f"bash failed: {res.stderr}"
    return res.stdout


def _parse_ratio(lane: str, total: str, stuck: str) -> str:
    src = _script()
    start = src.index("parse_ratio_detail() {")
    end = src.index('if [ "$METRICS_OK" -eq 0 ]; then\n  record SKIP ADVISORY "Q10')
    helpers = ("set -euo pipefail\n"
               "num_gt() { awk -v a=\"$1\" -v b=\"$2\" 'BEGIN { exit !(a + 0 >  b + 0) }'; }\n"
               + src[start:end])
    return _run_bash(helpers + f'\nparse_ratio_detail "{lane}" "{total}" "{stuck}"')


def test_q10_reads_the_value_of_the_status_per_lane() -> None:
    out = _parse_ratio("syslog", "1000", "30")
    assert out.startswith("syslog: 97.0% parsed of 1000 records")
    assert "understood" not in out


def test_q10_calls_a_stuck_lane_what_it_is() -> None:
    out = _parse_ratio("syslog", "119000", "119000")
    assert "0.0% parsed of 119000" in out and "almost nothing" in out
    assert "almost nothing" in _parse_ratio("snmptrap", "1000", "990")
    assert "almost nothing" not in _parse_ratio("snmptrap", "1000", "989")


def test_q10_no_records_is_not_a_percentage() -> None:
    out = _parse_ratio("snmptrap", "0", "0")
    assert "no records" in out and "%" not in out


def test_q10_is_advisory_and_absent_is_not_healthy() -> None:
    src = _script()
    block = src[src.index("# --- Q10 (ADVISORY)"):src.index("# FINAL BLOCK")]
    assert "record FAIL" not in block, "parse coverage must never fail a deploy"
    assert "record PASS" not in block, "a reading is reported, not passed"
    assert "UNKNOWN, not healthy" in block
    assert "Q10" in src[:src.index("EOF\n}")], "Q10 is not documented in --help"


def test_q10_treats_only_an_empty_result_as_no_unparsed_lines() -> None:
    """A transport failure read as zero would report a lane as fully parsed."""
    src = _script()
    block = src[src.index("# --- Q10 (ADVISORY)"):src.index("# FINAL BLOCK")]
    assert "*'empty result set'*) q10_stuck=0" in block
    assert "2>/dev/null" not in block, "the reason must be read, not discarded (§16.1)"
    # The match must keep tracking the message vm_scalar really prints.
    assert "empty result set" in src[src.index("vm_scalar() {"):src.index("vm_labels() {")]


def _policy(now: str, week: str) -> str:
    src = _script()
    start = src.index("engine_policy_detail() {")
    return _run_bash("set -euo pipefail\n"
                     "num_ge() { awk -v a=\"$1\" -v b=\"$2\" 'BEGIN { exit !(a + 0 >= b + 0) }'; }\n"
                     + src[start:src.index("\n}\n", start) + 3] + f'engine_policy_detail "noise rule" "{now}" "{week}"')


def test_q14_says_when_a_policy_was_lost() -> None:
    """2026-12-20: a deploy switched the noise rule off and nothing said so."""
    assert _policy("1", "1") == "noise rule: ON"
    assert _policy("0", "0") == "noise rule: off"
    assert "OFF NOW, but it was ON" in _policy("0", "1")
    assert "could not be read" in _policy("0", "")  # unread is not "never on"


def test_duration_seconds_understands_dockers_since_syntax() -> None:
    out = _run_bash(_source_helpers(
        'for d in 20m 2h 90s 1h30m 10m30s abc 3d ""; do '
        'printf "%s=[%s]\\n" "$d" "$(duration_seconds "$d")"; done'))
    assert "20m=[1200]" in out and "2h=[7200]" in out and "90s=[90]" in out
    assert "1h30m=[5400]" in out and "10m30s=[630]" in out
    # Anything it does not fully understand yields nothing, so the caller keeps
    # the literal string and the pre-existing behaviour instead of guessing.
    assert "abc=[]" in out and "3d=[]" in out


def test_marker_round_trip_and_malformed_markers_read_as_unknown(tmp_path) -> None:
    marker = tmp_path / "data" / ".kafka-acls-applied"
    body = _source_helpers(
        'stamp_acl_marker\n'
        'printf "roundtrip=[%s]\\n" "$(acl_applied_epoch)"\n'
        'printf "garbage\\n" > "$ACL_MARKER_FILE"\n'
        'printf "malformed=[%s]\\n" "$(acl_applied_epoch)"\n'
        'printf "applied_epoch=not-a-number\\n" > "$ACL_MARKER_FILE"\n'
        'printf "nonnumeric=[%s]\\n" "$(acl_applied_epoch)"\n'
        'rm -f "$ACL_MARKER_FILE"\n'
        'printf "absent=[%s]\\n" "$(acl_applied_epoch)"\n')
    out = _run_bash(body, env={
        "ACL_MARKER_FILE": str(marker), "LOG_WINDOW": "20m"})
    assert re.search(r"roundtrip=\[\d{10}\]", out), out
    assert "malformed=[]" in out and "nonnumeric=[]" in out and "absent=[]" in out


# ---------------------------------------------------------------------------
# Tracker 353 — Q2c: prove CONSUMPTION, not membership.
#
# 2026-10-17: netops-router-applogs read nothing for over an hour (lag 22,643,
# KafkaConsumerStalled) while its group member stayed joined, so "Q2 router
# consumers joined" PASSED during the stall. Vector 0.40's kafka source loses
# its per-partition consumer task across a rebalance (upstream
# vectordotdev/vector#22006, open; reported still present on 0.54/0.55) and the
# member keeps heartbeating. Q2c judges every (group, topic, partition) from
# the broker's committed and end offsets instead. These tests run the SHIPPED
# functions and the SHIPPED block, extracted from the script, not a restatement.
# ---------------------------------------------------------------------------

def _q2c_block() -> str:
    src = _script()
    start = src.index("# --- Q2c: every consumer group is CONSUMING")
    end = src.index("# --- Q3:", start)
    return src[start:end]


def _q2c_judge(rows: list[tuple], final: int = 0, minobs: int = 120,
               grace: int = 60, tol: int = 100) -> dict[tuple, tuple[str, str]]:
    """Run the real q2c_judge over (epoch, group, topic, partition, C, E) rows."""
    import subprocess
    block = _q2c_block()
    fn = block[block.index("q2c_judge() {"):block.index("q2c_numeric_ok=1")]
    data = "\n".join("\t".join(str(x) for x in r) for r in rows) + "\n"
    res = subprocess.run(
        ["bash", "-c", "set -euo pipefail\n" + fn +
         f"\nq2c_judge {minobs} {grace} {tol} {final}"],
        input=data, capture_output=True, text=True, timeout=30, check=False)
    assert res.returncode == 0, res.stderr
    out = {}
    for ln in res.stdout.splitlines():
        g, t, p, verdict, detail = ln.split("\t", 4)
        out[(g, t, p)] = (verdict, detail)
    return out


def _series(group: str, topic: str, part: str, t0: int, step: int,
            committed: list[int], end: list[int]) -> list[tuple]:
    return [(t0 + i * step, group, topic, part, c, e)
            for i, (c, e) in enumerate(zip(committed, end))]


APP = ("netops-router-applogs", "netops.applogs", "0")


def test_q2c_the_2026_10_17_wedge_is_a_failure() -> None:
    """Records keep arriving, the committed offset never moves, the member is
    joined: the exact shape Q2 passed. It must be STALLED."""
    rows = _series(*APP, 1000, 10, [5000] * 19, [5000 + 40 * i for i in range(19)])
    verdict, detail = _q2c_judge(rows)[APP]
    assert verdict == "STALLED", detail
    assert "committed offset stayed at 5000" in detail and "lag now 720" in detail


def test_q2c_a_moving_consumer_passes() -> None:
    rows = _series(*APP, 1000, 10, [5000 + 30 * i for i in range(4)],
                   [5040 + 30 * i for i in range(4)])
    assert _q2c_judge(rows)[APP][0] == "CONSUMING"


def test_q2c_one_wedged_partition_cannot_hide_behind_a_moving_sibling() -> None:
    """Nothing is summed: Vector's bug is per PARTITION task."""
    p1 = ("netops-router-applogs", "netops.applogs", "1")
    rows = (_series(*APP, 1000, 10, [100 + 9 * i for i in range(19)],
                    [110 + 9 * i for i in range(19)])
            + _series(*p1, 1000, 10, [700] * 19, [700 + 5 * i for i in range(19)]))
    out = _q2c_judge(rows)
    assert out[APP][0] == "CONSUMING"
    assert out[p1][0] == "STALLED", out[p1]


def test_q2c_an_idle_lane_is_not_a_failure() -> None:
    """No input + no backlog is a quiet lane — but only after MIN_OBSERVE."""
    rows = _series(*APP, 1000, 10, [800] * 13, [800] * 13)
    assert _q2c_judge(rows)[APP][0] == "IDLE"
    assert _q2c_judge(rows[:6])[APP][0] == "PENDING", (
        "60 s of quiet is not yet proof of an idle lane")


def test_q2c_idle_tolerates_a_small_uncommitted_tail() -> None:
    """correlation commits every 100 records or 5 s, on the NEXT record, so a
    quiet lane can rest with a few uncommitted offsets."""
    rows = _series(*APP, 1000, 10, [800] * 13, [899] * 13)
    assert _q2c_judge(rows, tol=100)[APP][0] == "IDLE"


def test_q2c_a_consumer_sitting_on_a_backlog_is_frozen() -> None:
    """Input stopped, but 22k records are unread and nothing commits: the
    wedge after its producer went quiet. Not idle."""
    rows = _series(*APP, 1000, 10, [1000] * 13, [23643] * 13)
    verdict, detail = _q2c_judge(rows)[APP]
    assert verdict == "FROZEN", detail
    assert "22643 records still unread" in detail


def test_q2c_records_inside_the_grace_period_are_not_a_stall() -> None:
    """A record that lands in the last seconds has not had time to be
    committed (5 s cadence + a 30 s scrape). Before the end it keeps the poll
    open; at the end it is judged on the quiet part of the window."""
    end = [800] * 16 + [805, 805, 805]       # arrives 30 s before the last sample
    rows = _series(*APP, 1000, 10, [800] * 19, end)
    assert _q2c_judge(rows, final=0)[APP][0] == "PENDING"
    verdict, detail = _q2c_judge(rows, final=1)[APP]
    assert verdict == "IDLE", detail
    assert "too recent" in detail


def test_q2c_a_rewound_group_is_rebaselined_not_read_as_progress() -> None:
    """A committed offset moving BACKWARDS (group reset) must neither count as
    consumption nor carry the old baseline."""
    rows = _series(*APP, 1000, 10, [900] * 5 + [100] * 14, [900] * 19)
    verdict, detail = _q2c_judge(rows)[APP]
    assert verdict == "FROZEN", detail       # 800 unread after the reset
    rows_ok = _series(*APP, 1000, 10, [900] * 5 + [100] * 14, [100] * 19)
    assert _q2c_judge(rows_ok)[APP][0] == "IDLE"


def test_q2c_a_partition_that_never_committed_while_data_arrives_is_stalled() -> None:
    rows = _series(*APP, 1000, 10, [-1] * 19, [10 * i for i in range(19)])
    verdict, detail = _q2c_judge(rows)[APP]
    assert verdict == "STALLED" and "never committed" in detail, detail


def _vm_rows_fn() -> str:
    block = _q2c_block()
    return block[block.index("vm_rows() {"):block.index("# One observation:")]


def test_q2c_vm_rows_parses_a_real_victoriametrics_body() -> None:
    body = ('{"status":"success","data":{"resultType":"vector","result":['
            '{"metric":{"__name__":"kafka_consumergroup_current_offset",'
            '"consumergroup":"netops-router-applogs","instance":"kafka-exporter:9308",'
            '"job":"kafka","partition":"0","topic":"netops.applogs"},'
            '"value":[1731400000,"5000"]},'
            '{"metric":{"consumergroup":"netops-correlation","partition":"11",'
            '"topic":"netops.syslog"},"value":[1731400000,"1.2e+06"]},'
            '{"metric":{"consumergroup":"no-partition-label","topic":"x"},'
            '"value":[1731400000,"7"]}]},"stats":{"seriesFetched":"3"}}')
    out = _run_bash(
        "set -euo pipefail\n"
        'oneline() { printf "%s" "$1"; }\n'
        'vm_body() { printf "%s" "$BODY"; }\n' + _vm_rows_fn() +
        "\nvm_rows q consumergroup topic partition\n", env={"BODY": body})
    assert out.splitlines() == [
        "netops-router-applogs\tnetops.applogs\t0\t5000",
        "netops-correlation\tnetops.syslog\t11\t1.2e+06",
    ], out


def test_q2c_vm_rows_refuses_a_non_success_body() -> None:
    import subprocess
    res = subprocess.run(
        ["bash", "-c", "set -euo pipefail\n"
         'oneline() { printf "%s" "$1"; }\n'
         "vm_body() { printf '{\"status\":\"error\",\"error\":\"bad\"}'; }\n"
         + _vm_rows_fn() + "\nvm_rows q topic partition\n"],
        capture_output=True, text=True, timeout=30, check=False)
    assert res.returncode != 0 and "non-success" in res.stderr, res


# --- the whole Q2c block, end to end, on a fake clock -----------------------

_Q2C_HARNESS = r'''
set -euo pipefail
METRICS_OK=1; EXPORTER_CID=exp; C_SKIP=''; C_OFF=''
POLL_INTERVAL=10
T0=1000000
echo "$T0" > "$CLK"
date() { if [ "${1:-}" = "+%s" ]; then cat "$CLK"; else command date "$@"; fi; }
sleep() { echo $(( $(cat "$CLK") + $1 )) > "$CLK"; }
DEADLINE=$(( T0 + 300 )); GLOBAL_DEADLINE=$(( T0 + 900 ))
have_time() { return 0; }
deadline_skip() { printf 'SKIP\tREQUIRED\t%s\tdeadline\n' "$1"; }
record() { printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4"; }
warn() { printf 'WARN %s\n' "$*" >&2; }
oneline() { printf '%s' "$1" | tr '\n' ' ' | cut -c1-"${2:-220}"; }
is_num() { grep -qE '^[+-]?([0-9]+\.?[0-9]*|\.[0-9]+)([eE][+-]?[0-9]+)?$' <<<"$1"; }
num_gt() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a + 0 > b + 0) }'; }
vm_scalar() { printf '%s' "${FRESH_AGE:-5}"; }
# Offsets are a function of elapsed fake time t, per SCENARIO.
vm_body() {
  local t c1 e1 c2 e2
  t=$(( $(cat "$CLK") - T0 ))
  case "$SCENARIO" in
    wedge)   c1=5000;                e1=$(( 5000 + 4 * t )); c2=$(( 900 + t )); e2=$(( 903 + t )) ;;
    healthy) c1=$(( 5000 + 4 * t )); e1=$(( 5010 + 4 * t )); c2=$(( 900 + t )); e2=$(( 903 + t )) ;;
    idle)    c1=5000;                e1=5000;                c2=900;            e2=900 ;;
  esac
  case "$1" in
    *consumergroup_current_offset*)
      printf '{"status":"success","data":{"result":[{"metric":{"consumergroup":"netops-router-applogs","partition":"0","topic":"netops.applogs"},"value":[1,"%s"]},{"metric":{"consumergroup":"netops-correlation","partition":"0","topic":"netops.syslog"},"value":[1,"%s"]}]}}' "$c1" "$c2" ;;
    *topic_partition_current_offset*)
      printf '{"status":"success","data":{"result":[{"metric":{"partition":"0","topic":"netops.applogs"},"value":[1,"%s"]},{"metric":{"partition":"0","topic":"netops.syslog"},"value":[1,"%s"]}]}}' "$e1" "$e2" ;;
  esac
}
'''


def _run_q2c(scenario: str, tmp_path, extra: str = "", **env) -> list[list[str]]:
    import subprocess
    res = subprocess.run(
        ["bash", "-c", _Q2C_HARNESS + extra + _q2c_block()],
        capture_output=True, text=True, timeout=60, check=False,
        env={"PATH": "/usr/bin:/bin", "SCENARIO": scenario,
             "CLK": str(tmp_path / "clock"), **env})
    assert res.returncode == 0, f"Q2c block aborted: {res.stderr}"
    rows = [ln.split("\t") for ln in res.stdout.splitlines()
            if ln.startswith(("PASS\t", "FAIL\t", "SKIP\t"))]
    assert len(rows) == 1, f"Q2c must record exactly one verdict: {res.stdout}"
    return rows


def _elapsed(tmp_path) -> int:
    return int((tmp_path / "clock").read_text()) - 1000000


def test_q2c_block_fails_the_wedge_and_names_the_lane(tmp_path) -> None:
    (verdict, cls, label, detail), = _run_q2c("wedge", tmp_path)
    assert (verdict, cls) == ("FAIL", "REQUIRED"), detail
    assert label.startswith("Q2c")
    assert "STALLED netops-router-applogs[0] netops.applogs" in detail, detail
    assert "STALLED netops-correlation" not in detail, (
        "the moving correlation group must not be blamed")
    assert "vectordotdev/vector#22006" in detail


def test_q2c_block_passes_moving_consumers_early(tmp_path) -> None:
    (verdict, _cls, _label, detail), = _run_q2c("healthy", tmp_path)
    assert verdict == "PASS", detail
    assert "2 partition(s) consuming" in detail, detail
    assert _elapsed(tmp_path) < 60, "two moving groups must not wait out the window"


def test_q2c_block_passes_a_quiet_stack_only_after_watching_it(tmp_path) -> None:
    (verdict, _cls, _label, detail), = _run_q2c("idle", tmp_path)
    assert verdict == "PASS" and "2 idle" in detail, detail
    assert _elapsed(tmp_path) >= 120, "idle is only proven after DQ_Q2_MIN_OBSERVE"


def test_q2c_block_stale_exporter_is_a_skip_not_a_pass(tmp_path) -> None:
    """Frozen numbers from a dead exporter would read as idle lanes."""
    (verdict, cls, _label, detail), = _run_q2c("idle", tmp_path, FRESH_AGE="900")
    assert (verdict, cls) == ("SKIP", "REQUIRED"), detail
    assert "not current" in detail


def test_q2c_block_extends_a_spent_window_to_min_observe(tmp_path) -> None:
    """Earlier checks may have used up the shared window; Q2c still watches
    for MIN_OBSERVE (inside the global deadline) instead of judging nothing."""
    (verdict, cls, _label, detail), = _run_q2c("wedge", tmp_path, extra="DEADLINE=$T0\n")
    assert (verdict, cls) == ("FAIL", "REQUIRED"), detail
    assert _elapsed(tmp_path) >= 120


def test_q2c_block_never_overruns_the_global_deadline(tmp_path) -> None:
    """…but the extension is bounded: with no global budget left the partitions
    stay unjudged and that is a required SKIP, never a PASS."""
    (verdict, cls, _label, detail), = _run_q2c(
        "idle", tmp_path, extra="DEADLINE=$T0; GLOBAL_DEADLINE=$(( T0 + 40 ))\n")
    assert (verdict, cls) == ("SKIP", "REQUIRED"), detail
    assert "Not evaluated is not passed" in detail
    assert _elapsed(tmp_path) <= 40


def test_q2c_is_documented_and_reads_the_broker_not_vector() -> None:
    usage = _script()[:_script().index("EOF\n}")]
    assert "Q2c" in usage
    for knob in ("DQ_Q2_MIN_OBSERVE", "DQ_Q2_COMMIT_GRACE",
                 "DQ_Q2_IDLE_LAG_MAX", "DQ_Q2_MAX_STALENESS"):
        assert knob in usage, f"{knob} is not documented in --help"
    block = _q2c_block()
    # Vector's own lag gauge is wrong after the very glitch we are detecting
    # (upstream vectordotdev/vector#21134); the broker's offsets are the truth.
    assert "vector_kafka_consumer_lag" not in block
    assert "kafka_consumergroup_current_offset" in block
    assert "kafka_topic_partition_current_offset" in block


# --- Q11: monitored sources reporting (2026-11-15) -------------------------
#
# The lab gateway was down for 24 h on 2026-11-14: no device telemetry arrived
# on any lane and this gate still said QUALIFIED, because every other check
# proves the pipeline CAN move data, not that data is arriving. These tests run
# the shipped judge (sources_judge) on the shapes that matter.

NOW = 1794725000  # 2026-11-15 06:43 UTC


def _sources(dev: str, *lanes: str, window: str = "15") -> tuple[str, str]:
    src = _script()
    start = src.index("# fmt_utc: epoch seconds")
    end = src.index("# q11_lane: one lane's spec")
    helpers = ["set -euo pipefail"]
    for name in ("is_num() {", "num_gt() {"):
        helpers.append(next(l for l in src.splitlines() if l.startswith(name)))
    body = "\n".join(helpers) + "\n" + src[start:end]
    args = " ".join(f'"{a}"' for a in (str(NOW), window, dev, *lanes))
    out = _run_bash(body + f"\nsources_judge {args}")
    verdict, _, detail = out.partition("\t")
    return verdict, detail


def test_q11_devices_reporting_passes() -> None:
    verdict, detail = _sources("8", f"polling|1|{NOW - 30}", f"syslog|1|{NOW - 60}",
                               f"traps|1|{NOW - 120}", f"flows|1|{NOW - 60}")
    assert verdict == "PASS", detail
    assert "polling, syslog, traps, flows" in detail
    assert "quiet lanes" not in detail


def test_q11_one_lane_is_enough_and_the_quiet_ones_are_named() -> None:
    # A device that only sends syslog is reporting; the gate must not demand
    # every lane, but it must still say which ones are quiet.
    verdict, detail = _sources("3", f"polling|0|{NOW - 7200}", f"syslog|1|{NOW - 60}",
                               "traps|0|")
    assert verdict == "PASS", detail
    assert "on: syslog" in detail
    assert "polling silent since" in detail and "2h 0m ago" in detail
    assert "traps: nothing in the last 48 h" in detail


def test_q11_everything_silent_at_once_fails_and_points_at_the_path() -> None:
    # The 2026-11-14 shape: every lane stopped within the same minute a day ago.
    stop = NOW - 87000
    verdict, detail = _sources("8", f"polling|0|{stop}", f"syslog|0|{stop + 20}",
                               f"traps|0|{stop + 40}", f"flows|0|{stop}")
    assert verdict == "FAIL", detail
    assert "8 monitored device(s)" in detail and "last 15m" in detail
    assert "every lane stopped at the same time" in detail
    assert "gateway, route, firewall" in detail and "not the pipeline" in detail
    assert "1d 0h ago" in detail


def test_q11_lanes_dying_at_different_times_fail_without_the_path_hint() -> None:
    # Syslog died yesterday, polling an hour ago: that is not one path going
    # away, so the gate must not guess "gateway".
    verdict, detail = _sources("4", f"polling|0|{NOW - 3600}", f"syslog|0|{NOW - 90000}")
    assert verdict == "FAIL", detail
    assert "every lane stopped" not in detail


def test_q11_no_devices_is_not_a_failure() -> None:
    verdict, detail = _sources("0", "polling|0|", "syslog|0|")
    assert verdict == "NODEV", detail
    assert "fresh install" in detail


def test_q11_an_unreadable_store_is_unanswered_not_passed_or_failed() -> None:
    verdict, detail = _sources("8", "polling|?|", "syslog|?|", "traps|?|")
    assert verdict == "SKIP", detail
    assert "could be read" in detail
    verdict, detail = _sources("netops_monitored_devices_total: query transport failed",
                               f"syslog|1|{NOW}")
    assert verdict == "SKIP", detail
    assert "could not be read" in detail


def test_q11_an_unreadable_lane_is_never_counted_as_silent() -> None:
    verdict, detail = _sources("8", f"polling|0|{NOW - 600}", "flows|?|")
    assert verdict == "FAIL", detail
    assert "could not read: flows" in detail
    assert "flows silent" not in detail


def test_q11_is_required_and_no_devices_is_only_advisory() -> None:
    src = _script()
    block = src[src.index('Q11_LABEL="Q11'):src.index("# --- Q8 (ADVISORY)")]
    assert 'PASS)  record PASS REQUIRED "$Q11_LABEL"' in block
    assert 'FAIL)  record FAIL REQUIRED "$Q11_LABEL"' in block
    assert 'NODEV) record SKIP ADVISORY "$Q11_LABEL"' in block
    assert 'record SKIP REQUIRED "$Q11_LABEL" "$VICTORIA_SKIP_REASON"' in block
    usage = src[src.index("usage() {"):src.index("TIMEOUT_SEC=300")]
    assert "Q11 the MONITORED DEVICES are reporting" in usage
    assert "DQ_SOURCES_WINDOW" in usage


def test_q11_reads_lanes_where_data_enters_not_where_it_is_replayed() -> None:
    # A consumer draining a backlog must never look like fresh device traffic,
    # so the lanes read the aggregator's sources and goflow2's producer offsets.
    src = _script()
    block = src[src.index("probe_q11() {"):src.index("# --- Q8 (ADVISORY)")]
    assert 'component_id=\\"syslog_in\\"' in block
    assert 'component_id=\\"trap_in\\"' in block
    assert 'topic="netops.flows.raw"' in block
    assert "collector_targets_reachable" in block


# --- Q13: saved device logins readable (2026-12-13) ------------------------

API_START = NOW - 300


def _logins(started: object, sampled: object, up: object, saved: object, bad: object) -> tuple[str, str]:
    src = _script()
    helpers = [next(l for l in src.splitlines() if l.startswith(n)) for n in ("is_num() {", "num_gt() {")]
    start = src.index("logins_judge() {")
    body = "\n".join(["set -euo pipefail", *helpers, src[start:src.index("\n}\n", start) + 3]])
    args = " ".join(f'"{a}"' for a in (started, sampled, up, saved, bad))
    verdict, _, detail = _run_bash(f"{body}\nlogins_judge {args}").partition("\t")
    return verdict, detail


def test_q13_fails_when_saved_logins_cannot_be_opened() -> None:
    verdict, detail = _logins(API_START, NOW, 1, 3, 3)
    assert verdict == "FAIL", detail
    assert "3 of 3" in detail
    # The counts do not exist when the store is down; that must not become a wait.
    verdict, detail = _logins(API_START, NOW, 0, "", "")
    assert verdict == "FAIL", detail


def test_q13_passes_when_every_login_opens_or_none_is_saved() -> None:
    assert _logins(API_START, NOW, 1, 3, 0)[0] == "PASS"
    verdict, detail = _logins(API_START, NOW, 1, 0, 0)
    assert verdict == "PASS" and "no device login is saved" in detail


def test_q13_never_judges_the_previous_apis_sample_or_an_unread_value() -> None:
    assert _logins(API_START, API_START - 20, 1, 3, 0)[0] == "WAIT"
    for args in (("", NOW, 1, 3, 0), (API_START, "", 1, 3, 0), (API_START, NOW, "", 3, 0),
                 (API_START, NOW, 1, "", 0), (API_START, NOW, 1, 3, "")):
        verdict, detail = _logins(*args)
        assert verdict == "WAIT", (args, detail)


def test_q13_is_required_and_an_unanswered_check_is_not_a_pass() -> None:
    src = _script()
    block = src[src.index('Q13_LABEL="Q13'):src.index("# --- Q8 (ADVISORY)")]
    assert 'FAIL) record FAIL REQUIRED "$Q13_LABEL"' in block
    assert '*)    record SKIP REQUIRED "$Q13_LABEL"' in block
    usage = src[src.index("usage() {"):src.index("TIMEOUT_SEC=300")]
    assert "Q13 the api can read the SAVED DEVICE LOGINS" in usage


# --- vm_body: a transport blip is retried before it becomes a SKIP ----------
# 2026-11-23: one 8 s wget timeout on a loaded host turned Q2c (required) into
# SKIPPED and the run INCOMPLETE while every engine was consuming.

def _vm_body_fn() -> str:
    s = _script()
    return s[s.index('VM_QUERY_ATTEMPTS="'):s.index("# On success: the first sample")]


_VM_BODY_HARNESS = r'''
set -euo pipefail
VICTORIA_CID=vm; C_SKIP=''; C_OFF=''
urlencode() { printf '%s' "$1"; }
oneline() { printf '%s' "$1" | tr '\n' ' ' | cut -c1-"${2:-220}"; }
remaining() { printf '%s' "${LEFT:-600}"; }
notice() { printf 'NOTICE %s\n' "$*" >&3; }
sleep() { echo "slept $1" >> "$LOG"; }
# Fake docker: fails the first $FAILS calls with $FAIL_MSG, then succeeds.
dkr() {
  local n; n=$(( $(cat "$CNT" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$CNT"
  if [ "$n" -le "${FAILS:-0}" ]; then printf '%s\n' "$FAIL_MSG" >&2; return 1; fi
  printf '{"status":"success","data":{"result":[{"metric":{},"value":[1,"42"]}]}}'
}
'''


def _run_vm_body(tmp_path, tail: str, **env):
    import subprocess
    return subprocess.run(
        ["bash", "-c", _VM_BODY_HARNESS + _vm_body_fn() + "\n" + tail],
        capture_output=True, text=True, timeout=30, check=False,
        env={"PATH": "/usr/bin:/bin", "CNT": str(tmp_path / "n"),
             "LOG": str(tmp_path / "log"),
             "FAIL_MSG": "wget: download timed out", **env})


def _calls(tmp_path) -> int:
    return int((tmp_path / "n").read_text())


def test_vm_body_retries_a_timeout_and_returns_the_body(tmp_path) -> None:
    res = _run_vm_body(tmp_path, 'exec 3>&2\nvm_body q\n', FAILS="2")
    assert res.returncode == 0, res
    assert res.stdout.startswith('{"status":"success"'), res.stdout
    assert _calls(tmp_path) == 3
    assert res.stderr.count("NOTICE") == 2 and "download timed out" in res.stderr
    slept = (tmp_path / "log").read_text().split()
    first, second = float(slept[1]), float(slept[3])
    assert 1.0 <= first < 2.0 and 2.0 <= second < 3.0, slept  # backoff + jitter


def test_a_recovered_retry_does_not_corrupt_a_captured_value(tmp_path) -> None:
    # vm_scalar callers capture `2>&1`; the retry notice must not land in it.
    tail = ('exec 3>"$LOG.fd3"\n'
            'v="$(vm_body q 2>&1)"\nprintf "%s" "$v"\n')
    res = _run_vm_body(tmp_path, tail, FAILS="1")
    assert res.returncode == 0, res
    assert "NOTICE" not in res.stdout and res.stdout.startswith('{"status"'), res.stdout
    assert "NOTICE" in (tmp_path / "log.fd3").read_text()


def test_vm_body_gives_up_after_the_attempt_cap_and_says_so(tmp_path) -> None:
    res = _run_vm_body(tmp_path, 'exec 3>&2\nvm_body q\n', FAILS="99")
    assert res.returncode != 0
    assert "download timed out" in res.stdout and "after 3 attempt(s)" in res.stdout
    assert _calls(tmp_path) == 3


def test_vm_body_does_not_retry_a_client_error(tmp_path) -> None:
    res = _run_vm_body(tmp_path, 'exec 3>&2\nvm_body q\n', FAILS="99",
                       FAIL_MSG="wget: server returned error: HTTP/1.1 400 Bad Request")
    assert res.returncode != 0 and "400" in res.stdout
    assert _calls(tmp_path) == 1


def test_vm_body_never_retries_past_the_global_budget(tmp_path) -> None:
    res = _run_vm_body(tmp_path, 'exec 3>&2\nvm_body q\n', FAILS="99", LEFT="10")
    assert res.returncode != 0 and "no budget left to retry" in res.stdout
    assert _calls(tmp_path) == 1


def test_fd3_is_opened_before_any_helper_can_use_it() -> None:
    s = _script()
    assert s.index("exec 3>&2") < s.index("vm_body() {")


# --- one-shot recreate debris (2026-11-23) ----------------------------------
# A `compose up --force-recreate` killed mid-way leaves `<12-hex>_<name>` behind
# and every later recreate of that service fails. run_oneshot sweeps it first.

def _sweep_fn() -> str:
    s = _script()
    return s[s.index("oneshot_sweep_recreate_debris() {"):s.index("# Run a `restart: \"no\"` one-shot")]


def _run_sweep(tmp_path, rows: str, list_rc: int = 0):
    import subprocess
    harness = r'''
set -euo pipefail
PROJECT=netops
warn() { printf 'WARN %s\n' "$*"; }
oneline() { printf '%s' "$1" | tr '\n' ' ' | cut -c1-"${2:-220}"; }
dkr() {
  if [ "$1" = ps ]; then
    [ "$LIST_RC" = 0 ] || { echo "Cannot connect to the Docker daemon" >&2; return 1; }
    printf '%s' "$ROWS"; return 0
  fi
  if [ "$1" = rm ]; then echo "$3" >> "$RMLOG"; return 0; fi
  return 99
}
'''
    return subprocess.run(
        ["bash", "-c", harness + _sweep_fn() + '\noneshot_sweep_recreate_debris B3 opensearch-init\n'],
        capture_output=True, text=True, timeout=30, check=False,
        env={"PATH": "/usr/bin:/bin", "ROWS": rows, "LIST_RC": str(list_rc),
             "RMLOG": str(tmp_path / "rm.log")})


def _removed(tmp_path) -> list[str]:
    p = tmp_path / "rm.log"
    return p.read_text().split() if p.exists() else []


def test_recreate_debris_is_removed_and_said(tmp_path) -> None:
    rows = ("f63c3d19bb11 f63c3d19bb11_netops-opensearch-init-1 created\n"
            "aaaa11112222 netops-opensearch-init-1 exited\n")
    res = _run_sweep(tmp_path, rows)
    assert res.returncode == 0, res
    assert _removed(tmp_path) == ["f63c3d19bb11"], "only the renamed debris goes"
    assert "killed mid-way" in res.stdout and "f63c3d19bb11_netops-opensearch-init-1" in res.stdout


def test_the_real_one_shot_and_a_running_container_are_left_alone(tmp_path) -> None:
    rows = ("aaaa11112222 netops-opensearch-init-1 exited\n"
            "0123456789ab 0123456789ab_netops-opensearch-init-1 running\n")
    res = _run_sweep(tmp_path, rows)
    assert res.returncode == 0 and _removed(tmp_path) == [], res


def test_a_failed_listing_is_said_not_swallowed(tmp_path) -> None:
    res = _run_sweep(tmp_path, "", list_rc=1)
    assert res.returncode == 0
    assert "could not list opensearch-init containers" in res.stdout and "Docker daemon" in res.stdout
    assert _removed(tmp_path) == []


def test_run_oneshot_sweeps_before_it_recreates() -> None:
    s = _script()
    body = s[s.index("run_oneshot() {"):]
    assert body.index("oneshot_sweep_recreate_debris") < body.index("up -d --no-deps --force-recreate")


# --- Q12: post-quantum hybrid key exchange at the HTTPS front door ----------
#
# The transcripts below are REAL `openssl s_client -brief` output (OpenSSL
# 3.5.4, the apache/kafka 4.1.1 image's CLI) against nginx 1.30.9 / OpenSSL
# 3.5.10 with tls.conf.example, captured 2026-12-10. pq_group must read the
# negotiated group out of exactly this shape.

_S_HYBRID = """Connecting to 172.27.0.2
depth=0 CN=localhost
verify error:num=18:self-signed certificate
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Peer certificate: CN=localhost
Hash used: SHA256
Signature type: rsa_pss_rsae_sha256
Verification error: self-signed certificate
Negotiated TLS1.3 group: X25519MLKEM768
DONE"""

_S_P256 = _S_HYBRID.replace("Negotiated TLS1.3 group: X25519MLKEM768",
                            "Peer Temp Key: ECDH, prime256v1, 256 bits")

_S_TLS12 = """Connecting to 172.27.0.2
depth=0 CN=localhost
verify error:num=18:self-signed certificate
CONNECTION ESTABLISHED
Protocol version: TLSv1.2
Ciphersuite: ECDHE-RSA-AES128-GCM-SHA256
Peer certificate: CN=localhost
Hash used: SHA256
Signature type: rsa_pss_rsae_sha256
Verification error: self-signed certificate
Supported Elliptic Curve Point Formats: uncompressed:ansiX962_compressed_prime:ansiX962_compressed_char2
Peer Temp Key: X25519, 253 bits
DONE"""

_S_REFUSED = """Connecting to 172.27.0.3
288BF5881D7F0000:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:ssl/record/rec_layer_s3.c:916:SSL alert number 40"""


def _q12_helpers() -> str:
    """deploy-qualify.sh's Q12 helpers, out of the shipped file, plus the two
    generic helpers they lean on (redact/oneline)."""
    src = _script()
    redact = src[src.index("redact() {"):src.index("# One-line, length-capped")]
    oneline = next(l for l in src.splitlines() if l.startswith("oneline()"))
    q12 = src[src.index("pq_parse_mode() {"):src.index("PQ_IMAGE=''")]
    return "set -euo pipefail\n" + redact + oneline + "\n" + q12


def _q12(call: str, env: dict | None = None) -> str:
    return _run_bash(_q12_helpers() + "\n" + call, env)


def test_q12_reads_the_negotiated_group_from_real_transcripts() -> None:
    assert _q12('pq_group "$T"', {"T": _S_HYBRID}) == "ok:X25519MLKEM768"
    assert _q12('pq_group "$T"', {"T": _S_P256}) == "ok:prime256v1"
    assert _q12('pq_group "$T"', {"T": _S_TLS12}) == "ok:X25519"
    refused = _q12('pq_group "$T"', {"T": _S_REFUSED})
    assert refused == "fail:refused: ssl/tls alert handshake failure", refused


def test_q12_a_failure_is_never_explained_by_the_self_signed_notice() -> None:
    # A handshake that dies AFTER the certificate arrived must not be reported
    # as "verify error … self-signed certificate" — that line is on every probe.
    t = "depth=0 CN=localhost\nverify error:num=18:self-signed certificate\nwrite:errno=104"
    assert "self-signed" not in _q12('pq_group "$T"', {"T": t})
    assert _q12('pq_group ""').startswith("fail:no handshake")


def test_q12_parses_the_knob_exactly_like_go_and_the_entrypoint() -> None:
    cases = {"": "hybrid", "hybrid": "hybrid", "HYBRID": "hybrid",
             "deferred": "deferred", "DEFERRED": "deferred", "  Deferred ": "deferred",
             "Deferd": "invalid", "off": "invalid", "false": "invalid",
             "def erred": "invalid"}
    for raw, want in cases.items():
        got = _q12('pq_parse_mode "$V"', {"V": raw})
        assert got == want, f"TLS_PQ_KEX={raw!r}: {got} != {want}"


def _judge(mode: str, hyb: str, cls: str, t12: str) -> tuple[str, str, str]:
    out = _q12(f'pq_judge "{mode}" "{hyb}" "{cls}" "{t12}"')
    head, _, detail = out.partition("\t")
    verdict, _, klass = head.partition(" ")
    return verdict, klass, detail


def test_q12_hybrid_on_and_negotiated_passes_as_required() -> None:
    v, k, d = _judge("hybrid", "ok:X25519MLKEM768", "ok:X25519", "ok:X25519")
    assert (v, k) == ("PASS", "REQUIRED"), d
    assert "hybrid-only client: X25519MLKEM768" in d and "TLS 1.2 client: X25519" in d


def test_q12_a_classical_only_front_door_fails_by_default() -> None:
    # The pre-2026-12-10 state: OpenSSL 3.3, hybrid client gets handshake_failure.
    v, k, d = _judge("hybrid", "fail:refused: ssl/tls alert handshake failure",
                     "ok:X25519", "ok:X25519")
    assert (v, k) == ("FAIL", "REQUIRED"), d
    assert "REFUSED a post-quantum hybrid client" in d and "OpenSSL >= 3.5" in d


def test_q12_a_typo_in_the_knob_still_demands_the_hybrid() -> None:
    v, k, d = _judge("invalid", "ok:X25519MLKEM768", "ok:X25519", "ok:X25519")
    assert (v, k) == ("PASS", "REQUIRED") and "unrecognised value" in d
    v, k, _ = _judge("invalid", "fail:refused", "ok:X25519", "ok:X25519")
    assert (v, k) == ("FAIL", "REQUIRED")


def test_q12_deferred_makes_the_hybrid_leg_advisory_and_says_why() -> None:
    v, k, d = _judge("deferred", "fail:refused", "ok:X25519", "ok:X25519")
    assert (v, k) == ("ADVISORY", "ADVISORY"), d
    assert "TAC break-glass" in d and "OFF" in d
    # Knob set but the door is still hybrid: the break-glass did not apply.
    v, k, d = _judge("deferred", "ok:X25519MLKEM768", "ok:X25519", "ok:X25519")
    assert (v, k) == ("ADVISORY", "ADVISORY") and "did not apply" in d


def test_q12_classical_and_tls12_clients_are_required_whatever_the_knob() -> None:
    # Hybrids PREFERRED, never required (owner decision D1): a door that
    # refuses an ordinary client is broken in every mode, deferred included.
    for mode in ("hybrid", "deferred", "invalid"):
        v, k, d = _judge(mode, "ok:X25519MLKEM768", "fail:refused", "ok:X25519")
        assert (v, k) == ("FAIL", "REQUIRED") and "classical-only" in d, (mode, d)
        v, k, d = _judge(mode, "ok:X25519MLKEM768", "ok:X25519", "fail:refused")
        assert (v, k) == ("FAIL", "REQUIRED") and "TLS 1.2" in d, (mode, d)


def test_q12_a_client_that_never_ran_does_not_blame_the_front_door() -> None:
    """2026-12-13: a slow probe left its container behind, the next ones hit
    'container name already in use', and Q12 said the door refused a client."""
    v, k, d = _judge("hybrid", "ok:X25519MLKEM768", "unrun:could not start", "ok:X25519")
    assert (v, k) == ("SKIP", "REQUIRED") and "REFUSED" not in d, d
    # A real refusal still wins over a probe that did not run.
    assert _judge("hybrid", "unrun:x", "fail:refused", "ok:X25519")[0] == "FAIL"

    src = _script()
    fn = src[src.index("pq_leg() {"):src.index("Q12_LABEL=")]
    leg = (_q12_helpers() + "\nPQ_IMAGE=img\n" + fn
           + '\npq_openssl() { echo x >>"$N"; printf "%s" "$OUT"; return "$RC"; }\npq_leg h:1')
    import tempfile
    for rc, out, want, tries in (("125", "docker: Conflict", "unrun:the client could not start", 2),
                                 ("124", "", "unrun:no answer in 20 s", 2),
                                 ("1", _S_REFUSED, "fail:refused", 1),
                                 ("0", _S_HYBRID, "ok:X25519MLKEM768", 1)):
        with tempfile.NamedTemporaryFile("r") as n:
            got = _run_bash(leg, {"RC": rc, "OUT": out, "N": n.name})
            assert got.startswith(want), (rc, got)
            assert len(n.read().splitlines()) == tries, rc


def test_q12_every_probe_container_has_its_own_name() -> None:
    src = _script()
    fn = src[src.index("pq_openssl() {"):src.index("pq_short() {")]
    names = _run_bash('set -euo pipefail\nclamp() { echo "$1"; }\nbound() { echo "$6"; }\n' + fn
                      + '\na="$(pq_openssl img 5 version)"; b="$(pq_openssl img 5 version)"; echo "$a $b"').split()
    assert len(set(names)) == 2 and all(n.startswith("dq-pq-probe-") for n in names), names


def test_q3_small_lag_is_noise_and_a_frozen_engine_is_not() -> None:
    src = _script()
    fn = src[src.index("q3_judge() {"):src.index("Q3_OFFSET_EXPR=")]

    def judge(samples: str, moved: str) -> str:
        return _run_bash(fn + f'\nq3_judge "{samples}" "{moved}"').split()[0]

    assert judge("21 59 92", "2000") == "PASS"      # the 2026-12-13 false alarm
    assert judge("21 59 92", "0") == "FAIL"         # reads nothing
    assert judge("21 59 92", "") == "FAIL"          # unknown: as strict as before
    assert judge("900 2700 4500", "400") == "FAIL"  # slower than its input
    assert judge("4500 2700 2800", "400") == "PASS" # draining


def test_q12_only_openssl_3_5_or_later_can_be_the_client() -> None:
    def ok(v: str) -> bool:
        return _q12(f'if pq_openssl_ok "{v}"; then echo yes; else echo no; fi').strip() == "yes"
    assert ok("OpenSSL 3.5.4 30 Sep 2025 (Library: OpenSSL 3.5.4 30 Sep 2025)")
    assert ok("OpenSSL 3.6.0 1 Oct 2026") and ok("OpenSSL 4.0.1 1 Jan 2027")
    assert not ok("OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)")
    assert not ok("OpenSSL 3.3.3 11 Feb 2025")
    assert not ok("LibreSSL 3.9.2") and not ok("(failed) docker: No such image")


def _q12_block() -> str:
    src = _script()
    return src[src.index("# --- Q12: the HTTPS front door"):src.index("# --- Q11 (REQUIRED)")]


def test_q12_the_client_is_a_throwaway_never_pulled_never_exec() -> None:
    block = _q12_block()
    for flag in ("--rm", "--pull never", "--read-only", "--cap-drop ALL",
                 "no-new-privileges:true", "--entrypoint openssl"):
        assert flag in block, f"the probe container lost {flag}"
    assert "exec" not in re.sub(r"#.*", "", block).replace("exec'd", ""), (
        "Q12 must never exec into a stack container")
    assert "-groups X25519MLKEM768 -tls1_3" in block
    assert "-groups X25519 -tls1_3" in block and "-tls1_2" in block


def test_q12_is_wired_with_the_right_classes_and_documented() -> None:
    block = _q12_block()
    assert '[ "$q12_mode" = deferred ] && q12_class=ADVISORY' in block
    assert 'record SKIP ADVISORY "$Q12_LABEL" "no TLS front' in block, (
        "the declared-plaintext baseline is not a failure")
    assert "grep -qx '/etc/nginx/conf.d/tls.conf'" in block, (
        "the TLS front is detected from what compose.tls.yml mounts")
    usage = _script()[_script().index("usage() {"):_script().index("TIMEOUT_SEC=300")]
    assert "Q12 the HTTPS front door negotiates post-quantum HYBRID" in usage
    assert "DQ_PQ_PROBE_IMAGE" in usage and "DQ_TLS_TARGET" in usage


def test_q12_a_killed_probe_container_is_removed_by_name() -> None:
    """`timeout` kills the docker CLI, not the container it started (the
    2026-09-03 orphan shape). The probe is named, and removed by that name
    when the bound fires — with the removal's failure reported."""
    src = _script()
    fn = src[src.index("pq_openssl() {"):src.index("pq_resolve_tool() {")]
    assert 'docker run --rm --name "$name"' in fn
    assert '[ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]' in fn
    assert 'dkr rm -f "$name"' in fn and "could not be removed" in fn
