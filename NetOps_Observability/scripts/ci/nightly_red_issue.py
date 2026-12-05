#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""nightly_red_issue.py — a red scheduled run opens (or comments on) an issue.

WHY. `scale-miniladder-nightly` was red 98 of its first 100 nights, and from
2026-10-04 to 2026-12-05 nobody noticed: a failed scheduled run notifies only
the person who last edited the cron line, and the Actions page is not a place
anyone looks unprompted. A red nightly that nobody sees is not a gate.

So every nightly ends with a `report-red` job that runs this on failure of a
SCHEDULED run. It keeps ONE open issue per workflow (title
"nightly red: <workflow>", label `nightly-red`): the first red night opens it,
every later red night comments on it with that night's run, so the trail of
consecutive red nights is visible in one place. Closing the issue is the
owner's act — a green night does not close it, because "it passed once" is not
"it is fixed".

Input (env, all set by Actions): GH_TOKEN, GITHUB_REPOSITORY, GITHUB_RUN_ID,
GITHUB_SERVER_URL, GITHUB_WORKFLOW, GITHUB_SHA. Optional `--detail` text (e.g.
the harness's failing phases) rides in the body.

Every `gh` call is bounded and its stderr is reported; a failure to file the
issue exits non-zero so the report-red job itself goes red (§16.1 — the alert
path must not fail silently).
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections.abc import Callable

GH_TIMEOUT_S = 60
LABEL_COLOR = "B60205"
LABEL_DESCRIPTION = "A scheduled (nightly) workflow run failed"
FAILED = {"failure", "cancelled", "timed_out", "startup_failure"}

Runner = Callable[[list[str], str | None], tuple[int, str, str]]


class GhError(RuntimeError):
    """A gh call failed; the message carries the command and its stderr."""


def run_gh(args: list[str], stdin: str | None = None) -> tuple[int, str, str]:
    try:
        p = subprocess.run(["gh", *args], input=stdin, capture_output=True,
                           text=True, timeout=GH_TIMEOUT_S, check=False)
    except FileNotFoundError:
        return 127, "", "gh: command not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"gh {args[0]} timed out after {GH_TIMEOUT_S}s"
    return p.returncode, p.stdout, p.stderr


def gh(run: Runner, args: list[str], stdin: str | None = None) -> str:
    rc, out, err = run(args, stdin)
    if rc != 0:
        raise GhError(f"gh {' '.join(args[:3])} exited {rc}: "
                      f"{(err or out).strip()[:400] or '[no output]'}")
    return out


def failed_jobs(jobs_json: str) -> list[str]:
    """`<job>: <failed step>, …` for every job of this run that did not pass.
    Pure. The calling job is still in progress, so it never lists itself."""
    try:
        jobs = json.loads(jobs_json).get("jobs", [])
    except (ValueError, AttributeError):
        return [f"(could not parse the run's job list: {jobs_json[:200]!r})"]
    lines = []
    for job in jobs if isinstance(jobs, list) else []:
        if not isinstance(job, dict) or job.get("conclusion") not in FAILED:
            continue
        steps = [str(s.get("name")) for s in job.get("steps") or []
                 if isinstance(s, dict) and s.get("conclusion") in FAILED]
        lines.append(f"{job.get('name')} ({job.get('conclusion')})"
                     + (f": {', '.join(steps)}" if steps else ""))
    return lines


def issue_title(workflow: str) -> str:
    return f"nightly red: {workflow}"


def body(env: dict[str, str], failed: list[str], detail: str) -> str:
    url = (f"{env['GITHUB_SERVER_URL']}/{env['GITHUB_REPOSITORY']}"
           f"/actions/runs/{env['GITHUB_RUN_ID']}")
    parts = [f"**{env['GITHUB_WORKFLOW']}** failed on its scheduled run.",
             "", f"- Run: {url}", f"- Commit: `{env.get('GITHUB_SHA', '?')}`",
             "", "**Failing jobs / steps**", ""]
    parts += [f"- {line}" for line in failed] or [
        "- (the job list showed no failed job — read the run)"]
    if detail.strip():
        parts += ["", "**Failing phase detail**", "", "```", detail.strip()[:6000],
                  "```"]
    parts += ["", ("Opened/updated by `scripts/ci/nightly_red_issue.py`. One "
                   "issue per workflow: later red nights comment here. Close it "
                   "when the cause is fixed, not when one night goes green.")]
    return "\n".join(parts) + "\n"


def report(env: dict[str, str], label: str, detail: str, run: Runner) -> str:
    """File the red night. Returns what was done (for the log)."""
    repo = env["GITHUB_REPOSITORY"]
    jobs_path = f"repos/{repo}/actions/runs/{env['GITHUB_RUN_ID']}/jobs?per_page=100"
    jobs_json = gh(run, ["api", jobs_path])
    text = body(env, failed_jobs(jobs_json), detail)
    title = issue_title(env["GITHUB_WORKFLOW"])
    # --force: create-or-update, so the step is idempotent on every night.
    gh(run, ["label", "create", label, "--repo", repo, "--color", LABEL_COLOR,
             "--description", LABEL_DESCRIPTION, "--force"])
    listed = gh(run, ["issue", "list", "--repo", repo, "--label", label,
                      "--state", "open", "--limit", "100",
                      "--json", "number,title"])
    try:
        issues = json.loads(listed)
    except ValueError as exc:
        raise GhError(f"gh issue list returned unparseable JSON: {exc}") from exc
    match = [i for i in issues if isinstance(i, dict) and i.get("title") == title]
    if match:
        number = str(min(int(i["number"]) for i in match))
        gh(run, ["issue", "comment", number, "--repo", repo,
                 "--body-file", "-"], text)
        return f"commented on open issue #{number} ({title})"
    out = gh(run, ["issue", "create", "--repo", repo, "--title", title,
                   "--label", label, "--body-file", "-"], text)
    return f"opened {out.strip() or 'a new issue'} ({title})"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--label", default="nightly-red")
    ap.add_argument("--detail", default="",
                    help="extra failing-phase text for the issue body")
    args = ap.parse_args(argv)
    need = ("GH_TOKEN", "GITHUB_REPOSITORY", "GITHUB_RUN_ID",
            "GITHUB_SERVER_URL", "GITHUB_WORKFLOW")
    missing = [k for k in need if not os.environ.get(k)]
    if missing:
        print(f"nightly_red_issue: ERROR: missing env {missing}", file=sys.stderr)
        return 2
    try:
        print(f"nightly_red_issue: {report(dict(os.environ), args.label, args.detail, run_gh)}")
    except GhError as exc:
        print(f"::error::nightly_red_issue could not file the red night: {exc}",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
