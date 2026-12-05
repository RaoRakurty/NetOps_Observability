# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""A red scheduled nightly must reach a human (scripts/ci/nightly_red_issue.py).

scale-miniladder-nightly was red from 2026-10-04 to 2026-12-05 — 98 of its
first 100 nights — and nobody noticed: GitHub mails a scheduled failure only to
whoever last edited the cron line. Every nightly now ends in a `report-red` job
that opens one `nightly-red` issue per workflow, or comments on the open one.

Two halves:
  * the script — open vs comment, the failing jobs/steps and the harness
    detail land in the body, every gh failure is LOUD (non-zero, stderr named);
  * the workflow shape — every nightly carries the job, scoped to scheduled
    failures, with `issues: write` on that job only.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
REPO = ROOT.parent
WORKFLOWS = REPO / ".github" / "workflows"
NIGHTLIES = ("scale-miniladder-nightly", "fuzz-nightly", "perf-nightly")


def _load():
    path = ROOT / "scripts" / "ci" / "nightly_red_issue.py"
    spec = importlib.util.spec_from_file_location("nightly_red_issue", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


nri = _load()

ENV = {"GH_TOKEN": "t", "GITHUB_REPOSITORY": "acme/correlix",
       "GITHUB_RUN_ID": "4242", "GITHUB_SERVER_URL": "https://github.com",
       "GITHUB_WORKFLOW": "scale-miniladder-nightly", "GITHUB_SHA": "abc123"}

JOBS = json.dumps({"jobs": [
    {"name": "miniladder", "conclusion": "failure", "steps": [
        {"name": "install.py --tls=yes (full stack)", "conclusion": "success"},
        {"name": "scale mini-ladder (reduced: 200 devices, 2-min burst)",
         "conclusion": "failure"}]},
    {"name": "report-red", "conclusion": None, "steps": []},
]})


class FakeGh:
    def __init__(self, open_issues=(), fail_on: str = ""):
        self.open_issues = list(open_issues)
        self.fail_on = fail_on
        self.calls: list[tuple[list[str], str | None]] = []

    def __call__(self, args, stdin=None):
        self.calls.append((args, stdin))
        if self.fail_on and args[0] == self.fail_on:
            return 1, "", f"HTTP 403: Resource not accessible by integration ({args[0]})"
        if args[0] == "api":
            return 0, JOBS, ""
        if args[:2] == ["issue", "list"]:
            return 0, json.dumps(self.open_issues), ""
        if args[:2] == ["issue", "create"]:
            return 0, "https://github.com/acme/correlix/issues/77\n", ""
        return 0, "", ""

    def verbs(self):
        return [" ".join(a[:2]) for a, _s in self.calls]

    def stdin_of(self, verb):
        return next(s for a, s in self.calls if " ".join(a[:2]) == verb)


def test_first_red_night_opens_the_issue_with_run_url_and_failing_step():
    gh = FakeGh()
    out = nri.report(ENV, "nightly-red", "accounting: FAIL — harness cannot see the lane", gh)
    assert "opened" in out
    assert gh.verbs() == ["api repos/acme/correlix/actions/runs/4242/jobs?per_page=100",
                          "label create", "issue list", "issue create"]
    create = next(a for a, _s in gh.calls if a[:2] == ["issue", "create"])
    assert create[create.index("--title") + 1] == "nightly red: scale-miniladder-nightly"
    assert create[create.index("--label") + 1] == "nightly-red"
    body = gh.stdin_of("issue create")
    assert "https://github.com/acme/correlix/actions/runs/4242" in body
    assert "miniladder (failure): scale mini-ladder (reduced: 200 devices, 2-min burst)" in body
    assert "accounting: FAIL — harness cannot see the lane" in body
    assert "report-red" not in body, "the in-progress reporter job is not a failure"


def test_a_later_red_night_comments_on_the_open_issue_instead_of_opening_another():
    gh = FakeGh(open_issues=[{"number": 12, "title": "nightly red: fuzz-nightly"},
                             {"number": 31, "title": "nightly red: scale-miniladder-nightly"}])
    out = nri.report(ENV, "nightly-red", "", gh)
    assert "#31" in out
    assert "issue create" not in gh.verbs()
    comment = next(a for a, _s in gh.calls if a[:2] == ["issue", "comment"])
    assert comment[2] == "31"
    assert "actions/runs/4242" in gh.stdin_of("issue comment")


def test_the_label_is_created_idempotently():
    gh = FakeGh()
    nri.report(ENV, "nightly-red", "", gh)
    label = next(a for a, _s in gh.calls if a[:2] == ["label", "create"])
    assert "--force" in label


@pytest.mark.parametrize("verb", ["api", "label", "issue"])
def test_every_gh_failure_is_loud(verb, monkeypatch, capsys):
    """§16.1: the alert path must not fail silently — the job goes red and the
    stderr is named."""
    gh = FakeGh(fail_on=verb)
    monkeypatch.setattr(nri, "run_gh", gh)
    for k, v in ENV.items():
        monkeypatch.setenv(k, v)
    assert nri.main([]) == 1
    err = capsys.readouterr().err
    assert "could not file the red night" in err and "HTTP 403" in err


def test_missing_actions_env_refuses(monkeypatch, capsys):
    for k in ENV:
        monkeypatch.delenv(k, raising=False)
    assert nri.main([]) == 2
    assert "missing env" in capsys.readouterr().err


def test_failed_jobs_survives_an_unparseable_job_list():
    assert "could not parse" in nri.failed_jobs("<html>")[0]
    assert nri.failed_jobs(json.dumps({"jobs": []})) == []


def test_run_gh_reports_a_missing_binary(monkeypatch):
    def boom(*_a, **_k):
        raise FileNotFoundError("gh")
    monkeypatch.setattr(nri.subprocess, "run", boom)
    assert nri.run_gh(["issue", "list"]) == (127, "", "gh: command not found")


# ── workflow shape ───────────────────────────────────────────────────────────


def _wf(name):
    return yaml.safe_load((WORKFLOWS / f"{name}.yml").read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", NIGHTLIES)
def test_every_nightly_reports_a_red_scheduled_run(name):
    wf = _wf(name)
    jobs = wf["jobs"]
    assert "report-red" in jobs, f"{name}: no report-red job"
    red = jobs["report-red"]
    others = sorted(j for j in jobs if j != "report-red")
    needs = red["needs"] if isinstance(red["needs"], list) else [red["needs"]]
    assert sorted(needs) == others, f"{name}: report-red must need every job"
    cond = " ".join(str(red["if"]).split())
    assert "always()" in cond
    assert "github.event_name == 'schedule'" in cond, \
        "a manual dispatch is being watched by whoever started it"
    assert "contains(needs.*.result, 'failure')" in cond
    assert red["permissions"] == {"contents": "read", "issues": "write",
                                  "actions": "read"}
    uses = [s.get("uses", "") for s in red["steps"]]
    assert uses[0].startswith("actions/checkout@")
    assert "./.github/actions/nightly-red-issue" in uses


@pytest.mark.parametrize("name", NIGHTLIES)
def test_issue_write_is_scoped_to_the_reporter_job_only(name):
    wf = _wf(name)
    assert wf["permissions"] == {"contents": "read"}, \
        f"{name}: the workflow default must stay read-only"
    for job_id, job in wf["jobs"].items():
        if job_id == "report-red":
            continue
        assert "issues" not in (job.get("permissions") or {}), job_id


def test_the_miniladder_reports_its_failing_phase():
    wf = _wf("scale-miniladder-nightly")
    ml = wf["jobs"]["miniladder"]
    assert ml["outputs"]["failing_phases"] == "${{ steps.verdict.outputs.failing_phases }}"
    verdict = next(s for s in ml["steps"] if s.get("id") == "verdict")
    assert verdict["if"] == "always()"
    assert "report.json" in verdict["env"]["REPORT"]
    step = next(s for s in wf["jobs"]["report-red"]["steps"]
                if s.get("uses") == "./.github/actions/nightly-red-issue")
    assert step["with"]["detail"] == "${{ needs.miniladder.outputs.failing_phases }}"


def test_the_composite_action_passes_untrusted_text_through_env_only():
    """The detail is harness output (phase notes) — data, never script text."""
    action = yaml.safe_load((REPO / ".github" / "actions" / "nightly-red-issue"
                             / "action.yml").read_text(encoding="utf-8"))
    step = action["runs"]["steps"][0]
    assert "${{" not in step["run"], "no expression interpolation into the script"
    assert step["env"]["DETAIL"] == "${{ inputs.detail }}"
    assert "nightly_red_issue.py" in step["run"]
