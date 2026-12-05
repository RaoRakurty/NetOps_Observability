# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""scripts/test-plan.py sizes local test effort to the risk of a diff.

The property that matters most: it can make the LOCAL plan smaller, but it must
never classify a risky change as low-risk, and its fast checks must catch the
generated-artifact class that kept PR #22 red for a week (2026-10-10 → 17).
"""
import importlib.util
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location("test_plan", os.path.join(ROOT, "scripts", "test-plan.py"))
tp = importlib.util.module_from_spec(_spec)
sys.modules["test_plan"] = tp  # dataclasses resolve the module by name
_spec.loader.exec_module(tp)

P = "NetOps_Observability/"


def test_docs_only_needs_no_code_gate():
    plan = tp.classify([P + "docs/TRACKER.md", P + "docs/runbooks/x.md", P + "README.md"])
    assert plan.tier == "docs"
    assert not plan.artifact_checks
    assert any("nothing" in c for c in plan.local)


def test_markdown_under_src_is_code_not_docs():
    # Skill/prompt files the product loads are behaviour, not prose.
    plan = tp.classify([P + "src/backend/ai/skills/explain/kpi.md"])
    assert plan.tier == "high-risk"


def test_frontend_only_runs_build_and_scoped_e2e():
    plan = tp.classify([P + "src/frontend/src/iris/Panel.tsx"])
    assert plan.tier == "frontend"
    assert any("vite build" in c for c in plan.local)
    assert any("Playwright" in c for c in plan.local)


def test_one_go_package_runs_that_package_and_leaves_race_to_ci():
    plan = tp.classify([P + "src/backend/collectors/vrf.go"])
    assert plan.tier == "code"
    assert any("go test -timeout 60m ./collectors" in c for c in plan.local)
    assert any("-race" in c for c in plan.ci_only)


def test_root_package_points_at_a_scoped_run_and_names_the_full_run_as_ci():
    plan = tp.classify([P + "src/backend/main.go"])
    assert any("-run" in c and c.endswith(" .)") for c in plan.local)
    assert any("root package full run" in c for c in plan.ci_only)


def test_vendor_changes_are_not_listed_as_packages_to_test():
    assert tp._go_packages(["src/backend/vendor/golang.org/x/net/a.go"]) == []


def test_high_risk_paths_win_regardless_of_diff_size():
    for path in ("src/backend/internal/platformdb/migrations/0060_add.sql",
                 "src/backend/tlsconfig/config.go",
                 "src/backend/sealing/seal.go",
                 "src/backend/tenant_scope.go",
                 "src/backend/auth_oidc.go",
                 "src/backend/copilot.go",
                 "src/backend/go.mod",
                 "src/frontend/package-lock.json",
                 "deployment/docker/Dockerfile.backend"):
        plan = tp.classify([P + "docs/TRACKER.md", P + path])
        assert plan.tier == "high-risk", path
        assert any("pgintegration" in c for c in plan.local), path


def test_workflow_edits_are_high_risk():
    assert tp.classify([".github/workflows/backend-ci.yml"]).tier == "high-risk"


def test_unknown_paths_fall_to_code_not_docs():
    # Fail-safe: a path no rule names is never treated as prose.
    assert tp.classify([P + "some/new/thing.bin"]).tier == "code"


def test_every_input_of_the_pr22_failures_triggers_the_artifact_checks():
    for path in ("src/backend/go.mod", "src/backend/vendor/modules.txt",
                 "scripts/installer-gui/go.mod", "src/frontend/package-lock.json",
                 "docs-portal/package-lock.json", "src/correlation/requirements.txt",
                 "deployment/docker/Dockerfile.backend"):
        assert tp.classify([P + path]).artifact_checks, path


def test_fast_checks_pass_on_the_committed_tree():
    # The tree CI tests must be current; if this fails the tree is red anyway.
    assert tp.run_fast_checks() == []


def test_a_parser_input_triggers_the_parser_checks_only():
    """Tracker 382 (2026-11-21): events.yaml and a vendor pack changed, the hook
    said no generated-artifact input changed, and two stale artifacts reached CI."""
    for path in ("telemetry-catalog/events.yaml", "telemetry-catalog/vendor-packs/nokia_sros.yaml",
                 "src/correlation/rule_model.py", "scripts/gen-syslog-admission.py"):
        plan = tp.classify([P + path])
        assert plan.parser_checks, path
        assert not plan.artifact_checks, path
        assert any("parser artifacts" in c for c in plan.local), path
    assert not tp.classify([P + "src/correlation/engine.py"]).parser_checks


def test_every_parser_check_names_a_tracked_generator_with_a_check_flag():
    for script, regen in tp.PARSER_ARTIFACT_CHECKS:
        with open(os.path.join(ROOT, script), encoding="utf-8") as fh:
            src = fh.read()
        assert "--check" in src, script
        assert script in regen, (script, regen)


def test_parser_checks_pass_on_the_committed_tree():
    assert tp.run_parser_checks() == []


def test_a_stale_or_unrunnable_parser_check_is_a_failure(tmp_path, monkeypatch):
    stale = tmp_path / "stale.py"
    stale.write_text("import sys; print('x is STALE', file=sys.stderr); sys.exit(1)\n")
    slow = tmp_path / "slow.py"
    slow.write_text("import time; time.sleep(5)\n")
    monkeypatch.setattr(tp, "PARSER_ARTIFACT_CHECKS",
                        ((str(stale), "python3 stale.py"), (str(slow), "python3 slow.py")))
    real_run = tp.subprocess.run

    def bounded(cmd, **kw):
        if cmd[1] == str(slow):
            raise tp.subprocess.TimeoutExpired(cmd, kw.get("timeout"))
        return real_run(cmd, **kw)

    monkeypatch.setattr(tp.subprocess, "run", bounded)
    failures = tp.run_parser_checks()
    assert len(failures) == 2, failures
    assert "STALE" in failures[0] and "python3 stale.py" in failures[0]
    assert "UNKNOWN" in failures[1]


def test_run_fast_skips_when_no_artifact_input_changed():
    assert tp.main(["--run-fast", P + "docs/TRACKER.md"]) == 0


def test_unreadable_diff_is_treated_as_strictest(monkeypatch, capsys):
    def boom(_base):
        raise RuntimeError("bad revision")
    monkeypatch.setattr(tp, "changed_paths", boom)
    assert tp.main(["--base", "nope"]) == 0
    out = capsys.readouterr()
    assert "tier: high-risk" in out.out
    assert "strictest" in out.out + out.err


def test_cli_prints_a_plan():
    res = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "test-plan.py"),
                          P + "src/backend/collectors/vrf.go"],
                         capture_output=True, text=True, timeout=60, check=False)
    assert res.returncode == 0, res.stderr
    assert "tier: code" in res.stdout


# ── CI job selection (--ci-groups) ──────────────────────────────────────────
import json
import re

import pytest
import yaml

REPO = os.path.dirname(ROOT)
WIRED = ("backend-ci", "correlation-ci", "frontend-ci", "fresh-install-integrity")
NEVER_SKIPPED = ("supply-chain", "ingest-contract-ci", "tracker-ci", "telemetry-catalog-ci")


def _on(paths, event="pull_request"):
    return {g for g, v in tp.ci_groups(paths, event)["groups"].items() if v}


ALL = set(tp.CI_GROUPS)


@pytest.mark.parametrize("paths,expected", [
    # documentation only → the always-run jobs alone
    (["CLAUDE.md"], set()),
    ([P + "docs/runbooks/x.md", P + "tests/test_x.py"], set()),
    ([P + "docs/design/plan.md", P + "docs/audit/INVARIANTS.md"], set()),
    # README.md and top-level docs/*.md are scanned by a backend test
    # (env_docs_guard_test.go): a tracker edit naming an unbuilt flag went red
    # on main on 2026-12-05 because the backend group was skipped
    ([P + "docs/TRACKER.md"], {"backend"}),
    ([P + "README.md"], {"backend"}),
    ([P + "docs/ARCHITECTURE.md", "CLAUDE.md"], {"backend"}),
    # backend source: a sub-package needs backend; the root package boots the stack
    ([P + "src/backend/collectors/vrf.go"], {"backend"}),
    ([P + "src/backend/main.go"], {"backend", "install-boot"}),
    ([P + "src/backend/internal/platformdb/migrations/0060_x.sql"], {"backend", "install-boot"}),
    ([P + "src/backend/tlsconfig/config.go"], {"backend", "install-boot"}),
    # Go dependency changes
    ([P + "src/backend/go.mod", P + "src/backend/go.sum"], {"backend", "install-boot"}),
    ([P + "src/backend/vendor/golang.org/x/net/a.go"], {"backend", "install-boot"}),
    # lockfiles
    ([P + "src/frontend/package-lock.json"], {"frontend", "install-boot"}),
    ([P + "docs-portal/package-lock.json"], {"frontend", "install-boot"}),
    # a customer-doc page is also Iris's embedded corpus: the backend drift test runs
    ([P + "docs-portal/docs/iris-ai/overview.md"], {"frontend", "backend"}),
    ([P + "src/correlation/requirements.txt"], {"correlation", "install-boot"}),
    # Dockerfiles → their component + install-boot
    ([P + "deployment/docker/Dockerfile.backend"], {"backend", "install-boot"}),
    ([P + "deployment/docker/Dockerfile.correlation"], {"correlation", "install-boot"}),
    ([P + "deployment/docker/Dockerfile.frontend"], {"frontend", "install-boot"}),
    ([P + "deployment/docker/docker-compose.yml"], {"install-boot"}),
    ([P + "deployment/docker/opensearch/index-templates.json"], {"backend", "frontend", "install-boot"}),
    # the ClickHouse schema and settings are what ch-integration runs against
    ([P + "deployment/docker/clickhouse/init.sql"], {"backend", "install-boot"}),
    ([P + "deployment/docker/clickhouse/custom-settings.xml"], {"backend", "install-boot"}),
    # install / startup scripts
    ([P + "scripts/install.py"], {"install-boot"}),
    ([P + "scripts/install-correlix.sh"], {"install-boot"}),
    # frontend / correlation / catalogue
    ([P + "src/frontend/src/iris/Panel.tsx"], {"frontend"}),
    # frontend files that backend tests read run both groups
    ([P + "src/frontend/src/nav.tsx"], {"frontend", "backend"}),
    ([P + "src/frontend/src/components/rca/labels.ts"], {"frontend", "backend"}),
    ([P + "src/frontend/src/iris/presentation.ts"], {"frontend", "backend"}),
    ([P + "src/frontend/src/pages/bgp/prefix.test.ts"], {"frontend", "backend"}),
    ([P + "src/correlation/engine.py"], {"correlation"}),
    ([P + "telemetry-catalog/events.yaml"], {"correlation"}),
    # engine-input producers also run the correlation suite
    ([P + "src/backend/nms/vmanage_events.go"], {"backend", "correlation"}),
    ([P + "src/backend/collectors/metric_events.go"], {"backend", "correlation"}),
    ([P + "src/backend/collectors/snmptrap.go"], {"backend", "correlation"}),
    ([P + "src/backend/internal/bgpwatch/evidence.go"], {"backend", "correlation"}),
    ([P + "src/backend/topology_links_enrichment.go"], {"backend", "correlation", "install-boot"}),
    ([P + "src/contracts/events.json"], {"backend", "frontend", "correlation"}),
    ([P + "deployment/docker/vector/vector.yaml"], {"correlation", "install-boot"}),
    ([P + "deployment/docker/syslog-ng/syslog-ng.conf"], {"correlation", "install-boot"}),
    ([P + "src/config/rules.yaml"], {"backend", "install-boot"}),
    # an .md the product loads is code, not prose
    ([P + "src/backend/ai/skills/explain/kpi.md"], {"backend"}),
])
def test_ci_groups_per_category(paths, expected):
    plan = tp.ci_groups(paths)
    assert plan["mode"] == "selective"
    assert _on(paths) == expected


@pytest.mark.parametrize("paths", [
    [".github/workflows/backend-ci.yml"],                 # CI workflow change
    [".github/actions/ci-plan/action.yml"],
    [P + "scripts/test-plan.py"],                         # planner change
    [P + "scripts/ci/ci_gate.py"],
    [P + "Makefile"],
    [P + "some/new/top-level/thing.bin"],                 # unknown critical path
    [P + "docs/x.md", P + "unknown.cfg"],                 # one unknown is enough
])
def test_ci_changes_and_unknown_paths_are_full(paths):
    plan = tp.ci_groups(paths)
    assert plan["mode"] == "full" and _on(paths) == ALL


@pytest.mark.parametrize("event", ["push", "workflow_call", "workflow_dispatch", "merge_group", "schedule", ""])
def test_non_pr_events_are_full(event):
    assert _on([P + "docs/x.md"], event) == ALL


def test_empty_diff_is_full():
    assert tp.ci_groups([])["mode"] == "full"


def test_rules_only_add_groups():
    # A docs path alongside a backend path never removes backend.
    assert _on([P + "docs/x.md", P + "src/backend/a/b.go"]) == {"backend"}


def test_unreadable_git_diff_is_full(monkeypatch):
    def boom(_b, _h="HEAD"):
        raise RuntimeError("bad object")
    monkeypatch.setattr(tp, "changed_paths", boom)
    plan = tp.ci_plan_from_git("pull_request", ["deadbeef"], "HEAD")
    assert plan["mode"] == "full" and all(plan["groups"].values())


def test_stacked_pr_unions_both_bases(monkeypatch):
    # The parent branch's diff alone is the top layer; main's adds what is below.
    diffs = {"parent": [P + "docs/x.md"], "origin/main": [P + "docs/x.md", P + "src/frontend/a.tsx"]}
    monkeypatch.setattr(tp, "changed_paths", lambda b, h="HEAD": diffs[b])
    plan = tp.ci_plan_from_git("pull_request", ["parent", "origin/main"], "HEAD")
    assert plan["groups"]["frontend"] is True


def test_changed_paths_reports_both_sides_of_a_rename(tmp_path):
    def git(*a):
        subprocess.run(["git", *a], cwd=tmp_path, check=True, capture_output=True, timeout=30)
    git("init", "-q"); git("config", "user.email", "t@t"); git("config", "user.name", "t")
    (tmp_path / "auth_x.go").write_text("package x\n" * 50)
    git("add", "."); git("commit", "-qm", "a")
    git("mv", "auth_x.go", "plain.go"); git("commit", "-qm", "b")
    monkey = tp.PROJECT
    try:
        tp.PROJECT = str(tmp_path)
        assert set(tp.changed_paths("HEAD~1")) == {"auth_x.go", "plain.go"}
    finally:
        tp.PROJECT = monkey


def test_github_output_format(tmp_path):
    out = tmp_path / "out"
    tp.write_github_output(tp.ci_groups([P + "src/frontend/a.tsx"]), str(out))
    lines = out.read_text().splitlines()
    assert "frontend=true" in lines and "backend=false" in lines and "install-boot=false" in lines
    plan = json.loads(next(ln for ln in lines if ln.startswith("plan="))[5:])
    assert plan["schema"] == 1 and plan["groups"]["frontend"] is True


def test_cli_ci_groups_json():
    res = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "test-plan.py"), "--ci-groups",
                          P + "docs/x.md"], capture_output=True, text=True, timeout=60, check=False)
    assert res.returncode == 0, res.stderr
    assert json.loads(res.stdout)["mode"] == "selective"


# PR #22 (2026-10-10): red for a week on four stale generated artifacts. Those
# checks live in workflows the planner can never skip, and its diff selects the
# backend and install-boot groups as well — the historical result is 4/4.
PR22_PATHS = [P + "src/backend/go.mod", P + "src/backend/go.sum", P + "src/backend/vendor/modules.txt",
              P + "deployment/docker/Dockerfile.backend", P + "src/frontend/package-lock.json",
              P + "docs-portal/package-lock.json", ".github/workflows/backend-ci.yml"]
PR22_FAILURES = ("tests/test_sbom.py", "tests/test_license_audit.py",
                 "tests/test_oci_digest_lock.py", "tests/test_toolchain_pin.py")


def test_pr22_failures_stay_detectable():
    assert tp.classify(PR22_PATHS).artifact_checks            # pre-push --run-fast fires
    assert _on(PR22_PATHS) == ALL                             # workflow edit → full
    assert _on([p for p in PR22_PATHS if ".github" not in p]) >= {"backend", "install-boot"}
    # the four failing tests run in ingest-contract-ci's tests/ suite, which is never skipped
    with open(os.path.join(REPO, ".github", "workflows", "ingest-contract-ci.yml"), encoding="utf-8") as fh:
        ingest = fh.read()
    assert "pytest" in ingest and "tests" in ingest
    for f in PR22_FAILURES:
        assert os.path.isfile(os.path.join(ROOT, f)), f


def _wf(name):
    with open(os.path.join(REPO, ".github", "workflows", f"{name}.yml"), encoding="utf-8") as fh:
        return yaml.safe_load(fh)


@pytest.mark.parametrize("name", WIRED)
def test_wired_workflow_shape(name):
    jobs = _wf(name)["jobs"]
    assert "plan" in jobs and "ci-gate" in jobs
    plan_outputs = set(jobs["plan"]["outputs"]) - {"plan"}
    assert plan_outputs == set(tp.CI_GROUPS)
    gate = jobs["ci-gate"]
    assert gate["if"] == "always()"                            # a cancelled run fails, never skips
    others = set(jobs) - {"plan", "ci-gate"}
    assert set(gate["needs"]) == others | {"plan"}             # the gate sees every job
    step = next(s for s in gate["steps"] if s.get("uses") == "./.github/actions/ci-gate")
    mapping = dict(pair.split("=") for pair in step["with"]["jobs"].split())
    assert set(mapping) == others                              # and knows every job's group
    for jid in others:
        cond = str(jobs[jid].get("if", ""))
        if mapping[jid] == "always":
            assert "needs.plan" not in cond, jid
            continue
        assert mapping[jid] in tp.CI_GROUPS
        needs = jobs[jid]["needs"]
        needs = [needs] if isinstance(needs, str) else needs
        assert needs[0] == "plan", jid
        # An aggregator (backend-ci's required `test`) may also wait on jobs —
        # but only mapped jobs of ITS OWN group, so it can never be skipped by
        # another group's plan decision.
        for dep in needs[1:]:
            assert dep in mapping and mapping[dep] == mapping[jid], (jid, dep)
        # skip ONLY on an explicit 'false' from a plan that ran — never on failure
        assert "!cancelled()" in cond and f"needs.plan.outputs.{mapping[jid]} != 'false'" in cond, jid


def test_backend_root_race_is_sharded_fail_closed():
    """CI audit 2026-11-12, C2: the root package's -race run is a 4-shard matrix
    whose regex comes from scripts/ci/go-shard.py, and the required check
    `build · vet · test · race` cannot pass unless every shard passed."""
    jobs = _wf("backend-ci")["jobs"]
    root = jobs["test-race-root"]
    assert root["needs"] == "plan"
    assert root["if"] == "${{ !cancelled() && needs.plan.outputs.backend != 'false' }}"
    assert "== 'true'" not in root["if"]
    matrix = root["strategy"]["matrix"]
    assert matrix["shard"] == list(range(int(root["env"]["ROOT_SHARDS"])))
    assert root["strategy"]["fail-fast"] is False
    runs = "\n".join(s.get("run", "") for s in root["steps"])
    assert "go test -race -list '.*' ." in runs
    assert "scripts/ci/go-shard.py" in runs and '--index "$SHARD"' in runs
    assert '--total "$ROOT_SHARDS"' in runs
    assert re.search(r'go test -race -timeout 60m -shuffle=on -run "\$\(cat "\$RUNNER_TEMP/root-shard\.re"\)" \.$',
                     runs, re.MULTILINE)
    assert root["env"]["SHARD"] == "${{ matrix.shard }}"

    gate = jobs["ci-gate"]
    step = next(s for s in gate["steps"] if s.get("uses") == "./.github/actions/ci-gate")
    mapping = dict(pair.split("=") for pair in step["with"]["jobs"].split())
    assert mapping["test-race-root"] == "backend" and mapping["test-race-pkgs"] == "backend"

    # the required name is the aggregator, and it judges both halves
    req = jobs["test"]
    assert req["name"] == "build · vet · test · race"
    assert req["needs"] == ["plan", "test-race-pkgs", "test-race-root"]
    assert req["if"] == "${{ !cancelled() && needs.plan.outputs.backend != 'false' }}"
    agg = next(s for s in req["steps"] if s.get("uses") == "./.github/actions/ci-gate")
    assert agg["with"]["needs"] == "${{ toJSON(needs) }}"
    assert set(agg["with"]["jobs"].split()) == {"test-race-pkgs=backend", "test-race-root=backend"}


@pytest.mark.parametrize("name", NEVER_SKIPPED)
def test_security_and_contract_workflows_are_never_planned_away(name):
    with open(os.path.join(REPO, ".github", "workflows", f"{name}.yml"), encoding="utf-8") as fh:
        text = fh.read()
    assert "needs.plan" not in text and "ci-plan" not in text


def test_push_runs_only_on_main_for_pr_workflows():
    for name in WIRED + NEVER_SKIPPED:
        on = _wf(name).get(True) or _wf(name).get("on")     # PyYAML reads `on:` as True
        assert on["push"]["branches"] == ["main"], name
        assert "pull_request" in on, name


def test_hook_git_env_is_scrubbed():
    env = {"GIT_DIR": "/x/.git/worktrees/w", "GIT_PREFIX": "", "PATH": "/bin"}
    assert sorted(tp.scrub_hook_git_env(env)) == ["GIT_DIR", "GIT_PREFIX"]
    assert env == {"PATH": "/bin"}


def test_run_fast_is_correct_under_a_pre_push_hook_environment():
    # 2026-10-17: git exports GIT_DIR to hooks; sbom.py's git (cwd = project
    # dir) then listed nothing and --run-fast reported a false "SBOM stale".
    gitdir = subprocess.run(["git", "rev-parse", "--absolute-git-dir"], cwd=ROOT, capture_output=True,
                            text=True, timeout=30, check=True).stdout.strip()
    env = {**os.environ, "GIT_DIR": gitdir, "GIT_PREFIX": ""}
    res = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "test-plan.py"), "--run-fast", "--always"],
                         cwd=os.path.dirname(ROOT), env=env, capture_output=True, text=True, timeout=300, check=False)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "no image references found" not in res.stderr


@pytest.mark.parametrize("rel", ["src/correlation/engine.py", "src/backend/nms/scheduler.go",
                                 "deployment/docker/vector/vector.yaml"])
def test_local_plan_runs_correlation_suite_for_engine_inputs(rel):
    assert tp._needs_correlation(rel)


def test_local_plan_skips_correlation_suite_for_unrelated_backend():
    assert not tp._needs_correlation("src/backend/collectors/vrf.go")


# Repo-root entries (outside the project dir) are matched against the raw path,
# and these name files that need not exist for the rule to be right.
_ROOT_LEVEL = (".github/", "network-automation-mpls-l3vpn/", ".gitleaks", ".trivyignore")


def test_every_project_path_rule_matches_a_tracked_file():
    """A rule naming a directory that does not exist is a rule that never fires.
    `src/backend/migrations/*` did that: the real schema lives under
    internal/platformdb/migrations, so a migration ran neither the high-risk
    local plan nor install-boot in CI."""
    import fnmatch
    try:
        files = subprocess.run(["git", "ls-files"], cwd=ROOT, check=True,
                               capture_output=True, text=True, timeout=30).stdout.splitlines()
    except (OSError, subprocess.SubprocessError) as exc:
        pytest.skip(f"git ls-files unavailable: {exc}")
    tables = {"HIGH_RISK": tp.HIGH_RISK, "ARTIFACT_INPUTS": tp.ARTIFACT_INPUTS,
              "PARSER_ARTIFACT_INPUTS": tp.PARSER_ARTIFACT_INPUTS,
              "DOCS": tp.DOCS, "FRONTEND": tp.FRONTEND,
              "CI_FULL_TRIGGERS": tp.CI_FULL_TRIGGERS,
              "CI_RULES": tuple(p for p, _ in tp.CI_RULES)}
    dead = [f"{name}: {pat}" for name, pats in tables.items() for pat in pats
            if not pat.startswith(_ROOT_LEVEL)
            and not any(fnmatch.fnmatch(f, pat) for f in files)]
    assert not dead, f"planner patterns that match no tracked file: {dead}"
