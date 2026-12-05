# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""The scale harnesses' OpenSearch count field: mapped, shared, and never blind.

THE DEFECT THIS FILE KILLS (found 2026-12-05). `scripts/scale-miniladder.py`
and the twin (`scripts/lab/twin/lifecycle.py`) counted and purged run docs with
a prefix query on `hostname.keyword`. The `netops-syslog` template declares
`hostname` as a plain `keyword` under `"dynamic": false` — no sub-field — and it
has been applied on TLS installs since 75047efbe (2026-09-03). A prefix query on
an unmapped field matches nothing and raises nothing, so from then on:

  * accounting read "60001 events UNEXPLAINED … persisted 0 — silent drop"
    while the router had acked 60001/60001 (the nightly was red 98 of 100
    nights, unnoticed);
  * the preflight runid-collision check could never fire;
  * the cleanup purge deleted nothing and reported "verified zero";
  * the twin's teardown verify was zero by construction (and its snmptrap
    purge had the same shape on `device.keyword`).

Three sections, matching the three guards:

  A. CONTRACT — every field either harness counts or purges by is a `keyword`
     in BOTH copies of the template (docker + helm), and no `.keyword` literal
     or string-literal prefix field is left in either harness.
  B. BLIND ≠ ZERO — preflight refuses (exit 2) when the count field is
     unmapped / not keyword; the purge refuses to call an unseeable zero clean;
     accounting names a blind count instead of calling a drained lane a drop.
  C. ONE CONSTANT — purge, collision and accounting all count by the same field.

Nothing here touches a stack, docker or a device.

Run:  python3 -m pytest tests/test_harness_os_count_field.py -v
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

import harness_os_fields as osf  # noqa: E402 — path set above

HARNESS = SCRIPTS / "scale-miniladder.py"
TWIN_LIFECYCLE = SCRIPTS / "lab" / "twin" / "lifecycle.py"
TEMPLATE_COPIES = (
    ROOT / "deployment" / "docker" / "opensearch" / "index-templates.json",
    ROOT / "deployment" / "helm" / "correlix" / "files" / "opensearch"
    / "index-templates.json",
)


def _load_harness():
    spec = importlib.util.spec_from_file_location("scale_miniladder_osfield",
                                                  HARNESS)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["scale_miniladder_osfield"] = mod
    spec.loader.exec_module(mod)
    return mod


ml = _load_harness()


# ═══ A. contract: the queried fields exist, as keyword, in both templates ════


@pytest.mark.parametrize("path", TEMPLATE_COPIES, ids=("docker", "helm"))
@pytest.mark.parametrize("template,index,field", osf.QUERIED_FIELDS)
def test_every_queried_field_is_a_keyword_in_the_template(path, template,
                                                          index, field):
    templates = json.loads(path.read_text(encoding="utf-8"))["templates"]
    assert template in templates, f"{path}: template {template} is gone"
    tpl = templates[template]
    assert index in tpl["index_patterns"], (
        f"{path}: {template} no longer covers {index} — the harness counts an "
        f"index pattern the template does not map")
    mappings = tpl["template"]["mappings"]
    spec = mappings["properties"].get(field)
    assert spec is not None, (
        f"{path}: {template} does not declare `{field}` — under "
        f"dynamic:{mappings.get('dynamic')} a prefix count on it reads 0")
    assert spec.get("type") == "keyword", (
        f"{path}: {template}.{field} is {spec.get('type')}, not keyword — a "
        f"prefix count is exact only on a keyword field")
    if mappings.get("dynamic") is False:
        # The trap that hid the defect: no dynamic text+keyword pair, so a
        # `.keyword` sub-field exists only if it is declared explicitly.
        assert "fields" not in spec or "keyword" not in spec["fields"], (
            f"{path}: {template}.{field} grew a .keyword sub-field — fine for "
            f"the product, but the harness counts the parent; keep one name")


def test_both_template_copies_agree_on_the_queried_fields():
    def fields(path):
        t = json.loads(path.read_text(encoding="utf-8"))["templates"]
        return {(tpl, f): t[tpl]["template"]["mappings"]["properties"].get(f)
                for tpl, _i, f in osf.QUERIED_FIELDS}
    docker, helm = (fields(p) for p in TEMPLATE_COPIES)
    assert docker == helm, "docker and helm templates disagree on a harness field"


@pytest.mark.parametrize("path", (HARNESS, TWIN_LIFECYCLE),
                         ids=("miniladder", "twin-lifecycle"))
def test_no_harness_queries_a_keyword_subfield(path):
    """`<field>.keyword` exists only under dynamic mapping. Every netops-*
    template is `dynamic: false`, so the literal is always an unmapped field."""
    src = path.read_text(encoding="utf-8")
    hits = [f"{path.name}:{n}: {line.strip()}"
            for n, line in enumerate(src.splitlines(), 1)
            if re.search(r"""["'][A-Za-z_]+\.keyword["']""", line)]
    assert not hits, "`.keyword` field literal in a harness query:\n" + "\n".join(hits)


@pytest.mark.parametrize("path", (HARNESS, TWIN_LIFECYCLE),
                         ids=("miniladder", "twin-lifecycle"))
def test_every_os_prefix_query_names_its_field_through_a_constant(path):
    """A prefix query's field and every `os_count(...)` field argument must be
    a name, never a string literal — so the contract test above covers it."""
    src = path.read_text(encoding="utf-8")
    literal_prefix = re.findall(r"""\{\s*"prefix"\s*:\s*\{\s*(["'][^"']+["'])""", src)
    assert not literal_prefix, f"{path.name}: literal prefix field(s) {literal_prefix}"
    calls = re.findall(r"os_count\(\s*([^,()]+?)\s*,\s*([^,()]+?)\s*,", src)
    assert calls, f"{path.name}: no os_count calls found — the regex is stale"
    for index_arg, field_arg in calls:
        if index_arg in ("self", "index"):     # the def line itself
            continue
        assert not field_arg.startswith(("'", '"')), (
            f"{path.name}: os_count({index_arg}, {field_arg}, …) uses a field "
            f"literal — name it through scripts/harness_os_fields.py")


# ═══ B. blind is not zero ════════════════════════════════════════════════════

CAPS_KEYWORD = {"indices": ["netops-syslog-2026.12.05"],
                "fields": {"hostname": {"keyword": {"type": "keyword",
                                                    "searchable": True}}}}
# What OpenSearch answers for `hostname.keyword` on a dynamic:false index —
# an empty `fields` object, no error. The exact shape the nightly met.
CAPS_UNMAPPED = {"indices": ["netops-syslog-2026.12.05"], "fields": {}}
CAPS_TEXT = {"indices": ["netops-syslog-2026.12.05"],
             "fields": {"hostname": {"text": {"type": "text"}}}}
CAPS_MIXED = {"indices": ["netops-syslog-a", "netops-syslog-b"],
              "fields": {"hostname": {"keyword": {"type": "keyword"},
                                      "text": {"type": "text"}}}}
CAPS_NO_INDEX = {"indices": [], "fields": {}}
TEMPLATE_KEYWORD = {"index_templates": [{
    "name": "netops-syslog",
    "index_template": {"index_patterns": ["netops-syslog-*"], "template": {
        "mappings": {"dynamic": False,
                     "properties": {"hostname": {"type": "keyword"}}}}}}]}
TEMPLATE_MISSING = {"error": {"type": "resource_not_found_exception"},
                    "status": 404}


class OsStub:
    """Only the OpenSearch surface `os_count_field_check` reads."""

    def __init__(self, caps, template=None, caps_ok=True, template_ok=True):
        self.caps, self.template = caps, template
        self.caps_ok, self.template_ok = caps_ok, template_ok
        self.paths: list[tuple[str, str]] = []

    def os_req(self, role_env, user, url_path, body=None, timeout=25):
        self.paths.append((user, url_path))
        if "_field_caps" in url_path:
            return (True, self.caps) if self.caps_ok else (
                False, "curl exit 7 (failed to connect)")
        if url_path.startswith("/_index_template/"):
            return (True, self.template) if self.template_ok else (
                False, "curl exit 28 (timed out)")
        raise AssertionError(f"unexpected OpenSearch call {url_path}")


@pytest.mark.parametrize("caps,template,verdict,needle", [
    (CAPS_KEYWORD, None, osf.KEYWORD, "is keyword"),
    (CAPS_UNMAPPED, None, osf.BLIND, "UNMAPPED"),
    (CAPS_TEXT, None, osf.BLIND, "['text']"),
    (CAPS_MIXED, None, osf.BLIND, "['keyword', 'text']"),
    ({"error": {"type": "security_exception"}, "status": 403}, None, osf.BLIND,
     "refused"),
    (CAPS_NO_INDEX, TEMPLATE_KEYWORD, osf.KEYWORD, "no netops-syslog-* index yet"),
    (CAPS_NO_INDEX, TEMPLATE_MISSING, osf.BLIND, "not readable"),
    (CAPS_NO_INDEX, {"index_templates": []}, osf.BLIND, "not installed"),
], ids=["keyword", "unmapped", "text", "mixed", "403", "template-keyword",
        "template-404", "template-absent"])
def test_count_field_check_verdicts(caps, template, verdict, needle):
    stub = OsStub(caps, template)
    got, detail = ml.os_count_field_check(stub)
    assert got == verdict, detail
    assert needle in detail
    assert stub.paths[0] == ("svc_api",
                             "/netops-syslog-*/_field_caps?fields=hostname")


def test_count_field_check_reads_the_template_only_when_no_index_exists():
    stub = OsStub(CAPS_KEYWORD)
    ml.os_count_field_check(stub)
    assert [p for _u, p in stub.paths if "_index_template" in p] == []
    stub = OsStub(CAPS_NO_INDEX, TEMPLATE_KEYWORD)
    ml.os_count_field_check(stub)
    assert ("svc_bootstrap", "/_index_template/netops-syslog") in stub.paths


@pytest.mark.parametrize("caps_ok,template_ok", [(False, True), (True, False)])
def test_an_unreadable_mapping_is_blind_not_keyword(caps_ok, template_ok):
    stub = OsStub(CAPS_NO_INDEX, TEMPLATE_KEYWORD, caps_ok=caps_ok,
                  template_ok=template_ok)
    verdict, detail = ml.os_count_field_check(stub)
    assert verdict == osf.BLIND
    assert "curl exit" in detail


# -- preflight refuses on a blind count field ----------------------------------


class PreflightStack(OsStub):
    """Everything preflight touches on a healthy, quiet, empty stack — except
    the count field's mapping, which each test chooses."""

    def __init__(self, caps, template=None):
        super().__init__(caps, template)
        self.base_url = "http://stack.test"
        self.token = "fake"
        self.tls = False
        self.os_counts: list[tuple[str, str, str]] = []

    def login(self):
        pass

    def api(self, method, path, body=None):
        if method == "GET" and path.startswith("/api/devices"):
            return 200, {"devices": [], "total": 0, "returned": 0,
                         "limit": 5000, "offset": 0, "complete": True}
        raise AssertionError(f"unexpected API call {method} {path}")

    def service_states(self):
        return [{"service": s, "status": "running", "health": "healthy",
                 "exit_code": "0"} for s in ml.REQUIRED_SERVICES]

    def group_lag(self, _group):
        return {"_total": 0, "_members": 1, "_rows": 1}

    def mem_sample(self):
        return {}

    def anon_sample(self, _services):
        return {}

    def ch_now(self):
        return "2026-12-05 02:30:00"

    def end_offset(self, _topic):
        return 0

    def ch(self, query, timeout=60):
        return True, "0"

    def ch_mutation(self, query):
        return True, ""

    def vm_query(self, _expr):
        return 0.0

    def corr_healthz(self):
        return {"durability": {"quarantine_write_failures": 0},
                "tenant_verification": {"registry_identities": 0}}

    def corr_metric(self, _name):
        return 0.0

    def corr_completion_state(self):
        return {"replicas": 1, "readable": 1}

    def os_count(self, index, field, prefix):
        self.os_counts.append((index, field, prefix))
        return 0      # an unmapped field answers exactly this: 0, no error


@pytest.fixture(autouse=True)
def isolated_run_lock(tmp_path_factory, monkeypatch):
    """The run lock is a real file on the lab host; no test may touch it."""
    monkeypatch.setattr(ml, "RUN_LOCK_PATH",
                        str(tmp_path_factory.mktemp("runlock") / ".lock"))
    monkeypatch.delenv(ml.ALLOW_FOREIGN_RESIDUE_ENV, raising=False)


def _harness(tmp_path, stack, monkeypatch, prefix="mlx-12050230abcd-"):
    args = ml.parse_args(["--devices", "10", "--run-dir", str(tmp_path / "run"),
                          "--env-file", str(tmp_path / "stack.env"),
                          "--base-url", "http://stack.test"])
    h = ml.Harness(args)
    h.stack = stack
    h.prefix = prefix
    h.runid = prefix[len("mlx-"):-1]
    # Tracker 210's host-quiet clause has its own suite; pin it quiet here.
    monkeypatch.setattr(ml, "host_quiet_readings", lambda *a, **k: {
        "filesystem": "/", "free_gib": 40.0, "total_gib": 77.0,
        "disk_error": "", "load1": 1.0, "load1_error": "",
        "min_free_gib": 10.0, "max_load1": 6.0})
    monkeypatch.setattr(h, "lag_drain_eta", lambda *a, **k: {"summary": ""})

    class _Resp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(ml.urllib.request, "urlopen", lambda *_a, **_k: _Resp())
    monkeypatch.setattr(ml.time, "sleep", lambda _s: None)
    os.makedirs(h.run_dir, exist_ok=True)
    return h


def test_preflight_passes_when_the_count_field_is_keyword(tmp_path, monkeypatch):
    h = _harness(tmp_path, PreflightStack(CAPS_KEYWORD), monkeypatch)
    assert h.preflight() is True, h.phases[-1]["notes"]
    assert h.baseline["os_count_field"]["verdict"] == osf.KEYWORD


@pytest.mark.parametrize("caps,template", [
    (CAPS_UNMAPPED, None),
    (CAPS_TEXT, None),
    (CAPS_NO_INDEX, TEMPLATE_MISSING),
], ids=["unmapped", "text", "no-index-no-template"])
def test_preflight_refuses_a_blind_count_field(tmp_path, monkeypatch, caps,
                                               template):
    """THE NIGHTLY'S SHAPE: the collision count read 0 — "clean" — on a field
    that could not hold anything. Unknown is not clean: preflight FAILS."""
    stack = PreflightStack(caps, template)
    h = _harness(tmp_path, stack, monkeypatch)
    assert h.preflight() is False
    notes = h.phases[-1]["notes"]
    assert "OpenSearch run-doc count is BLIND" in notes
    assert "unknown is not clean" in notes
    assert h.baseline["os_count_field"]["verdict"] == osf.BLIND


def test_a_blind_count_field_exits_2_and_touches_nothing(tmp_path, monkeypatch):
    """A preflight refusal is exit 2 (nothing was created) — the same contract
    as every other preflight refusal."""
    stack = PreflightStack(CAPS_UNMAPPED)
    h = _harness(tmp_path, stack, monkeypatch)
    monkeypatch.setattr(h, "onboard", lambda: pytest.fail(
        "a blind count must stop the run before onboarding"))
    assert h.execute() == 2
    assert h.preflight_ok is False


# -- the purge never calls an unseeable zero clean -----------------------------


class PurgeStack(OsStub):
    def __init__(self, caps, count=0):
        super().__init__(caps)
        self.count = count
        self.deletes: list[dict] = []
        self.counted_by: list[str] = []

    def os_count(self, index, field, prefix):
        self.counted_by.append(field)
        return self.count

    def os_req(self, role_env, user, url_path, body=None, timeout=25):
        if "_delete_by_query" in url_path:
            self.deletes.append(body)
            return True, {"task": "t:1"}
        if url_path.endswith("_refresh"):
            return True, {"_shards": {"failed": 0}}
        return super().os_req(role_env, user, url_path, body, timeout)


def test_purge_zero_on_a_sighted_field_is_clean():
    stack = PurgeStack(CAPS_KEYWORD)
    ev, problems = ml.os_purge_syslog(stack, "mlx-run-")
    assert problems == [] and ev["os_docs_left"] == 0


def test_purge_zero_on_a_blind_field_is_unknown_not_purged():
    """2026-09-03 → 2026-12-05: "no docs match — nothing to purge" on every
    run, because the pre-count could not see the docs it was asked about."""
    stack = PurgeStack(CAPS_UNMAPPED)
    ev, problems = ml.os_purge_syslog(stack, "mlx-run-")
    assert ev["os_docs_left"] == -1, "a blind zero must read UNKNOWN"
    assert problems and "BLIND" in problems[0]
    assert stack.deletes == [], "a prefix delete on that field removes nothing"


# -- accounting names a blind count instead of a silent drop -------------------


class AcctStack:
    def __init__(self, os_docs, discards=0.0, deadletter=0.0, router_lag=0):
        self.os_docs, self.discards, self.deadletter = os_docs, discards, deadletter
        self.router_lag = router_lag
        self.counted_by: list[tuple[str, str]] = []

    def group_lag(self, _group):
        return {"_total": self.router_lag, "_members": 1, "_rows": 1}

    def os_count(self, index, field, prefix):
        self.counted_by.append((index, field))
        return self.os_docs

    def dlq_run_lines(self, _runid):
        return 0

    def dlq_run_reasons(self, _runid, _shas=None):
        return {}

    def vm_query(self, expr):
        if "discarded" in expr:
            return 190_000.0 + self.discards
        if "deadletter" in expr:
            return 0.0 + self.deadletter
        return 0.0

    def corr_healthz(self):
        return {"durability": {"quarantine_write_failures": 0,
                               "ch_insert_failures": {}}}

    def ch(self, query, timeout=60):
        if "uniqExact" in query:
            return True, "200"
        return True, "60001"


def _acct_harness(tmp_path, stack, monkeypatch):
    args = ml.parse_args(["--devices", "200", "--run-dir", str(tmp_path / "run"),
                          "--env-file", str(tmp_path / "stack.env"),
                          "--base-url", "http://stack.test"])
    h = ml.Harness(args)
    h.stack = stack
    h.prefix = h.acct_prefix = "mlx-12050230abcd-"
    h.acct_runid = h.runid = "12050230abcd"
    h.created_ids = [f"mlx-12050230abcd-{i:05d}" for i in range(200)]
    h.injected_total = 60001
    h.baseline = {"router_lag_total": 0, "vector_discards": 190_000.0,
                  "vector_deadletter_sent": 0.0, "quarantine_write_failures": 0}
    # A clock that advances only when the harness sleeps, so the 240 s settle
    # loops run in microseconds and still reach their deadline.
    clock = {"t": 1000.0}

    def _sleep(s):
        clock["t"] += s
    monkeypatch.setattr(ml.time, "sleep", _sleep)
    monkeypatch.setattr(ml.time, "monotonic", lambda: clock["t"])
    return h


def test_accounting_balances_on_the_real_field(tmp_path, monkeypatch):
    stack = AcctStack(os_docs=60001)
    h = _acct_harness(tmp_path, stack, monkeypatch)
    assert h.accounting() is True, h.phases[-1]["notes"]
    assert "60001 injected == 60001 persisted" in h.phases[-1]["notes"]


def test_accounting_on_a_drained_lane_reading_zero_blames_the_harness(
        tmp_path, monkeypatch):
    """THE NIGHTLY (run after run since 2026-10-04): router drained, zero
    discards, zero dead-letter, empty DLQ — and persisted 0. That is a count
    that cannot see the lane, not a pipeline that silently dropped 60001."""
    stack = AcctStack(os_docs=0)
    h = _acct_harness(tmp_path, stack, monkeypatch)
    assert h.accounting() is False, "unknown is not clean — still a FAIL"
    notes = h.phases[-1]["notes"]
    assert "harness cannot see the lane" in notes
    assert "silent drop" not in notes.replace("not evidence of a silent drop", "")
    assert h.phases[-1]["evidence"]["count_blind"] is True


@pytest.mark.parametrize("over", [
    {"discards": 5.0},          # Vector counted a loss
    {"deadletter": 3.0},        # something went to dead-letter
    {"router_lag": 50_000},     # the router never drained
], ids=["discards", "deadletter", "router-not-drained"])
def test_a_zero_with_any_loss_signal_is_still_a_drop(tmp_path, monkeypatch, over):
    """The blind reading is narrow: any sign the pipeline itself lost events
    keeps the drop verdict."""
    stack = AcctStack(os_docs=0, **over)
    h = _acct_harness(tmp_path, stack, monkeypatch)
    assert h.accounting() is False
    notes = h.phases[-1]["notes"]
    assert "harness cannot see the lane" not in notes
    assert ("UNEXPLAINED" in notes or "explicitly counted" in notes), notes


# ═══ C. one constant for purge, collision and accounting ═════════════════════


def test_the_shared_constant_is_the_template_field():
    assert ml.OS_SYSLOG_COUNT_FIELD is osf.SYSLOG_COUNT_FIELD == "hostname"
    assert ml.OS_SYSLOG_INDEX is osf.SYSLOG_INDEX == "netops-syslog-*"


def test_purge_collision_and_accounting_count_by_the_one_field(tmp_path,
                                                               monkeypatch):
    # collision (preflight)
    pre = PreflightStack(CAPS_KEYWORD)
    _harness(tmp_path / "pre", pre, monkeypatch).preflight()
    # purge (cleanup): a non-zero pre-count so the delete is submitted too
    purge = PurgeStack(CAPS_KEYWORD, count=0)
    purge_counts = iter([5, 0, 0])
    purge.os_count = lambda index, field, prefix: (
        purge.counted_by.append(field) or next(purge_counts))
    ml.os_purge_syslog(purge, "mlx-run-", budget_s=60, poll_s=1)
    # accounting
    acct = AcctStack(os_docs=60001)
    _acct_harness(tmp_path / "acct", acct, monkeypatch).accounting()

    collision_fields = {f for i, f, _p in pre.os_counts if i == osf.SYSLOG_INDEX}
    delete_fields = {next(iter(b["query"]["prefix"])) for b in purge.deletes}
    acct_fields = {f for i, f in acct.counted_by if i == osf.SYSLOG_INDEX}
    assert collision_fields == set(purge.counted_by) == delete_fields \
        == acct_fields == {osf.SYSLOG_COUNT_FIELD}


def test_the_twin_purges_and_verifies_by_the_shared_fields(monkeypatch):
    twin_dir = str(SCRIPTS / "lab" / "twin")
    monkeypatch.syspath_prepend(twin_dir)
    spec = importlib.util.spec_from_file_location(
        "twin_lifecycle_osfield", TWIN_LIFECYCLE)
    assert spec and spec.loader
    lifecycle = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lifecycle)
    assert lifecycle.osf.SYSLOG_COUNT_FIELD is osf.SYSLOG_COUNT_FIELD
    src = TWIN_LIFECYCLE.read_text(encoding="utf-8")
    assert "osf.SYSLOG_COUNT_FIELD: prefix" in src        # purge
    assert "osf.SYSLOG_INDEX, osf.SYSLOG_COUNT_FIELD, prefix" in src   # verify
    assert "osf.SNMPTRAP_COUNT_FIELD: prefix" in src

