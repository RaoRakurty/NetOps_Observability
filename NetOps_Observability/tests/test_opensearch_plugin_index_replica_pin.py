# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""The bootstrap can actually pin the plugin bookkeeping indices to 0 replicas.

2026-11-29: the lab cluster sat YELLOW for days on `.opendistro-ism-config` and
`.opendistro-job-scheduler-lock` (1 replica each, one node). apply-ism.sh did
try to pin them — with one wildcard PUT on `.opendistro-*` that svc_bootstrap
had no grant for, ending in `|| true`. The security plugin refused the whole
request and nobody heard. Two properties pinned here: every index the pin loop
names is settings-writable by netops_bootstrap, and a refusal is reported.
"""
from __future__ import annotations

import fnmatch
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
APPLY_ISM = ROOT / "deployment" / "docker" / "opensearch" / "apply-ism.sh"
ROLES = ROOT / "deployment" / "docker" / "opensearch" / "security" / "roles.yml"
SETTINGS_OK = {"indices_all", "indices:admin/settings/update", "indices:admin/settings/*"}


def _pin_block() -> str:
    s = APPLY_ISM.read_text(encoding="utf-8")
    start = s.index("for idx in '.opendistro-ism-config'")
    return s[start:s.index("done", start)]


def _pinned_indices() -> list[str]:
    head = _pin_block().split(";", 1)[0]
    return re.findall(r"'(\.[^']+)'", head)


APPLY_SECURITY = ROOT / "deployment" / "docker" / "opensearch" / "security" / "apply-security.sh"


def test_the_pin_names_the_ism_config_index() -> None:
    assert ".opendistro-ism-config" in _pinned_indices()


def test_the_job_scheduler_lock_is_pinned_with_the_admin_certificate() -> None:
    """A plugin-registered system index refuses every role (OpenSearch 2.x):
    svc_bootstrap got 403 on 2026-11-29 WITH a settings grant in roles.yml. So
    the pin runs in opensearch-security-init, on the admin certificate."""
    s = APPLY_SECURITY.read_text(encoding="utf-8")
    block = s[s.index("idx=.opendistro-job-scheduler-lock"):]
    block = block[:block.index("esac")]
    assert '--cert "$ADMIN_CERT"' in block and '--key "$ADMIN_KEY"' in block
    assert '--cacert "$ADMIN_CA"' in block and " -k" not in block and "--insecure" not in block
    assert "WARNING could not pin" in block and "|| true" not in block
    assert ".opendistro-job-scheduler-lock" not in _pinned_indices(), "the bootstrap cannot pin it"


def test_no_role_holds_a_grant_that_cannot_work_on_the_lock_index() -> None:
    assert ".opendistro-job-scheduler-lock" not in ROLES.read_text(encoding="utf-8")


def test_every_pinned_index_is_settings_writable_by_the_bootstrap() -> None:
    perms = yaml.safe_load(ROLES.read_text(encoding="utf-8"))["netops_bootstrap"]["index_permissions"]
    for idx in _pinned_indices():
        probe = idx.replace("*", "2026.11.29-000001")
        grants = [p for p in perms if any(fnmatch.fnmatchcase(probe, pat) for pat in p["index_patterns"])]
        assert any(SETTINGS_OK & set(g["allowed_actions"]) for g in grants), (
            f"{idx}: netops_bootstrap cannot update its settings — the pin 403s and the cluster stays yellow")


def test_a_refused_pin_is_reported_never_swallowed() -> None:
    block = _pin_block()
    assert "|| true" not in block and "/dev/null" not in block
    assert "os_curl" in block and "WARNING could not pin" in block
    assert '"acknowledged":true' in block


def test_the_old_whole_wildcard_pin_is_gone() -> None:
    s = APPLY_ISM.read_text(encoding="utf-8")
    assert "for pat in '.opendistro-*' '.opensearch-*'" not in s
