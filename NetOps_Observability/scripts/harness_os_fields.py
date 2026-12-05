# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""The OpenSearch fields the scale harnesses COUNT, PURGE and COLLIDE on —
one definition, shared by `scripts/scale-miniladder.py` and the network twin
(`scripts/lab/twin/lifecycle.py`).

THE DEFECT THIS FILE EXISTS FOR (found 2026-12-05). Both harnesses counted run
docs with a prefix query on `hostname.keyword`. That sub-field only exists under
OpenSearch's DYNAMIC mapping (text + `.keyword`). The `netops-syslog` template
(`deployment/docker/opensearch/index-templates.json`) declares `hostname` as a
plain `keyword` under `"dynamic": false` — no sub-field — and since commit
75047efbe (2026-09-03) that template is actually applied on TLS installs. From
then on `hostname.keyword` was UNMAPPED, and a prefix query on an unmapped field
matches nothing: `_count` answered 0, never an error. So:

  * the nightly's accounting reported "60001 events UNEXPLAINED ... persisted 0
    — silent drop" while the router had acked 60001/60001 (red 98 of 100 nights);
  * the preflight runid-collision check could never fire;
  * the cleanup purge deleted nothing and reported "verified zero";
  * the twin's teardown "verified zero" was true by construction.

Product reads query `hostname` and were never affected. The `snmptrap` lane had
the same shape (`device` keyword, twin queried `device.keyword`).

Two rules follow, and the tests enforce both
(`tests/test_harness_os_count_field.py`):

  1. every count/purge/collision query names its field through a constant here,
     and every constant is a `keyword` in BOTH copies of the template (docker +
     helm) — a `.keyword` literal in either harness is a test failure;
  2. "blind" is not "zero": before a count is trusted, the field's mapping is
     read back (`_field_caps`, or the template when no index exists yet) and an
     unmapped / non-keyword field REFUSES the run instead of reading as clean.

Stdlib-only and imports nothing from either harness (same contract as
`enterprise_outage_chain.py`).
"""

from __future__ import annotations

# ── the syslog lane: the accounting balance, the collision check, the purge ──
SYSLOG_INDEX = "netops-syslog-*"
SYSLOG_TEMPLATE = "netops-syslog"
SYSLOG_COUNT_FIELD = "hostname"

# ── the snmptrap lane: the twin's trap purge + verify ───────────────────────
SNMPTRAP_INDEX = "netops-snmptrap-*"
SNMPTRAP_TEMPLATE = "netops-snmptrap"
SNMPTRAP_COUNT_FIELD = "device"

# Every (template, index pattern, field) a harness counts or purges by. The
# contract test walks this tuple against both template copies.
QUERIED_FIELDS: tuple[tuple[str, str, str], ...] = (
    (SYSLOG_TEMPLATE, SYSLOG_INDEX, SYSLOG_COUNT_FIELD),
    (SNMPTRAP_TEMPLATE, SNMPTRAP_INDEX, SNMPTRAP_COUNT_FIELD),
)

# Verdicts. Only KEYWORD makes a prefix count trustworthy; NO_INDEX means
# "no concrete index to ask — read the template instead"; BLIND is a refusal.
KEYWORD = "keyword"
NO_INDEX = "no-index"
BLIND = "blind"


def field_caps_verdict(res: object, field: str) -> tuple[str, str]:
    """Judge a `GET /<pattern>/_field_caps?fields=<field>` answer.

    A prefix query is exact only on a `keyword` field. An absent field, a
    `text` field (prefix runs against analysed tokens — `mlx-x-` matches no
    token) or a field mapped differently across the matched indices are all
    BLIND: the count would read a confident, wrong number.
    """
    if not isinstance(res, dict):
        return BLIND, f"_field_caps answer unreadable: {str(res)[:200]}"
    if "error" in res:
        return BLIND, f"_field_caps refused: {str(res['error'])[:200]}"
    indices = res.get("indices")
    fields = res.get("fields")
    if not isinstance(fields, dict):
        return BLIND, f"_field_caps answer has no `fields` object: {str(res)[:200]}"
    if isinstance(indices, list) and not indices:
        return NO_INDEX, "no index matches the pattern yet"
    caps = fields.get(field)
    if not isinstance(caps, dict) or not caps:
        return BLIND, (f"`{field}` is UNMAPPED in the matched indices — a prefix "
                       f"count on it reads 0 whatever is stored")
    types = sorted(str(t) for t in caps)
    if types != [KEYWORD]:
        return BLIND, (f"`{field}` is mapped as {types}, not keyword alone — a "
                       f"prefix count on it is not exact")
    return KEYWORD, f"`{field}` is keyword"


def template_field_verdict(res: object, template: str, field: str) -> tuple[str, str]:
    """Judge a `GET /_index_template/<template>` answer: is `field` a
    top-level `keyword` in the template every new index will be created from?"""
    if not isinstance(res, dict):
        return BLIND, f"template read unreadable: {str(res)[:200]}"
    entries = res.get("index_templates")
    if not isinstance(entries, list):
        return BLIND, f"template {template} not readable: {str(res)[:200]}"
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("name") != template:
            continue
        body = entry.get("index_template")
        tpl = body.get("template") if isinstance(body, dict) else None
        mappings = tpl.get("mappings") if isinstance(tpl, dict) else None
        props = mappings.get("properties") if isinstance(mappings, dict) else None
        spec = props.get(field) if isinstance(props, dict) else None
        ftype = spec.get("type") if isinstance(spec, dict) else None
        if ftype == KEYWORD:
            return KEYWORD, f"template {template} maps `{field}` as keyword"
        return BLIND, (f"template {template} maps `{field}` as "
                       f"{ftype or 'NOTHING'}, not keyword")
    return BLIND, f"template {template} is not installed"
