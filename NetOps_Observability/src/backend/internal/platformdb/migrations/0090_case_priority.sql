-- 0090_case_priority.sql — incident priority (RCA v3 R4/R10, tracker 551;
-- internal/prioritystore, rules in internal/casepriority).
--
-- case_priorities: one row per case or alert-born incident. Two groups of
-- columns with two writers:
--   auto_*            the 60 s evaluator. Its UPDATE names only these columns,
--                     so a later evaluation cannot overwrite a person.
--   set_* / auto_when_set   a person (administration:write), with a revision
--                     check so two people cannot silently overwrite each other.
-- priority_changes: append-only history of both, and the learning input (the
--   cell: class, role, width, what Correlix said, what the person chose).
-- priority_rules: "always P2 for this kind / device / site" rules and learned
--   suggestions. Created here; read and written from PR 8 on.
--
-- PRIVACY: set_reason and priority_changes.reason are short operator text
-- (200 chars). They are never copied into the audit trail.
--
-- RLS: tenant_iso, FORCE on all three (0087 is the template). The api reads and
-- writes exclusively through WithTenant. Additive and idempotent.
-- 0089 is processor_security_lane; numbers apply by file name.

CREATE TABLE IF NOT EXISTS case_priorities (
    tenant_id     TEXT NOT NULL CHECK (char_length(tenant_id) BETWEEN 1 AND 128),
    subject_kind  TEXT NOT NULL CHECK (subject_kind IN ('case', 'incident')),
    subject_id    TEXT NOT NULL CHECK (subject_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
    auto_level    SMALLINT NOT NULL DEFAULT 0 CHECK (auto_level BETWEEN 0 AND 4),
    auto_reason   TEXT NOT NULL DEFAULT '' CHECK (char_length(auto_reason) <= 600),
    inputs        JSONB NOT NULL DEFAULT '{}'::jsonb,
    fault_class   TEXT NOT NULL DEFAULT '' CHECK (char_length(fault_class) <= 64),
    role          TEXT NOT NULL DEFAULT '' CHECK (char_length(role) <= 64),
    scope         TEXT NOT NULL DEFAULT '' CHECK (scope IN ('', 'wide', 'site', 'part')),
    rules_rev     TEXT NOT NULL DEFAULT '' CHECK (char_length(rules_rev) <= 64),
    computed_at   TIMESTAMPTZ,
    set_level     SMALLINT CHECK (set_level BETWEEN 1 AND 4),
    set_by        TEXT NOT NULL DEFAULT '' CHECK (char_length(set_by) <= 256),
    set_at        TIMESTAMPTZ,
    set_reason    TEXT NOT NULL DEFAULT '' CHECK (char_length(set_reason) <= 200),
    auto_when_set SMALLINT NOT NULL DEFAULT 0 CHECK (auto_when_set BETWEEN 0 AND 4),
    revision      BIGINT NOT NULL DEFAULT 0 CHECK (revision >= 0),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, subject_kind, subject_id),
    -- a person's level comes with who and when, or not at all
    CHECK ((set_level IS NULL) = (set_at IS NULL)),
    CHECK (set_level IS NULL OR set_by <> '')
);

-- The list page picks the urgent open subjects first (trap 6).
CREATE INDEX IF NOT EXISTS case_priorities_effective_idx
    ON case_priorities (tenant_id, (COALESCE(set_level, auto_level)), updated_at DESC);

CREATE TABLE IF NOT EXISTS priority_changes (
    tenant_id    TEXT NOT NULL CHECK (char_length(tenant_id) BETWEEN 1 AND 128),
    id           BIGINT GENERATED ALWAYS AS IDENTITY,
    subject_kind TEXT NOT NULL CHECK (subject_kind IN ('case', 'incident')),
    subject_id   TEXT NOT NULL CHECK (subject_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
    source       TEXT NOT NULL CHECK (source IN ('auto', 'person', 'rule')),
    from_level   SMALLINT NOT NULL CHECK (from_level BETWEEN 0 AND 4),
    to_level     SMALLINT NOT NULL CHECK (to_level BETWEEN 0 AND 4),
    auto_level   SMALLINT NOT NULL CHECK (auto_level BETWEEN 0 AND 4),
    fault_class  TEXT NOT NULL DEFAULT '' CHECK (char_length(fault_class) <= 64),
    role         TEXT NOT NULL DEFAULT '' CHECK (char_length(role) <= 64),
    scope        TEXT NOT NULL DEFAULT '' CHECK (scope IN ('', 'wide', 'site', 'part')),
    actor        TEXT NOT NULL DEFAULT '' CHECK (char_length(actor) <= 256),
    reason       TEXT NOT NULL DEFAULT '' CHECK (char_length(reason) <= 200),
    rule_id      TEXT NOT NULL DEFAULT '' CHECK (char_length(rule_id) <= 64),
    at           TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE INDEX IF NOT EXISTS priority_changes_subject_idx
    ON priority_changes (tenant_id, subject_kind, subject_id, at DESC);
-- The learning window (90 days of a tenant's corrections).
CREATE INDEX IF NOT EXISTS priority_changes_learning_idx
    ON priority_changes (tenant_id, at) WHERE source = 'person';

CREATE TABLE IF NOT EXISTS priority_rules (
    tenant_id    TEXT NOT NULL CHECK (char_length(tenant_id) BETWEEN 1 AND 128),
    rule_id      TEXT NOT NULL CHECK (rule_id ~ '^pr-[0-9a-f]{24}$'),
    match_class  TEXT NOT NULL CHECK (char_length(match_class) BETWEEN 1 AND 64),
    scope_kind   TEXT NOT NULL CHECK (scope_kind IN ('kind', 'device', 'site')),
    scope_value  TEXT NOT NULL DEFAULT '' CHECK (char_length(scope_value) <= 256),
    level        SMALLINT NOT NULL CHECK (level BETWEEN 1 AND 4),
    state        TEXT NOT NULL CHECK (state IN ('suggested', 'active', 'off', 'dismissed')),
    origin       TEXT NOT NULL CHECK (origin IN ('person', 'learned')),
    evidence_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    rules_rev    TEXT NOT NULL DEFAULT '' CHECK (char_length(rules_rev) <= 64),
    created_by   TEXT NOT NULL DEFAULT '' CHECK (char_length(created_by) <= 256),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    review_at    TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, rule_id)
);

-- One live rule per match: two "always" rules for the same thing would
-- disagree silently.
CREATE UNIQUE INDEX IF NOT EXISTS priority_rules_live_uq
    ON priority_rules (tenant_id, match_class, scope_kind, scope_value)
    WHERE state IN ('active', 'suggested');

ALTER TABLE case_priorities ENABLE ROW LEVEL SECURITY;
ALTER TABLE case_priorities FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_iso ON case_priorities;
CREATE POLICY tenant_iso ON case_priorities
    USING (current_setting('app.tenant_id', true) = '*'
        OR tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (current_setting('app.tenant_id', true) = '*'
        OR tenant_id = current_setting('app.tenant_id', true));

ALTER TABLE priority_changes ENABLE ROW LEVEL SECURITY;
ALTER TABLE priority_changes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_iso ON priority_changes;
CREATE POLICY tenant_iso ON priority_changes
    USING (current_setting('app.tenant_id', true) = '*'
        OR tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (current_setting('app.tenant_id', true) = '*'
        OR tenant_id = current_setting('app.tenant_id', true));

ALTER TABLE priority_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE priority_rules FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_iso ON priority_rules;
CREATE POLICY tenant_iso ON priority_rules
    USING (current_setting('app.tenant_id', true) = '*'
        OR tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (current_setting('app.tenant_id', true) = '*'
        OR tenant_id = current_setting('app.tenant_id', true));
