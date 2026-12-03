-- 0081_tac_output_views.sql — per-tenant OUTPUT VIEWS for captured show
-- commands (Iris AI design §5.3, "capture, then shape"; internal/outputshape).
--
-- A view says how ONE show command's output reads for this workspace: which
-- fields to pick out into a table, which strings to hide on top of the
-- platform's own redaction, and what to call each column. It is applied at READ
-- time only. Nothing in this table is device output, and nothing here changes
-- what a capture stored or what a TAC bundle attaches — the collected text stays
-- the record of truth.
--
-- Small (capped at 100 per tenant in the store), write-rare, read whenever a
-- capture's output is shown or handed to Iris.
--
-- RLS: tenant_iso, FORCE — 0045 (tac_templates) is the template; the api reads
-- and writes exclusively through WithTenant so the policy always has its GUC.
-- There is NO platform-scope consumer.
--
-- Shape: identity + the columns a query orders, filters or enforces uniqueness
-- on are typed; the patterns and labels live in `data` JSONB, byte-for-byte the
-- API's View JSON so both backends answer identically. One view per (platform,
-- command) per tenant is a UNIQUE index, so concurrent creates cannot both land.
--
-- Additive and idempotent — safe to apply forward.

CREATE TABLE IF NOT EXISTS tac_output_views (
    tenant_id   TEXT NOT NULL DEFAULT '',
    view_id     TEXT NOT NULL CHECK (view_id ~ '^ov-[0-9a-f]{24}$'),
    -- The CLI dialect the view is for; '' = every platform.
    dialect     TEXT NOT NULL DEFAULT '' CHECK (char_length(dialect) <= 64),
    -- The show command it shapes, lower-cased with single spaces; '' = every
    -- command (allowed only for a view that hides and does not extract — the
    -- store enforces that, the column only bounds it).
    command_key TEXT NOT NULL DEFAULT '' CHECK (char_length(command_key) <= 200),
    name        TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
    version     INTEGER NOT NULL DEFAULT 1,
    data        JSONB NOT NULL CHECK (octet_length(data::text) <= 65536),
    created_by  TEXT NOT NULL DEFAULT '' CHECK (char_length(created_by) <= 128),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, view_id)
);

-- One view per platform and command, per tenant.
CREATE UNIQUE INDEX IF NOT EXISTS tac_output_views_command_idx
    ON tac_output_views (tenant_id, dialect, command_key);

ALTER TABLE tac_output_views ENABLE ROW LEVEL SECURITY;
ALTER TABLE tac_output_views FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_iso ON tac_output_views;
CREATE POLICY tenant_iso ON tac_output_views
    USING (current_setting('app.tenant_id', true) = '*'
        OR tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (current_setting('app.tenant_id', true) = '*'
        OR tenant_id = current_setting('app.tenant_id', true));
