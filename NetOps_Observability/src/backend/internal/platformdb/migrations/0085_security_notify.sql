-- 0085_security_notify.sql — the SECURITY NOTIFIER's per-tenant state (N1,
-- owner policy 2026-12-03; internal/secnotify).
--
-- security_notify_episodes is one row per (tenant, observation): an observation
-- type and its subject (device + control, advisory + device, …), reopened in
-- place, so the table is bounded by DISTINCT observations, not by history.
-- Resolved rows are pruned after 30 days by the notifier's sweep. The row says
-- what was done about the episode: pending in the gather window, sent (alone or
-- in a change / advisory / fleet message), held by a maintenance window, queued
-- for the daily digest, shown in the product only, folded into a flapping note.
--
-- security_notify_tenants is the per-tenant digest bookkeeping (when the last
-- daily digest slot was handled), so a restart never sends the same day twice.
--
-- NO usernames are stored here: an observation has no account field, and its
-- text is passed through the username redactor before it is written.
--
-- Shape: identity and the columns the sweep filters on (state, notified,
-- pending_digest, last_seen_at) are typed; the rest is `data` JSONB, the
-- package's Episode JSON byte-for-byte.
--
-- RLS: tenant_iso, FORCE on both tables (0081 is the template). The api reads
-- and writes exclusively through WithTenant; the platform operator's cross read
-- is the '*' GUC. Additive and idempotent — safe to apply forward.
-- 0084 is reserved by an open change (the PSIRT advisory builder); numbers apply
-- by file name, so the gap is harmless.

CREATE TABLE IF NOT EXISTS security_notify_episodes (
    tenant_id      TEXT NOT NULL CHECK (char_length(tenant_id) BETWEEN 1 AND 128),
    episode_id     TEXT NOT NULL CHECK (episode_id ~ '^sn-[0-9a-f]{32}$'),
    obs_type       TEXT NOT NULL CHECK (char_length(obs_type) BETWEEN 1 AND 64),
    state          TEXT NOT NULL CHECK (state IN ('open', 'resolved')),
    notified       TEXT NOT NULL DEFAULT '' CHECK (char_length(notified) <= 32),
    pending_digest BOOLEAN NOT NULL DEFAULT false,
    opened_at      TIMESTAMPTZ NOT NULL,
    last_seen_at   TIMESTAMPTZ NOT NULL,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    data           JSONB NOT NULL CHECK (octet_length(data::text) <= 65536),
    PRIMARY KEY (tenant_id, episode_id)
);

CREATE INDEX IF NOT EXISTS security_notify_episodes_sweep_idx
    ON security_notify_episodes (tenant_id, state, notified);
CREATE INDEX IF NOT EXISTS security_notify_episodes_digest_idx
    ON security_notify_episodes (tenant_id) WHERE pending_digest;

ALTER TABLE security_notify_episodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_notify_episodes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_iso ON security_notify_episodes;
CREATE POLICY tenant_iso ON security_notify_episodes
    USING (current_setting('app.tenant_id', true) = '*'
        OR tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (current_setting('app.tenant_id', true) = '*'
        OR tenant_id = current_setting('app.tenant_id', true));

CREATE TABLE IF NOT EXISTS security_notify_tenants (
    tenant_id      TEXT PRIMARY KEY CHECK (char_length(tenant_id) BETWEEN 1 AND 128),
    last_digest_at TIMESTAMPTZ,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE security_notify_tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_notify_tenants FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_iso ON security_notify_tenants;
CREATE POLICY tenant_iso ON security_notify_tenants
    USING (current_setting('app.tenant_id', true) = '*'
        OR tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (current_setting('app.tenant_id', true) = '*'
        OR tenant_id = current_setting('app.tenant_id', true));
