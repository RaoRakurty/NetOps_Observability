-- 0084_advisory_matches.sql — the per-tenant ADVISORY MATCH register
-- (internal/advisory/advmatch, plan items A2+A3, 2026-12-03).
--
-- One row per (tenant, device, advisory source, advisory id): a vendor
-- advisory that applies — or applied — to the software a device runs. The
-- corpus it is matched against (public vendor PSIRT advisories) is
-- platform-global and lives in files under the api's data volume; ONLY the
-- per-device verdict is tenant data, and it lives here.
--
-- state:
--   affected_exposed                  — affected, and the vulnerable feature is reachable
--   affected_feature_not_configured   — affected version, vulnerable feature absent
--   affected_exposure_not_checked     — affected version, feature/exposure not checked
--                                       (the only affected state written today: per-advisory
--                                       feature predicates are the next change)
--   not_affected                      — was affected; the device's version no longer is
--   unassessed                        — was affected; the device's version is now unknown
-- A device without a version is never written as not_affected.
--
-- Rows are written only on change (the evaluator compares before writing);
-- last_evaluated is the last evaluation that confirmed the row.
--
-- RLS: tenant_iso, FORCE (0036/0059/0071/0079 are the template). The
-- evaluator writes each batch inside ONE tenant's scope (cross=false) with the
-- tenant taken from the device record; the read API goes through WithTenant
-- with the caller's principal. Additive and idempotent.

CREATE TABLE IF NOT EXISTS advisory_matches (
    tenant_id       TEXT NOT NULL DEFAULT '',
    device_id       TEXT NOT NULL CHECK (char_length(device_id) BETWEEN 1 AND 128),
    source          TEXT NOT NULL CHECK (char_length(source) BETWEEN 1 AND 64),
    advisory_id     TEXT NOT NULL CHECK (char_length(advisory_id) BETWEEN 1 AND 128),
    cves            TEXT[] NOT NULL DEFAULT '{}' CHECK (cardinality(cves) <= 256),
    state           TEXT NOT NULL CHECK (state IN ('affected_exposed', 'affected_feature_not_configured',
                        'affected_exposure_not_checked', 'not_affected', 'unassessed')),
    reason          TEXT NOT NULL DEFAULT '' CHECK (char_length(reason) <= 300),
    matched_version TEXT NOT NULL DEFAULT '' CHECK (char_length(matched_version) <= 64),
    platform        TEXT NOT NULL DEFAULT '' CHECK (char_length(platform) <= 64),
    severity        TEXT NOT NULL DEFAULT '' CHECK (char_length(severity) <= 16),
    cvss            DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (cvss >= 0 AND cvss <= 10),
    kev             BOOLEAN NOT NULL DEFAULT false,
    critical        BOOLEAN NOT NULL DEFAULT false,
    title           TEXT NOT NULL DEFAULT '' CHECK (octet_length(title) <= 1024),
    url             TEXT NOT NULL DEFAULT '' CHECK (char_length(url) <= 2048),
    first_seen      TIMESTAMPTZ NOT NULL,
    last_evaluated  TIMESTAMPTZ NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, device_id, source, advisory_id)
);

-- The per-advisory view (which of my devices does this advisory hit?).
CREATE INDEX IF NOT EXISTS advisory_matches_advisory_idx
    ON advisory_matches (tenant_id, source, advisory_id);

ALTER TABLE advisory_matches ENABLE ROW LEVEL SECURITY;
ALTER TABLE advisory_matches FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_iso ON advisory_matches;
CREATE POLICY tenant_iso ON advisory_matches
    USING (current_setting('app.tenant_id', true) = '*'
        OR tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (current_setting('app.tenant_id', true) = '*'
        OR tenant_id = current_setting('app.tenant_id', true));
