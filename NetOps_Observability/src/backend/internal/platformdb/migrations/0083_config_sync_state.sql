-- 0083_config_sync_state.sql — configuration SYNC independent of backup (owner
-- requirement 2026-12-02: "Sync should work independent of backup. Sync is just
-- verifying of any config changes to golden config").
--
-- config_drift_state is the device's SYNC verdict row. Its vocabulary becomes
-- in_sync | drifted | no_baseline | unknown — `changed` ("differs from the
-- previous backup") stays a version-TIMELINE word on config_backup_versions and
-- leaves this table. A read-only sync check (internal/configdrift) and a backup
-- capture feed the same row through ONE writer.
--
-- New columns:
--   last_checked_at   when the verdict was last computed (a check or a backup).
--                     Batched per tenant while the verdict is unchanged — never
--                     one row write per device per check.
--   last_verified_at  the last FULL comparison (Equivalent(golden, running))
--                     that found the device in sync.
--   checked_by        the trigger: scheduled | manual:<principal> |
--                     hint:<source> | the backup's own trigger.
--   check_method      check (read-only pull, nothing stored) | backup.
--   drift_since       when the device entered `drifted`; NULL otherwise.
--   observed_sha /    the fingerprint and time of the ONE sealed observed
--   observed_at       configuration kept for a drifted device's diff view. The
--                     text itself lives sealed under the tenant's DEK in the
--                     config directory (0600) — NEVER here (§8, as 0038).
--
-- Data rewrite of legacy `changed` rows (the same rule as configdrift
-- legacyState, which the file backend and every reader also apply):
--   golden set and the last capture IS the golden → in_sync (the restored-to-
--     golden device the old badge called "Not in sync");
--   no golden → no_baseline;
--   otherwise → unknown, "Waiting for the next configuration check." — the next
--     check or backup replaces it.
--
-- RLS: config_drift_state already carries tenant_iso FORCE (0038); new columns
-- are covered by the same row policy, and the policy is re-asserted below so a
-- drifted schema cannot leave this table without it. Additive and idempotent.
-- 0081 is taken by an open change (tac_output_views); numbers apply by file
-- name, so the gap is harmless.

ALTER TABLE config_drift_state
    ADD COLUMN IF NOT EXISTS last_checked_at  TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS last_verified_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS checked_by       TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS check_method     TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS drift_since      TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS observed_sha     TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS observed_at      TIMESTAMPTZ;

UPDATE config_drift_state SET state = 'in_sync'
    WHERE state = 'changed' AND golden_sha <> '' AND golden_sha = last_sha;
UPDATE config_drift_state SET state = 'no_baseline'
    WHERE state = 'changed' AND golden_sha = '';
UPDATE config_drift_state
    SET state = 'unknown', last_error = 'Waiting for the next configuration check.'
    WHERE state = 'changed';

ALTER TABLE config_drift_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE config_drift_state FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_iso ON config_drift_state;
CREATE POLICY tenant_iso ON config_drift_state
    USING (current_setting('app.tenant_id', true) = '*'
        OR tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (current_setting('app.tenant_id', true) = '*'
        OR tenant_id = current_setting('app.tenant_id', true));
