-- Rollback for 0083_config_sync_state.sql.
-- The sync-check stamps are dropped. `no_baseline` is not a word the previous
-- release knows, so those rows read `unknown` again; in_sync / drifted / unknown
-- rows keep their verdict. The rewritten legacy `changed` rows are not restored
-- (`changed` was never a sync verdict; the next capture re-derives the row).
UPDATE config_drift_state SET state = 'unknown' WHERE state = 'no_baseline';

ALTER TABLE config_drift_state
    DROP COLUMN IF EXISTS last_checked_at,
    DROP COLUMN IF EXISTS last_verified_at,
    DROP COLUMN IF EXISTS checked_by,
    DROP COLUMN IF EXISTS check_method,
    DROP COLUMN IF EXISTS drift_since,
    DROP COLUMN IF EXISTS observed_sha,
    DROP COLUMN IF EXISTS observed_at;

-- The migrator is FORWARD-ONLY and never removes its own row: leaving it would
-- record the migration as applied against a schema this file just removed.
DELETE FROM schema_migrations WHERE version = '0083_config_sync_state.sql';
