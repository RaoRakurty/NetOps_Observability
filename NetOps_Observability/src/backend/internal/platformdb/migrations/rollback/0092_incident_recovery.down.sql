-- Rollback for 0092_incident_recovery.sql. Drops the stored reconciled
-- recoveries and the two snapshot columns. The fleet rollups then carry no
-- telemetry service restoration again (they read "Not measured"); the
-- per-incident time view is unaffected, because it reconciles on read.
DROP TABLE IF EXISTS incident_recovery;
ALTER TABLE incident_time_metrics
    DROP COLUMN IF EXISTS window_end,
    DROP COLUMN IF EXISTS recovery_reason;

-- The migrator is FORWARD-ONLY: db.go applies migrations/*.sql in lexical order
-- and records each version in schema_migrations, and it never removes a row.
-- Leaving the row behind is what makes a rollback silently unrecoverable.
DELETE FROM schema_migrations WHERE version = '0092_incident_recovery.sql';
