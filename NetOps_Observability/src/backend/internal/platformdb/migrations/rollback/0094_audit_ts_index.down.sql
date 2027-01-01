-- Rollback for 0094_audit_ts_index.sql. Drops the index only: no row and no
-- result changes, reading the whole trail across tenants is slow again.
DROP INDEX IF EXISTS audit_events_ts_idx;

-- The migrator is FORWARD-ONLY and never removes a row from schema_migrations;
-- without this the index would never be created again.
DELETE FROM schema_migrations WHERE version = '0094_audit_ts_index.sql';
