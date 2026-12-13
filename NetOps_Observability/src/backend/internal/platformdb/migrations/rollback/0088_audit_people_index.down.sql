-- Rollback for 0088_audit_people_index.sql. Drops the index only: no row and no
-- result changes, the Audit Log page is slower on a large trail.
DROP INDEX IF EXISTS audit_events_people_ts_idx;

-- The migrator is FORWARD-ONLY and never removes a row from schema_migrations;
-- without this the index would never be created again.
DELETE FROM schema_migrations WHERE version = '0088_audit_people_index.sql';
