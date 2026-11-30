-- Rollback for 0081_tac_output_views.sql. Drops the per-tenant output views.
-- Captured output is unaffected — a view never changed stored bytes — so after
-- this rollback every capture still shows exactly as collected; only the
-- workspace's shaping (picked-out fields, extra hiding, column names) is gone.
DROP TABLE IF EXISTS tac_output_views;

-- The migrator is FORWARD-ONLY: db.go applies migrations/*.sql in lexical order
-- and records each version in schema_migrations, and it never removes a row.
-- Leaving the row behind is what makes a rollback silently unrecoverable — the
-- migration is still recorded as applied, so it never re-applies, and the API
-- boots HEALTHY against the schema this file just took away.
DELETE FROM schema_migrations WHERE version = '0081_tac_output_views.sql';
