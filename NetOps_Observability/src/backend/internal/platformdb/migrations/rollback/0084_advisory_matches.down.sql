-- Rollback for 0084_advisory_matches.sql.
-- The register is derived data: dropping it loses only first_seen history;
-- the evaluator rebuilds every row from the corpus and the inventory when the
-- migration is applied again.
DROP TABLE IF EXISTS advisory_matches;

-- The migrator is FORWARD-ONLY and never removes its own row: leaving it would
-- record the migration as applied against a schema this file just removed.
DELETE FROM schema_migrations WHERE version = '0084_advisory_matches.sql';
