-- Rollback for 0086_advisory_match_exposure.sql. Drops the exposure evidence
-- columns. Rows keep their state: an affected_exposed /
-- affected_feature_not_configured row stays readable by the 0084 code (the
-- CHECK constraint already allows those states); only the evidence of HOW the
-- verdict was reached is lost, and the next evaluation pass of a build that
-- has 0086 rewrites it.
DROP INDEX IF EXISTS advisory_matches_state_idx;
ALTER TABLE advisory_matches DROP CONSTRAINT IF EXISTS advisory_matches_exposure_bounded;
ALTER TABLE advisory_matches DROP COLUMN IF EXISTS exposure_stale;
ALTER TABLE advisory_matches DROP COLUMN IF EXISTS exposure;

-- The migrator is FORWARD-ONLY: db.go applies migrations/*.sql in lexical order
-- and records each version in schema_migrations, and it never removes a row.
-- Leaving the row behind is what makes a rollback silently unrecoverable — the
-- migration is still recorded as applied, so it never re-applies, and the API
-- boots HEALTHY against the schema this file just took away.
DELETE FROM schema_migrations WHERE version = '0086_advisory_match_exposure.sql';
