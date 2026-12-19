-- Rollback for 0090_case_priority.sql. Drops the stored incident priorities,
-- their history and the priority rules. Nothing outside internal/prioritystore
-- reads them; after this rollback no surface shows a priority, and people's
-- corrections and "always" rules are lost and must be made again.
DROP TABLE IF EXISTS priority_rules;
DROP TABLE IF EXISTS priority_changes;
DROP TABLE IF EXISTS case_priorities;

-- The migrator is FORWARD-ONLY: db.go applies migrations/*.sql in lexical order
-- and records each version in schema_migrations, and it never removes a row.
-- Leaving the row behind is what makes a rollback silently unrecoverable.
DELETE FROM schema_migrations WHERE version = '0090_case_priority.sql';
