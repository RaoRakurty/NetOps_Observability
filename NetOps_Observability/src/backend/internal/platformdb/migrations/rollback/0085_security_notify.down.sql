-- Rollback for 0085_security_notify.sql. Drops the security notifier's episode
-- and digest state. Nothing else reads these tables: after this rollback the
-- notifier (if still running) starts every observation as new, so a standing
-- observation may notify once more; no finding, log or configuration is lost.
DROP TABLE IF EXISTS security_notify_episodes;
DROP TABLE IF EXISTS security_notify_tenants;

-- The migrator is FORWARD-ONLY: db.go applies migrations/*.sql in lexical order
-- and records each version in schema_migrations, and it never removes a row.
-- Leaving the row behind is what makes a rollback silently unrecoverable — the
-- migration is still recorded as applied, so it never re-applies, and the API
-- boots HEALTHY against the schema this file just took away.
DELETE FROM schema_migrations WHERE version = '0085_security_notify.sql';
