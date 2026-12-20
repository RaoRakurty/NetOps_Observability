-- Rollback for 0091_ticket_manual_resolve.sql. Drops the resolve basis and the
-- operator's reason from the ticket audit trail; the rows themselves (who, what,
-- when) stay. A deployed api that writes these columns must be rolled back first.
ALTER TABLE ticket_audit_log DROP COLUMN IF EXISTS reason;
ALTER TABLE ticket_audit_log DROP COLUMN IF EXISTS basis;

-- The migrator is FORWARD-ONLY: db.go applies migrations/*.sql in lexical order
-- and records each version in schema_migrations, and it never removes a row.
-- Leaving the row behind is what makes a rollback silently unrecoverable.
DELETE FROM schema_migrations WHERE version = '0091_ticket_manual_resolve.sql';
