-- Rollback for 0087_tenant_alert_contacts.sql. Drops the tenants' email and
-- SMS notification contacts. Nothing else reads this table: after this
-- rollback security notifications reach only the tenants' Slack, Teams and
-- PagerDuty lanes; the contacts themselves are lost and must be re-entered.
DROP TABLE IF EXISTS tenant_alert_contacts;

-- The migrator is FORWARD-ONLY: db.go applies migrations/*.sql in lexical order
-- and records each version in schema_migrations, and it never removes a row.
-- Leaving the row behind is what makes a rollback silently unrecoverable — the
-- migration is still recorded as applied, so it never re-applies, and the API
-- boots HEALTHY against the schema this file just took away.
DELETE FROM schema_migrations WHERE version = '0087_tenant_alert_contacts.sql';
