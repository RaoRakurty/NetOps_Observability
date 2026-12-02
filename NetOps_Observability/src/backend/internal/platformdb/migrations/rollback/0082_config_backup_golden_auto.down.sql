-- Rollback for 0082_config_backup_golden_auto.sql.
-- Every golden mark survives; only the "set automatically" flag is dropped, so
-- an automatic baseline reads as a manual one afterwards.
ALTER TABLE config_backup_versions DROP COLUMN IF EXISTS golden_auto;

-- The migrator is FORWARD-ONLY and never removes its own row: leaving it would
-- record the migration as applied against a schema this file just removed.
DELETE FROM schema_migrations WHERE version = '0082_config_backup_golden_auto.sql';
