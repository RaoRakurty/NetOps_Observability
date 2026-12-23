-- Rollback for 0093_priority_policy.sql. Drops the business priority columns;
-- the technical level and every person's choice are untouched.
ALTER TABLE case_priorities
    DROP COLUMN IF EXISTS business_level,
    DROP COLUMN IF EXISTS impact_basis,
    DROP COLUMN IF EXISTS policy_reason,
    DROP COLUMN IF EXISTS policy_rev;

-- The migrator is forward-only: without this row removed, 0093 would never be
-- applied again.
DELETE FROM schema_migrations WHERE version = '0093_priority_policy.sql';
